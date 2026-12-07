// Copyright (c) 2026, Daniel Morante. All rights reserved.
// SPDX-License-Identifier: BSD-2-Clause
//
// KeePassXC protocol client: Unix socket / Windows named pipe / TCP connection,
// NaCl box encryption, identity persistence, association, protocol actions.

import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import nacl from "tweetnacl";

type Json = Record<string, any>;
type Identity = { id: string; idKey: string; secretKey: string };

export const log = (msg: string) => process.stderr.write(`[keepassxc-mcp] ${msg}\n`);
const b64e = (b: Uint8Array) => Buffer.from(b).toString("base64");
const b64d = (s: string) => new Uint8Array(Buffer.from(s, "base64"));

/** Socket-level failure (closed, refused, timed out): worth one reconnect. */
class ConnError extends Error {}

// ---------------------------------------------------------------------------
// Identity persistence
// ---------------------------------------------------------------------------
const IDENTITY_FILE = process.env.KEEPASSXC_IDENTITY
  ?? path.join(os.homedir(), ".local", "share", "keepassxc-mcp", "identity.json");

function loadIdentity(): Identity | null {
  if (!fs.existsSync(IDENTITY_FILE)) return null;
  try {
    const d = JSON.parse(fs.readFileSync(IDENTITY_FILE, "utf8"));
    if (d.id && d.idKey && d.secretKey) return d;
  } catch {
    log("Warning: failed to load identity");
  }
  return null;
}

function saveIdentity(identity: Identity) {
  fs.mkdirSync(path.dirname(IDENTITY_FILE), { recursive: true });
  fs.writeFileSync(IDENTITY_FILE, JSON.stringify(identity, null, 2), { mode: 0o600 });
  log(`Identity saved to ${IDENTITY_FILE}`);
}

// ---------------------------------------------------------------------------
// Auto-detect the KeePassXC socket (Unix) or named pipe (Windows)
// ---------------------------------------------------------------------------
const PIPE_PREFIX = "org.keepassxc.KeePassXC.BrowserServer";

export function detectSocketPath(): string | null {
  if (process.platform === "win32") {
    // KeePassXC names its pipe <PIPE_PREFIX>_<USERNAME>; Bun needs the forward-slash form.
    let names: string[] = [];
    try {
      names = fs.readdirSync("//./pipe/").filter((n) => n.startsWith(PIPE_PREFIX));
    } catch {}
    const mine = `${PIPE_PREFIX}_${process.env.USERNAME ?? ""}`;
    const name = names.includes(mine) ? mine : names[0];
    return name ? `//./pipe/${name}` : null;
  }
  const candidates: string[] = [];
  if (process.env.XDG_RUNTIME_DIR) candidates.push(path.join(process.env.XDG_RUNTIME_DIR, "kpxc_server"));
  const tmp = (process.env.TMPDIR ?? "").replace(/\/+$/, "");
  if (tmp) candidates.push(path.join(tmp, "kpxc_server"));
  if (process.getuid) candidates.push(`/run/user/${process.getuid()}/kpxc_server`);
  candidates.push("/tmp/kpxc_server");
  return candidates.find((p) => fs.existsSync(p)) ?? null;
}

// ---------------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------------
export class KPXCClient {
  host?: string;
  port?: number;
  socketPath?: string;
  timeout: number; // ms
  identity: Identity | null = loadIdentity();
  private sock: net.Socket | null = null;
  private buf = "";
  private pending: { resolve: (v: Json) => void; reject: (e: Error) => void } | null = null;
  private session = nacl.box.keyPair();
  private serverPk: Uint8Array | null = null;
  private clientId = "";
  private queue: Promise<unknown> = Promise.resolve();

  constructor(opts: { host?: string; port?: number; socketPath?: string; timeout?: number }) {
    this.host = opts.host;
    this.port = opts.port;
    this.socketPath = opts.socketPath;
    this.timeout = opts.timeout ?? 30_000;
  }

  /** Run fn with exclusive use of the connection (one request in flight at a time). */
  private locked<T>(fn: () => Promise<T>): Promise<T> {
    const run = this.queue.then(fn, fn);
    this.queue = run.catch(() => {});
    return run;
  }

  // ---- connection --------------------------------------------------------

  async connect() {
    if (this.sock) return;
    this.session = nacl.box.keyPair();
    this.clientId = b64e(nacl.randomBytes(24));
    this.serverPk = null;
    const target = this.host ? { host: this.host, port: this.port! } : { path: this.socketPath! };
    const s = net.connect(target);
    await new Promise<void>((resolve, reject) => {
      const t = setTimeout(() => { s.destroy(); reject(new ConnError("Connect timed out")); }, 10_000);
      s.once("connect", () => { clearTimeout(t); resolve(); });
      s.once("error", (e) => { clearTimeout(t); reject(new ConnError(e.message)); });
    });
    s.on("data", (d) => this.onData(d));
    s.on("error", (e) => this.onClose(s, e.message));
    s.on("close", () => this.onClose(s, "Connection closed"));
    this.sock = s;
    log(this.host ? `Connected to TCP ${this.host}:${this.port}` : `Connected to ${this.socketPath}`);
  }

  disconnect() {
    if (!this.sock) return;
    const s = this.sock;
    this.sock = null;
    this.serverPk = null;
    s.destroy();
    log("Disconnected");
  }

  private async reconnect() {
    this.disconnect();
    await this.connect();
  }

  private onClose(s: net.Socket, reason: string) {
    if (this.sock === s) { this.sock = null; this.serverPk = null; }
    this.pending?.reject(new ConnError(reason));
    this.pending = null;
  }

  private onData(d: Buffer | string) {
    this.buf += d.toString();
    let msg: Json;
    try { msg = JSON.parse(this.buf); } catch { return; } // incomplete, wait for more
    this.buf = "";
    this.pending?.resolve(msg);
    this.pending = null;
  }

  // ---- low-level ---------------------------------------------------------

  private sendRecv(msg: Json, timeout = this.timeout): Promise<Json> {
    if (!this.sock) return Promise.reject(new ConnError("Not connected"));
    this.buf = "";
    return new Promise<Json>((resolve, reject) => {
      const t = setTimeout(() => {
        this.pending = null;
        reject(new ConnError(`No response within ${timeout / 1000}s`));
      }, timeout);
      this.pending = {
        resolve: (v) => { clearTimeout(t); resolve(v); },
        reject: (e) => { clearTimeout(t); reject(e); },
      };
      this.sock!.write(JSON.stringify(msg) + "\n");
    });
  }

  // ---- crypto ------------------------------------------------------------

  private encrypt(payload: Json): [string, string] {
    const nonce = nacl.randomBytes(24);
    const ct = nacl.box(Buffer.from(JSON.stringify(payload)), nonce, this.serverPk!, this.session.secretKey);
    return [b64e(ct), b64e(nonce)];
  }

  private decrypt(message: string, nonce: string): Json {
    const pt = nacl.box.open(b64d(message), b64d(nonce), this.serverPk!, this.session.secretKey);
    if (!pt) throw new Error("Failed to decrypt KeePassXC response");
    return JSON.parse(Buffer.from(pt).toString());
  }

  // ---- protocol ----------------------------------------------------------

  async exchangeKeys() {
    await this.connect();
    const resp = await this.sendRecv({
      action: "change-public-keys",
      publicKey: b64e(this.session.publicKey),
      nonce: b64e(nacl.randomBytes(24)),
      clientID: this.clientId,
    });
    if (resp.success !== "true") throw new Error(`Key exchange failed: ${JSON.stringify(resp)}`);
    this.serverPk = b64d(resp.publicKey);
    log("Key exchange complete");
  }

  async sendEncrypted(action: string, payload: Json = {}, timeout?: number): Promise<Json> {
    if (!this.serverPk) await this.exchangeKeys();
    const [message, nonce] = this.encrypt({ action, ...payload });
    const resp = await this.sendRecv({ action, message, nonce, clientID: this.clientId }, timeout);
    if (resp.error && !resp.message) {
      throw new Error(`KeePassXC error: ${resp.error} (code: ${resp.errorCode ?? "?"})`);
    }
    return resp.message && resp.nonce ? this.decrypt(resp.message, resp.nonce) : resp;
  }

  /** sendEncrypted with one reconnect retry. */
  private async request(action: string, payload: Json = {}, timeout?: number): Promise<Json> {
    try {
      return await this.sendEncrypted(action, payload, timeout);
    } catch (e) {
      if (!(e instanceof ConnError)) throw e;
      log(`Connection lost (${e.message}) — reconnecting`);
      await this.reconnect();
      return this.sendEncrypted(action, payload, timeout);
    }
  }

  // ---- association -------------------------------------------------------

  private async associateUnlocked(): Promise<string> {
    if (!this.serverPk) await this.exchangeKeys();
    const idKeys = nacl.box.keyPair();
    const result = await this.sendEncrypted("associate", {
      key: b64e(this.session.publicKey),
      idKey: b64e(idKeys.publicKey),
    }, 120_000); // user has to click through the KeePassXC dialog
    if (result.success !== "true") throw new Error(`Association failed: ${JSON.stringify(result)}`);
    const identity = { id: result.id, idKey: b64e(idKeys.publicKey), secretKey: b64e(idKeys.secretKey) };
    saveIdentity(identity);
    this.identity = identity;
    log(`Associated as "${result.id}"`);
    return result.id;
  }

  private async testAssociate(): Promise<boolean> {
    if (!this.identity) return false;
    try {
      const r = await this.sendEncrypted("test-associate", { id: this.identity.id, key: this.identity.idKey });
      return r.success === "true";
    } catch (e) {
      if (e instanceof ConnError) throw e;
      return false;
    }
  }

  private async ensureAssociated() {
    if (!this.serverPk) await this.exchangeKeys();
    if (this.identity) {
      if (await this.testAssociate()) {
        log(`Association "${this.identity.id}" valid`);
        return;
      }
      log("Stored association invalid — re-associating");
    }
    await this.associateUnlocked();
  }

  /** ensureAssociated with reconnect on a stale connection. */
  private async ensureReady() {
    try {
      await this.ensureAssociated();
    } catch (e) {
      if (!(e instanceof ConnError)) throw e;
      log(`Connection lost during readiness check (${e.message}) — reconnecting`);
      await this.reconnect();
      await this.ensureAssociated();
    }
  }

  // ---- high-level API ----------------------------------------------------

  associate() {
    return this.locked(() => this.associateUnlocked());
  }

  getLogins(url: string, submitUrl?: string) {
    return this.locked(async () => {
      await this.ensureReady();
      const payload: Json = { url, keys: [{ id: this.identity!.id, key: this.identity!.idKey }] };
      if (submitUrl) payload.submitUrl = submitUrl;
      return this.request("get-logins", payload);
    });
  }

  getTotp(uuid: string) {
    return this.locked(async () => {
      await this.ensureReady();
      return this.request("get-totp", { uuid });
    });
  }

  setLogin(params: Json) {
    return this.locked(async () => {
      await this.ensureReady();
      return this.request("set-login", { ...params, id: this.identity!.id });
    });
  }

  generatePassword() {
    return this.locked(async () => {
      if (!this.serverPk) await this.exchangeKeys();
      const resp = await this.sendRecv({
        action: "generate-password",
        nonce: b64e(nacl.randomBytes(24)),
        clientID: this.clientId,
      }, 60_000);
      if (resp.message && resp.nonce) return this.decrypt(resp.message, resp.nonce);
      if (resp.error) throw new Error(`KeePassXC error: ${resp.error}`);
      return resp;
    });
  }

  lockDatabase() {
    return this.locked(async () => {
      await this.ensureReady();
      try {
        return await this.request("lock-database");
      } catch (e) {
        if (String(e).includes("Database not opened")) return { success: "true", locked: true };
        throw e;
      }
    });
  }

  getDatabaseGroups() {
    return this.locked(async () => {
      await this.ensureReady();
      return this.request("get-database-groups");
    });
  }

  getDatabaseHash() {
    return this.locked(async () => {
      await this.ensureReady();
      return this.request("get-databasehash");
    });
  }
}
