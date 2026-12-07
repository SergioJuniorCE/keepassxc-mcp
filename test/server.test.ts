// End-to-end: spawn the MCP server against a fake KeePassXC that speaks the
// browser protocol over TCP (same code path as the Unix socket / named pipe).
import { afterAll, expect, test } from "bun:test";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import nacl from "tweetnacl";

const b64e = (b: Uint8Array) => Buffer.from(b).toString("base64");
const b64d = (s: string) => new Uint8Array(Buffer.from(s, "base64"));
const serverKeys = nacl.box.keyPair();

const fake = net.createServer((sock) => {
  let clientPk: Uint8Array;
  let buf = "";
  sock.on("data", (d) => {
    buf += d.toString();
    let nl: number;
    while ((nl = buf.indexOf("\n")) >= 0) {
      const req = JSON.parse(buf.slice(0, nl));
      buf = buf.slice(nl + 1);
      if (req.action === "change-public-keys") {
        clientPk = b64d(req.publicKey);
        sock.write(JSON.stringify({ action: req.action, publicKey: b64e(serverKeys.publicKey), success: "true" }));
        continue;
      }
      const inner = JSON.parse(Buffer.from(
        nacl.box.open(b64d(req.message), b64d(req.nonce), clientPk, serverKeys.secretKey)!).toString());
      const body = inner.action === "get-logins"
        ? { success: "true", entries: [{ name: "Example", login: "alice", password: "s3cret", uuid: "u1" }] }
        : { success: "true", id: "test", hash: "deadbeef", version: "2.7.10" };
      const nonce = nacl.randomBytes(24);
      const message = b64e(nacl.box(Buffer.from(JSON.stringify(body)), nonce, clientPk, serverKeys.secretKey));
      const out = JSON.stringify({ action: req.action, message, nonce: b64e(nonce) });
      // Split the reply in two writes to exercise reassembly of partial reads.
      sock.write(out.slice(0, 20));
      setTimeout(() => sock.write(out.slice(20)), 20);
    }
  });
});
await new Promise<void>((r) => fake.listen(0, "127.0.0.1", r));

const identityFile = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "kpxc-")), "identity.json");
fs.writeFileSync(identityFile, JSON.stringify({ id: "test", idKey: b64e(nacl.randomBytes(32)), secretKey: "x" }));

const proc = Bun.spawn(["bun", path.join(import.meta.dir, "..", "src", "server.ts")], {
  stdin: "pipe", stdout: "pipe", stderr: "ignore",
  env: { ...process.env, KEEPASSXC_HOST: "127.0.0.1",
    KEEPASSXC_PORT: String((fake.address() as net.AddressInfo).port), KEEPASSXC_IDENTITY: identityFile },
});
const reader = proc.stdout.getReader();
let out = "";
async function rpc(id: number, method: string, params: object = {}) {
  proc.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
  while (!out.includes("\n")) out += new TextDecoder().decode((await reader.read()).value);
  const line = out.slice(0, out.indexOf("\n"));
  out = out.slice(line.length + 1);
  return JSON.parse(line);
}
afterAll(() => { proc.kill(); fake.close(); });

test("initialize and list tools", async () => {
  expect((await rpc(1, "initialize")).result.serverInfo.name).toBe("keepassxc-mcp");
  expect((await rpc(2, "tools/list")).result.tools).toHaveLength(8);
});

test("encrypted round trips through the fake KeePassXC", async () => {
  const hash = await rpc(3, "tools/call", { name: "get_database_hash", arguments: {} });
  expect(hash.result.content[0].text).toContain("deadbeef");
  const logins = await rpc(4, "tools/call", { name: "get_logins", arguments: { url: "https://example.com" } });
  expect(logins.result.content[0].text).toContain("Password: s3cret");
});

test("unknown method returns JSON-RPC error", async () => {
  expect((await rpc(5, "nope")).error.code).toBe(-32601);
});
