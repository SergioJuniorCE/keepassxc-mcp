#!/usr/bin/env bun
// Copyright (c) 2026, Daniel Morante. All rights reserved.
// SPDX-License-Identifier: BSD-2-Clause
//
// KeePassXC MCP server: exposes KeePassXC browser protocol operations as MCP
// tools over the stdio transport (newline-delimited JSON-RPC 2.0). No MCP SDK
// needed — the protocol is simple enough to implement directly.

import readline from "node:readline";
import { KPXCClient, detectSocketPath, log } from "./client.ts";

type Json = Record<string, any>;
const PROTOCOL_VERSION = "2024-11-05";

let client: KPXCClient | null = null;

function getClient(): KPXCClient {
  if (client) return client;
  const { KEEPASSXC_HOST: host, KEEPASSXC_PORT: portEnv, KEEPASSXC_SOCKET } = process.env;
  const port = Number(portEnv || 19455);
  const timeout = Number(process.env.KEEPASSXC_TIMEOUT || 30000);
  const socketPath = host ? undefined : KEEPASSXC_SOCKET || detectSocketPath();
  if (host) {
    client = new KPXCClient({ host, port, timeout });
    log(`Target: TCP ${host}:${port}`);
  } else if (socketPath) {
    client = new KPXCClient({ socketPath, timeout });
    log(`Target: ${socketPath}`);
  } else {
    client = new KPXCClient({ host: "127.0.0.1", port, timeout });
    log(`Target: TCP 127.0.0.1:${port} (no socket/pipe found)`);
  }
  return client;
}

// ---------------------------------------------------------------------------
// Tool catalogue
// ---------------------------------------------------------------------------
const noArgs = { type: "object", properties: {} };
const str = (description: string) => ({ type: "string", description });

const TOOLS = [
  {
    name: "get_logins",
    description: "Retrieve saved credentials (username + password) from KeePassXC for a given URL. "
      + "Returns all matching entries including login, password, name, and UUID.",
    inputSchema: {
      type: "object",
      properties: {
        url: str("URL to look up credentials for (e.g. https://example.com)"),
        submitUrl: str("Optional form submit URL for more specific matching"),
      },
      required: ["url"],
    },
  },
  {
    name: "get_totp",
    description: "Get the current TOTP (time-based one-time password) code for a KeePassXC entry. "
      + "Requires the entry UUID (obtain via get_logins first).",
    inputSchema: { type: "object", properties: { uuid: str("UUID of the KeePassXC entry") }, required: ["uuid"] },
  },
  {
    name: "set_login",
    description: "Save or update credentials in KeePassXC. To update an existing entry, provide its uuid.",
    inputSchema: {
      type: "object",
      properties: {
        url: str("URL for the credential"),
        login: str("Username / login"),
        password: str("Password"),
        submitUrl: str("Form submit URL"),
        group: str("Target group name"),
        groupUuid: str("Target group UUID"),
        uuid: str("Entry UUID (for updating an existing entry)"),
      },
      required: ["url", "login", "password"],
    },
  },
  {
    name: "generate_password",
    description: "Generate a random password using KeePassXC's password generator. Note: this may open "
      + "the KeePassXC password generator dialog on the host and wait for the user to confirm.",
    inputSchema: noArgs,
  },
  { name: "lock_database", description: "Lock the currently open KeePassXC database.", inputSchema: noArgs },
  {
    name: "get_database_groups",
    description: "List all groups (folders) in the KeePassXC database as a tree.",
    inputSchema: noArgs,
  },
  {
    name: "get_database_hash",
    description: "Get the SHA-256 hash of the current KeePassXC database. Useful for detecting if the database has changed.",
    inputSchema: noArgs,
  },
  {
    name: "associate",
    description: "Manually (re-)associate this MCP server with the KeePassXC database. A confirmation dialog "
      + "will appear in KeePassXC. Usually not needed — association happens automatically on first use.",
    inputSchema: noArgs,
  },
];

// ---------------------------------------------------------------------------
// Tool dispatch
// ---------------------------------------------------------------------------
const text = (t: string) => ({ content: [{ type: "text", text: t }] });

function formatEntries(entries: Json[]): string {
  if (!entries.length) return "No credentials found for this URL.";
  const blocks = entries.map((e, i) => {
    const lines = [
      `Entry ${i + 1}:`,
      `  Name: ${e.name ?? "N/A"}`,
      `  Login: ${e.login ?? "N/A"}`,
      `  Password: ${e.password ?? "N/A"}`,
      `  UUID: ${e.uuid ?? "N/A"}`,
    ];
    if (e.expired === "true") lines.push("  WARNING: expired");
    if (e.totp) lines.push(`  TOTP: ${e.totp}`);
    if (e.stringFields?.length) {
      const fields = e.stringFields.flatMap((f: Json) => Object.entries(f).map(([k, v]) => `${k}=${v}`));
      lines.push(`  Custom fields: ${fields.join(", ")}`);
    }
    return lines.join("\n");
  });
  return `Found ${entries.length} credential(s):\n\n${blocks.join("\n\n")}`;
}

function formatGroups(result: Json | string): string {
  // KeePassXC may double-encode the response as a JSON string
  const r: Json = typeof result === "string" ? JSON.parse(result) : result;
  const fmt = (g: Json, depth = 0): string =>
    [`${"  ".repeat(depth)}- ${g.name ?? "?"} (${g.uuid ?? "?"})`,
      ...(g.children ?? []).map((c: Json) => fmt(c, depth + 1))].join("\n");
  const groupsObj = r.groups ?? {};
  const groups: Json[] = Array.isArray(groupsObj) ? groupsObj : groupsObj.groups ?? [];
  const tree = groups.length ? groups.map((g) => fmt(g)).join("\n") : "No groups";
  return `Default group: ${r.defaultGroup ?? "N/A"}\n\n${tree}`;
}

async function callTool(name: string, args: Json) {
  try {
    switch (name) {
      case "get_logins": {
        const r = await getClient().getLogins(args.url, args.submitUrl || undefined);
        return text(formatEntries(r.entries ?? []));
      }
      case "get_totp": {
        const r = await getClient().getTotp(args.uuid);
        return text(`TOTP: ${r.totp ?? "N/A"}`);
      }
      case "set_login": {
        const params: Json = { url: args.url, login: args.login, password: args.password };
        for (const k of ["submitUrl", "group", "groupUuid", "uuid"]) if (args[k]) params[k] = args[k];
        const r = await getClient().setLogin(params);
        return text(r.success === "true" ? "Credentials saved successfully." : `Result: ${JSON.stringify(r)}`);
      }
      case "generate_password": {
        const r = await getClient().generatePassword();
        return text(`Generated password: ${r.password ?? "N/A"}`);
      }
      case "lock_database":
        await getClient().lockDatabase();
        return text("Database locked.");
      case "get_database_groups":
        return text(formatGroups(await getClient().getDatabaseGroups()));
      case "get_database_hash": {
        const r = await getClient().getDatabaseHash();
        return text(`Database hash: ${r.hash ?? "N/A"}\nKeePassXC version: ${r.version ?? "N/A"}`);
      }
      case "associate":
        return text(`Successfully associated with database as "${await getClient().associate()}".`);
      default:
        return { ...text(`Unknown tool: ${name}`), isError: true };
    }
  } catch (e) {
    const msg = e instanceof Error ? e.message : String(e);
    log(`Error in tool "${name}": ${msg}`);
    return { ...text(`Error: ${msg}`), isError: true };
  }
}

// ---------------------------------------------------------------------------
// JSON-RPC loop
// ---------------------------------------------------------------------------
async function handle(msg: Json): Promise<Json | null> {
  const { method, id, params = {} } = msg;
  const result = (r: Json) => ({ jsonrpc: "2.0", id, result: r });
  switch (method) {
    case "initialize":
      return result({
        protocolVersion: PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: { name: "keepassxc-mcp", version: "0.3.0" },
      });
    case "tools/list":
      return result({ tools: TOOLS });
    case "tools/call":
      return result(await callTool(params.name ?? "", params.arguments ?? {}));
    case "ping":
      return result({});
  }
  if (id === undefined || id === null) return null; // notification
  return { jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } };
}

log("KeePassXC MCP server starting");
const write = (m: Json) => process.stdout.write(JSON.stringify(m) + "\n");
let chain: Promise<unknown> = Promise.resolve();
const rl = readline.createInterface({ input: process.stdin });
rl.on("line", (line) => {
  if (!line.trim()) return;
  chain = chain.then(async () => {
    let msg: Json;
    try {
      msg = JSON.parse(line);
    } catch {
      return write({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } });
    }
    const resp = await handle(msg);
    if (resp) write(resp);
  });
});
rl.on("close", () => chain.then(() => process.exit(0)));
