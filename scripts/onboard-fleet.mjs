import { appendFile, readFile, mkdir, open, unlink } from "node:fs/promises";
import { resolve, dirname } from "node:path";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { parseArgs } from "node:util";

const { values, positionals } = parseArgs({ allowPositionals: true, options: {
  apply: { type: "boolean" }, journal: { type: "string" }, "token-file": { type: "string" }
} });
const issuers = { staging: "https://nathan-stg.gmac.io/api/auth", production: "https://id.gmac.io/api/auth" };
const [, environment] = positionals;
const issuer = Object.hasOwn(issuers, environment) && issuers[environment];
const slug = /^[a-z][a-z0-9-]{0,31}$/;
const journal = resolve(values.journal || ".nathan/fleet-onboarding.jsonl");

function manifestRows(manifest) {
  if (!Array.isArray(manifest) || !manifest.length) throw Error("Expected a nonempty manifest array");
  const keys = new Set(), callbacks = new Set();
  return manifest.map(({ app, stage, name, cwd, redirectUris, stagingEvidence }) => {
    if (!slug.test(app ?? "") || !slug.test(stage ?? "") || !name?.trim() || !cwd?.startsWith("/"))
      throw Error("Each row needs an app, stage, name and absolute checkout path");
    if (environment === "staging" ? !["staging", "beta"].includes(stage) : stage !== "production" || !stagingEvidence?.trim())
      throw Error("Stage must match the selected issuer. Production requires a staging evidence reference");
    const key = app + "/" + stage;
    if (keys.has(key)) throw Error("Duplicate registration " + key);
    keys.add(key);
    if (!Array.isArray(redirectUris) || !redirectUris.length || redirectUris.length > 5)
      throw Error("Expected one to five callbacks for " + key);
    for (const uri of redirectUris) {
      const url = new URL(uri);
      if (url.protocol !== "https:" || url.href !== uri || url.username || url.password || url.hash ||
          /[*\\\s]|%2a/i.test(uri) || callbacks.has(uri))
        throw Error("Expected a distinct, exact HTTPS callback for " + key);
      callbacks.add(uri);
    }
    return { app, stage, name, cwd: resolve(cwd), redirectUris, key, stagingEvidence };
  });
}

function forgeJson(row, bin, args, start) {
  const raw = execFileSync(bin, args, { cwd: row.cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] });
  return JSON.parse(raw.slice(raw.indexOf(start)));
}

function assertDestination(row, forgeBin) {
  const status = forgeJson(row, forgeBin, ["status", "--json"], "{");
  if (status.app?.slug !== row.app) throw Error("Checkout resolves to a different ForgeGraph app");
}

async function connect(origin, token) {
  const version = "2025-11-25";
  let id = 0;
  async function rpc(method, params) {
    const notification = method === "notifications/initialized";
    const response = await fetch(origin + "/mcp", {
      method: "POST", redirect: "error", signal: AbortSignal.timeout(12000),
      headers: { Authorization: "Bearer " + token, "Content-Type": "application/json",
        Accept: "application/json, text/event-stream", ...(method === "initialize" ? {} : { "MCP-Protocol-Version": version }) },
      body: JSON.stringify(notification ? { jsonrpc: "2.0", method } : { jsonrpc: "2.0", id: ++id, method, params })
    });
    if (response.status !== (notification ? 202 : 200)) throw Error(method + " returned HTTP " + response.status);
    if (notification) return;
    const data = await response.json();
    if (data.error || !data.result) throw Error(method + " failed");
    return data.result;
  }
  const init = await rpc("initialize", { protocolVersion: version, capabilities: {},
    clientInfo: { name: "nathan-fleet-onboarding", version: "1" } });
  if (init.protocolVersion !== version) throw Error("Unexpected MCP protocol version");
  await rpc("notifications/initialized");
  const { tools } = await rpc("tools/list", {});
  if (!tools.some(tool => tool.name === "nathan_client_register")) throw Error("Admin registration unavailable in this session");
  return async (name, args) => {
    const result = await rpc("tools/call", { name, arguments: args });
    if (result.isError) throw Error(name + " rejected the request. Check administrator step-up and Nathan audit");
    return JSON.parse(result.content.find(part => part.type === "text").text);
  };
}

async function main() {
  if (positionals.length !== 2 || !issuer) throw Error("Usage: node scripts/onboard-fleet.mjs <manifest.json> <staging|production> [--apply --token-file <file>] [--journal <file>]");
  const rows = manifestRows(JSON.parse(await readFile(positionals[0], "utf8")));
  if (!values.apply) {
    console.log(JSON.stringify({ issuer, registrations: rows }, null, 2));
    return;
  }
  if (!values["token-file"]) throw Error("--apply requires an issuer-scoped admin MCP token file");
  const token = (await readFile(values["token-file"], "utf8")).trim();
  if (!token || /\s/.test(token)) throw Error("Expected a single token in the private token file");
  const metadata = await fetch(issuer + "/.well-known/openid-configuration", { redirect: "error", signal: AbortSignal.timeout(8000) });
  if (!metadata.ok || (await metadata.json()).issuer !== issuer) throw Error("Issuer discovery mismatch");

  const { makeKey, deliver } = await import("./lib/client-command.mjs");
  const { forgeBin, checkForge } = await import("./lib/forge-secrets.mjs");
  for (const row of rows) {
    assertDestination(row, forgeBin());
    await checkForge({ ...row, bin: forgeBin() });
  }
  await mkdir(dirname(journal), { recursive: true, mode: 0o700 });
  const lock = await open(journal + ".lock", "wx", 0o600);
  try {
    const history = await readFile(journal, "utf8").catch(error => {
      if (error.code !== "ENOENT") throw error;
      return "";
    });
    const entries = new Map(history.split("\n").filter(Boolean).map(line => {
      const entry = JSON.parse(line);
      return [entry.key, entry];
    }));
    const call = await connect(new URL(issuer).origin, token);
    const { clients } = await call("nathan_clients_list", {});
    // The Studio/MCP list is capped at 100 and does not expose pagination.
    if (!Array.isArray(clients) || clients.length >= 100) throw Error("Client inventory is incomplete. Reconcile in Studio before applying the batch");
    let failures = 0;
    for (const row of rows) {
      const key = issuer + "#" + row.key;
      const fingerprint = createHash("sha256").update(JSON.stringify([row.app, row.stage, row.cwd, row.redirectUris])).digest("hex");
      const previous = entries.get(key);
      const report = status => console.log(JSON.stringify({ registration: row.key, status }));
      const matches = client => client?.authMethod === "client_secret_basic" &&
        JSON.stringify(client.redirectUris) === JSON.stringify(row.redirectUris);
      try {
        if (previous && previous.fingerprint !== fingerprint) throw Error("Manifest differs from the journaled registration");
        if (previous?.delivered) {
          if (!matches(clients.find(client => client.id === previous.clientId))) throw Error("Delivered client missing or changed");
          report("already-delivered");
          continue;
        }
        let entry = previous;
        if (entry) {
          const existing = clients.find(client => client.id === entry.clientId);
          if (!matches(existing) || !existing.disabled) throw Error("Pending client missing, changed or enabled");
        } else {
          if (clients.some(client => client.redirectUris.some(uri => row.redirectUris.includes(uri))))
            throw Error("Callback already registered. Reconcile its ownership and delivery in Studio");
          const secrets = forgeJson(row, forgeBin(), ["secret", "list", "--stage", row.stage, "--json"], "[");
          if (secrets.some(secret => ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"].includes(secret.key)))
            throw Error("Destination already has Nathan configuration. Reconcile the existing issuer and credential tuple");
          const { sealTo } = await makeKey();
          const result = await call("nathan_client_register", { app: row.app, stage: row.stage, name: row.name,
            redirectUris: row.redirectUris, sealTo, confirm: "CONFIRM REGISTER " + row.key });
          if (result.registration !== row.key || result.issuer !== issuer || result.disabled !== true ||
              !matches({ authMethod: result.tokenEndpointAuthMethod, redirectUris: result.redirectUris }) ||
              !result.created || !result.handoff?.id || !result.clientId)
            throw Error("Registration needs manual reconciliation. No credentials were delivered");
          entry = { key, fingerprint, clientId: result.clientId, handoff: result.handoff.id };
          await appendFile(journal, JSON.stringify(entry) + "\n", { mode: 0o600 });
        }
        await deliver({ issuer, app: row.app, stage: row.stage, cwd: row.cwd, handoff: entry.handoff, apply: true });
        await appendFile(journal, JSON.stringify({ key, fingerprint, clientId: entry.clientId, delivered: true }) + "\n", { mode: 0o600 });
        report("delivered-disabled");
      } catch {
        failures++;
        report(previous?.delivered ? "verify-existing-client" : "reconcile-registration-or-delivery");
      }
    }
    if (failures) process.exitCode = 1;
  } finally {
    await lock.close();
    await unlink(journal + ".lock");
  }
}

main().catch(error => { console.error("Fleet onboarding stopped: " + error.message); process.exitCode = 1; });
