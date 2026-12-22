/**
 * The agent side of Nathan's agent principals (docs/agents.md).
 *
 *   agent enroll --origin <https://issuer> --name <label> --host <label> [--initial-grant <file.json>]
 *       Makes (once) a P-256 key for this issuer in the agent key directory (0600, never printed),
 *       asks Nathan to enroll it and prints the key thumbprint and the approval link for a person.
 *   agent status --origin <https://issuer>
 *       The agent's state and owner (nathan_agent_status).
 *   agent plan --origin <https://issuer> --file <plan.json>
 *       Submits {summary, steps} and prints the approval code, link and plan ID.
 *   agent wait --origin <https://issuer> --plan <pln_...> [--timeout <seconds>]
 *       Polls until a decision, a pause for readiness, or completion. Prints state and step receipts.
 *   agent resume --origin <https://issuer> --plan <pln_...>
 *       Reconciles the original plan and asks Nathan to recheck readiness if still paused.
 *
 * The private key stays in its file; every request is signed with it (enrollment proof, token
 * assertion, DPoP proof). Nothing here prints a token or key material.
 */
import { mkdir, readFile, writeFile, lstat, chmod, open } from "node:fs/promises";
import { constants } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { parseArgs } from "node:util";
import { InitialGrant } from "../../src/shared/initial-grant.mjs";
import { MCP_VERSION } from "../../src/mcp/protocol.mjs";
import { CompactSign, calculateJwkThumbprint, exportJWK, generateKeyPair, importJWK } from "jose";

const OPTIONS = {
  origin: { type: "string" }, name: { type: "string" }, host: { type: "string" }, file: { type: "string" },
  "initial-grant": { type: "string" }, plan: { type: "string" }, timeout: { type: "string" }, "key-dir": { type: "string" }
};

export const defaultAgentDir = () => process.env.NATHAN_AGENT_DIR || join(homedir(), ".nathan", "agents");
const jti = () => crypto.randomUUID().replaceAll("-", "");
const now = () => Math.floor(Date.now() / 1000);
const grouped = jkt => jkt.match(/.{1,4}/g).join(" ");

function issuerOrigin(value) {
  if (value === undefined || value === "") throw Error("--origin is required, e.g. https://id.example.com");
  const url = new URL(value);
  const local = url.hostname === "127.0.0.1" || url.hostname === "localhost";

  if (url.protocol !== "https:" && !(local && url.protocol === "http:")) throw Error("--origin must be https");

  if (url.username || url.password || url.pathname !== "/" || url.search || url.hash) throw Error("--origin is the issuer's origin only, e.g. https://id.example.com");

  return url.origin;
}

async function secureDir(dir) {
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const info = await lstat(dir);

  if (!info.isDirectory() || info.isSymbolicLink()) throw Error(dir + " must be a directory, not a link");

  const uid = process.getuid?.();

  if (uid !== undefined && info.uid !== uid) throw Error(dir + " must be owned by the current user");

  if ((info.mode & 0o077) !== 0) await chmod(dir, 0o700);
}

/** The agent's key and state for one issuer: <dir>/<host>.json, 0600. */
async function loadAgent(origin, dir, create) {
  await secureDir(dir);
  const file = join(dir, new URL(origin).host.replace(/[^A-Za-z0-9.-]/g, "_") + ".json");
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW).catch(() => null);
  let state = null;

  if (handle) {
    try {
      const info = await handle.stat();

      if (!info.isFile() || info.nlink !== 1 || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0)
        throw Error("The agent key must be your own private 0600 file");
      state = JSON.parse(await handle.readFile("utf8"));

      if (state.origin !== origin) throw Error("The agent key belongs to another issuer");
    } finally { await handle.close(); }
  }

  if (!state) {
    if (!create) throw Error("No agent key for " + origin + "; run `agent enroll` first");
    const { privateKey } = await generateKeyPair("ES256", { extractable: true });
    state = { origin, privateJwk: await exportJWK(privateKey), agentId: null };
    await writeFile(file, JSON.stringify(state), { mode: 0o600, flag: "wx" });
  }

  const { d, ...publicJwk } = state.privateJwk;
  const key = await importJWK(state.privateJwk, "ES256");

  const save = async next => {
    const writable = await open(file, constants.O_WRONLY | constants.O_NOFOLLOW);

    try {
      const info = await writable.stat();

      if (!info.isFile() || info.nlink !== 1 || info.uid !== process.getuid?.() || (info.mode & 0o077) !== 0)
        throw Error("The agent key must be your own private 0600 file");
      await writable.truncate(0);
      await writable.writeFile(JSON.stringify({ ...state, ...next }));
    } finally { await writable.close(); }
  };

  return { state, key, publicJwk, jkt: await calculateJwkThumbprint(publicJwk), save };
}

const sign = (agent, header, payload) => new CompactSign(new TextEncoder().encode(JSON.stringify(payload)))
  .setProtectedHeader({ alg: "ES256", ...header }).sign(agent.key);

async function post(url, body, headers = {}, fetchImpl = fetch) {
  const res = await fetchImpl(url, { method: "POST", headers: { "Content-Type": "application/json", ...headers }, body: JSON.stringify(body), redirect: "error" });
  const out = await res.json().catch(() => ({}));

  if (!res.ok && res.status !== 202) throw Error(out.error ?? "Request failed with " + res.status);

  return out;
}

/** The resource is the token audience. The proof names the exact HTTP target. */
async function agentHeaders(origin, agent, resource, target, fetchImpl = fetch) {
  if (!agent.state.agentId) throw Error("Not enrolled yet; run `agent enroll`");

  const assertion = await sign(agent, { typ: "nathan-agent-token+jwt" }, {
    iss: agent.state.agentId, sub: agent.state.agentId, aud: origin + "/agents/token", resource, iat: now(), exp: now() + 30, jti: jti()
  });

  const issued = await post(origin + "/agents/token", { assertion }, {}, fetchImpl);

  if (issued.resource !== resource || issued.principal_kind !== "agent" || issued.sub !== agent.state.agentId ||
    issued.token_type !== "DPoP" || !/^nat_[A-Za-z0-9_-]{43}$/.test(issued.access_token)) throw Error("Invalid agent token response");

  const token = issued.access_token;
  const ath = Buffer.from(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(token))).toString("base64url");
  const proof = await sign(agent, { typ: "dpop+jwt", jwk: agent.publicJwk }, { htm: "POST", htu: target, iat: now(), jti: jti(), ath });

  return { Authorization: "DPoP " + token, DPoP: proof };
}

/** Private pickup is deliberately separate from MCP. No envelope goes to a tool result. */
export async function pickupAgentCredential(origin, keyDir, handoff, fetchImpl = fetch, { checkOnly = false } = {}) {
  const issuer = issuerOrigin(origin);
  const target = issuer + "/agents/handoff";
  const agent = await loadAgent(issuer, keyDir, false);

  try {
    const headers = await agentHeaders(issuer, agent, issuer + "/agents", target, fetchImpl);

    return await fetchImpl(target, { method: "POST", redirect: "error", credentials: "omit",
      headers: { ...headers, "Content-Type": "application/json" }, body: JSON.stringify(checkOnly ? { handoff, checkOnly: true } : { handoff }), signal: AbortSignal.timeout(8000) });
  } catch { throw Error("Agent handoff pickup unavailable. Check the delivery status before retrying."); }
}

async function call(origin, agent, name, args = {}) {
  const resource = origin + "/admin/mcp";
  const headers = await agentHeaders(origin, agent, resource, resource);
  const id = jti();

  const message = { jsonrpc: "2.0", id, method: "tools/call", params: { name, arguments: args, _meta: {
    "io.modelcontextprotocol/protocolVersion": MCP_VERSION, "io.modelcontextprotocol/clientCapabilities": {}
  } } };

  const out = await post(resource, message, { ...headers,
    "MCP-Protocol-Version": MCP_VERSION, "Mcp-Method": message.method, "Mcp-Name": name });

  if (out.jsonrpc !== "2.0" || out.id !== id) throw Error("Invalid MCP response");

  if (out.error) throw Error(out.error.message ?? "Agent MCP request denied");

  if (out.result?.isError) throw Error(out.result.content?.[0]?.text ?? "Agent MCP tool failed");

  if (!out.result?.structuredContent) throw Error("Missing agent MCP result");

  return out.result.structuredContent;
}

export async function enrollAgent({ origin, name, host, initialGrant, keyDir = defaultAgentDir() }) {
  const issuer = issuerOrigin(origin);

  if (!name || !host) throw Error("Give --name and --host labels for the approver to recognise");
  const requested = InitialGrant.optional().safeParse(initialGrant);

  if (!requested.success) throw Error("Request 1–10 distinct app or client enable/disable pairs for 1–30 days");

  const agent = await loadAgent(issuer, keyDir, true);

  const proof = await sign(agent, { typ: "nathan-agent-enroll+jwt", jwk: agent.publicJwk }, {
    aud: issuer + "/agents/enroll", iat: now(), jti: jti(), name, host, initialGrant: requested.data
  });

  const out = await post(issuer + "/agents/enroll", { proof });

  if (out.keyThumbprint !== agent.jkt) throw Error("Nathan reported a different key thumbprint; stop and check the issuer");
  await agent.save({ agentId: out.agentId });

  return { agentId: out.agentId, state: out.state, keyThumbprint: grouped(agent.jkt), approvalUrl: out.approvalUrl, expiresAt: out.expiresAt,
    ...(requested.data && { initialGrant: requested.data }),
    next: "Ask the owner to open gmacko, compare the agent name, host and key thumbprint, then sign with a passkey. Use approvalUrl only for recovery. Thumbprint " + grouped(agent.jkt) + "." };
}

export async function agentStatus({ origin, keyDir = defaultAgentDir() }) {
  const issuer = issuerOrigin(origin);

  return call(issuer, await loadAgent(issuer, keyDir, false), "nathan_agent_status");
}

export async function submitPlan({ origin, file, keyDir = defaultAgentDir() }) {
  const issuer = issuerOrigin(origin);

  if (!file) throw Error("--file <plan.json> is required");
  const plan = JSON.parse(await readFile(file, "utf8"));
  const out = await call(issuer, await loadAgent(issuer, keyDir, false), "nathan_plan_submit", plan);

  if (out.state !== "pending") return out;

  return { planId: out.planId, state: out.state, tier: out.tier, approvalCode: out.approvalCode, approvalUrl: out.approvalUrl, expiresAt: out.expiresAt,
    steps: out.steps.map(s => s.description),
    next: "Ask an eligible reviewer to check all steps in gmacko and sign with a passkey. Use approvalUrl only for recovery. Compare approval code " + out.approvalCode + ". Then run `agent wait --plan " + out.planId + "`." };
}

const planStates = new Set(["pending", "running", "awaiting_readiness", "completed", "denied", "expired", "voided", "failed", "stopped"]);

async function planCaller(origin, plan, keyDir) {
  const issuer = issuerOrigin(origin);

  if (!/^pln_[A-Za-z0-9_-]{16,60}$/.test(plan ?? "")) throw Error("--plan <pln_...> is required");
  const agent = await loadAgent(issuer, keyDir, false);

  return async name => {
    const view = await call(issuer, agent, name, { planId: plan });

    if (view.planId !== plan || !planStates.has(view.state)) throw Error("Unexpected plan response");

    return view;
  };
}

// A lost reply may follow a committed activation. Read back the plan before
// every retry, never resubmit it or reuse a previous token or DPoP proof.
export async function resumePlan({ origin, plan, keyDir = defaultAgentDir() }) {
  const request = await planCaller(origin, plan, keyDir);

  try {
    const current = await request("nathan_plan_status");

    if (current.state !== "awaiting_readiness") return current;

    return await request("nathan_plan_resume");
  } catch {
    throw Error("Could not confirm plan status. Retry agent resume with the same --origin and --plan.");
  }
}

export async function waitForPlan({ origin, plan, timeout = "900", keyDir = defaultAgentDir() }) {
  const request = await planCaller(origin, plan, keyDir);
  const deadline = Date.now() + Math.min(Number(timeout) || 900, 3600) * 1000;

  for (;;) {
    const out = await request("nathan_plan_status");

    if (!["pending", "running"].includes(out.state) || Date.now() > deadline) return out;
    await new Promise(resolve => setTimeout(resolve, 5000));
  }
}

export async function agentCommand(argv) {
  const [sub, ...rest] = argv;
  const { values } = parseArgs({ args: rest, options: OPTIONS, strict: true });
  const out = value => console.log(JSON.stringify(value, null, 2));
  const keyDir = values["key-dir"];

  if (values["initial-grant"] !== undefined && sub !== "enroll") throw Error("--initial-grant is only for enrollment");

  if (sub === "enroll") {
    let initialGrant;

    if (values["initial-grant"] !== undefined) {
      try { initialGrant = JSON.parse(await readFile(values["initial-grant"], "utf8")); }
      catch { throw Error("Expected --initial-grant to name a readable JSON file"); }
    }

    return out(await enrollAgent({ ...values, keyDir, initialGrant }));
  }

  if (sub === "status") return out(await agentStatus({ ...values, keyDir }));

  if (sub === "plan") return out(await submitPlan({ ...values, keyDir }));

  if (sub === "wait") return out(await waitForPlan({ ...values, keyDir }));

  if (sub === "resume") {
    for (const option of Object.keys(values)) {
      if (!["origin", "plan", "key-dir"].includes(option)) throw Error("--" + option + " is not valid for agent resume");
    }

    // The CLI only reports the original ID and verified state. Provider
    // diagnostics, delivery details and approval URLs stay out of its log.
    const { planId, state } = await resumePlan({ ...values, keyDir });

    return out({ planId, state });
  }

  console.log("Usage: node scripts/nathan.mjs agent enroll --origin <issuer> --name <label> --host <label> [--initial-grant <file.json>] | agent status --origin <issuer> | " +
    "agent plan --origin <issuer> --file <plan.json> | agent wait --origin <issuer> --plan <pln_...> [--timeout <seconds>] | " +
    "agent resume --origin <issuer> --plan <pln_...>");
}
