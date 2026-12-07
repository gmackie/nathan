/**
 * Keep production App Review codes in Llavero custody (keys.gmac.io) as well as in their 0600 file.
 *
 * The production review codes have vault-only Llavero references (no bindings, no agent retrieval):
 * classcheck-review-code-<parent|driver>-production. After review-logins.mjs commits an add or
 * rotate, it stores the new code as a new version through Llavero's agent API, the same call as the
 * llavero-agent plugin's credential_intake. The agent token and the Access service pair come from
 * Llavero's own ForgeGraph stage store (FG_APP=llavero); neither they nor the code are ever printed.
 */
import { spawnSync } from "node:child_process";
import { readFile } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";

const ORIGIN = "https://keys.gmac.io";

/** The Llavero reference for a review login, or null when none exists (staging codes stay local). */
export function llaveroRef(stage, client) {
  const match = /^classcheck-(parent|driver)-(production)$/.exec(client);
  return stage === "production" && match ? "classcheck-review-code-" + match[1] + "-production" : null;
}

function forgeSecret(key, env, forge) {
  // Keep this process's own Llavero credentials out of the child's environment.
  const { LLAVERO_AGENT_TOKEN: _t, LLAVERO_AGENT_ACCESS_CLIENT_ID: _i, LLAVERO_AGENT_ACCESS_CLIENT_SECRET: _s, ...rest } = env;
  const result = spawnSync(forge, ["secret", "get", key, "--stage", "production"], {
    encoding: "utf8", env: { ...rest, FG_APP: "llavero", FG_SERVER: "https://forgegraf.com" },
    stdio: ["ignore", "pipe", "pipe"], timeout: 30_000
  });
  return result.status === 0 ? result.stdout.trim() : "";
}

/** Request headers for Llavero's agent API: explicit env first, else Llavero's ForgeGraph store. */
export function agentHeaders(env = process.env, forge = env.FORGE_BIN || join(homedir(), ".forgegraph", "bin", "fg")) {
  const token = env.LLAVERO_AGENT_TOKEN?.trim() || forgeSecret("LLAVERO_AGENT_TOKEN", env, forge);
  if (!token) throw Error("Could not read LLAVERO_AGENT_TOKEN from Llavero's ForgeGraph production store");
  const headers = new Headers({ Authorization: "Bearer " + token, Accept: "application/json", "Content-Type": "application/json" });
  let id = env.LLAVERO_AGENT_ACCESS_CLIENT_ID?.trim() ?? "", secret = env.LLAVERO_AGENT_ACCESS_CLIENT_SECRET?.trim() ?? "";
  if (!id && !secret) {
    const raw = forgeSecret("LLAVERO_T3_ACCESS", env, forge);
    if (raw) {
      // A parse error would quote the start of the value; report it without any of it.
      let pair;
      try { pair = JSON.parse(raw); } catch { throw Error("LLAVERO_T3_ACCESS in Llavero's ForgeGraph store is not valid JSON"); }
      id = String(pair.clientId ?? "").trim(); secret = String(pair.clientSecret ?? "").trim();
    }
  }
  if (id || secret) {
    if (!id || !secret) throw Error("Configure both Llavero Access service credentials");
    headers.set("CF-Access-Client-Id", id);
    headers.set("CF-Access-Client-Secret", secret);
  }
  return headers;
}

/**
 * Store the code in `file` as a new version of `ref`. Returns version metadata (id, length,
 * fingerprint), never the value. `fetchImpl` and `headers` are injectable for tests.
 */
export async function storeVersion(ref, file, { fetchImpl = fetch, headers = agentHeaders() } = {}) {
  const value = (await readFile(file, "utf8")).replace(/\r?\n$/, "");
  if (!value) throw Error("The review code file is empty");
  const response = await fetchImpl(ORIGIN + "/api/llavero/agent/credentials/" + encodeURIComponent(ref) + "/versions", {
    method: "POST", redirect: "manual", headers, body: JSON.stringify({ value }), signal: AbortSignal.timeout(60_000)
  });
  let body = null;
  try { body = await response.json(); } catch { /* not JSON */ }
  if (!response.ok || !body?.version?.id) throw Error("Llavero refused the new version of " + ref + " (HTTP " + response.status + ")");
  const { id, length, fingerprint } = body.version;
  return { id, length, fingerprint };
}
