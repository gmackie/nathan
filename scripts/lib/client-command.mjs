/**
 * NATH-57: the local half of MCP client registration.
 *
 *   client key     [--key-dir <dir>]
 *       Makes a one-time P-256 key pair. The private key goes to <dir>/<thumbprint>.jwk (0600);
 *       only the public JWK is printed, for the MCP tools' `sealTo` argument.
 *   client deliver --handoff <nh_...> --issuer <https://host/api/auth> --app <label> --stage <ForgeGraph stage>
 *                  [--cwd <app repo>] [--key-dir <dir>] [--skip-issuer] --apply
 *                  [--destination <owner/repo> --agent-dir <dir> --client-id <id> --key-thumbprint <thumbprint> [--child-issuer <issuer>]]
 *       Picks up the sealed secret once, decrypts it locally, checks that it names this issuer,
 *       handoff and stage, and pipes NATHAN_ISSUER, NATHAN_CLIENT_ID and NATHAN_CLIENT_SECRET to
 *       `forge secret set --stdin`. Prints no value. Deletes the key and sealed copy on success.
 *
 * Nothing here takes a secret as an argument or prints one.
 */
import { z } from "zod";
import { isText } from "../../src/shared/security.mjs";
import { mkdir, writeFile, readFile, rm, chmod, lstat, readdir, open, rename } from "node:fs/promises";
import { constants } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { parseArgs, promisify } from "node:util";
import { execFile } from "node:child_process";
import { upstreamBundle, UPSTREAM_SECRET } from "./child-upstream.mjs";
import { generateKeyPair, exportJWK, importJWK, calculateJwkThumbprint } from "jose";
import { pickupAgentCredential } from "./agent-command.mjs";
import { openSealed, validHandoffId, validClientId, HANDOFF_TTL_SECONDS, SEAL_ALG } from "../../src/mcp/client-registration.mjs";
import { checkForge, setForgeSecrets, SECRET_KEY, STAGE } from "./forge-secrets.mjs";

const OPTIONS = {
  "agent-dir": { type: "string" }, "client-id": { type: "string" }, "key-thumbprint": { type: "string" }, "service-registration": { type: "string" },
  destination: { type: "string" }, "child-issuer": { type: "string" }, origin: { type: "string" }, connection: { type: "string" },
  input: { type: "string" }, output: { type: "string" },
  handoff: { type: "string" }, issuer: { type: "string" }, stage: { type: "string" }, cwd: { type: "string" },
  app: { type: "string" }, "key-dir": { type: "string" }, apply: { type: "boolean" }, "skip-issuer": { type: "boolean" },
  "issuer-key": { type: "string" }, "client-id-key": { type: "string" }, "client-secret-key": { type: "string" }
};

export const defaultKeyDir = () => process.env.NATHAN_HANDOFF_DIR || join(homedir(), ".nathan", "handoff-keys");

/** Leftover keys and sealed copies older than this are deleted (a handoff lives 10 minutes). */
const STALE_MS = 24 * 3600_000;

/**
 * The key directory must be a real directory owned by this user and closed to everyone else, so
 * nobody can plant a sealed copy or read a key. Creates it if missing; prunes stale files.
 */
export async function secureKeyDir(keyDir) {
  await mkdir(keyDir, { recursive: true, mode: 0o700 });
  const info = await lstat(keyDir);

  if (!info.isDirectory() || info.isSymbolicLink()) throw Error(keyDir + " must be a directory, not a link");

  if (process.getuid && info.uid !== process.getuid()) throw Error(keyDir + " must be owned by the current user");

  if ((info.mode & 0o077) !== 0) await chmod(keyDir, 0o700);

  for (const name of await readdir(keyDir)) {
    if (!/\.(jwk|jwe)$/.test(name)) continue;
    const file = await lstat(join(keyDir, name)).catch(() => null);

    if (file && Date.now() - file.mtimeMs > STALE_MS) await rm(join(keyDir, name), { force: true });
  }
}

/** Reads a regular file without following a symbolic link. */
async function readPrivate(file) {
  const handle = await open(file, constants.O_RDONLY | constants.O_NOFOLLOW).catch(() => null);

  if (!handle) return null;

  try { return await handle.readFile("utf8"); } finally { await handle.close(); }
}

export async function makeKey({ keyDir = defaultKeyDir() } = {}) {
  const { privateKey, publicKey } = await generateKeyPair(SEAL_ALG, { crv: "P-256", extractable: true });
  const pub = await exportJWK(publicKey);
  const sealTo = { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y };
  const thumbprint = await calculateJwkThumbprint(sealTo, "sha256");
  await secureKeyDir(keyDir);
  const keyFile = join(keyDir, thumbprint + ".jwk");
  await writeFile(keyFile, JSON.stringify(await exportJWK(privateKey)), { mode: 0o600, flag: "wx" });

  return { sealTo, keyThumbprint: thumbprint, keyFile,
    next: "Pass sealTo to nathan_client_register or nathan_client_rotate_secret and run the returned deliver command. For nathan_scim_create, use client open-scim." };
}

function checkIssuer(value) {
  const url = URL.parse(value ?? "");

  if (!url || url.protocol !== "https:" || value !== url.origin + "/api/auth")
    throw Error("--issuer must be the exact https://<host>/api/auth issuer the app will use");

  return url;
}

const destinationName = /^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/;
const forgeServer = "https://forgegraf.com";

// Only the local repository configuration establishes the checkout identity.
// Do not let GIT_DIR or globally rewritten URLs select a different repository.
async function verifyCheckout(cwd, destination) {
  const env = { PATH: process.env.PATH, GIT_CONFIG_NOSYSTEM: "1", GIT_CONFIG_GLOBAL: "/dev/null" };
  const failure = () => Error("The local forgejo remote must match the approved --destination");

  const { stdout } = await promisify(execFile)("git", ["config", "--local", "--get-all", "remote.forgejo.url"],
    { cwd, env, timeout: 5000 }).catch(() => { throw failure(); });

  const urls = ["https://git.forgegraf.com/", "git@git.forgegraf.com:", "ssh://git@git.forgegraf.com/"];

  if (!urls.some(prefix => [prefix + destination, prefix + destination + ".git"].includes(stdout.replace(/\r?\n$/, ""))))
    throw failure();
}

// Forge reads FG_APP after .forgegraph.yaml and its sub_app. Pin it and
// the server on every invocation. Neither CLI diagnostics nor stdin travel
// to our stdout/stderr. In particular app list's offline cache warns on stderr.
function onboardingForge(values, bin = "forge") {
  const { app, destination, stage } = values;
  const env = { ...process.env, FG_APP: app, FG_SERVER: forgeServer };
  const scope = ["--stage", stage, ...(stage === "development" ? ["--shared"] : [])];

  const run = (args, input) => new Promise((resolve, reject) => {
    const refused = () => reject(Error("ForgeGraph could not confirm the approved destination or secret operation"));

    const child = execFile(bin, [...args, "--server", forgeServer], { env, cwd: values.cwd, timeout: 30000 },
      (error, stdout, stderr) => (error || stderr.trim() ? refused() : resolve(stdout)));

    // A read-only command may exit before the parent gets a chance to
    // write. Closing without a zero-byte write avoids a spurious EPIPE.
    if (input === undefined) {
      child.stdin.on("error", () => {});
      child.stdin.end();
    } else {
      child.stdin.on("error", refused);
      child.stdin.end(input + "\n");
    }
  });

  const version = z.object({ key: z.string().min(1), id: z.string().min(1), updatedAt: z.string().min(1) });
  const created = version.omit({ updatedAt: true }).extend({ createdAt: z.string().min(1) });

  const json = async (args, input) => {
    const raw = await run([...args, "--json"], input);

    try { return JSON.parse(raw); } catch { throw Error("ForgeGraph metadata unavailable"); }
  };

  const inventory = async () => {
    const apps = await json(["app", "list"]);
    const matches = Array.isArray(apps) ? apps.filter(row => row?.slug === app) : [];
    const [row] = matches;

    if (matches.length !== 1 || !row.repositoryId || row.repositoryOwner + "/" + row.repositoryName !== destination)
      throw Error("ForgeGraph repository does not match the approved destination");

    return z.array(version).parse(await json(["secret", "list", ...scope]));
  };

  // New registrations can only create secrets. Never rotate existing keys on
  // retry. Require every earlier acknowledgment to match the live metadata.
  const check = async (names, receipts = []) => {
    const live = await inventory();

    for (const name of names) {
      const found = live.filter(item => item.key === name);
      const prior = receipts.find(item => item.key === name);

      if (prior ? found.length !== 1 || prior.id !== found[0].id || prior.updatedAt !== found[0].updatedAt : found.length)
        throw Error("ForgeGraph secret changed or conflicts with this delivery. Reconcile the original plan.");
    }
  };

  return {
    preflight: check,
    async install(entries, sealedFile, sealed, exp, authorize) {
      // Serialize concurrent local retries. Re-read the checkpoint under the
      // lock so a stale reader cannot replay an already acknowledged write.
      const names = entries.map(([name]) => name);
      const lock = sealedFile + ".lock.jwe";
      const pending = sealedFile + ".pending.jwe";
      await writeFile(lock, "", { mode: 0o600, flag: "wx" });

      try {
        const cached = JSON.parse(await readPrivate(sealedFile));

        if (cached?.sealed !== sealed.sealed) throw Error("The local delivery checkpoint changed");
        const receipts = z.array(version).parse(cached.receipts ?? []);

        for (const [name, value] of entries) {
          if (receipts.some(r => r.key === name)) continue;
          await verifyCheckout(values.cwd, destination);
          await check(names, receipts);
          await authorize();

          if (exp * 1000 <= Date.now()) throw Error("Expired onboarding handoff");
          const receipt = created.parse(await json(["secret", "set", name, ...scope, "--stdin"], value));

          if (receipt.key !== name) throw Error("ForgeGraph acknowledged another secret");
          receipts.push({ key: name, id: receipt.id, updatedAt: receipt.createdAt });
          await writeFile(pending, JSON.stringify({ ...sealed, receipts }), { mode: 0o600, flag: "wx" });
          await rename(pending, sealedFile);
        }

        await check(names, receipts);
        await authorize();
      } finally {
        await rm(pending, { force: true });
        await rm(lock, { force: true });
      }
    }
  };
}

async function verifyRecipient(keyDir, thumbprint) {
  if (!/^[A-Za-z0-9_-]{43}$/.test(thumbprint ?? "")) throw Error("Onboarding requires --key-thumbprint");

  try {
    const key = JSON.parse(await readPrivate(join(keyDir, thumbprint + ".jwk")));

    if (!key?.d || await calculateJwkThumbprint(key) !== thumbprint) throw Error();
    await importJWK(key, SEAL_ALG);
  } catch { throw Error("No matching local private key for the approved handoff recipient"); }
}

/**
 * `fetchImpl` and `forge` are injectable for tests. Validates everything it can before the one-time
 * pickup, and keeps the sealed copy (never the plaintext) until forge has accepted every value, so
 * a failed forge call can be retried without rotating.
 */
export async function deliver(values, { fetchImpl = fetch, forge = {}, install } = {}) {
  if (!validHandoffId(values.handoff)) throw Error("--handoff must be the nh_... ID returned by the MCP tool");

  if (!/^[a-z][a-z0-9-]{0,39}$/.test(values.app ?? "")) throw Error("--app must name the app the client was registered for (the deliver command from the tool includes it)");
  const issuerUrl = checkIssuer(values.issuer);
  const agentDir = values["agent-dir"];
  const service = values["service-registration"];
  const expectedClient = values["client-id"] ?? values.clientId;
  const expectedKey = values["key-thumbprint"] ?? values.keyThumbprint;

  if (agentDir !== undefined && (!agentDir || !validClientId(expectedClient) || !/^[A-Za-z0-9_-]{43}$/.test(expectedKey ?? "")))
    throw Error("Agent pickup needs --agent-dir, --client-id and --key-thumbprint from the plan");

  if (service !== undefined && (!agentDir || (service !== "directory" && !/^machine:https:\/\/\S+$/.test(service))))
    throw Error("Give a directory or machine registration for agent pickup");

  const onboarding = values.destination !== undefined;
  const childIssuer = values["child-issuer"];

  if (childIssuer !== undefined) {
    if (!onboarding || childIssuer === values.issuer) throw Error("Expected an approved child issuer and --destination");
    checkIssuer(childIssuer);
  }

  if (onboarding) {
    if (!agentDir) throw Error("Onboarding requires --agent-dir for an enrolled agent");

    if (!isText(values.destination) || !destinationName.test(values.destination)) throw Error("Expected --destination owner/repo");

    if (service !== undefined || values["skip-issuer"] || ["issuer-key", "client-id-key", "client-secret-key"].some(k => k in values))
      throw Error("Onboarding cannot override destination secret names or omit the issuer");
  }

  const stage = values.stage;

  if (!STAGE.test(stage ?? "")) throw Error("--stage must be the app's ForgeGraph stage");

  const keys = { issuer: values["issuer-key"] ?? "NATHAN_ISSUER", id: values["client-id-key"] ?? "NATHAN_CLIENT_ID",
    secret: values["client-secret-key"] ?? "NATHAN_CLIENT_SECRET" };

  for (const key of Object.values(keys)) if (!SECRET_KEY.test(key)) throw Error("Invalid secret key name " + key);
  const writes = childIssuer ? [UPSTREAM_SECRET] : values["skip-issuer"] ? [keys.id, keys.secret] : [keys.issuer, keys.id, keys.secret];

  if (!values.apply && onboarding)
    throw Error("Explicit --apply required for onboarding at " + values.destination + " stage " + stage);

  if (!values.apply) throw Error("Explicit --apply required: this picks up the one-time handoff and writes " +
    writes.join(", ") + " for ForgeGraph stage " + stage);
  const keyDir = values["key-dir"] ?? defaultKeyDir();
  const sealedFile = join(keyDir, values.handoff + ".jwe");

  const bound = onboarding && !install ? onboardingForge(values, forge.bin) : null;

  if (onboarding) {
    await verifyCheckout(values.cwd, values.destination);
    await secureKeyDir(keyDir);
    await verifyRecipient(keyDir, expectedKey);
  }

  // The app compares NATHAN_ISSUER with the discovery issuer exactly: check it before anything is used up.
  const discovery = await fetchImpl(values.issuer + "/.well-known/openid-configuration", { redirect: "manual", signal: AbortSignal.timeout(8000) })
    .then(r => (r.ok ? r.json() : null)).catch(() => null);

  if (onboarding && discovery?.issuer !== values.issuer) throw Error("Unverified onboarding issuer");

  if (discovery?.issuer !== values.issuer) throw Error("The discovery issuer is " + (discovery?.issuer ?? "unreachable") + ", not " + values.issuer);

  // The device signs each check separately. A local encrypted copy is never
  // evidence that the agent can still deliver this particular registration.
  const authorize = async () => {
    const response = await pickupAgentCredential(issuerUrl.origin, agentDir, values.handoff, fetchImpl, { checkOnly: true });
    const live = response.status === 200 ? await response.json().catch(() => null) : null;

    if (live?.clientId !== expectedClient || live.keyThumbprint !== expectedKey || live.registration !== values.app + "/" + stage ||
        live.destination !== values.destination || live.childIssuer !== childIssuer)
      throw Error("Onboarding delivery authorization missing or changed");
  };

  if (!onboarding) {
    if (!install) await checkForge({ stage, cwd: values.cwd, ...forge });
    await secureKeyDir(keyDir);
  }

  let sealed = await readPrivate(sealedFile).then(text => (text ? JSON.parse(text) : null)).catch(() => null);

  if (!sealed) {
    if (bound) await bound.preflight(writes);

    if (onboarding) await authorize();

    const response = agentDir ? await pickupAgentCredential(issuerUrl.origin, agentDir, values.handoff, fetchImpl) :
      await fetchImpl(issuerUrl.origin + "/mcp/handoff", {
      method: "POST", redirect: "manual", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ handoff: values.handoff }), signal: AbortSignal.timeout(8000)
    });

    if (onboarding && response.status === 404) throw Error("Handoff unavailable. Reconcile the original plan.");

    if (response.status === 404) throw Error("Handoff not found: it was already picked up or expired. Rotate the secret to get a new one.");

    if (!response.ok) throw Error("Handoff pickup failed with status " + response.status);
    const body = await response.json();

    if (!isText(body?.sealed) || !isText(body.keyThumbprint) || !/^[A-Za-z0-9_-]{43}$/.test(body.keyThumbprint))
      throw Error("Handoff pickup returned an unexpected body");

    if (agentDir && (body.clientId !== expectedClient || body.keyThumbprint !== expectedKey))
      throw Error("Wrong agent handoff recipient");
    sealed = { sealed: body.sealed, keyThumbprint: body.keyThumbprint, clientId: body.clientId };
    await writeFile(sealedFile, JSON.stringify(sealed), { mode: 0o600, flag: "wx" });
  }

  if (onboarding && sealed.keyThumbprint !== expectedKey) throw Error("Wrong onboarding recipient");
  const keyFile = join(keyDir, sealed.keyThumbprint + ".jwk");
  const privateJwk = await readPrivate(keyFile).then(text => (text ? JSON.parse(text) : null)).catch(() => null);

  if (!privateJwk) throw Error("No private key " + keyFile + " for this handoff. Was sealTo made by `client key` on this machine?");
  let payload;

  try { payload = await openSealed(await importJWK(privateJwk, SEAL_ALG), sealed.sealed, sealed.keyThumbprint); }
  catch { throw Error("The handoff could not be decrypted with " + keyFile); }

  if (onboarding && (payload?.v !== 1 || payload.issuer !== values.issuer)) throw Error("Mismatched onboarding issuer");

  if (payload?.v !== 1 || payload.issuer !== values.issuer) throw Error("The handoff was issued by " + payload?.issuer + ", not " + values.issuer);

  if (payload.handoff !== values.handoff) throw Error("The sealed payload names a different handoff");

  if (onboarding !== (payload.onboarding !== undefined) || (onboarding && payload.onboarding?.destination !== values.destination))
    throw Error("The sealed onboarding destination does not match --destination");

  if (agentDir) {
    const now = Math.floor(Date.now() / 1000);

    if (sealed.clientId !== expectedClient || payload.client_id !== expectedClient || sealed.keyThumbprint !== expectedKey ||
        payload.registration !== (service ?? values.app + "/" + stage) || !Number.isSafeInteger(payload.iat) ||
        payload.iat > now + 30 || payload.exp !== payload.iat + HANDOFF_TTL_SECONDS || payload.exp <= now)
      throw Error("Expired or mismatched agent handoff");
  }

  const [app, registeredStage] = service ? [values.app, stage] : String(payload.registration ?? "").split("/");

  if (registeredStage !== stage) throw Error("This client was registered for stage " + registeredStage + "; refusing to deliver it to " + stage);

  if (values.app !== app) throw Error("This client was registered for app " + app + ", not " + values.app);

  if (!isText(payload.client_id) || !isText(payload.client_secret)) throw Error("The sealed payload is incomplete");

  let entries = [[keys.issuer, payload.issuer], [keys.id, payload.client_id], [keys.secret, payload.client_secret]];

  if (onboarding) {
    if (!payload.client_secret || /[\r\n]/.test(payload.client_secret)) throw Error("Invalid onboarding credential");
    await verifyCheckout(values.cwd, values.destination);

    if (childIssuer !== payload.onboarding.childIssuer) throw Error("Wrong child issuer in sealed delivery");

    if (childIssuer !== undefined) {
      const bundle = upstreamBundle({ issuer: childIssuer, parentIssuer: values.issuer },
        { clientId: payload.client_id, clientSecret: payload.client_secret, sameOwner: true });

      entries = [[UPSTREAM_SECRET, JSON.stringify(bundle)]];
    }
  }

  if (install) {
    if (expectedClient !== payload.client_id || expectedKey !== sealed.keyThumbprint ||
        payload.registration !== (service ?? values.app + "/" + stage)) throw Error("Wrong client or recipient");

    if (onboarding) await authorize();
    await install(entries);
  } else if (bound) await bound.install(entries, sealedFile, sealed, payload.exp, authorize);
  else await setForgeSecrets(values["skip-issuer"] ? entries.slice(1) : entries, { stage, cwd: values.cwd, ...forge });
  await rm(sealedFile, { force: true });
  await rm(keyFile, { force: true });

  return { delivered: onboarding ? entries.map(([name]) => name) : writes, stage, clientId: payload.client_id, registration: payload.registration,
    note: onboarding ? "After authorized deployment, use agent resume with the original plan ID to verify readiness." :
      "No value was printed. Deploy the app, then enable the client with nathan_client_set_disabled." };
}

/** Decrypt an MCP SCIM result to a new private file for import into the directory provider. */
export async function openScimCredential(values) {
  const origin = URL.parse(values.origin ?? "");

  if (origin?.protocol !== "https:" || origin.origin !== values.origin)
    throw Error("--origin must be the exact HTTPS Nathan origin");

  if (!/^[a-z][a-z0-9-]{1,62}$/.test(values.connection ?? "") || !values.input || !values.output)
    throw Error("--connection, --input and --output are required");

  const keyDir = values["key-dir"] ?? defaultKeyDir();
  await secureKeyDir(keyDir);
  const { sealed, keyThumbprint } = JSON.parse(await readFile(values.input, "utf8"));

  if (!isText(sealed) || !/^[A-Za-z0-9_-]{43}$/.test(keyThumbprint ?? ""))
    throw Error("The input must contain the sealed SCIM result and keyThumbprint");
  const keyFile = join(keyDir, keyThumbprint + ".jwk");
  const privateJwk = await readPrivate(keyFile);

  if (!privateJwk) throw Error("No local private key for this SCIM credential");
  const key = await importJWK(JSON.parse(privateJwk), SEAL_ALG);
  const payload = await openSealed(key, sealed, keyThumbprint);

  if (payload.v !== 1 || payload.purpose !== "scim" || payload.origin !== values.origin ||
      payload.id !== values.connection || !/^nathscim_[A-Za-z0-9_-]{43}$/.test(payload.bearerToken ?? ""))
    throw Error("The sealed credential does not match the requested SCIM connection");

  await writeFile(values.output, payload.bearerToken, { mode: 0o600, flag: "wx" });
  await rm(keyFile, { force: true });

  return { connection: payload.id, output: values.output };
}

export async function clientCommand(argv) {
  const [sub, ...rest] = argv;
  const { values } = parseArgs({ args: rest, options: OPTIONS, strict: true });
  const out = value => console.log(JSON.stringify(value, null, 2));

  if (sub === "key") return out(await makeKey({ keyDir: values["key-dir"] }));

  if (sub === "deliver") return out(await deliver(values));

  if (sub === "open-scim") return out(await openScimCredential(values));
  console.log("Usage: node scripts/nathan.mjs client key | client deliver --handoff <id> --issuer <issuer> --app <app> --stage <stage> [--cwd <app repo>] [--skip-issuer] [--destination <owner/repo> --agent-dir <dir> --client-id <id> --key-thumbprint <thumbprint> [--child-issuer <issuer>]] [--agent-dir <dir> --client-id <id> --key-thumbprint <thumbprint> [--service-registration <registration>]] --apply | client open-scim --origin <origin> --connection <id> --input <result.json> --output <token-file> (see docs/mcp.md)");
}
