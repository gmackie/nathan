/**
 * NATH-57: the local half of MCP client registration.
 *
 *   client key     [--key-dir <dir>]
 *       Makes a one-time P-256 key pair. The private key goes to <dir>/<thumbprint>.jwk (0600);
 *       only the public JWK is printed, for the MCP tools' `sealTo` argument.
 *   client deliver --handoff <nh_...> --issuer <https://host/api/auth> --app <label> --stage <ForgeGraph stage>
 *                  [--cwd <app repo>] [--key-dir <dir>] [--skip-issuer] --apply
 *       Picks up the sealed secret once, decrypts it locally, checks that it names this issuer,
 *       handoff and stage, and pipes NATHAN_ISSUER, NATHAN_CLIENT_ID and NATHAN_CLIENT_SECRET to
 *       `forge secret set --stdin`. Prints no value. Deletes the key and sealed copy on success.
 *
 * Nothing here takes a secret as an argument or prints one.
 */
import { mkdir, writeFile, readFile, rm, chmod, lstat, readdir, open } from "node:fs/promises";
import { constants } from "node:fs";
import { join } from "node:path";
import { homedir } from "node:os";
import { parseArgs } from "node:util";
import { generateKeyPair, exportJWK, importJWK, calculateJwkThumbprint } from "jose";
import { openSealed, validHandoffId, SEAL_ALG } from "../../src/mcp/client-registration.mjs";
import { checkForge, setForgeSecrets, SECRET_KEY, STAGE } from "./forge-secrets.mjs";

const OPTIONS = {
  origin: { type: "string" }, connection: { type: "string" },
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
  if (typeof process.getuid === "function" && info.uid !== process.getuid()) throw Error(keyDir + " must be owned by the current user");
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

/**
 * `fetchImpl` and `forge` are injectable for tests. Validates everything it can before the one-time
 * pickup, and keeps the sealed copy (never the plaintext) until forge has accepted every value, so
 * a failed forge call can be retried without rotating.
 */
export async function deliver(values, { fetchImpl = fetch, forge = {}, install } = {}) {
  if (!validHandoffId(values.handoff)) throw Error("--handoff must be the nh_... ID returned by the MCP tool");
  if (!/^[a-z][a-z0-9-]{0,39}$/.test(values.app ?? "")) throw Error("--app must name the app the client was registered for (the deliver command from the tool includes it)");
  const issuerUrl = checkIssuer(values.issuer);
  const stage = values.stage;
  if (!STAGE.test(stage ?? "")) throw Error("--stage must be the app's ForgeGraph stage");
  const keys = { issuer: values["issuer-key"] ?? "NATHAN_ISSUER", id: values["client-id-key"] ?? "NATHAN_CLIENT_ID",
    secret: values["client-secret-key"] ?? "NATHAN_CLIENT_SECRET" };
  for (const key of Object.values(keys)) if (!SECRET_KEY.test(key)) throw Error("Invalid secret key name " + key);
  const writes = values["skip-issuer"] ? [keys.id, keys.secret] : [keys.issuer, keys.id, keys.secret];
  if (!values.apply) throw Error("Explicit --apply required: this picks up the one-time handoff and writes " +
    writes.join(", ") + " for ForgeGraph stage " + stage);
  const keyDir = values["key-dir"] ?? defaultKeyDir();
  const sealedFile = join(keyDir, values.handoff + ".jwe");

  // The app compares NATHAN_ISSUER with the discovery issuer exactly: check it before anything is used up.
  const discovery = await fetchImpl(values.issuer + "/.well-known/openid-configuration", { redirect: "manual", signal: AbortSignal.timeout(8000) })
    .then(r => (r.ok ? r.json() : null)).catch(() => null);
  if (discovery?.issuer !== values.issuer) throw Error("The discovery issuer is " + (discovery?.issuer ?? "unreachable") + ", not " + values.issuer);
  if (!install) await checkForge({ stage, cwd: values.cwd, ...forge });

  await secureKeyDir(keyDir);
  let sealed = await readPrivate(sealedFile).then(text => (text ? JSON.parse(text) : null)).catch(() => null);
  if (!sealed) {
    const response = await fetchImpl(issuerUrl.origin + "/mcp/handoff", {
      method: "POST", redirect: "manual", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ handoff: values.handoff }), signal: AbortSignal.timeout(8000)
    });
    if (response.status === 404) throw Error("Handoff not found: it was already picked up or expired. Rotate the secret to get a new one.");
    if (!response.ok) throw Error("Handoff pickup failed with status " + response.status);
    const body = await response.json();
    if (typeof body?.sealed !== "string" || typeof body.keyThumbprint !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(body.keyThumbprint))
      throw Error("Handoff pickup returned an unexpected body");
    sealed = { sealed: body.sealed, keyThumbprint: body.keyThumbprint };
    await writeFile(sealedFile, JSON.stringify(sealed), { mode: 0o600, flag: "wx" });
  }
  const keyFile = join(keyDir, sealed.keyThumbprint + ".jwk");
  const privateJwk = await readPrivate(keyFile).then(text => (text ? JSON.parse(text) : null)).catch(() => null);
  if (!privateJwk) throw Error("No private key " + keyFile + " for this handoff. Was sealTo made by `client key` on this machine?");
  let payload;
  try { payload = await openSealed(await importJWK(privateJwk, SEAL_ALG), sealed.sealed, sealed.keyThumbprint); }
  catch { throw Error("The handoff could not be decrypted with " + keyFile); }

  if (payload?.v !== 1 || payload.issuer !== values.issuer) throw Error("The handoff was issued by " + payload?.issuer + ", not " + values.issuer);
  if (payload.handoff !== values.handoff) throw Error("The sealed payload names a different handoff");
  const [app, registeredStage] = String(payload.registration ?? "").split("/");
  if (registeredStage !== stage) throw Error("This client was registered for stage " + registeredStage + "; refusing to deliver it to " + stage);
  if (values.app !== app) throw Error("This client was registered for app " + app + ", not " + values.app);
  if (typeof payload.client_id !== "string" || typeof payload.client_secret !== "string") throw Error("The sealed payload is incomplete");

  const entries = [[keys.issuer, payload.issuer], [keys.id, payload.client_id], [keys.secret, payload.client_secret]];
  if (install) {
    if (values.clientId !== payload.client_id || values.keyThumbprint !== sealed.keyThumbprint ||
        payload.registration !== values.app + "/" + stage) throw Error("Wrong client or recipient");
    await install(entries);
  } else await setForgeSecrets(values["skip-issuer"] ? entries.slice(1) : entries, { stage, cwd: values.cwd, ...forge });
  await rm(sealedFile, { force: true });
  await rm(keyFile, { force: true });
  return { delivered: writes, stage, clientId: payload.client_id, registration: payload.registration,
    note: "No value was printed. Deploy the app, then enable the client with nathan_client_set_disabled." };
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
  if (typeof sealed !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(keyThumbprint ?? ""))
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
  console.log("Usage: node scripts/nathan.mjs client key | client deliver --handoff <id> --issuer <issuer> --app <app> --stage <stage> [--cwd <app repo>] [--skip-issuer] --apply | client open-scim --origin <origin> --connection <id> --input <result.json> --output <token-file> (see docs/mcp.md)");
}
