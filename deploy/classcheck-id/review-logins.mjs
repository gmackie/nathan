/**
 * App Review sign-in codes for the ClassCheck native clients.
 *
 *   node deploy/classcheck-id/review-logins.mjs <stage> list [--client <id>] [--email <address>]
 *   node deploy/classcheck-id/review-logins.mjs <stage> add|rotate|revoke --client <id> --email <address> [--days 90] [--apply] [--no-llavero]
 *   node deploy/classcheck-id/review-logins.mjs production store --client <id> --email <address>
 *
 * Without --apply, add/rotate/revoke only validate and describe the change. With --apply, the
 * script verifies the stage's dedicated D1 identity, commits the change and its audit row in one
 * batch (a refused eligibility guard rolls back the whole batch), and verifies the audit receipt.
 * A new code is generated locally with a CSPRNG and never printed: it is written to a 0600 file
 * under ~/.config/nathan-review-codes/<stage>/<client>/<email>.code and only that path is shown.
 * A production add or rotate also stores the new code in its Llavero reference (llavero.mjs);
 * --no-llavero skips that. A Llavero failure is reported but never undoes the committed change.
 */
import { randomBytes, randomUUID } from "node:crypto";
import { chmod, mkdir, open, rename, rm } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import { pathToFileURL } from "node:url";
import { CloudflareClient } from "../../scripts/lib/cloudflare.mjs";
import { normalizeEmail } from "../../src/auth/admission-policy.mjs";
import { REVIEW_CLIENT, REVIEW_CODE, REVIEW_DEFAULT_DAYS, REVIEW_MAX_DAYS, reviewCodeHash } from "../../src/shared/review-login.mjs";
import { readStage } from "./bootstrap.mjs";
import { llaveroRef, storeVersion } from "./llavero.mjs";

const COMMANDS = new Set(["list", "add", "rotate", "revoke", "store"]);
// File-name safe: no path separators, no leading dot, no dot runs.
const SAFE_EMAIL = /^[a-z0-9_%+-]+(?:\.[a-z0-9_%+-]+)*@[a-z0-9-]+(?:\.[a-z0-9-]+)+$/;

export function parseArgs(argv) {
  const [stage, command, ...rest] = argv;
  if (stage !== "staging" && stage !== "production") throw Error("Choose staging or production");
  if (!COMMANDS.has(command)) throw Error("Expected list, add, rotate, revoke or store");
  const options = { stage, command, client: null, email: null, days: REVIEW_DEFAULT_DAYS, apply: false, llavero: true };
  for (let i = 0; i < rest.length; i++) {
    const flag = rest[i];
    if (flag === "--apply") { if (options.apply) throw Error("Repeated --apply"); options.apply = true; continue; }
    if (flag === "--no-llavero") { options.llavero = false; continue; }
    const key = { "--client": "client", "--email": "email", "--days": "days" }[flag];
    const value = rest[++i];
    if (!key || value === undefined || value.startsWith("--")) throw Error("Unexpected argument " + flag);
    options[key] = value;
  }
  if (options.client !== null) {
    const match = REVIEW_CLIENT.exec(options.client);
    if (!match || match[2] !== stage) throw Error("Review logins are limited to classcheck-parent-" + stage + " and classcheck-driver-" + stage);
  }
  if (options.email !== null) {
    const email = normalizeEmail(options.email);
    if (!email || email !== options.email.trim().toLowerCase() || !SAFE_EMAIL.test(email)) throw Error("Supply one plain, normalized email address");
    options.email = email;
  }
  options.days = Number(options.days);
  if (!Number.isSafeInteger(options.days) || options.days < 1 || options.days > REVIEW_MAX_DAYS)
    throw Error("--days must be a whole number from 1 to " + REVIEW_MAX_DAYS);
  if (command === "list") {
    if (options.apply) throw Error("list is read-only");
  } else if (command === "store") {
    if (options.apply || !options.llavero) throw Error("store only re-sends the local code to Llavero; it takes --client and --email");
    if (!options.client || !options.email) throw Error("store needs --client and --email");
  } else if (!options.client || !options.email) throw Error(command + " needs --client and --email");
  return options;
}

/** Refuse a listed operator before anything leaves this machine. The Worker re-checks at redemption. */
export function refuseOperator(email, adminEmails) {
  if (typeof adminEmails !== "string" || !adminEmails.trim())
    throw Error("Set NATHAN_ADMIN_EMAILS from the stage secret so operator addresses can be refused");
  if (adminEmails.split(",").map(normalizeEmail).includes(email)) throw Error("Refusing a review login for an operator address");
}

/** The same fail-closed subject rules the Worker applies at redemption (see src/auth/review-login.ts). */
const ELIGIBLE = "EXISTS(SELECT 1 FROM oauthClient c WHERE c.clientId=?1 AND COALESCE(c.disabled,0)=0 AND c.applicationType='native' " +
  "AND c.tokenEndpointAuthMethod='none' AND c.clientSecret IS NULL) " +
  "AND (SELECT COUNT(*) FROM \"user\" WHERE email=?2 COLLATE NOCASE)=1 " +
  "AND EXISTS(SELECT 1 FROM \"user\" u WHERE u.email=?2 AND u.emailVerified=1 AND COALESCE(u.role,'user')='user' " +
  "AND COALESCE(u.banned,0)=0 AND COALESCE(u.twoFactorEnabled,0)=0 AND NOT EXISTS(SELECT 1 FROM twoFactor WHERE userId=u.id) " +
  "AND NOT EXISTS(SELECT 1 FROM passkey WHERE userId=u.id) " +
  "AND EXISTS(SELECT 1 FROM nathan_active_app_provisions WHERE user_id=u.id) " +
  "AND NOT EXISTS(SELECT 1 FROM nathan_admin_grants WHERE user_id=u.id) " +
  "AND NOT EXISTS(SELECT 1 FROM nathan_bootstrap_status WHERE admin_user_id=u.id)) " +
  "AND NOT EXISTS(SELECT 1 FROM nathan_admin_grants WHERE email=?2 COLLATE NOCASE) " +
  "AND NOT EXISTS(SELECT 1 FROM nathan_bootstrap_status WHERE admin_email=?2 COLLATE NOCASE)";
// The audit target names the client and subject, never the address or the code.
const auditTarget = "?1 || ':' || COALESCE((SELECT id FROM \"user\" WHERE email=?2),'unknown')";
const audit = (id, actor, action) => ({
  sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?3,?4,?5," + auditTarget + "," +
    "CASE WHEN changes()=1 THEN 'succeeded' ELSE NULL END)",
  params: [null, null, id, actor, action]
});

/**
 * One D1 batch per change. The audit insert follows its change and yields a NULL outcome (a NOT NULL
 * violation that rolls back the batch) when the guarded statement matched no row.
 */
export function reviewStatements({ command, client, email, days }, { actor, receipt, hash = null }) {
  const bind = statement => ({ ...statement, params: [client, email, ...statement.params.slice(2)] });
  const seconds = days * 86400;
  // Re-adding, rotating and revoking all end the sessions an earlier code created, and their OAuth
  // tokens, so a leaked code's sign-ins stop at the next refresh or authorization. Issued JWT access
  // tokens stay valid until they expire (at most MAX_ACCESS_TOKEN_SECONDS, 900 s).
  const sessions = "SELECT session_id FROM nathan_email_otp_sessions WHERE method='review_code' AND review_client_id=?1 " +
    "AND user_id=(SELECT id FROM \"user\" WHERE email=?2)";
  const endSessions = () => [bind({
    sql: "UPDATE oauthRefreshToken SET revoked=?3 WHERE revoked IS NULL AND sessionId IN (" + sessions + ")",
    params: [null, null, new Date().toISOString()]
  }), bind({
    sql: "UPDATE oauthAccessToken SET revoked=?3 WHERE revoked IS NULL AND sessionId IN (" + sessions + ")",
    params: [null, null, new Date().toISOString()]
  }), bind({ sql: "DELETE FROM session WHERE id IN (" + sessions + ")", params: [null, null] })];
  if (command === "add") {
    if (!hash) throw Error("add needs a code digest");
    return [bind({
      sql: "INSERT INTO nathan_review_logins(client_id,email,code_hash,created_by,created_at,expires_at) " +
        "SELECT ?1,?2,?3,?4,unixepoch(),unixepoch()+?5 WHERE " + ELIGIBLE + " " +
        "ON CONFLICT(client_id,email) DO UPDATE SET code_hash=excluded.code_hash,created_by=excluded.created_by," +
        "created_at=excluded.created_at,rotated_at=NULL,expires_at=excluded.expires_at,revoked_at=NULL,last_used_at=NULL,use_count=0 " +
        "WHERE nathan_review_logins.revoked_at IS NOT NULL OR nathan_review_logins.expires_at<=unixepoch()",
      params: [null, null, hash, actor, seconds]
    }), bind(audit(receipt, actor, "review_login_add")), ...endSessions()];
  }
  if (command === "rotate") {
    if (!hash) throw Error("rotate needs a code digest");
    return [bind({
      sql: "UPDATE nathan_review_logins SET code_hash=?3,created_by=?4,rotated_at=unixepoch(),expires_at=unixepoch()+?5 " +
        "WHERE client_id=?1 AND email=?2 AND revoked_at IS NULL AND " + ELIGIBLE,
      params: [null, null, hash, actor, seconds]
    }), bind(audit(receipt, actor, "review_login_rotate")), ...endSessions()];
  }
  if (command === "revoke") {
    // Revocation is never guarded by eligibility.
    return [bind({
      sql: "UPDATE nathan_review_logins SET revoked_at=unixepoch() WHERE client_id=?1 AND email=?2 AND revoked_at IS NULL",
      params: [null, null]
    }), bind(audit(receipt, actor, "review_login_revoke")), ...endSessions()];
  }
  throw Error("Unsupported change " + command);
}

export function listQuery({ client, email }) {
  const where = [], params = [];
  if (client) { where.push("client_id=?"); params.push(client); }
  if (email) { where.push("email=?"); params.push(email); }
  // Never select code_hash.
  return { sql: "SELECT client_id,email,created_at,rotated_at,expires_at,revoked_at,last_used_at,use_count FROM nathan_review_logins" +
    (where.length ? " WHERE " + where.join(" AND ") : "") + " ORDER BY client_id,email", params };
}

const codeRoot = home => join(home, ".config", "nathan-review-codes");
export const codePath = (home, { stage, client, email }) => join(codeRoot(home), stage, client, email + ".code");

/** Write the code to a fresh 0600 file beside its destination; returns the pending path. */
async function stageCode(home, { stage, client }, destination, code) {
  // Only Nathan's own directories are created or tightened, never ~/.config itself.
  for (const path of [codeRoot(home), join(codeRoot(home), stage), join(codeRoot(home), stage, client)]) {
    await mkdir(path, { recursive: true, mode: 0o700 });
    await chmod(path, 0o700);
  }
  const pending = destination + "." + randomUUID() + ".pending";
  const file = await open(pending, "wx", 0o600);
  try { await file.writeFile(code + "\n"); await file.sync(); } finally { await file.close(); }
  await chmod(pending, 0o600);
  return pending;
}

const when = seconds => seconds == null ? "-" : new Date(Number(seconds) * 1000).toISOString();

/**
 * Entry point with injectable dependencies for tests: `api` (a CloudflareClient-like object),
 * `home`, `env`, `log` and `vault` (stores a production code in Llavero). The code itself never reaches `log`.
 */
export async function main(argv, { api, home = homedir(), env = process.env, log = console.log, vault = storeVersion } = {}) {
  const options = parseArgs(argv);
  if (options.command === "store") {
    // Re-send the current local code (for example after a Llavero outage during rotate). No D1 change.
    const ref = llaveroRef(options.stage, options.client);
    if (!ref) throw Error("Only production review codes have a Llavero reference");
    const version = await vault(ref, codePath(home, options));
    log("Stored " + codePath(home, options) + " in Llavero " + ref + " as " + version.id + " (fingerprint " + version.fingerprint + ")");
    return;
  }
  const spec = await readStage(options.stage);
  if (options.command !== "list" && options.command !== "revoke") refuseOperator(options.email, env.NATHAN_ADMIN_EMAILS);
  if (options.command !== "list" && !options.apply) {
    log("Dry run: would " + options.command + " the review login for " + options.client + " " + options.email +
      (options.command === "revoke" ? "" : " expiring in " + options.days + " days") + " on " + spec.name + ". Re-run with --apply.");
    return;
  }
  api ??= new CloudflareClient(env.CLOUDFLARE_API_TOKEN, spec.worker.account_id);
  const db = await api.databaseNamed(spec.name);
  if (db?.uuid !== spec.db.database_id) throw Error("Dedicated database identity mismatch");
  if (options.command === "list") {
    const { sql, params } = listQuery(options);
    const rows = await api.queryDatabase(db.uuid, sql, params);
    if (!rows.length) { log("No review logins on " + spec.name); return; }
    for (const row of rows) log([row.client_id, row.email, "created " + when(row.created_at), "rotated " + when(row.rotated_at),
      "expires " + when(row.expires_at), "revoked " + when(row.revoked_at), "last used " + when(row.last_used_at), "uses " + row.use_count].join("  "));
    return;
  }
  const actor = "cli:" + spec.worker.account_id;
  const receipt = "review-login:" + randomUUID();
  const destination = codePath(home, options);
  let code = null, pending = null;
  if (options.command !== "revoke") {
    code = randomBytes(32).toString("base64url");
    if (!REVIEW_CODE.test(code)) throw Error("Unexpected review code format");
    pending = await stageCode(home, options, destination, code);
  }
  try {
    const batch = reviewStatements(options, { actor, receipt, hash: code && await reviewCodeHash(options.client, options.email, code) });
    code = null;
    const check = () => api.queryDatabase(db.uuid,
      "SELECT id FROM nathan_security_audit WHERE id=? AND actor=? AND outcome='succeeded'", [receipt, actor]);
    try {
      await api.batchDatabase(db.uuid, batch);
    } catch (error) {
      // A transport failure can follow a committed batch; the receipt decides.
      if (!(await check().catch(() => [])).length)
        throw Error(options.command === "revoke" ? "Refused: no unrevoked review login for this client and address" :
          "Refused: the client must be an enabled native registration and the address one verified, provisioned, " +
          "non-administrator account without a second factor" +
          (options.command === "add" ? ", with no active review login (use rotate)" : ", with an unrevoked review login (use add)"));
    }
    if (!(await check()).length) throw Error("Review login receipt missing");
    if (pending) {
      await rename(pending, destination); pending = null; log("Wrote the review code to " + destination);
      const ref = options.llavero ? llaveroRef(options.stage, options.client) : null;
      if (ref) {
        try {
          const version = await vault(ref, destination);
          log("Stored it in Llavero " + ref + " as " + version.id + " (fingerprint " + version.fingerprint + ")");
        } catch (error) {
          process.exitCode = 1;
          log("The change is committed, but Llavero " + ref + " still holds the previous code: " + error.message +
            ". Store it with: node deploy/classcheck-id/review-logins.mjs production store --client " + options.client + " --email " + options.email);
        }
      }
    }
    else { await rm(destination, { force: true }); log("Revoked the review login for " + options.client + " " + options.email + " on " + spec.name); }
  } finally {
    if (pending) await rm(pending, { force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href)
  main(process.argv.slice(2)).catch(error => { console.error(error.message); process.exitCode = 1; });
