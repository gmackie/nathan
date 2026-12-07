import { loadConfig } from "./config.mjs";
import { CloudflareClient } from "./cloudflare.mjs";
import { ask, yesNo } from "./prompts.mjs";
import { NATHAN_UPSTREAM_ID, envBundleName } from "../../src/shared/providers.mjs";

export function validateAdminPromotion(email, cfg) {
  const candidate = String(email || "").trim().toLowerCase();
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(candidate)) throw Error("A valid email address is required");
  const allowed = new Set((cfg.adminEmails || []).map(e => String(e).trim().toLowerCase()));
  if (!allowed.has(candidate)) throw Error("Email is not in NATHAN_ADMIN_EMAILS; update and deploy the allowlist first");
  return candidate;
}
function deploymentSeed(accountId, forgegraphSeed) {
  if (forgegraphSeed !== undefined && !/^forgegraph:[a-z0-9][a-z0-9-]{0,62}:[a-z0-9][a-z0-9-]{0,62}$/.test(forgegraphSeed))
    throw Error("Expected a ForgeGraph seed of the form forgegraph:<app>:<stage>");
  return forgegraphSeed ?? "cli:" + accountId;
}

export async function initializeBootstrapOwner(api, dbId, accountId, email) {
  const actor = "cli:" + accountId;
  await api.queryDatabase(dbId,
    "INSERT OR IGNORE INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES('primary',?,?,'pending')",
    [actor, email]);
  const [owner] = await api.queryDatabase(dbId,
    "SELECT cloudflare_user_id,admin_email FROM nathan_bootstrap_status WHERE id='primary'");
  if (owner?.cloudflare_user_id !== actor || owner.admin_email !== email)
    throw Error("Admin bootstrap ownership mismatch");
}

/**
 * NATH-51 (security review S2): `admin promote` only binds the owner. It deletes no factor and issues
 * no enrollment code, so it is safe only where the parent Nathan can't reach the account. A parent
 * can reach it when the account is linked to `nathan`, or when the upstream is configured at all
 * (the D1 provider row, or the NATHAN_PROVIDER_NATHAN Worker secret): implicit email linking can
 * attach the parent to the account at its next sign-in, and a factor the parent enrolled before
 * promotion would become the owner's. Those owners are bound with `nathan child promote`, which
 * wipes their factors and issues the one-time code in the same batch. `workerNames` are the candidate
 * identity Workers (`<name>-auth` for a dedicated install, `<name>` for an embedded one). Fails closed
 * when none of them exists or their secret inventory can't be read.
 */
export async function refuseUpstreamReachableOwner(api, dbId, workerNames, userId) {
  const [reach] = await api.queryDatabase(dbId,
    'SELECT EXISTS(SELECT 1 FROM "account" WHERE "userId"=? AND "providerId"=?) AS linked, ' +
    "EXISTS(SELECT 1 FROM nathan_oauth_providers WHERE id=?) AS configured",
    [userId, NATHAN_UPSTREAM_ID, NATHAN_UPSTREAM_ID]);
  const secretName = envBundleName(NATHAN_UPSTREAM_ID);
  let secret = false;
  try {
    const scripts = new Set((await api.workers()).map(w => w.id));
    const present = [...new Set(workerNames)].filter(name => scripts.has(name));
    if (!present.length) throw Error("missing");
    for (const name of present) if ((await api.workerSecretNames(name)).includes(secretName)) secret = true;
  } catch {
    throw Error("admin promote refused: can't read the secret names of the identity Worker (" + [...new Set(workerNames)].join(" or ") +
      ") to check for the Nathan upstream.");
  }
  const why = reach?.linked ? "this account is linked to the parent Nathan (provider nathan)"
    : reach?.configured ? "this instance has the Nathan upstream configured in Identity Studio"
    : secret ? "this instance has the Nathan upstream configured (Worker secret " + secretName + ")" : null;
  if (why) throw Error("admin promote refused: " + why + ", so the parent can sign in as this account and may have enrolled its factors. " +
    "admin promote would keep them. Bind the owner with `node scripts/nathan.mjs child promote <child host> --apply`, which deletes the " +
    "account's factors and sessions and issues a one-time enrollment code. On an instance that isn't a fleet child, first remove the " +
    "upstream and the account's nathan link, and delete the account's passkeys and authenticator apps.");
}

// The database trigger validates ownership and applies the grant and audit as one SQL statement.
export async function promoteBootstrapOwner(api, dbId, accountId, email, userId, forgegraphSeed) {
  const seed = deploymentSeed(accountId, forgegraphSeed);
  await api.queryDatabase(dbId,
    "INSERT INTO nathan_operator_owner_claim(user_id, email, seed, audit_id) VALUES (?, ?, ?, ?)",
    [userId, email, seed, crypto.randomUUID()]);
}

export async function adminCommand(args, file, apply) {
  const cfg = await loadConfig(file);
  if (args[0] === "init") {
    if (args.length !== 1) throw Error("Usage: admin init [--apply]");
    if (!cfg.accountId) throw Error("accountId required");
    const email = validateAdminPromotion(cfg.adminEmails?.[0], cfg);
    if (!apply) {
      console.log("Reserve " + email + " as the first administrator for " + cfg.hostname + " in " + cfg.database.name + ". Use --apply to reserve.");
      return;
    }
    const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, cfg.accountId);
    const database = await api.databaseNamed(cfg.database.name);
    if (!database) throw Error("Nathan D1 database not found");
    if (!await yesNo("Reserve " + email + " as the first administrator for " + cfg.hostname + " in " + cfg.database.name + "?"))
      throw Error("Cancelled");
    await initializeBootstrapOwner(api, database.uuid || database.id, cfg.accountId, email);
    console.log("Owner reserved. Sign in with the verified email, then run admin promote.");
    return;
  }
  if (args[0] !== "promote") {
    console.log("Usage: admin init [--apply] | admin promote [--seed forgegraph:<app>:<stage>] --apply");
    return;
  }
  if (!apply) throw Error("Admin role promotion requires explicit --apply");
  if (args.length !== 1 && !(args.length === 3 && args[1] === "--seed" && args[2]))
    throw Error("Usage: admin promote [--seed forgegraph:<app>:<stage>] --apply");
  const forgegraphSeed = args[2];
  if (!cfg.accountId) throw Error("accountId required");
  const seed = deploymentSeed(cfg.accountId, forgegraphSeed);
  const email = validateAdminPromotion(await ask("Verified administrator email"), cfg);
  const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, cfg.accountId);
  const database = await api.databaseNamed(cfg.database.name);
  if (!database) throw Error("Nathan D1 database not found");
  const dbId = database.uuid || database.id;
  const rows = await api.queryDatabase(dbId,
    'SELECT "id", "email", "emailVerified", "role" FROM "user" WHERE lower("email") = lower(?) LIMIT 2',
    [email]
  );
  if (rows.length !== 1 || rows[0].emailVerified !== 1) {
    throw Error("The verified user was not found. Complete an upstream OAuth sign-in and email verification first.");
  }
  await refuseUpstreamReachableOwner(api, dbId, [cfg.name + "-auth", cfg.name], rows[0].id);
  if (!(await yesNo("Bind " + email + " as owner of " + cfg.database.name + " (" + seed + ")?"))) throw Error("Cancelled");
  await promoteBootstrapOwner(api, dbId, cfg.accountId, email, rows[0].id, forgegraphSeed);
  console.log("Verified administrator bound. Complete authenticator enrollment at /security.");
}
