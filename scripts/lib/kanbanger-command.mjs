import { readFile } from "node:fs/promises";
import { loadConfig } from "./config.mjs";
import { CloudflareClient } from "./cloudflare.mjs";
import { studioAccessOptions } from "./studio-access.mjs";
import { ask } from "./prompts.mjs";
import { isTenantKey, TENANT_ROLES } from "../../src/shared/app-claim.mjs";
import { normalizeEmail } from "../../src/auth/admission-policy.mjs";
import { auditStatement, changeStatement } from "../../src/shared/rbac-store.mjs";

const template = new URL("../../templates/apps/kanbanger.json", import.meta.url);

export function validateTenantImport(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 1000)
    throw Error("Provide an array of 1 to 1,000 workspace memberships");
  const unique = new Set();

  return input.map(row => {
    const email = normalizeEmail(row?.email);

    if (!email || !isTenantKey(row.key) || !TENANT_ROLES.includes(row.role))
      throw Error("Each membership needs a valid workspace key, email, and role");
    const key = row.key + "/" + email;

    if (unique.has(key)) throw Error("Duplicate workspace membership");
    unique.add(key);

    return { key: row.key, email, role: row.role };
  });
}

const IMPORT_ROWS = `
  SELECT json_extract(j.value,'$.key') AS key,json_extract(j.value,'$.role') AS role,
    (SELECT CASE WHEN count(*)=1 THEN min(u.id) ELSE NULL END FROM "user" u
      WHERE lower(u.email)=json_extract(j.value,'$.email') AND u.emailVerified=1 AND COALESCE(u.banned,0)=0) AS subject
  FROM json_each(?1) j`;

export async function importTenantMemberships({ api, databaseId, app, actor, memberships, apply, confirm }) {
  const input = JSON.stringify(validateTenantImport(memberships));
  const query = (sql, params) => api.queryDatabase(databaseId, sql, params);
  const [revision] = await query("SELECT revision FROM nathan_app_authz_revision WHERE id=1", []);
  const [profile] = await query("SELECT claim_name FROM nathan_app_claim_profiles WHERE app_id=?", [app]);

  if (!profile || profile.claim_name !== "kanbanger") throw Error("Configure the application profile first");

  const problems = await query(`
    WITH wanted AS (${IMPORT_ROWS})
    SELECT w.key,CASE WHEN w.subject IS NULL THEN 'missing_verified_user' ELSE 'existing_role_differs' END AS reason
    FROM wanted w WHERE w.subject IS NULL OR EXISTS (
      SELECT 1 FROM nathan_rbac_tenant_grants g WHERE g.app_id=?2 AND g.tenant_key=w.key AND g.principal_id=w.subject
      AND g.source='app' AND g.role_key<>w.role
    ) LIMIT 1`, [input, app]);

  if (problems.length) throw Error("Import refused for workspace " + problems[0].key + ": " + problems[0].reason);

  const caps = await query(`
    WITH wanted AS (${IMPORT_ROWS}), subjects AS (SELECT DISTINCT subject FROM wanted)
    SELECT EXISTS (
      SELECT 1 FROM (
        SELECT subject,key FROM wanted
        UNION SELECT g.user_id,g.tenant_key FROM nathan_effective_tenant_grants g JOIN subjects s ON s.subject=g.user_id WHERE g.app_id=?2
      ) GROUP BY subject HAVING count(*)>200
    ) AS exceeded`, [input, app]);

  if (caps[0]?.exceeded) throw Error("Import would exceed the workspace membership limit");
  const keys = [...new Set(memberships.map(row => row.key))].sort();

  const [workspaceCap] = await query(`SELECT count(*) AS total FROM (
    SELECT value AS key FROM json_each(?1) UNION SELECT key FROM nathan_app_tenants WHERE app_id=?2
  )`, [JSON.stringify(keys), app]);

  if (workspaceCap.total > 1000) throw Error("Import would exceed the tenant limit");

  const plan = { app, workspaces: keys, memberships: memberships.length, applied: false };

  if (!apply) return plan;

  if (!confirm || !await confirm(plan)) throw Error("Cancelled");
  await api.batchDatabase(databaseId, [
    { sql: "INSERT INTO nathan_app_authz_guard(valid) VALUES (COALESCE((SELECT revision=? FROM nathan_app_authz_revision WHERE id=1),0))",
      params: [revision?.revision] },
    { sql: "INSERT INTO nathan_app_tenants(app_id,key,name,created_by) SELECT ?1,value,value,?2 FROM json_each(?3) WHERE true ON CONFLICT DO NOTHING",
      params: [app, actor, JSON.stringify(keys)] },
    { sql: `WITH wanted AS (${IMPORT_ROWS}) INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by)
      SELECT ?2,key,role,'user',subject,'app',?3 FROM wanted WHERE true ON CONFLICT DO NOTHING`, params: [input, app, actor] },
    changeStatement({ kind: "tenant_grants.imported", appId: app, actor, detail: { workspaces: keys, memberships: memberships.length } }),
    auditStatement(actor, "tenant_grants_import", app, "succeeded"),
    { sql: "DELETE FROM nathan_app_authz_guard", params: [] }
  ]);

  return { ...plan, applied: true };
}

export async function appCommand(args, file) {
  const [op, app = "kanbanger"] = args;

  if (op === "add") {
    if (args.includes("--apply") || (args.includes("--template") && args[args.indexOf("--template") + 1] !== "kanbanger"))
      throw Error("Usage: nathan app add <app> --template kanbanger");

    if (!/^[a-z][a-z0-9-]{0,62}$/.test(app)) throw Error("Invalid application ID");
    const entry = JSON.parse(await readFile(template, "utf8"));
    console.log(JSON.stringify({ ...entry, id: app }, null, 2));
    console.error("Copy this entry to applications, set the exact hostname, then run nathan rbac sync " + app + " --apply. See docs/kanbanger.md.");

    return;
  }

  if (op !== "verify") throw Error("Usage: nathan app add <app> --template kanbanger | nathan app verify <app>");
  const cfg = await loadConfig(file);

  if (!cfg.accountId) throw Error("accountId required");
  const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, cfg.accountId);
  const db = await api.databaseNamed(cfg.database.name);

  if (!db) throw Error("Nathan D1 database not found");
  const issuer = "https://" + cfg.hostname + "/api/auth";

  const [rows, discovery] = await Promise.all([
    api.queryDatabase(db.uuid || db.id,
      'SELECT a.enabled,p.claim_name,b.kind,b.client_id AS clientId FROM nathan_applications a ' +
      'LEFT JOIN nathan_app_claim_profiles p ON a.id=p.app_id LEFT JOIN nathan_client_apps b ON b.app_id=a.id ' +
      'LEFT JOIN "oauthClient" c ON c."clientId"=b.client_id WHERE a.id=? AND COALESCE(c."disabled",0)=0', [app]),
    fetch(issuer + "/.well-known/openid-configuration", { redirect: "error", signal: AbortSignal.timeout(10000) })
  ]);

  const metadata = discovery.ok ? await discovery.json() : {};

  const checks = {
    issuer: metadata.issuer === issuer,
    claim: metadata.claims_supported?.includes("kanbanger") === true && rows.some(row => row.claim_name === "kanbanger"),
    enabled: rows.some(row => row.enabled === 1),
    oidc: rows.some(row => row.kind === "oidc"),
    machine: rows.some(row => row.kind === "machine")
  };

  const admin = cfg.studioAccess ? studioAccessOptions(cfg).hostname : null;

  if (admin) {
    const result = await fetch("https://" + admin + "/studio", { redirect: "manual", signal: AbortSignal.timeout(10000) });
    const location = result.headers.get("Location");
    checks.managementProtected = [401, 403].includes(result.status) ||
      (result.status === 302 && Boolean(location) && new URL(location, "https://" + admin).hostname.endsWith(".cloudflareaccess.com"));
  }

  console.log(JSON.stringify({ app, issuer, checks, clients: rows.filter(row => row.clientId).map(({ clientId, kind }) => ({ clientId, kind })) }, null, 2));

  if (!Object.values(checks).every(Boolean)) throw Error("One or more Kanbanger configuration checks failed");
}

export async function tenantsCommand(args, file, apply) {
  const option = key => {
    const index = args.indexOf(key);

    return index < 0 ? null : args[index + 1];
  };

  const app = option("--app"), input = option("--input");

  if (args[0] !== "import" || !app || !input) throw Error("Usage: nathan tenants import --app <id> --input <memberships.json> [--apply]");
  const cfg = await loadConfig(file);

  if (!cfg.accountId) throw Error("accountId required");
  const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, cfg.accountId);
  const db = await api.databaseNamed(cfg.database.name);

  if (!db) throw Error("Nathan D1 database not found");
  const memberships = JSON.parse(await readFile(input, "utf8"));
  console.log(JSON.stringify(await importTenantMemberships({ api, databaseId: db.uuid || db.id, app,
    actor: "cli:" + cfg.accountId, memberships, apply, confirm: async plan => {
      console.log(JSON.stringify(plan, null, 2));

      return await ask("Type " + app + " to apply this membership import") === app;
    } }), null, 2));
}
