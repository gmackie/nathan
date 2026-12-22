import { z } from "zod";
import { registrationKey } from "../../mcp/client-registration.mjs";
import { isAppId } from "../../shared/policy.mjs";
import type { AuthEnv } from "../env.ts";
import { ACTIVE_GROUP_ACCOUNT, type GroupAssertion } from "../groups/commit-guard.ts";
import { nathanMcpResources } from "../mcp-endpoints.ts";
import { matchesSignInPolicy, signInScopes } from "../sign-in-scopes.ts";
import { ownerIsAdmin } from "./api.ts";
import { snapshotRows } from "./commit.ts";
import type { Json, JsonObject } from "./json.ts";
import type { PlannedStep } from "./plan-steps.ts";

type ScopeStep = Pick<PlannedStep, "tool" | "tier" | "arguments">;

const text = z.string().min(1).catch("");
const redirects = z.array(z.string().url()).min(1).max(5);

const client = z.object({
  app: z.string(), redirectUris: z.string(), scopes: z.string(), grantTypes: z.string()
});

const directOwners = `SELECT u.id FROM user u JOIN nathan_rbac_grants g ON g.principal_id=u.id
  WHERE g.app_id=? AND g.role_key='owner' AND g.principal_type='user'
  AND coalesce(u.role,'user')='user' AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT}
  AND EXISTS(SELECT 1 FROM passkey k WHERE k.userId=u.id)
  AND NOT EXISTS(SELECT 1 FROM nathan_agents a WHERE a.id=u.id)
  AND NOT EXISTS(SELECT 1 FROM nathan_app_provisions p WHERE p.app_id=g.app_id AND p.user_id=u.id
    AND NOT EXISTS(SELECT 1 FROM nathan_active_app_provisions v WHERE v.app_id=g.app_id AND v.user_id=u.id))
  AND NOT EXISTS(SELECT 1 FROM nathan_app_admission p WHERE p.app_id=g.app_id
    AND NOT EXISTS(SELECT 1 FROM nathan_app_admitted m WHERE m.app_id=g.app_id AND m.user_id=u.id))`;

/** Re-run the same membership predicate in the executor's D1 batch. */
export function appOwnerAssertion(actorId: string, appId: string): GroupAssertion {
  return { sql: "EXISTS(" + directOwners + " AND u.id=?)", params: [appId, actorId] };
}

function sameHost(values: Json | undefined, hostname: string) {
  const parsed = redirects.safeParse(values);

  if (!parsed.success) return false;

  return parsed.data.every(value => {
    const uri = new URL(value);

    return uri.protocol === "https:" && uri.origin === "https://" + hostname && !uri.username && !uri.password && !uri.hash;
  });
}

// Display links in nathan_application_clients are never proof of ownership.
// Use the server-held app/stage registration plus current scope, resource,
// redirect and PKCE constraints. Unrecognized clients stay administrator-only.
async function registeredApp(env: AuthEnv, id: string, replacement?: Json) {
  const [row] = await snapshotRows(env, `SELECT a.id AS app,a.hostname,c.redirectUris,c.scopes,c.grantTypes
    FROM nathan_mcp_client_registrations r JOIN oauthClient c ON c.clientId=r.client_id
    JOIN nathan_applications a ON a.id=substr(r.registration_key,1,instr(r.registration_key,'/')-1)
    WHERE r.client_id=? AND r.purpose='sign-in' AND r.studio_enable_required=0 AND c.requirePKCE=1
    AND NOT EXISTS(SELECT 1 FROM oauthClientResource l WHERE l.clientId=c.clientId)
    AND NOT EXISTS(SELECT 1 FROM nathan_mcp_service_clients s WHERE s.client_id=c.clientId)
    AND NOT EXISTS(SELECT 1 FROM nathan_client_apps b WHERE b.client_id=c.clientId AND (b.app_id<>a.id OR b.kind<>'oidc'))
    AND NOT EXISTS(SELECT 1 FROM nathan_application_clients d WHERE d.client_id=c.clientId AND d.app_id<>a.id)`, id);

  const parsed = client.safeParse(row);

  if (!row || !parsed.success) return null;
  const hostname = text.parse(row.hostname);

  try {
    const { app, scopes, redirectUris } = parsed.data;

    if (!sameHost(JSON.parse(redirectUris), hostname) || (replacement !== undefined && !sameHost(replacement, hostname))) return null;

    return matchesSignInPolicy(parsed.data, signInScopes(JSON.parse(scopes))) ? app : null;
  } catch {
    return null;
  }
}

async function registrationApp(env: AuthEnv, a: JsonObject) {
  const app = text.parse(a.app);

  if (!isAppId(app) || (a.purpose !== undefined && a.purpose !== "sign-in")) return null;
  const [row] = await snapshotRows(env, "SELECT hostname FROM nathan_applications WHERE id=?", app);

  if (!row || !sameHost(a.redirectUris, text.parse(row.hostname))) return null;
  let key: string;

  try {
    signInScopes(a.scopes);
    key = registrationKey(app, a.stage);
  } catch {
    return null;
  }

  const [prior] = await snapshotRows(env,
    "SELECT client_id FROM nathan_mcp_client_registrations WHERE registration_key=? AND client_id IS NOT NULL", key);

  // Better Auth requires an administrator to create a client. Only a retry
  // against a linked sign-in client can be approved by its app owner.
  if (!prior) return null;

  return await registeredApp(env, text.parse(prior.client_id)) === app ? app : null;
}

async function stepApp(env: AuthEnv, step: ScopeStep): Promise<string | null> {
  const a = step.arguments;

  if (step.tier === "critical") return null;

  switch (step.tool) {
    case "nathan_app_set_enabled": {
      const [row] = await snapshotRows(env,
        "SELECT id FROM nathan_applications WHERE id=? AND NOT EXISTS(SELECT 1 FROM nathan_agent_role_policy " +
        "WHERE app_id=nathan_applications.id AND requires_quorum=1)", text.parse(a.id));

      return row ? text.parse(row.id) : null;
    }

    case "nathan_role_grant":
    case "nathan_role_revoke": {
      const grant = step.tool === "nathan_role_grant";

      if (grant && a.principalType !== "user") return null;
      const source = grant ? "" : "JOIN nathan_rbac_grants g ON g.app_id=r.app_id AND g.role_key=r.key ";
      const target = grant ? "r.key=?" : "g.id=? AND g.principal_type='user'";

      const [row] = await snapshotRows(env,
        "SELECT r.app_id FROM nathan_agent_role_policy r " + source +
        "WHERE r.app_id=? AND r.scope='app' AND r.requires_quorum=0 AND r.key NOT IN ('owner','admin') AND " + target,
        text.parse(a.app), text.parse(grant ? a.role : a.grantId));

      return row ? text.parse(row.app_id) : null;
    }

    case "nathan_client_register":
      return registrationApp(env, a);
    case "nathan_client_update_redirects":
      return registeredApp(env, text.parse(a.clientId), a.redirectUris ?? null);
    case "nathan_client_set_disabled":
      return registeredApp(env, text.parse(a.clientId));
    default:
      return null;
  }
}

export async function ownedApp(env: AuthEnv, steps: readonly ScopeStep[]): Promise<string | null> {
  let app: string | null = null;

  for (const step of steps) {
    const next = await stepApp(env, step);

    if (!next || !isAppId(next) || (app !== null && app !== next)) return null;
    app = next;
  }

  if (!app) return null;
  const admin = await snapshotRows(env, "SELECT identifier FROM nathan_mcp_resources WHERE app_id=? AND identifier IN (?,?)", app, ...nathanMcpResources(env));

  return admin.length ? null : app;
}

export async function eligibleApprovers(env: AuthEnv, steps: readonly ScopeStep[]) {
  const rows = await env.DB.prepare(`SELECT u.id FROM user u WHERE u.role='admin' AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT} ORDER BY u.id LIMIT 51`)
    .all<{ id: string }>();

  if (rows.results.length > 50) throw Error("Approver directory too large");
  const verified = await Promise.all(rows.results.map(async ({ id }) => await ownerIsAdmin(env, id) ? id : null));
  const adminIds = verified.filter(id => id !== null).sort();
  const app = await ownedApp(env, steps);

  if (!app) return { adminIds, eligibleApproverIds: adminIds };
  const owners = await env.DB.prepare(directOwners + " ORDER BY u.id LIMIT 51").bind(app).all<{ id: string }>();
  const eligibleApproverIds = [...new Set([...adminIds, ...owners.results.map(row => row.id)])].sort();

  if (eligibleApproverIds.length > 50) throw Error("Approver directory too large");

  return { adminIds, eligibleApproverIds };
}
