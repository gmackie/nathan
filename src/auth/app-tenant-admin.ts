import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { appProfile, APP_API_SCOPES, appApiResource, ENTITLEMENTS_READ, validProfile } from "./app-claims";
import { normalizeEmail } from "./admission-policy.mjs";
import { ACCOUNT_INVITATIONS_REQUIRE_ADMINS, accountInvitationsAllowed, claimProfileUpsert, isTenantKey, TENANT_ROLES } from "../shared/app-claim.mjs";
import { isSubjectId } from "../shared/policy.mjs";
import { auditStatement, changeStatement } from "../shared/rbac-store.mjs";
import { z } from "zod";
import type { JsonValue } from "../shared/json";

const app = z.string().regex(/^[a-z][a-z0-9-]{0,62}$/);
const key = z.string().refine(isTenantKey);
const role = z.enum(["owner", "admin", "member", "guest"]);
const confirm = z.string().max(500);
const clientId = z.string().regex(/^[A-Za-z0-9._-]{1,200}$/);
const name = z.string().trim().min(1).max(100).regex(/^[^\x00-\x1f\x7f]+$/);

export const tenantAdminInput = z.discriminatedUnion("op", [
  z.object({ op: z.literal("kanbanger.configure"), app, tenantCreation: z.enum(["any_user", "admins"]), accountInvitations: z.boolean(), confirm })
    .refine(input => !input.accountInvitations || accountInvitationsAllowed(input.tenantCreation), { message: ACCOUNT_INVITATIONS_REQUIRE_ADMINS }),
  z.object({ op: z.literal("client.app"), app, clientId, backchannelLogoutUri: z.string().max(2048).optional(), confirm }),
  z.object({ op: z.literal("machine.create"), app, name, write: z.boolean(), confirm }),
  z.object({ op: z.literal("tenant.upsert"), app, key, name, confirm }),
  z.object({ op: z.literal("tenant.disable"), app, key, disabled: z.boolean(), confirm }),
  z.object({ op: z.literal("tenant_grant.create"), app, key, role, principalType: z.enum(["user", "group"]), principalId: z.string().refine(isSubjectId), confirm }),
  z.object({ op: z.literal("tenant_grant.revoke"), app, key, role, principalType: z.enum(["user", "group"]), principalId: z.string().refine(isSubjectId), confirm })
]);

type AdminInput = z.infer<typeof tenantAdminInput>;

type Statement = { sql: string; params: unknown[] };

async function commit(env: AuthEnv, statements: Statement[], actor: string, input: AdminInput, target: string) {
  await env.DB.batch([
    ...statements, changeStatement({ kind: input.op, appId: input.app, detail: { target }, actor }),
    auditStatement(actor, input.op, target, "succeeded")
  ].map(s => env.DB.prepare(s.sql).bind(...s.params)));
}

export async function applyTenantAdmin(env: AuthEnv, auth: any, headers: Headers, raw: JsonValue, actor: string) {
  const input = tenantAdminInput.parse(raw);
  const target = "key" in input ? input.app + "/" + input.key : input.app;

  try {
    return await apply(env, auth, headers, input, actor, target);
  } catch (error) {
    await audit(env, actor, input.op, target, "rejected").catch(() => {});
    throw error;
  }
}

async function apply(env: AuthEnv, auth: any, headers: Headers, input: AdminInput, actor: string, target: string) {
  const appId = input.app;

  if (input.op === "kanbanger.configure") {
    if (input.confirm !== "CONFIRM KANBANGER " + appId) throw Error("Explicit confirmation required");
    const application = await env.DB.prepare("SELECT id FROM nathan_applications WHERE id=?").bind(appId).first();

    if (!application) throw Error("Unknown application");
    await commit(env, [
      ...claimProfileUpsert(appId, input.tenantCreation, input.accountInvitations, actor),
      ...["instance_admin", "user", ...TENANT_ROLES].map(role => ({
        sql: "INSERT INTO nathan_rbac_roles(app_id,key,description,scope) VALUES (?,?,?,?) " +
          "ON CONFLICT(app_id,key) DO UPDATE SET scope=excluded.scope",
        params: [appId, role, "Kanbanger " + role, TENANT_ROLES.includes(role) ? "tenant" : "app"]
      }))
    ], actor, input, target);

    return { app: appId, claim: "kanbanger", version: 1 };
  }

  if (!validProfile(await appProfile(env, appId))) throw Error("Unknown application claim profile");

  if (input.op === "client.app") {
    if (input.confirm !== "CONFIRM BIND CLIENT " + input.clientId + " TO " + appId) throw Error("Explicit confirmation required");

    const client = await env.DB.prepare(
      'SELECT "clientSecret" IS NOT NULL AS confidential,"requirePKCE" AS pkce,"subjectType" AS subject,"grantTypes" AS grants,' +
      '"redirectUris" AS redirects FROM "oauthClient" WHERE "clientId"=?'
    ).bind(input.clientId).first<{ confidential: number; pkce: number; subject: string | null; grants: string; redirects: string }>();

    const grants = JSON.parse(client?.grants ?? "[]");

    if (!client || client.confidential !== 1 || client.pkce !== 1 || (client.subject !== null && client.subject !== "public") ||
        !Array.isArray(grants) || !grants.includes("authorization_code") || grants.some(g => !["authorization_code", "refresh_token"].includes(g)))
      throw Error("Invalid client: use a confidential public-subject authorization-code client with PKCE");
    // SAFETY: only read through the Array.isArray, length and isExactHttps checks on the next line.
    const redirects = JSON.parse(client.redirects) as string[];

    if (!Array.isArray(redirects) || redirects.length !== 1 || !isExactHttps(redirects[0]))
      throw Error("Invalid client: require one exact HTTPS redirect URI");
    const hostname = await env.DB.prepare("SELECT hostname FROM nathan_applications WHERE id=?").bind(appId).first<string>("hostname");

    if (new URL(redirects[0]).hostname !== hostname) throw Error("Invalid client redirect hostname for this application");
    const logout = input.backchannelLogoutUri;

    if (logout && (!isExactHttps(logout) || new URL(logout).origin !== new URL(redirects[0]).origin))
      throw Error("Invalid back-channel logout URI");
    await commit(env, [
      { sql: "INSERT INTO nathan_client_apps(client_id,app_id,kind,bound_by) VALUES (?,?,'oidc',?)", params: [input.clientId, appId, actor] },
      { sql: 'UPDATE "oauthClient" SET "enableEndSession"=1,"backchannelLogoutUri"=COALESCE(?,"backchannelLogoutUri"),' +
        '"backchannelLogoutSessionRequired"=1,"scopes"=? WHERE "clientId"=?',
        params: [logout ?? null, JSON.stringify(["openid", "email", "profile", "offline_access"]), input.clientId] },
      // Existing grants predate the new binding. New authorization starts with current policy.
      { sql: 'DELETE FROM "oauthAccessToken" WHERE "clientId"=?', params: [input.clientId] },
      { sql: 'DELETE FROM "oauthRefreshToken" WHERE "clientId"=?', params: [input.clientId] },
      { sql: 'DELETE FROM "oauthConsent" WHERE "clientId"=?', params: [input.clientId] },
      { sql: 'DELETE FROM verification WHERE CASE WHEN json_valid(value) THEN ' +
        "json_extract(value,'$.type')='authorization_code' AND json_extract(value,'$.query.client_id')=? ELSE 0 END",
        params: [input.clientId] }
    ], actor, input, appId + ":" + input.clientId);

    return { app: appId, clientId: input.clientId };
  }

  if (input.op === "machine.create") {
    if (input.confirm !== "CONFIRM MACHINE CLIENT " + input.name) throw Error("Explicit confirmation required");
    const scopes = input.write ? APP_API_SCOPES : [ENTITLEMENTS_READ];
    const resource = appApiResource(env);
    await audit(env, actor, input.op, appId, "attempted");

    const client = await auth.api.adminCreateOAuthClient({
      headers,
      body: { client_name: input.name, grant_types: ["client_credentials"], token_endpoint_auth_method: "client_secret_basic",
        client_credentials_scopes: scopes, resources: [resource], skip_consent: false }
    });

    if (!clientId.safeParse(client?.client_id).success) throw Error("Invalid client registration");
    await commit(env, [{ sql: "INSERT INTO nathan_client_apps(client_id,app_id,kind,bound_by) VALUES (?,?,'machine',?)",
      params: [client.client_id, appId, actor] }], actor, input, appId + ":" + client.client_id);

    return { ...client, resource, scopes };
  }

  if (input.confirm !== "CONFIRM " + input.op + " " + target) throw Error("Explicit confirmation required");

  if (input.op === "tenant.upsert") {
    await commit(env, [{ sql: "INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES (?,?,?,?) " +
      "ON CONFLICT(app_id,key) DO UPDATE SET name=excluded.name", params: [appId, input.key, input.name, actor] }], actor, input, target);
  } else if (input.op === "tenant.disable") {
    await commit(env, [{ sql: "UPDATE nathan_app_tenants SET disabled=? WHERE app_id=? AND key=?",
      params: [Number(input.disabled), appId, input.key] }], actor, input, target);
  } else {
    const params = [appId, input.key, input.role, input.principalType, input.principalId];

    if (input.op === "tenant_grant.create") {
      const subject = input.principalType === "user" ?
        await env.DB.prepare('SELECT email FROM "user" WHERE id=? AND emailVerified=1').bind(input.principalId).first<string>("email") :
        await env.DB.prepare("SELECT id FROM nathan_groups WHERE id=?").bind(input.principalId).first<string>("id");

      if (!(input.principalType === "user" ? normalizeEmail(subject) : subject)) throw Error("Unknown principal");
      await commit(env, [{ sql: "INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,role_key,principal_type,principal_id,source,created_by) " +
        "VALUES (?,?,?,?,?,'studio',?) ON CONFLICT DO NOTHING", params: [...params, actor] }], actor, input, target);
    } else {
      await commit(env, [{ sql: "DELETE FROM nathan_rbac_tenant_grants WHERE app_id=? AND tenant_key=? AND role_key=? AND principal_type=? " +
        "AND principal_id=? AND source='studio'", params }], actor, input, target);
    }
  }

  return { app: appId, key: input.key };
}

function isExactHttps(value: string) {
  try {
    const url = new URL(value);

    return url.protocol === "https:" && !url.username && !url.password && !url.hash && !/[\s\\*#]|%2a/i.test(value);
  } catch {
    return false;
  }
}

export const tenantAdminQuery = z.object({ app });

export async function tenantAdminOverview(env: AuthEnv, appId: string) {
  const [profiles, tenants, clients] = await env.DB.batch([
    env.DB.prepare("SELECT tenant_creation AS tenantCreation,account_invitations AS accountInvitations FROM nathan_app_claim_profiles WHERE app_id=?")
      .bind(appId),
    env.DB.prepare("SELECT key,name,disabled FROM nathan_app_tenants WHERE app_id=? ORDER BY key LIMIT 1000").bind(appId),
    env.DB.prepare('SELECT b.client_id AS id,b.kind,c."name" AS name,c."disabled" AS disabled ' +
      'FROM nathan_client_apps b JOIN "oauthClient" c ON c."clientId"=b.client_id WHERE b.app_id=? ORDER BY b.kind,c."name" LIMIT 200').bind(appId)
  ]);

  return { profile: profiles.results[0] ?? null, tenants: tenants.results, clients: clients.results };
}
