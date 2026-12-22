import { createLocalJWKSet, jwtVerify } from "jose";
import type { AuthEnv } from "./env";
import { issuerOf } from "./rbac";
import { normalizeEmail } from "./admission-policy.mjs";
import { readBoundedText } from "./bounded-body.mjs";
import { audit } from "./admin-service";
import {
  acceptVerifiedInvitations, appAccess, appApiResource, boundApp, ENTITLEMENTS_READ, passkeySession,
  sessionEvidence, TENANTS_WRITE, validProfile, type Profile, type SessionEvidenceRow
} from "./app-claims";
import { accountInvitationsAllowed, candidateAccess, isTenantKey, legacyAdmissionRevocation, MAX_WORKSPACES, projectAppClaim, TENANT_ROLES } from "../shared/app-claim.mjs";
import { isSubjectId } from "../shared/policy.mjs";
import { auditStatement, changeStatement, inactiveProvisionsFor, parseQualifiedSubject, qualifiedSubject } from "../shared/rbac-store.mjs";
import { timestampMs } from "../shared/token-claims.mjs";
import { isRecord, isText } from "../shared/security.mjs";
import type { JsonObject, JsonValue } from "../shared/json";

const json = (body: JsonValue, status = 200, headers: Record<string, string> = {}) =>
  Response.json(body, { status, headers: { ...headers, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" } });

class Refusal extends Error {
  constructor(readonly status: number, readonly code: string) {
    super(code);
  }
}

const invalid = () => new Refusal(400, "invalid_request");
const forbidden = () => new Refusal(403, "forbidden");
const missing = () => new Refusal(404, "not_found");
const conflict = (code: string) => new Refusal(409, code);

type Statement = { sql: string; params: unknown[] };

type Jwks = ReturnType<typeof createLocalJWKSet>;

type Caller = { client: string; profile: Profile; scopes: Set<string>; expires: number; keys: Jwks };

const JOSE_ALGORITHMS = ["EdDSA", "ES256", "RS256"];

async function authenticate(request: Request, env: AuthEnv, auth: any): Promise<Caller> {
  const unauthorized = new Refusal(401, "invalid_token");
  const token = request.headers.get("Authorization")?.match(/^Bearer ([-a-zA-Z0-9._]{32,16000})$/)?.[1];

  if (!token) throw unauthorized;
  const keys = createLocalJWKSet(await auth.api.getJwks());

  const { payload } = await jwtVerify(token, keys, {
    issuer: issuerOf(env), audience: appApiResource(env), typ: "at+jwt",
    requiredClaims: ["sub", "exp"], algorithms: JOSE_ALGORITHMS
  }).catch(() => { throw unauthorized; });

  const client = payload.client_id;

  if (!isText(client) || payload.sub !== client || payload.principal_kind !== "machine" || payload.cnf ||
      !/^[A-Za-z0-9._-]{1,200}$/.test(client)) throw unauthorized;

  const [profile, row] = await Promise.all([
    boundApp(env, client, "machine"),
    env.DB.prepare(
      'SELECT c."clientCredentialsScopes" AS scopes,c."grantTypes" AS grants FROM "oauthClient" c ' +
      'JOIN "oauthClientResource" l ON l."clientId"=c."clientId" JOIN "oauthResource" r ON r."identifier"=l."resourceId" ' +
      'WHERE c."clientId"=? AND COALESCE(c."disabled",0)=0 AND r."identifier"=? AND COALESCE(r."disabled",0)=0'
    ).bind(client, appApiResource(env)).first<{ scopes: string; grants: string }>()
  ]);

  if (!validProfile(profile)) throw unauthorized;
  const grants = JSON.parse(row?.grants ?? "[]");

  if (!Array.isArray(grants) || grants.length !== 1 || grants[0] !== "client_credentials") throw unauthorized;
  const registered = JSON.parse(row?.scopes ?? "[]");

  if (!Array.isArray(registered)) throw unauthorized;
  const scopes = new Set(isText(payload.scope) ? payload.scope.split(" ").filter(scope => registered.includes(scope)) : []);

  return { client, profile, scopes, expires: payload.exp!, keys };
}

async function throttle(env: AuthEnv, client: string, write: boolean) {
  const column = write ? "writes" : "reads";
  const limit = write ? 120 : 600;

  const result = await env.DB.prepare(`
    INSERT INTO nathan_app_api_limits(client_id,minute,reads,writes) VALUES (?,unixepoch()/60,?,?)
    ON CONFLICT(client_id) DO UPDATE SET minute=excluded.minute,
      reads=CASE WHEN minute=excluded.minute THEN reads+excluded.reads ELSE excluded.reads END,
      writes=CASE WHEN minute=excluded.minute THEN writes+excluded.writes ELSE excluded.writes END
    WHERE minute<>excluded.minute OR ${column}<?
    RETURNING ${column} AS count`
  ).bind(client, Number(!write), Number(write), limit).first();

  if (!result) throw new Refusal(429, "rate_limited");
}

async function verifiedUserByEmail(env: AuthEnv, email: string) {
  const { results } = await env.DB.prepare('SELECT id FROM "user" WHERE lower(email)=? AND emailVerified=1 LIMIT 2')
    .bind(email).all<{ id: string }>();

  return results.length === 1 ? results[0].id : null;
}

async function entitlements(request: Request, env: AuthEnv, caller: Caller, query: URLSearchParams) {
  const issuer = issuerOf(env);
  const subject = query.get("subject");
  const email = query.get("email");

  if ((subject === null) === (email === null) || query.size !== 1) throw invalid();
  const normalized = normalizeEmail(email);
  const appId = caller.profile.app_id;

  // A malformed subject or address names nobody: that is the request's own shape, not an account.
  if (subject === null ? !normalized : !parseQualifiedSubject(issuer, subject)) throw missing();

  // SAFETY: on the email path `normalized` was checked to be a non-empty address just above.
  const id = subject === null ? await verifiedUserByEmail(env, normalized as string) : parseQualifiedSubject(issuer, subject);
  const read = (candidate: string) => appAccess(env, appId, candidate);

  // A lookup accepts pending invitations only for people who already use the app. Anyone else
  // accepts by signing in (boundUserClaim), so an app cannot add an unrelated account without that
  // person's own sign-in (owner decision on review M1). An address with no account reads the same
  // access as one whose account doesn't use the app, so the timing doesn't say which (review LOW 2).
  const first = email !== null ? await candidateAccess(id, read) : null;

  if (id && first?.related) await acceptVerifiedInvitations(env, appId, id);

  const { decision, user, tenantGrants, related, observedAt } = (await candidateAccess(id, read)).access;

  if (!id || !user || user.emailVerified !== 1 || !related || (normalized && normalizeEmail(user.email) !== normalized)) throw missing();
  const claim = projectAppClaim(decision, tenantGrants, true);
  const adminSessionActive = claim.admin && await actorProof(request, env, caller, id) !== null;

  return json({
    sub: user.id, subject: qualifiedSubject(issuer, user.id), email: user.email,
    active: !user.banned, allowed: decision.allowed, reason: decision.reason,
    claim, adminSessionActive, observedAt, maxAgeSeconds: 60
  });
}

async function actorProof(request: Request, env: AuthEnv, caller: Caller, actor: string) {
  const signed = request.headers.get("Nathan-Actor-Token");

  if (!signed || signed.length > 24000) return null;

  const verified = await jwtVerify(signed, caller.keys, { issuer: issuerOf(env), subject: actor,
    requiredClaims: ["aud", "exp", "iat", "sid"], algorithms: JOSE_ALGORITHMS }).catch(() => null);

  if (!verified) return null;
  const { payload, protectedHeader } = verified;
  // SAFETY: the token's signature, issuer and audience were verified above; every field read from
  // this claim is compared to an exact value on the next line, so a different shape is refused.
  const claim = payload.kanbanger as { v?: number; admin?: boolean } | undefined;

  if ((protectedHeader.typ && protectedHeader.typ.toLowerCase() !== "jwt") || claim?.v !== 1 || claim.admin !== true ||
      !isText(payload.sid) || !isText(payload.aud)) return null;
  const binding = await boundApp(env, payload.aud, "oidc");

  if (binding?.app_id !== caller.profile.app_id) return null;
  const session = await sessionEvidence(env, actor, payload.sid).first<SessionEvidenceRow>();

  if (!passkeySession(session ?? undefined, actor, payload.sid)) return null;

  return Math.min(payload.exp!, Math.floor(timestampMs(session!.expiresAt) / 1000));
}

async function tenantRows(env: AuthEnv, appId: string, key: string) {
  const [grants, invitations] = await env.DB.batch([
    env.DB.prepare(`
      SELECT g.user_id AS sub,u.email,g.role_key AS role,g.source,g.principal_type AS principalType,g.principal_id AS principalId
      FROM nathan_effective_tenant_grants g JOIN "user" u ON u.id=g.user_id
      WHERE g.app_id=?1 AND g.tenant_key=?2 AND u.emailVerified=1 AND COALESCE(u.banned,0)=0
        AND NOT EXISTS (${inactiveProvisionsFor("u.id")} AND p.app_id=?1)
      ORDER BY g.user_id,g.source,g.principal_id,g.role_key LIMIT 2001`).bind(appId, key),
    env.DB.prepare(`
      SELECT email,role_key AS role,expires_at AS expiresAt
      FROM nathan_app_tenant_invitations WHERE app_id=? AND tenant_key=? AND expires_at>unixepoch()
      ORDER BY email LIMIT 1001`).bind(appId, key)
  ]);

  if (grants.results.length > 2000 || invitations.results.length > 1000) throw conflict("tenant_limit");

  // SAFETY: both lists are the rows of the SELECTs above, which alias exactly these columns.
  return {
    grants: grants.results as { sub: string; email: string; role: string; source: "app" | "studio"; principalType: "user" | "group"; principalId: string }[],
    invitations: invitations.results as { email: string; role: string; expiresAt: number }[]
  };
}

async function commit(env: AuthEnv, revision: number, deadline: number, actor: string, appId: string,
  key: string, kind: string, statements: Statement[], principalId?: string, role?: string) {
  try {
    await env.DB.batch([
      { sql: "INSERT INTO nathan_app_authz_guard(valid) VALUES (COALESCE((SELECT revision=? AND unixepoch()<? FROM nathan_app_authz_revision WHERE id=1),0))",
        params: [revision, deadline] },
      ...statements,
      changeStatement({ kind, appId, principalType: principalId ? "user" : null, principalId,
        detail: { key, ...(role && { role }) }, actor }),
      auditStatement(actor, kind, appId + "/" + key, "succeeded"),
      { sql: "DELETE FROM nathan_app_authz_guard", params: [] }
    ].map(s => env.DB.prepare(s.sql).bind(...s.params)));
  } catch (error) {
    if (error instanceof Error && /app_authority_changed|UNIQUE constraint/.test(error.message)) throw conflict("state_changed");
    throw error;
  }
}

/** The one member of a workspace with this verified address, from the workspace's own grants, or null. */
function memberByEmail(grants: { sub: string; email: string }[], email: string): string | null {
  const subjects = new Set(grants.flatMap(row => normalizeEmail(row.email) === email ? [row.sub] : []));

  return subjects.size === 1 ? [...subjects][0] : null;
}

const grant = (appId: string, key: string, user: string, role: string, actor: string): Statement => ({
  sql: "INSERT INTO nathan_rbac_tenant_grants(app_id,tenant_key,principal_type,principal_id,role_key,source,created_by) " +
    "VALUES (?,?,'user',?,?,'app',?) ON CONFLICT(app_id,tenant_key,principal_id) WHERE source='app' " +
    "DO UPDATE SET role_key=excluded.role_key,created_by=excluded.created_by",
  params: [appId, key, user, role, actor]
});

async function enforceWorkspaceLimit(env: AuthEnv, app: string, key: string, user: string) {
  const count = await env.DB.prepare("SELECT count(DISTINCT tenant_key) AS n FROM nathan_effective_tenant_grants WHERE app_id=? AND user_id=? AND tenant_key<>?")
    .bind(app, user, key).first<number>("n");

  if (Number(count) >= MAX_WORKSPACES) throw conflict("membership_limit");
}

async function tenantRequest(request: Request, env: AuthEnv, caller: Caller, url: URL, revision: number) {
  const method = request.method;
  const listing = method === "GET";
  const create = url.pathname === "/apps/v1/tenants";
  const path = /^\/apps\/v1\/tenants\/([a-z0-9][a-z0-9-]{0,47})\/members(?:\/([^/]+))?$/.exec(url.pathname);

  if ((!create && !path) || (create && method !== "POST") ||
      (path && (path[2] ? method !== "DELETE" : !["GET", "PUT"].includes(method)))) throw missing();

  if (!caller.scopes.has(listing ? ENTITLEMENTS_READ : TENANTS_WRITE)) throw forbidden();
  let body: JsonObject;

  if (listing) {
    if (url.searchParams.size !== 1) throw invalid();
    body = { actor: url.searchParams.get("actor") };
  } else {
    if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json") throw new Refusal(415, "json_required");
    const text = await readBoundedText(request, 8192);

    if (text === null) throw new Refusal(413, "payload_too_large");

    try { body = JSON.parse(text); } catch { throw invalid(); }

    if (!isRecord(body)) throw invalid();
  }

  const actor = body.actor;

  if (!isSubjectId(actor)) throw invalid();

  // SAFETY: isSubjectId accepted the value just above, so it is a subject id string.
  const sub = actor as string;
  const { profile } = caller;
  const appId = profile.app_id;
  const access = await appAccess(env, appId, sub);

  if (!access.decision.allowed || access.user?.emailVerified !== 1) throw forbidden();
  const proof = access.decision.roles.includes("instance_admin") ? await actorProof(request, env, caller, sub) : null;
  const asAdmin = proof !== null;
  const deadline = Math.min(caller.expires, proof ?? Infinity);
  const auditActor = "app:" + caller.client + ":" + sub;

  if (create) {
    if (profile.tenant_creation !== "any_user" && !asAdmin) throw forbidden();
    const name = isText(body.name) ? body.name.trim() : "";

    if (!isTenantKey(body.key) || !name || name.length > 100 || /[\x00-\x1f\x7f]/.test(name)) throw invalid();

    // SAFETY: isTenantKey accepted the value just above, so it is a tenant key string.
    const key = body.key as string;

    const { results } = await env.DB.prepare("SELECT count(*) AS n,MAX(key=?) AS duplicate FROM nathan_app_tenants WHERE app_id=?")
      .bind(key, appId).all<{ n: number; duplicate: number }>();

    if (results[0].duplicate) throw conflict("tenant_exists");

    if (results[0].n >= 1000) throw conflict("tenant_limit");
    await enforceWorkspaceLimit(env, appId, key, sub);
    await commit(env, revision, deadline, auditActor, appId, key, "tenant.created", [{
      sql: "INSERT INTO nathan_app_tenants(app_id,key,name,created_by) VALUES (?,?,?,?)", params: [appId, key, name, auditActor]
    }, grant(appId, key, sub, "owner", auditActor)], sub, "owner");

    return json({ key, name, role: "owner" }, 201);
  }

  const key = path![1];
  const actorRoles = access.tenantGrants.filter(grant => grant.tenant === key).map(grant => grant.role);
  const canManageOwners = asAdmin || actorRoles.includes("owner");
  const manager = canManageOwners || actorRoles.includes("admin");

  if (!asAdmin && !actorRoles.length) throw forbidden();

  if (!await env.DB.prepare("SELECT 1 FROM nathan_app_tenants WHERE app_id=? AND key=? AND disabled=0").bind(appId, key).first()) throw missing();
  const { grants, invitations } = await tenantRows(env, appId, key);

  if (listing) {
    const members = new Map<string, { sub: string; email: string; role: string; sources: string[] }>();

    for (const row of grants) {
      const source = row.principalType === "group" ? "group:" + row.principalId : row.source;
      const current = members.get(row.sub) ?? { sub: row.sub, email: row.email, role: row.role, sources: [] };

      if (TENANT_ROLES.indexOf(row.role) < TENANT_ROLES.indexOf(current.role)) current.role = row.role;

      if (!current.sources.includes(source)) current.sources.push(source);
      members.set(row.sub, current);
    }

    return json({ members: [...members.values()],
      ...(manager && { invitations: invitations.map(({ email, role, expiresAt }) => ({ email, role, expiresAt })) }) });
  }

  let email: string | null = null;
  let target: string | null = null;

  if (method === "PUT") {
    if ((body.email === undefined) === (body.subject === undefined) || url.searchParams.size) throw invalid();
    email = normalizeEmail(body.email);
    target = parseQualifiedSubject(issuerOf(env), body.subject);
  } else {
    let id: string;

    try { id = decodeURIComponent(path![2]); } catch { throw invalid(); }

    const kind = url.searchParams.get("kind");

    if (kind === "email" && url.searchParams.size === 1) email = normalizeEmail(id);

    if (url.searchParams.size === 0 && isSubjectId(id)) target = id;
  }

  if (!email && !target) throw invalid();
  const pending = email ? invitations.find(invite => invite.email === email) : undefined;

  if (method === "PUT") {
    // Only people who already use the app can be added directly (the `related` fence of
    // /apps/v1/entitlements). Anyone else, whether or not they have a Nathan account, gets the
    // invitation flow, and the answer never says which: an unrelated account and an unknown email
    // look the same, and an unrelated subject gets the same 404 as an unknown one.
    const candidate = email ? await verifiedUserByEmail(env, email) : target;
    // The same access read whether or not the address has an account (review LOW 2).
    const { related } = await candidateAccess(candidate, subject => appAccess(env, appId, subject));

    if (!email && !related) throw missing();
    target = related ? candidate : null;
  }

  // The live list excludes people who lost admission. Their stored direct and group
  // roles still protect owners on both writes. Only DELETE resolves an address by
  // workspace membership. PUT already resolved its target through the app above.
  const removalEmail = method === "DELETE" ? email : null;

  const { results: memberGrants } = await env.DB.prepare(`
    SELECT g.user_id AS sub,u.email,g.role_key AS role,g.source,g.principal_type AS principalType,g.principal_id AS principalId
    FROM nathan_effective_tenant_grants g JOIN "user" u ON u.id=g.user_id
    WHERE g.app_id=? AND g.tenant_key=?
      AND ${removalEmail ? "u.emailVerified=1 AND lower(trim(u.email))=?" : "g.user_id=?"} LIMIT 2001`)
    .bind(appId, key, removalEmail ?? target).all<(typeof grants)[number]>();

  if (memberGrants.length > 2000) throw conflict("tenant_limit");

  if (removalEmail) target = memberByEmail(memberGrants, removalEmail);

  const role = method === "PUT" ? body.role : null;

  if (method === "PUT" && (!isText(role) || !TENANT_ROLES.includes(role))) throw invalid();

  if (!manager && !(method === "DELETE" && target === sub && !email)) throw forbidden();

  const targetGrants = memberGrants.filter(row => row.sub === target);
  const external = targetGrants.filter(row => row.source !== "app");
  const owned = targetGrants.find(row => row.source === "app");
  const owner = targetGrants.some(row => row.role === "owner");
  const selfRemove = method === "DELETE" && target === sub && !email;

  if (!canManageOwners && !selfRemove && (owner || pending?.role === "owner" || role === "owner")) throw forbidden();

  if (owned?.role === "owner" && role !== "owner" && !grants.some(row => row.role === "owner" && (row.sub !== target || row.source !== "app")))
    throw conflict("last_owner");

  const statements: Statement[] = [];

  const removePending = () => {
    if (!pending) return;
    statements.push({ sql: "DELETE FROM nathan_app_tenant_invitations WHERE app_id=? AND tenant_key=? AND email=?", params: [appId, key, email] });
  };

  let kind: string;
  let status = 200;

  if (method === "DELETE") {
    removePending();

    if (target) statements.push({ sql: "DELETE FROM nathan_rbac_tenant_grants WHERE app_id=? AND tenant_key=? AND principal_id=? AND source='app'",
      params: [appId, key, target] });

    if (!statements.length) throw missing();
    kind = pending ? "tenant_invitation.revoked" : "tenant_grant.revoked";
  } else if (target) {
    const person = await env.DB.prepare('SELECT id FROM "user" WHERE id=? AND emailVerified=1 AND COALESCE(banned,0)=0')
      .bind(target).first();

    if (!person) throw missing();
    await enforceWorkspaceLimit(env, appId, key, target);
    removePending();
    // SAFETY: this branch is the PUT path (DELETE returned above), where role was checked to be one
    // of TENANT_ROLES before any statement was built.
    statements.push(grant(appId, key, target, role as string, auditActor));
    kind = "tenant_grant.created";
  } else {
    if (!email) throw invalid();

    if (invitations.length >= 1000 && !pending) throw conflict("tenant_limit");
    // Account admissions are instance-wide, so they are only issued when workspaces are created by
    // administrators (owner decision on review M2). A stored profile from before that rule that
    // still pairs them with any_user creation fails closed: the workspace invitation is kept, the
    // admission is not issued, and the refusal is audited.
    const admissionRefused = profile.account_invitations === 1 && !accountInvitationsAllowed(profile.tenant_creation);
    const accountInvitations = profile.account_invitations === 1 && !admissionRefused;

    // The refusal also revokes the admissions this app issued before the rule, including the one an
    // existing invitation still references (the upsert below clears that reference).
    if (admissionRefused) {
      statements.push(...legacyAdmissionRevocation(appId, auditActor),
        auditStatement(auditActor, "tenant_invitation_admission", appId + "/" + key, "refused_any_user_profile"));
    }

    if (accountInvitations) {
      statements.push({
        sql: "UPDATE nathan_invitations SET revoked_at=unixepoch(),revoked_by=? WHERE email=? AND uses=0 AND revoked_at IS NULL AND expires_at<=unixepoch()",
        params: [auditActor, email]
      }, {
        sql: "INSERT INTO nathan_invitations(id,email,created_by,expires_at,tenant_managed) " +
          "VALUES (?,?,?,unixepoch()+2592000,1) ON CONFLICT DO NOTHING",
        params: [crypto.randomUUID(), email, auditActor]
      });
    }

    statements.push({
      sql: "INSERT INTO nathan_app_tenant_invitations(app_id,tenant_key,email,role_key,expires_at,admission_id,created_by) " +
        "VALUES (?,?,?,?,unixepoch()+2592000,(SELECT id FROM nathan_invitations WHERE ?=1 AND email=? AND tenant_managed=1 " +
        "AND uses=0 AND revoked_at IS NULL AND expires_at>unixepoch()),?) ON CONFLICT(app_id,tenant_key,email) " +
        "DO UPDATE SET role_key=excluded.role_key,expires_at=excluded.expires_at,admission_id=excluded.admission_id,created_by=excluded.created_by",
      params: [appId, key, email, role, Number(accountInvitations), email, auditActor]
    });
    status = 202;
    kind = "tenant_invitation.created";
  }

  await commit(env, revision, deadline, auditActor, appId, key, kind, statements, target ?? undefined, isText(role) ? role : undefined);

  return json({ key, ...(target && { sub: target }), ...(role && { role }),
    pending: status === 202, managedElsewhere: [...new Set(external.map(row => row.principalType === "group" ? "group:" + row.principalId : "studio"))] }, status);
}

export async function handleAppEntitlements(request: Request, env: AuthEnv, auth: any) {
  const url = new URL(request.url);
  let caller: Caller | undefined;
  const write = request.method !== "GET";

  try {
    const revision = Number(await env.DB.prepare("SELECT revision FROM nathan_app_authz_revision WHERE id=1").first<number>("revision"));
    caller = await authenticate(request, env, auth);
    await throttle(env, caller.client, write);

    if (url.pathname === "/apps/v1/entitlements") {
      if (write) return json({ error: "method_not_allowed" }, 405, { Allow: "GET" });

      if (!caller.scopes.has(ENTITLEMENTS_READ)) throw forbidden();

      return await entitlements(request, env, caller, url.searchParams);
    }

    return await tenantRequest(request, env, caller, url, revision);
  } catch (error) {
    if (caller && write) await audit(env, "app:" + caller.client, "tenant_write", caller.profile.app_id, "rejected").catch(() => {});

    if (error instanceof Refusal) {
      const headers: Record<string, string> = {};

      if (error.status === 401) headers["WWW-Authenticate"] = 'Bearer error="invalid_token"';

      if (error.status === 429) headers["Retry-After"] = "60";

      return json({ error: error.code }, error.status, headers);
    }

    return json({ error: "temporarily_unavailable" }, 503, { "Retry-After": "5" });
  }
}
