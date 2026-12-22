/** Verified request identity for the admin MCP. Never construct this from tool arguments. */
import { createLocalJWKSet, jwtVerify } from "jose";
import { mayUseAdminSurface, type AuthEnv } from "./env";
import { isAdminPrincipal } from "./admin-service";
import { mayAdminister } from "./bootstrap";
import { liveSession } from "../shared/token-claims.mjs";
import { ACTIVE_GROUP_ACCOUNT } from "./groups/commit-guard";
import { reviewSession } from "./review-login";
import { legacyMcpResource, MEMBER_MCP_SCOPE } from "./mcp-endpoints";

export type McpContext = {
  resource?: string;
  actor: string;
  clientId: string;
  sessionId: string;
  /** Access token expiry, in epoch seconds. */
  expiresAt: number;
  scopes: string[];
  /** Present only on the registered-client member surface. */
  memberOnly?: true;
  memberTools?: true;
};

export async function authenticatedMcpContext(request: Request, env: AuthEnv, auth: any,
  audience = legacyMcpResource(env), byRole = false): Promise<McpContext | null> {
  const header = request.headers.get("Authorization");
  if (!header?.startsWith("Bearer ")) return null;
  const token = header.slice(7);
  if (token.length < 32 || token.length > 16000 || !/^[-._~+/=A-Za-z0-9]+$/.test(token)) return null;
  const keys = await auth.api.getJwks();
  if (!keys || !Array.isArray(keys.keys)) return null;
  const origin = new URL(env.NATHAN_ISSUER).origin;
  const { payload } = await jwtVerify(token, createLocalJWKSet(keys), {
    issuer: origin + "/api/auth", audience,
    algorithms: ["RS256", "ES256", "EdDSA"], clockTolerance: 30,
    requiredClaims: ["sub", "exp", "client_id", "sid"]
  });
  // A DPoP-bound token needs its proof. This endpoint accepts bearer tokens only.
  if (payload.cnf !== undefined) return null;
  const identifier = (value: unknown): value is string => typeof value === "string" && value.length > 0 && value.length <= 256 && !/[\x00-\x1f\x7f]/.test(value);

  if (!identifier(payload.sub) || !identifier(payload.client_id) || !identifier(payload.sid) ||
      !Number.isSafeInteger(payload.exp) || payload.exp! <= Math.floor(Date.now() / 1000)) return null;
  const scopes = typeof payload.scope === "string" && payload.scope.length <= 4096 ? payload.scope.split(/\s+/).filter(Boolean) : [];
  const adminScopes = scopes.includes("nathan:read") || scopes.includes("nathan:admin");
  const memberScope = byRole && scopes.includes(MEMBER_MCP_SCOPE);

  if (!adminScopes && !memberScope) return null;
  const [account, client] = await Promise.all([
    env.DB.prepare('SELECT "id","email","emailVerified","role","banned" FROM "user" WHERE "id"=? LIMIT 1')
      .bind(payload.sub).first<{ id: string; email: string; emailVerified: number; role: string; banned: number }>(),
    env.DB.prepare('SELECT "clientId","disabled" FROM "oauthClient" WHERE "clientId"=? LIMIT 1')
      .bind(payload.client_id).first<{ clientId: string; disabled: number | null }>()
  ]);

  if (!client || client.disabled === 1 || !account) return null;
  const principal = { resource: audience, actor: account.id, clientId: payload.client_id, sessionId: payload.sid, expiresAt: payload.exp!, scopes };

  const admin = adminScopes && mayUseAdminSurface(env) && account.banned !== 1 && await isAdminPrincipal({
    id: account.id, email: account.email, emailVerified: account.emailVerified === 1, role: account.role
  }, env) && await mayAdminister(env, account.id, payload.sid);

  if (!byRole) return admin ? principal : null;

  if (!admin && !memberScope) return null;

  const [session, linked, active] = await Promise.all([
    env.DB.prepare('SELECT "id","userId","expiresAt" FROM "session" WHERE "id"=? AND "userId"=?')
      .bind(payload.sid, account.id).first(),
    env.DB.prepare('SELECT 1 FROM "oauthClientResource" WHERE "clientId"=? AND "resourceId"=?')
      .bind(payload.client_id, audience).first(),
    env.DB.prepare('SELECT 1 FROM "user" u WHERE u.id=? AND ' + ACTIVE_GROUP_ACCOUNT).bind(account.id).first()
  ]);

  if (!active || !linked || !liveSession(session, { userId: account.id, sessionId: payload.sid }) || await reviewSession(env, payload.sid))
    return null;

  return admin ? { ...principal, memberTools: true } : { ...principal, memberOnly: true, memberTools: true };
}

export async function canWriteMcp(env: AuthEnv, context: McpContext): Promise<boolean> {
  if (context.memberOnly || env.NATHAN_MCP_WRITE_ENABLED !== "true" || !context.scopes.includes("nathan:admin") ||
      context.expiresAt <= Math.floor(Date.now() / 1000)) return false;
  const session = await env.DB.prepare('SELECT "id","userId","expiresAt" FROM "session" WHERE "id"=? AND "userId"=? LIMIT 1')
    .bind(context.sessionId, context.actor).first();
  return liveSession(session, { userId: context.actor, sessionId: context.sessionId });
}
