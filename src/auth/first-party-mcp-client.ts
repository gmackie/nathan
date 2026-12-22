/**
 * NATH-59: the first-party public OAuth client for Nathan's own admin MCP server (/mcp), so an
 * agent can reach it on a fresh issuer without anyone registering a client in Identity Studio.
 *
 *   client_id   nathan-mcp
 *   type        public (PKCE S256 required, no secret), application_type native
 *   grants      authorization_code only (no refresh tokens)
 *   redirects   <issuer origin>/oauth/agent-callback (copy-back page, ./agent-callback.ts)
 *               http://localhost/callback and http://127.0.0.1/callback: RFC 8252 loopback, where
 *               Better Auth 1.7 lets only the port vary (node-oidc-provider's rule), so any local
 *               port on exactly the path /callback is accepted
 *   resource    <issuer origin>/mcp, scopes openid, nathan:read, nathan:admin and offline_access
 *               (offline_access is accepted but yields no refresh token: no refresh_token grant)
 *   consent     always shown (skipConsent off)
 *
 * The client grants nothing by itself. Tokens still come from Better Auth's authorization code flow
 * for a signed-in user, and /mcp still requires a verified, allowlisted administrator whose token
 * `sid` is a live session passing admin assurance (and step-up for writes).
 *
 * No migration can know a deployment's issuer, so the row is created (or brought back to this
 * shape) on the first authorization request that names it, and each change is audited. An
 * administrator who disabled it in Studio keeps it disabled; NATHAN_MCP_FIRST_PARTY_CLIENT=false turns
 * it off for the deployment (deleting the row is not enough: it would be created again). A row under
 * this ID without the first-party marker was made by an administrator and is left alone. Dynamic client registration stays off
 * for /mcp: see docs/mcp.md ("The nathan-mcp client").
 */
import type { AuthEnv } from "./env";
import { adminOnlyMcpResource, ensureMcpClientLink, GROUP_OWNER_MCP_SCOPE, legacyMcpResource, MEMBER_MCP_SCOPE,
  nathanMcpResources, roleMcpEnabled, siteMcpEnabled } from "./mcp-endpoints";

export const NATHAN_MCP_CLIENT_ID = "nathan-mcp";
export const AGENT_CALLBACK_PATH = "/oauth/agent-callback";
const NAME = "Nathan MCP (agents)";
// NATH-68: offline_access is allowed so a client asking for the scopes /mcp advertises is not refused;
// without the refresh_token grant it still gets no refresh token.
const SCOPES = ["openid", "nathan:read", "nathan:admin", "offline_access"];
// No refresh_token grant: an administrator token lasts 5 minutes and the agent signs in again.
const GRANTS = ["authorization_code"];
export const FIRST_PARTY_MARKER = JSON.stringify({ nathan_first_party: "mcp" });

/** On unless the deployment sets NATHAN_MCP_FIRST_PARTY_CLIENT=false. Disabling the client in Studio also sticks. */
export function firstPartyMcpClientEnabled(env: AuthEnv) {
  return env.NATHAN_MCP_FIRST_PARTY_CLIENT !== "false" && env.NATHAN_MCP_REQUIRE_AGENT_PLANS !== "true";
}

export function nathanMcpClientShape(env: AuthEnv) {
  const origin = new URL(env.NATHAN_ISSUER).origin;

  return {
    redirectUris: firstPartyRedirects(origin),
    resource: siteMcpEnabled(env) ? adminOnlyMcpResource(env) : legacyMcpResource(env)
  };
}

function firstPartyRedirects(origin: string) {
  return [origin + AGENT_CALLBACK_PATH, "http://localhost/callback", "http://127.0.0.1/callback"];
}

type Row = { redirectUris: string; scopes: string | null; tokenEndpointAuthMethod: string | null; clientSecret: string | null;
  requirePKCE: number | null; skipConsent: number | null; applicationType: string | null; grantTypes: string | null; name: string | null;
  metadata: string | null; extras: number };
/** Columns that must stay empty on this client: outbound URLs, key material, ownership, logout and DPoP settings. */
const EMPTY = ["jwks", "jwksUri", "postLogoutRedirectUris", "backchannelLogoutUri", "enableEndSession", "userId", "referenceId",
  "uri", "icon", "contacts", "tos", "policy", "subjectType", "clientCredentialsScopes"];

/**
 * Creates or reconciles the nathan-mcp client. Returns what it did; a no-op is three reads.
 * `auth` is awaited first so Better Auth has seeded its configured resources (<origin>/mcp).
 */
export async function ensureNathanMcpClient(env: AuthEnv, auth?: any): Promise<"created" | "reconciled" | "linked" | "unchanged" | "foreign"> {
  if (auth) await auth.$context;
  const redirectUris = firstPartyRedirects(new URL(env.NATHAN_ISSUER).origin);
  const scopes = roleMcpEnabled(env) ? [...SCOPES, MEMBER_MCP_SCOPE, GROUP_OWNER_MCP_SCOPE] : SCOPES;
  const want = { redirectUris: JSON.stringify(redirectUris), scopes: JSON.stringify(scopes), grantTypes: JSON.stringify(GRANTS) };
  const row = await env.DB.prepare(
    'SELECT "redirectUris","scopes","tokenEndpointAuthMethod","clientSecret","requirePKCE","skipConsent","applicationType","grantTypes","name","metadata",' +
    '(' + EMPTY.map(c => '"' + c + '" IS NOT NULL').join(" OR ") + ') AS extras ' +
    'FROM "oauthClient" WHERE "clientId"=? LIMIT 1'
  ).bind(NATHAN_MCP_CLIENT_ID).first<Row>();

  // A client an administrator created under this ID is theirs: never take it over.
  if (row && row.metadata !== FIRST_PARTY_MARKER) return "foreign";
  // The link needs the resource row, which Better Auth creates from src/auth/instance.ts.
  const managedResources = siteMcpEnabled(env) ? [adminOnlyMcpResource(env)] : nathanMcpResources(env);

  const missing = (await env.DB.prepare('SELECT "identifier" FROM "oauthResource" r WHERE "identifier" IN (' +
    managedResources.map(() => "?").join(",") + ') AND NOT EXISTS(SELECT 1 FROM "oauthClientResource" x WHERE x."resourceId"=r."identifier" AND x."clientId"=?)')
    .bind(...managedResources, NATHAN_MCP_CLIENT_ID).all<{identifier: string}>()).results ?? [];

  const shapeOk = Boolean(row && row.redirectUris === want.redirectUris && row.scopes === want.scopes && row.grantTypes === want.grantTypes &&
    row.tokenEndpointAuthMethod === "none" && row.clientSecret === null && row.requirePKCE === 1 && row.skipConsent !== 1 &&
    row.applicationType === "native" && row.name === NAME && !row.extras);

  const links = missing.map(r => ensureMcpClientLink(env, NATHAN_MCP_CLIENT_ID, r.identifier));
  const needsLink = links.length > 0;

  if (row && shapeOk && !needsLink) return "unchanged";

  const now = new Date().toISOString();

  const auditRow = (outcome: string) => env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
    .bind(crypto.randomUUID(), "system", "first_party_client", NATHAN_MCP_CLIENT_ID + " " + redirectUris.join(" "), outcome);
  if (!row) {
    // ON CONFLICT DO NOTHING: two first requests racing create one row.
    await env.DB.batch([
      env.DB.prepare(
        'INSERT INTO "oauthClient"("id","clientId","clientSecret","disabled","skipConsent","subjectType","scopes","createdAt","updatedAt","name",' +
        '"redirectUris","tokenEndpointAuthMethod","applicationType","grantTypes","responseTypes","requirePKCE","dpopBoundAccessTokens","metadata") ' +
        'VALUES (?,?,NULL,0,0,NULL,?,?,?,?,?,\'none\',\'native\',?,\'["code"]\',1,0,?) ON CONFLICT("clientId") DO NOTHING'
      ).bind(NATHAN_MCP_CLIENT_ID, NATHAN_MCP_CLIENT_ID, want.scopes, now, now, NAME, want.redirectUris, want.grantTypes,
        FIRST_PARTY_MARKER),
      ...links,
      auditRow("created")
    ]);
    return "created";
  }
  if (shapeOk) {
    await env.DB.batch([...links, auditRow("linked")]);
    return "linked";
  }
  // Someone changed it (or an older Nathan made it): restore the shape, keep `disabled` as the owner set it.
  await env.DB.batch([
    env.DB.prepare(
      'UPDATE "oauthClient" SET "clientSecret"=NULL, "skipConsent"=0, "scopes"=?, "name"=?, "redirectUris"=?, "tokenEndpointAuthMethod"=\'none\', ' +
      '"applicationType"=\'native\', "grantTypes"=?, "responseTypes"=\'["code"]\', "requirePKCE"=1, "dpopBoundAccessTokens"=0, ' +
      EMPTY.map(c => '"' + c + '"=NULL').join(", ") + ', "updatedAt"=? WHERE "clientId"=?'
    ).bind(want.scopes, NAME, want.redirectUris, want.grantTypes, now, NATHAN_MCP_CLIENT_ID),
    // Principal kinds, API audiences or realm links set on it in Studio do not apply to this client.
    env.DB.prepare("DELETE FROM nathan_client_principals WHERE client_id=?").bind(NATHAN_MCP_CLIENT_ID),
    env.DB.prepare('DELETE FROM "oauthClientResource" WHERE "clientId"=? AND "resourceId" NOT IN (?,?)')
      .bind(NATHAN_MCP_CLIENT_ID, legacyMcpResource(env), adminOnlyMcpResource(env)),
    ...links,
    auditRow("reconciled")
  ]);
  return "reconciled";
}
