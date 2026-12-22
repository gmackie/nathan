/** Native gmacko has a single, operator-configured universal link and no administrative scopes. */
import { APIError } from "better-auth/api";
import { isText } from "../../shared/security.mjs";
import type { AuthEnv } from "../env.ts";

export const GMACKO_CLIENT_ID = "gmacko";
export const APPROVAL_SCOPE = "nathan:approvals";
const SCOPES = ["openid", APPROVAL_SCOPE];
const MARKER = JSON.stringify({ nathan_first_party: GMACKO_CLIENT_ID });

export const mobileAudience = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin + "/agents/mobile";

function configuredRedirect(env: AuthEnv) {
  const uri = env.NATHAN_GMACKO_REDIRECT_URI;

  if (env.NATHAN_AGENTS_ENABLED !== "true" || env.NATHAN_ADMIN_ORIGIN !== undefined ||
      env.NATHAN_APP_ORIGIN !== undefined || env.NATHAN_APP_ID !== undefined ||
      !uri || uri.length > 512 || /[?#%*]/.test(uri) || !URL.canParse(uri)) return null;

  const url = new URL(uri);

  if (url.protocol !== "https:" || uri !== url.href || url.username || url.password || url.port ||
      !/^(?:[a-z0-9-]+\.)+[a-z]{2,}$/.test(url.hostname) || url.hostname.endsWith(".localhost") ||
      url.pathname === "/") return null;

  return uri;
}

export function mobileResource(env: AuthEnv) {
  return configuredRedirect(env) ? { identifier: mobileAudience(env), allowedScopes: SCOPES, accessTokenTtl: 300 } : null;
}

export function approvalScopes(scopes: readonly string[] = []) {
  return scopes.length === SCOPES.length && SCOPES.every(s => scopes.includes(s));
}

// Re-check this on authorization, exchange and at the API. Never reconcile an existing
// registration, even one bearing the marker, or restore a revoked resource link.
export async function gmackoClientReady(env: AuthEnv) {
  const uri = configuredRedirect(env);

  if (!uri) return false;

  return Boolean(await env.DB.prepare(`
    SELECT 1 FROM oauthClient c
      JOIN oauthClientResource l ON l.clientId=c.clientId
      JOIN oauthResource r ON r.identifier=l.resourceId
    WHERE c.clientId=? AND c.id=c.clientId AND c.metadata=? AND c.disabled=0 AND c.name='gmacko'
      AND c.redirectUris=? AND c.scopes=? AND c.applicationType='native' AND c.requirePKCE=1
      AND c.tokenEndpointAuthMethod='none' AND c.skipConsent=0 AND c.clientSecret IS NULL
      AND c.grantTypes='["authorization_code"]' AND c.responseTypes='["code"]' AND c.dpopBoundAccessTokens=0
      AND c.clientCredentialsScopes IS NULL AND c.userId IS NULL AND c.referenceId IS NULL
      AND c.subjectType IS NULL AND c.jwks IS NULL AND c.jwksUri IS NULL AND c.uri IS NULL AND c.icon IS NULL
      AND c.tos IS NULL AND c.policy IS NULL AND c.clientDiscoveryId IS NULL AND c.enableEndSession IS NULL
      AND c.postLogoutRedirectUris IS NULL AND c.backchannelLogoutUri IS NULL AND l.metadata IS NULL
      AND r.identifier=? AND r.disabled=0 AND r.allowedScopes=c.scopes AND r.accessTokenTtl=300
      AND (r.customClaims IS NULL OR r.customClaims='null') AND r.signingAlgorithm IS NULL AND r.signingKeyId IS NULL
      AND r.dpopBoundAccessTokensRequired=0
      AND NOT EXISTS (SELECT 1 FROM oauthClientResource x WHERE x.clientId=c.clientId AND x.resourceId<>r.identifier)
      AND NOT EXISTS (SELECT 1 FROM nathan_client_principals p WHERE p.client_id=c.clientId)
      AND NOT EXISTS (SELECT 1 FROM nathan_token_audiences a WHERE a.identifier=r.identifier)
  `).bind(GMACKO_CLIENT_ID, MARKER, JSON.stringify([uri]), JSON.stringify(SCOPES), mobileAudience(env)).first());
}

async function ensureClient(env: AuthEnv, uri: string) {
  if (await gmackoClientReady(env)) return true;

  const now = new Date().toISOString();

  // Better Auth seeds the resource on startup. Only the winner of the client insert
  // can link it or audit creation. A collision with an unrelated client fails closed.
  await env.DB.batch([
    env.DB.prepare(`INSERT INTO oauthClient(id,clientId,disabled,skipConsent,scopes,createdAt,updatedAt,name,
      redirectUris,tokenEndpointAuthMethod,applicationType,grantTypes,responseTypes,requirePKCE,dpopBoundAccessTokens,metadata)
      VALUES (?,?,0,0,?,?,?,'gmacko',?,'none','native','["authorization_code"]','["code"]',1,0,?)
      ON CONFLICT DO NOTHING`).bind(GMACKO_CLIENT_ID, GMACKO_CLIENT_ID, JSON.stringify(SCOPES), now, now, JSON.stringify([uri]), MARKER),
    env.DB.prepare("INSERT INTO oauthClientResource(id,clientId,resourceId,createdAt) SELECT ?,?,?,? WHERE changes()=1")
      .bind(crypto.randomUUID(), GMACKO_CLIENT_ID, mobileAudience(env), now),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT ?,'system','first_party_client',?,'created' WHERE changes()=1`).bind(crypto.randomUUID(), GMACKO_CLIENT_ID + " " + uri)
  ]);

  return gmackoClientReady(env);
}

type Authorization = {
  client_id?: string | string[];
  resource?: string | string[];
  scope?: string;
  response_type?: string;
  redirect_uri?: string;
  prompt?: string;
  code_challenge_method?: string;
  code_challenge?: string;
};

export async function guardMobileAuthorization(env: AuthEnv, params: Authorization, direct = true) {
  const scopes = isText(params.scope) ? params.scope.split(" ").filter(Boolean) : [];
  const resources = [params.resource].flat();

  if (![params.client_id].flat().includes(GMACKO_CLIENT_ID) && !scopes.includes(APPROVAL_SCOPE) &&
      !resources.includes(mobileAudience(env))) return;

  const uri = configuredRedirect(env);

  if (!uri || params.client_id !== GMACKO_CLIENT_ID || params.redirect_uri !== uri ||
      resources.length !== 1 || resources[0] !== mobileAudience(env) || !approvalScopes(scopes) ||
      params.response_type !== "code" || params.code_challenge_method !== "S256" ||
      !isText(params.code_challenge) || !/^[\w-]{43}$/.test(params.code_challenge) ||
      (direct && params.prompt !== "consent") ||
      (params.prompt !== undefined && (!isText(params.prompt) || params.prompt.split(" ").includes("none"))) ||
      !await ensureClient(env, uri))
    throw new APIError("BAD_REQUEST", { error: "invalid_request", error_description: "Invalid gmacko authorization request" });
}
