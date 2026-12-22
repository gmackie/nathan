/**
 * The gateway-signed principal (NATH-13): a compact JWS (HS256) the Nathan gateway attaches to
 * every request it forwards to the private upstream Worker in the X-Nathan-Principal header.
 * The gateway and its upstream share NATHAN_PRINCIPAL_KEY; the upstream verifies with the SDK.
 * Lifetime is at most 60 seconds, the audience is the application id, and the issuer is the
 * gateway's public origin.
 */
import { SignJWT, jwtVerify } from "jose";
import { isAppId, isGroupId, isPermissionKey, isRoleKey, isSubjectId } from "./policy.mjs";
import { isText } from "./security.mjs";

export const PRINCIPAL_HEADER = "X-Nathan-Principal";
export const PRINCIPAL_TYPE = "nathan-principal+jwt";

/**
 * An agent acting for a person has its own `typ`, which verifiers from before agent principals
 * refuse, so an older upstream can never mistake an agent for the person it acts for.
 */
export const AGENT_PRINCIPAL_TYPE = "nathan-agent-principal+jwt";

export const MAX_PRINCIPAL_LIFETIME = 60;
const MAX_TOKEN_LENGTH = 16384;
const MAX_ROLES = 64;
const MAX_PERMISSIONS = 512;
const MAX_GROUPS = 64;
const MAX_SCOPES = 64;

/** An OAuth client id as the wiki and other upstreams accept it: printable, no spaces, bounded. */
const CLIENT_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const SCOPE = /^[a-z][a-z0-9_.:-]{0,127}$/;

/** The `act.sub` of an agent principal: always derived from the client id, never the person. */
export const agentSubject = clientId => "client:" + clientId;

const CLOCK_TOLERANCE = 5;

/**
 * Decodes NATHAN_PRINCIPAL_KEY: at least 32 random bytes, base64url without padding.
 * @param {unknown} encoded @returns {Uint8Array}
 */
export function principalKey(encoded) {
  if (typeof encoded !== "string" || !/^[A-Za-z0-9_-]{43,172}$/.test(encoded))
    throw Error("NATHAN_PRINCIPAL_KEY must be at least 32 random bytes, base64url encoded");
  const binary = atob(encoded.replaceAll("-", "+").replaceAll("_", "/") + "=".repeat((4 - encoded.length % 4) % 4));
  const bytes = Uint8Array.from(binary, c => c.charCodeAt(0));
  if (bytes.byteLength < 32) throw Error("NATHAN_PRINCIPAL_KEY must be at least 32 random bytes, base64url encoded");
  return bytes;
}

/**
 * `groups`: the person's Nathan groups that hold a grant on this application, never
 * every group they belong to. `act`, `client_id` and `scope` are present together or not at all:
 * they mark an agent acting for the person `sub` through an OAuth client (RFC 8693 `act`), and are
 * set only by the gateway's bearer path on its MCP resource, never for a browser session.
 * @typedef {{ sub: string, email: string|null, app: string, roles: string[], permissions: string[], groups?: string[],
 *   act?: { sub: string }, client_id?: string, scope?: string }} PrincipalClaims
 * @typedef {PrincipalClaims & { groups: string[], iss: string, iat: number, exp: number }} VerifiedPrincipal
 */

/** @param {any} value @returns {value is PrincipalClaims} */
function validClaims(value) {
  return Boolean(value) && isSubjectId(value.sub) && isAppId(value.app)
    && (value.email === null || (typeof value.email === "string" && value.email.length <= 320))
    && Array.isArray(value.roles) && value.roles.length <= MAX_ROLES && value.roles.every(isRoleKey)
    && Array.isArray(value.permissions) && value.permissions.length <= MAX_PERMISSIONS && value.permissions.every(isPermissionKey)
    && Array.isArray(value.groups) && value.groups.length <= MAX_GROUPS && value.groups.every(isGroupId)
    && validAgent(value);
}

/** Either no agent claims, or all three, well-formed, with an actor that is not the person. */
function validAgent(value) {
  if (value.act === undefined && value.client_id === undefined && value.scope === undefined) return true;

  if (!isText(value.client_id) || !CLIENT_ID.test(value.client_id)) return false;

  const act = value.act;

  const actOk = Boolean(act) && Object(act) === act && !Array.isArray(act) && Object.keys(act).length === 1
    && act.sub === agentSubject(value.client_id) && act.sub !== value.sub;

  if (!actOk || !isText(value.scope) || value.scope.length > 4096) return false;

  const scopes = value.scope.split(" ");

  return scopes.length <= MAX_SCOPES && scopes.every(s => SCOPE.test(s));
}

/** The claims Nathan defines, from a principal or a verified payload; agent claims only when present. @param {any} source */
function pick(source) {
  const claims = {
    sub: source.sub, email: source.email ?? null, app: source.app, roles: source.roles, permissions: source.permissions,
    groups: source.groups ?? []
  };

  for (const name of ["act", "client_id", "scope"]) if (source[name] !== undefined) claims[name] = source[name];

  return claims;
}

/**
 * Signs the principal the gateway forwards. Throws on invalid claims, never signs them.
 * @param {PrincipalClaims & { email?: string|null }} principal
 * @param {{ key: string, issuer: string, lifetime?: number }} options
 */
export async function signPrincipal(principal, { key, issuer, lifetime = MAX_PRINCIPAL_LIFETIME }) {
  const claims = pick(principal);
  if (!validClaims(claims)) throw Error("Invalid principal claims");
  if (!Number.isSafeInteger(lifetime) || lifetime < 1) throw Error("Invalid principal lifetime");
  const iat = Math.floor(Date.now() / 1000);
  const { sub: _sub, ...payload } = claims;

  return new SignJWT(payload)
    .setProtectedHeader({ alg: "HS256", typ: claims.client_id === undefined ? PRINCIPAL_TYPE : AGENT_PRINCIPAL_TYPE })
    .setIssuer(issuer).setAudience(claims.app).setSubject(claims.sub)
    .setIssuedAt(iat).setExpirationTime(iat + lifetime)
    .sign(principalKey(key));
}

/**
 * Verifies a gateway principal. Returns null for anything forged, unsigned, expired, longer
 * lived than 60 s, for another application or (when given) another gateway origin.
 * @param {unknown} token
 * @param {{ key: string, app: string, issuer?: string }} options
 * @returns {Promise<Readonly<VerifiedPrincipal>|null>}
 */
export async function verifyPrincipal(token, { key, app, issuer }) {
  if (typeof token !== "string" || token.length === 0 || token.length > MAX_TOKEN_LENGTH || !isAppId(app)) return null;
  try {
    const { payload, protectedHeader } = await jwtVerify(token, principalKey(key), {
      algorithms: ["HS256"], audience: app,
      ...(issuer ? { issuer } : {}),
      requiredClaims: ["iss", "sub", "iat", "exp"], clockTolerance: CLOCK_TOLERANCE
    });
    const now = Math.floor(Date.now() / 1000);
    const iat = Number(payload.iat), exp = Number(payload.exp);
    if (!Number.isSafeInteger(iat) || !Number.isSafeInteger(exp) || exp <= iat || exp - iat > MAX_PRINCIPAL_LIFETIME) return null;
    if (iat > now + CLOCK_TOLERANCE) return null;
    const claims = pick(payload);

    if (!validClaims(claims) || claims.app !== app) return null;

    // The type must say what the claims are: a person principal never carries agent claims.
    const agent = claims.client_id !== undefined;

    if (protectedHeader.typ !== (agent ? AGENT_PRINCIPAL_TYPE : PRINCIPAL_TYPE)) return null;

    const verified = { ...claims, roles: Object.freeze([...claims.roles]), permissions: Object.freeze([...claims.permissions]),
      groups: Object.freeze([...claims.groups]), iss: String(payload.iss), iat, exp };

    if (claims.act) verified.act = Object.freeze({ ...claims.act });

    return Object.freeze(verified);
  } catch {
    return null;
  }
}
