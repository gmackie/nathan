/**
 * NATH-57: validation and secret sealing for the admin MCP client-registration tools.
 *
 * Pure functions (WebCrypto and jose only), shared by the Worker handlers in
 * src/auth/mcp-clients.ts and by `node scripts/nathan.mjs client key|deliver`.
 *
 * Sealed delivery: the caller makes a one-time P-256 key pair locally (private half in a 0600
 * file) and passes only the public JWK as `sealTo`. Nathan encrypts the client secret to it as a
 * compact JWE (ECDH-ES, A256GCM) and parks the ciphertext for one pickup. No tool result ever
 * contains the secret, and the ciphertext is useless without the local private key.
 */
import { CompactEncrypt, compactDecrypt, importJWK, calculateJwkThumbprint } from "jose";

export const SEAL_ALG = "ECDH-ES";
export const SEAL_ENC = "A256GCM";
export const SEAL_TYP = "nathan-client-secret+jwe";
export const HANDOFF_TTL_SECONDS = 600;
export const MAX_REDIRECT_URIS = 5;

const LABEL = /^[a-z][a-z0-9-]{0,39}$/;
const CLIENT_ID = /^[A-Za-z0-9._-]{1,200}$/;
const HOST = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;
const LOOPBACK = new Set(["127.0.0.1", "[::1]"]);

export function validClientId(value) {
  if (typeof value !== "string" || !CLIENT_ID.test(value)) throw Error("Invalid client ID");
  return value;
}

/** `app` and `stage` are short lowercase labels; together they are the idempotency key. */
export function registrationKey(app, stage) {
  if (typeof app !== "string" || !LABEL.test(app)) throw Error("app must be a lowercase label such as levelforge");
  if (typeof stage !== "string" || !LABEL.test(stage)) throw Error("stage must be a lowercase label such as staging or production");
  return app + "/" + stage;
}

export function clientName(value) {
  if (typeof value !== "string") throw Error("name is required");
  const name = value.trim();
  if (!name || name.length > 100 || /[\x00-\x1f\x7f<>]/.test(name)) throw Error("name must be 1-100 printable characters");
  return name;
}

/**
 * Client type and token endpoint auth method. Confidential web apps use client_secret_basic
 * (default) or client_secret_post; public clients use PKCE with no secret ("none").
 */
export function clientAuth(clientType, method) {
  const type = clientType ?? "confidential";
  if (type === "confidential") {
    const m = method ?? "client_secret_basic";
    if (m !== "client_secret_basic" && m !== "client_secret_post")
      throw Error("Confidential clients use client_secret_basic or client_secret_post");
    return { confidential: true, method: m };
  }
  if (type === "public") {
    if (method !== undefined && method !== "none") throw Error("Public clients use PKCE with token auth method none");
    return { confidential: false, method: "none" };
  }
  throw Error("clientType must be confidential or public");
}

/**
 * Exact redirect URIs: 1-5 absolute URLs, each already in normal form, with no wildcard,
 * fragment, userinfo or whitespace. HTTPS is required; http is accepted only for the loopback IP
 * literals 127.0.0.1 and [::1] (RFC 8252 section 7.3) on public clients. `localhost` is refused,
 * as are the issuer's own host and IP-literal hosts other than loopback.
 */
export function validateRedirectUris(value, { issuerOrigin, confidential }) {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_REDIRECT_URIS)
    throw Error("redirectUris must list 1-" + MAX_REDIRECT_URIS + " exact URLs");
  const issuerHost = new URL(issuerOrigin).hostname;
  const out = [];
  for (const raw of value) {
    if (typeof raw !== "string" || raw.length > 2048 || /[\s\\*#]|%2a/i.test(raw))
      throw Error("Redirect URIs must be exact: no wildcard, fragment, backslash or whitespace");
    const url = URL.parse(raw);
    if (!url || url.href !== raw) throw Error("Redirect URI must be an absolute URL in normal form: " + JSON.stringify(raw.slice(0, 200)));
    if (url.username || url.password) throw Error("Redirect URIs must not carry userinfo");
    if (url.protocol === "http:") {
      if (!LOOPBACK.has(url.hostname)) throw Error("http redirect URIs are allowed only for 127.0.0.1 or [::1]");
      if (confidential) throw Error("Loopback redirect URIs are for public (PKCE) clients only");
    } else if (url.protocol === "https:") {
      // A DNS name with a non-numeric top label: IPv4 and IPv6 literals are refused.
      if (!HOST.test(url.hostname) || /^\d+$/.test(url.hostname.split(".").at(-1))) throw Error("HTTPS redirect URIs need a DNS host name");
      if (url.hostname === issuerHost) throw Error("Redirect URIs must not point at the issuer itself");
    } else {
      throw Error("Redirect URIs must use https (or http on loopback for public clients)");
    }
    if (out.includes(url.href)) throw Error("Duplicate redirect URI");
    out.push(url.href);
  }
  return out;
}

/**
 * NATH-68: what a registration is for. "sign-in" (the default) is an app's OIDC client with no
 * Nathan API or MCP scopes. "admin-mcp" is a public client of Nathan's own admin MCP server (/mcp),
 * for an MCP client such as T3 Code.
 */
export const ADMIN_MCP_PURPOSE = "admin-mcp";
export const ADMIN_MCP_CLIENT_SCOPES = Object.freeze(["openid", "offline_access", "nathan:read", "nathan:admin"]);
export function registrationPurpose(value) {
  if (value === undefined || value === "sign-in") return "sign-in";
  if (value === ADMIN_MCP_PURPOSE) return ADMIN_MCP_PURPOSE;
  throw Error("purpose must be sign-in or admin-mcp");
}

/**
 * NATH-68: an admin MCP client's redirect URIs, already through validateRedirectUris. Each one names
 * a callback path (no bare origin), so a loopback URI accepts only that path. Better Auth matches a
 * loopback redirect with any port (RFC 8252 section 7.3) but the path and query exactly.
 */
export function validateAdminMcpRedirects(uris) {
  for (const uri of uris) {
    const url = new URL(uri);
    if (url.pathname === "/" || url.search) throw Error("Admin MCP redirect URIs need an exact callback path and no query: " + uri);
  }
  return uris;
}

/** Better Auth accepts http loopback redirect URIs only on native clients (which still accept https). */
export function applicationTypeFor(uris) {
  return uris.some(uri => new URL(uri).protocol === "http:") ? "native" : "web";
}

/**
 * The caller's one-time public key. Only an EC P-256 public JWK is accepted; a private key
 * ("d") is refused so that it never travels through a tool call. Returns the key and its RFC 7638
 * thumbprint, which `client deliver` uses to find the matching private key file.
 */
export async function importSealKey(jwk) {
  if (!jwk || typeof jwk !== "object" || Array.isArray(jwk)) throw Error("sealTo must be the public JWK printed by `nathan.mjs client key`");
  if ("d" in jwk) throw Error("sealTo contains a private key. Pass only the public JWK, and make a new key pair: this one is exposed");
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string")
    throw Error("sealTo must be an EC P-256 public JWK");
  const pub = { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
  let key;
  try { key = await importJWK(pub, SEAL_ALG); } catch { throw Error("sealTo is not a valid P-256 public key (check it was copied exactly)"); }
  return { key, thumbprint: await calculateJwkThumbprint(pub, "sha256") };
}

/** Encrypts the delivery payload to the caller's key. The payload names its issuer, client and stage. */
export async function sealPayload(key, thumbprint, payload) {
  return new CompactEncrypt(new TextEncoder().encode(JSON.stringify(payload)))
    .setProtectedHeader({ alg: SEAL_ALG, enc: SEAL_ENC, typ: SEAL_TYP, kid: thumbprint })
    .encrypt(key);
}

export async function openSealed(privateKey, jwe, expectedKid) {
  const { plaintext, protectedHeader } = await compactDecrypt(jwe, privateKey, { keyManagementAlgorithms: [SEAL_ALG], contentEncryptionAlgorithms: [SEAL_ENC] });
  if (protectedHeader.typ !== SEAL_TYP) throw Error("Unexpected handoff type");
  if (expectedKid !== undefined && protectedHeader.kid !== expectedKid) throw Error("Handoff was sealed to a different key");
  return JSON.parse(new TextDecoder().decode(plaintext));
}

const b64url = bytes => btoa(String.fromCharCode(...bytes)).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

/** 256-bit client secret (43 base64url characters). */
export function newClientSecret() {
  return b64url(crypto.getRandomValues(new Uint8Array(32)));
}
/** 128-bit one-time handoff ID. */
export function newHandoffId() {
  return "nh_" + b64url(crypto.getRandomValues(new Uint8Array(16)));
}
export function validHandoffId(value) {
  return typeof value === "string" && /^nh_[A-Za-z0-9_-]{22}$/.test(value);
}
/**
 * Better Auth oauth-provider's "hashed" client secret storage (its default when the JWT plugin is
 * on): unpadded base64url SHA-256 of the secret. tests/runtime/mcp-clients.test.mjs proves a
 * rotated secret passes Better Auth's own token endpoint.
 */
export async function hashClientSecret(secret) {
  return b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(secret))));
}
