/**
 * App Review sign-in codes, shared by the identity Worker and the operator script.
 *
 * A review code is 32 random bytes in unpadded base64url (43 characters, 256 bits). It never
 * matches the six-digit emailed code format, so the hosted verify endpoint can tell the two
 * apart without any account lookup. The stored digest binds the code to one OIDC client and
 * one normalized email: a row copied to another client or address can never verify.
 *
 * The digest is plain SHA-256 rather than an HMAC because the operator script computes it
 * offline, without the Worker's BETTER_AUTH_SECRET. For a 256-bit CSPRNG secret, an unkeyed
 * hash is not brute-forceable; a slow KDF would add nothing.
 */
export const REVIEW_CODE = /^[A-Za-z0-9_-]{43}$/;
/** The only native clients the ClassCheck operator script may configure. */
export const REVIEW_CLIENT = /^classcheck-(parent|driver)-(staging|production)$/;
export const REVIEW_DEFAULT_DAYS = 90;
export const REVIEW_MAX_DAYS = 365;

const base64url = bytes => {
  let binary = "";
  for (const byte of new Uint8Array(bytes)) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

/** base64url(SHA-256("nathan-review-login:v1" JSON [client, email, code])), 43 characters. */
export async function reviewCodeHash(clientId, email, code) {
  const input = JSON.stringify(["nathan-review-login:v1", clientId, email, code]);
  return base64url(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(input)));
}
