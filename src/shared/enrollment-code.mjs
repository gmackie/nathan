/**
 * NATH-51 (review B1): one-time administrator enrollment codes. Shared by the identity Worker
 * (redemption) and the CLI (`nathan child promote`, issuance). Only `enrollmentCodeDigest(code)` is
 * stored (migration 0040). The code is shown once: in the operator's terminal, or once in the
 * Studio response to an administrator grant. Never log it or put it in an audit row.
 */

/** Crockford base32 without I, L, O, U: 25 symbols of 5 bits = 125 bits of entropy. */
const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const LENGTH = 25;

/** How long an issued code can be redeemed, and how long a redeemed code lets its session enroll. */
export const ENROLLMENT_CODE_SECONDS = 1800;
export const ENROLLMENT_GRANT_SECONDS = 1800;
/** Wrong codes for one user before the outstanding code is void (an operator issues a new one). */
export const ENROLLMENT_CODE_MAX_FAILURES = 5;

/** A new code, grouped in fives: `XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`. */
export function newEnrollmentCode(random = bytes => crypto.getRandomValues(new Uint8Array(bytes))) {
  const raw = random(LENGTH);
  let code = "";
  for (let i = 0; i < LENGTH; i++) code += ALPHABET[raw[i] & 31];
  return code.replace(/(.{5})(?=.)/g, "$1-");
}

/** Canonical form: upper case, separators and spaces removed, Crockford aliases folded. null if malformed. */
export function normalizeEnrollmentCode(input) {
  if (typeof input !== "string" || input.length > 64) return null;
  const code = input.toUpperCase().replace(/[\s-]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (code.length !== LENGTH) return null;
  for (const c of code) if (!ALPHABET.includes(c)) return null;
  return code;
}

/** Hex SHA-256 of the canonical code, or null when the input isn't a well-formed code. */
export async function enrollmentCodeDigest(input) {
  const code = normalizeEnrollmentCode(input);
  if (!code) return null;
  const hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode("nathan-enrollment-code:v1:" + code));
  return [...new Uint8Array(hash)].map(b => b.toString(16).padStart(2, "0")).join("");
}
