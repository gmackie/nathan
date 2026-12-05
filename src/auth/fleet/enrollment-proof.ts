import { calculateJwkThumbprint, importJWK, jwtVerify, SignJWT } from "jose";
import { z } from "zod";
import { generateConfigKey, openConfigSecret } from "../config-crypto.mjs";
import { audit } from "../admin-service";
import type { AuthEnv, ParentProof } from "../env";
import { allowRequests } from "../request-limit";
import { rejected } from "../studio-api/http";
import { fleetIssuer, invitationDigest } from "./invitations";

const id = z.uuid();
const keyValue = z.string().regex(/^[A-Za-z0-9_-]{43}$/);
const issuer = z.string().max(512);
export const offer = z.strictObject({ id, parentIssuer: issuer, childIssuer: issuer, fingerprint: keyValue, code: keyValue, expiresAt: z.number().int().positive() });
const challengeInput = z.strictObject({ offer, nonce: keyValue });
const proofType = "nathan-fleet-invitation+jwt";
const unavailable = () => rejected("The invitation could not be verified. Check the parent, child and invitation expiry.");

export type EnrollmentOffer = z.infer<typeof offer>;

/** Only the named service binding exposes this proof. Its caller supplies no URL or signing payload.
 * Every call is rate limited per bound child first (30 a minute), then audited (actor
 * `fleet-child:<bound child issuer>`, target the invitation id, outcome). Over the limit, only the
 * first refusal in each window is audited, so a bound child cannot grow the audit table without limit.
 * The audit never records the invitation code, nonce or any key material. No proof leaves unaudited. */
export async function proveInvitation(env: AuthEnv, boundChild: string | undefined, input: unknown): Promise<ParentProof | null> {
  const actor = "fleet-child:" + (typeof boundChild === "string" && boundChild ? boundChild.slice(0, 512) : "unbound");
  const parsed = challengeInput.safeParse(input);
  const target = parsed.success ? parsed.data.offer.id : "invalid";
  const refuse = async (outcome: string) => {
    try { await audit(env, actor, "fleet_invitation_proof", target, outcome); } catch { /* Refusing regardless. */ }
    return null;
  };
  // Rate limit before any audited refusal. Fail closed when the limiter itself fails.
  try {
    if (!await allowRequests(env, "fleet-invitation-proof", actor, 30)) {
      if (await allowRequests(env, "fleet-invitation-proof-limited", actor, 1)) return refuse("rate_limited");
      return null;
    }
  } catch { return null; }
  if (env.NATHAN_INSTALL_ACTIVE === "false" || env.NATHAN_FLEET_PARENT !== "true" || !env.NATHAN_CONFIG_KEY) return refuse("unavailable");
  if (!parsed.success) return refuse("invalid_request");
  try {
    const { offer: proposed, nonce } = parsed.data;
    if (proposed.parentIssuer !== fleetIssuer(env) || proposed.childIssuer !== boundChild) return refuse("issuer_mismatch");
    const row = await env.DB.prepare(`SELECT public_jwk,sealed_private_key,expires_at FROM nathan_fleet_invitations
      WHERE id=? AND parent_issuer=? AND child_issuer=? AND fingerprint=? AND code_digest=? AND expires_at=? AND expires_at>unixepoch() AND closed_at IS NULL`)
      .bind(proposed.id, proposed.parentIssuer, proposed.childIssuer, proposed.fingerprint, await invitationDigest(proposed.code), proposed.expiresAt)
      .first<{ public_jwk: string; sealed_private_key: string; expires_at: number }>();
    if (!row) return refuse("not_found");
    const key = await openConfigSecret("fleet-client:v1:" + proposed.id, row.sealed_private_key, env.NATHAN_CONFIG_KEY);
    const { kty, crv, x, y } = JSON.parse(row.public_jwk);
    const assertion = await new SignJWT({ nonce, invitationExpiresAt: row.expires_at })
      .setProtectedHeader({ alg: "ES256", typ: proofType, kid: proposed.id }).setIssuer(proposed.parentIssuer)
      .setSubject(proposed.id).setAudience(proposed.childIssuer).setIssuedAt()
      .setExpirationTime(Math.min(row.expires_at, Math.floor(Date.now() / 1000) + 60)).sign(await importJWK(JSON.parse(key), "ES256"));
    // Fail closed: a proof whose signing cannot be audited is not released.
    await audit(env, actor, "fleet_invitation_proof", target, "succeeded");
    return { publicKey: { kty, crv, x, y }, assertion };
  } catch { return refuse("failed"); }
}

const publicKey = z.strictObject({ kty: z.literal("EC"), crv: z.literal("P-256"), x: keyValue, y: keyValue });
export async function verifyParent(env: AuthEnv, proposed: EnrollmentOffer) {
  if (!env.NATHAN_FLEET_PARENT_SERVICE || proposed.parentIssuer !== env.NATHAN_FLEET_PARENT_ISSUER ||
      proposed.childIssuer !== fleetIssuer(env) || proposed.parentIssuer === proposed.childIssuer) throw unavailable();
  const nonce = generateConfigKey();
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const response = await Promise.race([
      env.NATHAN_FLEET_PARENT_SERVICE.proveInvitation({ offer: proposed, nonce }),
      new Promise<never>((_, reject) => { timer = setTimeout(() => reject(unavailable()), 5000); })
    ]);
    if (!response || typeof response.assertion !== "string" || response.assertion.length > 4096) throw unavailable();
    const jwk = publicKey.parse(response.publicKey);
    if (await calculateJwkThumbprint(jwk) !== proposed.fingerprint) throw unavailable();
    const { payload, protectedHeader } = await jwtVerify(response.assertion, await importJWK(jwk, "ES256"), {
      algorithms: ["ES256"], typ: proofType, issuer: proposed.parentIssuer, audience: proposed.childIssuer,
      subject: proposed.id, requiredClaims: ["exp", "iat"], maxTokenAge: 60
    });
    if (protectedHeader.kid !== proposed.id || payload.nonce !== nonce || payload.invitationExpiresAt !== proposed.expiresAt ||
        proposed.expiresAt <= Date.now() / 1000) throw unavailable();
    return jwk;
  } catch { throw unavailable(); }
  finally { clearTimeout(timer); }
}
