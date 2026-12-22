/**
 * Signed proofs from an agent's device-bound P-256 key (docs/agents.md).
 *
 * Every agent request is a compact JWS signed with ES256 by the agent's key:
 * - enrollment proof (typ nathan-agent-enroll+jwt), carrying its public JWK in the header;
 * - client assertion for the token endpoint (typ nathan-agent-token+jwt, RFC 7523 shape);
 * - DPoP proof for every API call (typ dpop+jwt, RFC 9449 shape, with ath).
 *
 * Each proof is short-lived (iat within PROOF_SKEW_SECONDS) and single-use (jti in
 * nathan_agent_proof_jtis). Headers and payloads are decoded with the schemas below; a JWK with any
 * member besides kty, crv, x and y (such as the private `d`) is refused.
 */
import { calculateJwkThumbprint, compactVerify, decodeJwt, decodeProtectedHeader, importJWK } from "jose";
import { z } from "zod";
import { InitialGrant } from "../../shared/initial-grant.mjs";
import type { AuthEnv } from "../env.ts";

export const PROOF_SKEW_SECONDS = 60;

export class ProofError extends Error {}

const hex = (bytes: ArrayBuffer) => [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");

export const sha256Hex = async (text: string) => hex(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text)));

export const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");

export const sha256B64url = async (text: string) => b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));

export const randomToken = (prefix: string) => prefix + b64url(crypto.getRandomValues(new Uint8Array(32)));

const coordinate = z.string().regex(/^[A-Za-z0-9_-]{43}$/);

/** A public P-256 key exactly: kty, crv, x, y and nothing else (never `d`). */
export const PublicJwk = z.object({ kty: z.literal("EC"), crv: z.literal("P-256"), x: coordinate, y: coordinate }).strict();

export type PublicJwk = z.infer<typeof PublicJwk>;

export const CompactJws = z.string().max(8192).regex(/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/);

export const AgentId = z.string().regex(/^agt_[A-Za-z0-9_-]{16,60}$/);

const Jti = z.string().regex(/^[A-Za-z0-9_-]{16,128}$/);
const Label = (max: number) => z.string().trim().min(1).max(max).regex(/^[^\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]*$/);
const Base = { iat: z.number().int(), jti: Jti };

const EnrollPayload = z.strictObject({ ...Base, aud: z.string(), name: Label(80), host: Label(120), initialGrant: InitialGrant.optional() });
const AssertionPayload = z.object({ ...Base, iss: AgentId, sub: AgentId, aud: z.string(), resource: z.string().max(2048).optional(), exp: z.number().int() });
const DpopPayload = z.object({ ...Base, htm: z.string(), htu: z.string(), ath: z.string() });

export const thumbprint = (jwk: PublicJwk) => calculateJwkThumbprint(jwk, "sha256");

/** Records a proof's jti once; false if it was already used. */
async function freshJti(env: AuthEnv, jti: string): Promise<boolean> {
  await env.DB.prepare("DELETE FROM nathan_agent_proof_jtis WHERE expires_at<unixepoch()").run();

  const row = await env.DB.prepare("INSERT INTO nathan_agent_proof_jtis(jti,expires_at) VALUES (?,unixepoch()+?) ON CONFLICT(jti) DO NOTHING RETURNING jti")
    .bind(jti, PROOF_SKEW_SECONDS * 3).first();

  return row !== null;
}

/** The protected header's `jwk`, decoded as a public P-256 key. */
function headerKey(token: string): PublicJwk {
  let header;

  try { header = decodeProtectedHeader(token); } catch { throw new ProofError("Malformed proof"); }

  const key = PublicJwk.safeParse(header.jwk);

  if (!key.success) throw new ProofError("The key must be a public EC P-256 JWK; never send a private key");

  return key.data;
}

/** Verifies an ES256 compact JWS with `key`, its typ, iat freshness and single-use jti, then decodes its payload. */
async function verify<T extends { iat: number; jti: string }>(env: AuthEnv, token: string, typ: string, key: PublicJwk, schema: z.ZodType<T>): Promise<T> {
  let header;

  try { header = decodeProtectedHeader(token); } catch { throw new ProofError("Malformed proof"); }

  if (header.alg !== "ES256" || header.typ !== typ) throw new ProofError("Wrong proof type");

  let bytes: Uint8Array;

  try { ({ payload: bytes } = await compactVerify(token, await importJWK(key, "ES256"), { algorithms: ["ES256"] })); }
  catch { throw new ProofError("Proof signature is invalid"); }

  let decoded;

  try { decoded = schema.safeParse(JSON.parse(new TextDecoder().decode(bytes))); } catch { throw new ProofError("Malformed proof"); }

  if (!decoded.success) throw new ProofError("Malformed proof");

  const payload = decoded.data;

  if (Math.abs(Math.floor(Date.now() / 1000) - payload.iat) > PROOF_SKEW_SECONDS) throw new ProofError("Proof is stale");

  if (!await freshJti(env, payload.jti)) throw new ProofError("Proof was already used");

  return payload;
}

/** Enrollment: the header carries the agent's public JWK; the payload names it and the audience. */
export async function verifyEnrollment(env: AuthEnv, token: string, audience: string) {
  const jwk = headerKey(token);
  const payload = await verify(env, token, "nathan-agent-enroll+jwt", jwk, EnrollPayload);

  if (payload.aud !== audience) throw new ProofError("Proof is for another audience");

  return { jwk, jkt: await thumbprint(jwk), name: payload.name, host: payload.host, initialGrant: payload.initialGrant };
}

/** Client assertion for the token endpoint, signed by the enrolled key of agent `iss`. */
export async function verifyAssertion(env: AuthEnv, token: string, audience: string, keyFor: (agentId: string) => Promise<{ key: PublicJwk; generation: number } | null>) {
  let claimed;

  try { claimed = AgentId.safeParse(decodeJwt(token).iss); } catch { throw new ProofError("Malformed assertion"); }

  if (!claimed.success) throw new ProofError("Unknown agent");

  const enrollment = await keyFor(claimed.data);

  if (!enrollment) throw new ProofError("Unknown agent");

  const payload = await verify(env, token, "nathan-agent-token+jwt", enrollment.key, AssertionPayload);

  if (payload.iss !== claimed.data || payload.sub !== claimed.data || payload.aud !== audience) throw new ProofError("Assertion is for another agent or audience");

  if (payload.exp <= Math.floor(Date.now() / 1000) || payload.exp - payload.iat > PROOF_SKEW_SECONDS) throw new ProofError("Assertion expired or lasts too long");

  return { agentId: claimed.data, resource: payload.resource, generation: enrollment.generation };
}

/** DPoP proof for one request: method, exact URL (no query), access token hash, and the token's key. */
export async function verifyDpop(env: AuthEnv, proof: string, method: string, url: string, accessToken: string, jkt: string) {
  const jwk = headerKey(proof);

  if (await thumbprint(jwk) !== jkt) throw new ProofError("DPoP key does not match the token");

  const payload = await verify(env, proof, "dpop+jwt", jwk, DpopPayload);
  const target = new URL(url);

  if (payload.htm !== method || payload.htu !== target.origin + target.pathname) throw new ProofError("DPoP proof is for another request");

  if (payload.ath !== await sha256B64url(accessToken)) throw new ProofError("DPoP proof is for another token");
}
