import { verifyAuthenticationResponse } from "@simplewebauthn/server";
import { z } from "zod";
import { browserOrigin, type AuthEnv } from "../env.ts";
import { b64url } from "./proofs.ts";

const encoded = z.string().min(1).max(4096).regex(/^[A-Za-z0-9_-]+$/);

const Assertion = z.object({
  id: encoded, rawId: encoded, type: z.literal("public-key"),
  response: z.object({ clientDataJSON: encoded, authenticatorData: encoded, signature: encoded, userHandle: encoded.nullish() })
});

const ClientData = z.object({ crossOrigin: z.literal(false).optional(), topOrigin: z.never().optional() });

export type Signer = { native?: boolean; emergencyReason?: string; sessionId: string; userId: string; verifiedAt: number };

export type Options = { emergencyReason?: string; issued: number; rpId: string; approve: string; deny: string; credentials: string[] };

export type Evidence = {
  choice: "approve" | "deny"; requestDigest: string; challenge: string; assertion: string;
  credential: string; key: string; counter: number; nextCounter: number; issued: number;
};

const TTL = 180;

// The single-use approval token supplies 256 random bits per request. The MAC
// also binds the exact decision, administrator, session, issue time and RP.
async function challenge(env: AuthEnv, who: Signer, tokenDigest: string, requestDigest: string, issued: number, choice: string) {
  const encoder = new TextEncoder();

  const subject = ["nathan.agent.decision.v1", browserOrigin(env), who.userId, who.sessionId,
    who.verifiedAt, who.native === true, tokenDigest, requestDigest, issued, choice];

  if (choice === "approve" && who.emergencyReason) subject.push("emergency", who.emergencyReason);
  const payload = JSON.stringify(subject);

  const key = await crypto.subtle.importKey("raw", encoder.encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(payload))));
}

export async function optionsFor(env: AuthEnv, who: Signer, tokenDigest: string, requestDigest: string): Promise<Options> {
  const issued = Math.floor(Date.now() / 1000);
  const keys = await env.DB.prepare("SELECT credentialID FROM passkey WHERE userId=? LIMIT 64").bind(who.userId).all<{ credentialID: string }>();

  return {
    issued, rpId: new URL(env.NATHAN_ISSUER).hostname, credentials: keys.results.map(k => k.credentialID),
    emergencyReason: who.emergencyReason,
    approve: who.emergencyReason === "" ? "" : await challenge(env, who, tokenDigest, requestDigest, issued, "approve"),
    deny: await challenge(env, who, tokenDigest, requestDigest, issued, "deny")
  };
}

export async function verifyDecision(env: AuthEnv, who: Signer, tokenDigest: string, requestDigest: string, input: URLSearchParams): Promise<Evidence | null> {
  const choice = input.get("decision");
  const issued = Number(input.get("issued"));
  const now = Math.floor(Date.now() / 1000);

  if (choice !== "approve" && choice !== "deny") return null;

  if (choice === "approve" && who.emergencyReason === "") return null;

  if (!Number.isSafeInteger(issued) || issued > now || issued < now - TTL) return null;

  try {
    const assertion = Assertion.parse(JSON.parse(input.get("assertion") ?? ""));
    const clientData = atob(assertion.response.clientDataJSON.replaceAll("-", "+").replaceAll("_", "/"));
    ClientData.parse(JSON.parse(clientData));

    if (assertion.id !== assertion.rawId) return null;

    const key = await env.DB.prepare("SELECT publicKey,counter FROM passkey WHERE credentialID=? AND userId=?")
      .bind(assertion.id, who.userId).first<{ publicKey: string; counter: number }>();

    if (!key) return null;
    const expectedChallenge = await challenge(env, who, tokenDigest, requestDigest, issued, choice);
    const android = env.NATHAN_GMACKO_ANDROID_ORIGIN;

    const expectedOrigin = who.native && android && /^android:apk-key-hash:[A-Za-z0-9_-]{43}$/.test(android)
      ? [browserOrigin(env), android] : browserOrigin(env);

    const verification = await verifyAuthenticationResponse({
      response: { ...assertion, response: { ...assertion.response, userHandle: assertion.response.userHandle ?? undefined }, clientExtensionResults: {} },
      expectedChallenge, expectedOrigin, expectedRPID: new URL(env.NATHAN_ISSUER).hostname,
      credential: { id: assertion.id, publicKey: Uint8Array.from(atob(key.publicKey), c => c.charCodeAt(0)), counter: key.counter },
      requireUserVerification: true
    });

    if (!verification.verified || !verification.authenticationInfo.userVerified) return null;

    return {
      choice, issued, requestDigest, challenge: expectedChallenge, assertion: JSON.stringify(assertion), credential: assertion.id,
      key: key.publicKey, counter: key.counter, nextCounter: verification.authenticationInfo.newCounter
    };
  } catch {
    return null;
  }
}
