import { calculateJwkThumbprint, exportJWK, generateKeyPair } from "jose";
import { z } from "zod";
import { audit } from "../admin-service";
import { generateConfigKey, sealConfigSecret } from "../config-crypto.mjs";
import type { AuthEnv } from "../env";
import { rejected } from "../studio-api/http";
import type { StudioRoute } from "../studio-api/router";
import { noInput } from "../studio-api/schemas";

export function fleetIssuer(env: AuthEnv) {
  return (env.NATHAN_APP_ORIGIN ?? new URL(env.NATHAN_ISSUER).origin) + "/api/auth";
}

// Storing the canonical name is local. No URL supplied here is fetched.
function childIssuer(value: string, parent: string) {
  const url = URL.parse(value);
  if (!url || url.protocol !== "https:" || value !== url.origin + "/api/auth" ||
      !/^(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*$/.test(url.hostname) ||
      /(?:^|\.)(?:localhost|local|internal|intranet|lan|home\.arpa)$/.test(url.hostname) || parent === value)
    throw rejected("Enter a different Nathan instance’s exact public HTTPS issuer ending in /api/auth.");
  return value;
}

const retire = "UPDATE nathan_fleet_invitations SET closed_at=unixepoch(),code_digest=NULL,sealed_private_key=NULL ";
export async function expireFleetInvitations(env: AuthEnv) {
  await env.DB.prepare(retire + "WHERE expires_at<=unixepoch() AND closed_at IS NULL").run();
}

export async function invitationDigest(code: string) {
  const digest = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(code));
  return [...new Uint8Array(digest)].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

async function issue(env: AuthEnv, actor: string, input: string) {
  const parent = fleetIssuer(env);
  let child: string;
  try { child = childIssuer(input, parent); }
  catch (error) { await audit(env, actor, "fleet_invitation_issue", "invalid", "rejected"); throw error; }
  if (!env.NATHAN_CONFIG_KEY) throw rejected("Configure the instance encryption key before issuing an enrollment invitation.");
  const id = crypto.randomUUID();
  const code = generateConfigKey();
  const digest = await invitationDigest(code);
  const { privateKey, publicKey } = await generateKeyPair("ES256", { extractable: true });
  const jwk = { ...await exportJWK(publicKey), alg: "ES256", use: "sig", kid: id };
  const fingerprint = await calculateJwkThumbprint(jwk);
  const sealed = await sealConfigSecret("fleet-client:v1:" + id, JSON.stringify(await exportJWK(privateKey)), env.NATHAN_CONFIG_KEY);
  const [,, inserted] = await env.DB.batch<{ expiresAt: number }>([
    env.DB.prepare(retire + "WHERE parent_issuer=? AND child_issuer=? AND expires_at<=unixepoch() AND closed_at IS NULL").bind(parent, child),
    env.DB.prepare(`INSERT INTO nathan_fleet_invitations
      (id,parent_issuer,child_issuer,created_by,expires_at,public_jwk,fingerprint,sealed_private_key,code_digest)
      SELECT ?,?,?,?,unixepoch()+600,?,?,?,? WHERE NOT EXISTS (SELECT 1 FROM nathan_fleet_invitations
      WHERE parent_issuer=? AND child_issuer=? AND closed_at IS NULL)`).bind(id, parent, child, actor, JSON.stringify(jwk), fingerprint, sealed, digest, parent, child),
    env.DB.prepare("SELECT expires_at AS expiresAt FROM nathan_fleet_invitations WHERE id=?").bind(id),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      VALUES (?,?,'fleet_invitation_issue',?,CASE WHEN EXISTS(SELECT 1 FROM nathan_fleet_invitations WHERE id=?) THEN 'succeeded' ELSE 'already_pending' END)`)
      .bind(crypto.randomUUID(), actor, id, id),
  ]);
  if (!inserted.results.length) throw rejected("This child already has a pending invitation. Cancel it before issuing another.");
  return { id, parentIssuer: parent, childIssuer: child, fingerprint, expiresAt: inserted.results[0].expiresAt, code };
}

async function cancel(env: AuthEnv, actor: string, id: string, child: string) {
  const [updated] = await env.DB.batch([
    env.DB.prepare(retire + "WHERE id=? AND parent_issuer=? AND child_issuer=? AND closed_at IS NULL RETURNING id")
      .bind(id, fleetIssuer(env), child),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      VALUES (?,?,'fleet_invitation_cancel',?,CASE changes() WHEN 1 THEN 'succeeded' ELSE 'not_pending' END)`).bind(crypto.randomUUID(), actor, id),
  ]);
  if (!updated.results.length) throw rejected("No pending invitation matches this child and ID.");
  return { cancelled: true };
}

const issuerInput = z.string().min(1).max(512);
export const routes: StudioRoute[] = [
  { method: "GET", path: "/fleet/invitations", action: "fleet.invitations.read", input: noInput,
    run: async ({ env }) => {
      const parentIssuer = fleetIssuer(env);
      const { results } = await env.DB.prepare(`SELECT id,child_issuer AS childIssuer,fingerprint,expires_at AS expiresAt,
        CASE WHEN closed_at IS NOT NULL THEN 'closed' WHEN expires_at<=unixepoch() THEN 'expired' ELSE 'pending' END AS state
        FROM nathan_fleet_invitations WHERE parent_issuer=? ORDER BY created_at DESC,rowid DESC LIMIT 200`).bind(parentIssuer).all();
      return { parentIssuer, invitations: results };
    } },
  { method: "POST", maxBytes: 2048, path: "/fleet/invitations", action: "fleet.invitations.issue", input: z.strictObject({ childIssuer: issuerInput }),
    run: ({ env, actor }, body) => issue(env, actor, body.childIssuer) },
  { method: "POST", maxBytes: 2048, path: "/fleet/invitations/cancel", action: "fleet.invitations.cancel",
    input: z.strictObject({ id: z.uuid(), childIssuer: issuerInput }), run: ({ env, actor }, body) => cancel(env, actor, body.id, body.childIssuer) },
];
