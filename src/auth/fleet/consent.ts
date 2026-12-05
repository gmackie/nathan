import { z } from "zod";
import { audit, isBootstrapOwner } from "../admin-service";
import type { AuthEnv } from "../env";
import { rejected } from "../studio-api/http";
import { noInput } from "../studio-api/schemas";
import type { StudioContext, StudioRoute } from "../studio-api/router";
import { offer, verifyParent, type EnrollmentOffer } from "./enrollment-proof";
import { fleetIssuer } from "./invitations";

const capabilities = z.array(z.enum(["fleet:read", "fleet:admin.roles", "fleet:admin.apps", "fleet:admin.users", "federation"])).min(1).max(5);

export async function isFleetChildOwner(env: AuthEnv, user: unknown) {
  return env.NATHAN_BOOTSTRAP_REQUIRED === "true" && await isBootstrapOwner(user, env);
}

/** Keep withdrawal visible after an operator removes the parent binding. */
export async function showChildConsent(env: AuthEnv, user: unknown) {
  if (!await isFleetChildOwner(env, user)) return false;
  if (env.NATHAN_FLEET_PARENT_ISSUER) return true;
  return Boolean(await env.DB.prepare(`SELECT 1 FROM nathan_fleet_child_consents WHERE child_issuer=?
    AND withdrawn_at IS NULL AND expires_at>unixepoch() LIMIT 1`).bind(fleetIssuer(env)).first());
}

async function recordConsent({ env, actor }: StudioContext, proposed: EnrollmentOffer, selected: string[]) {
  const jwk = await verifyParent(env, proposed).catch(async error => {
    await audit(env, actor, "fleet_child_consent", proposed.id, "parent_verification_failed");
    throw error;
  });
  const choices = JSON.stringify([...new Set(selected)].sort());
  const [, receipt] = await env.DB.batch<{ accepted: number }>([
    env.DB.prepare(`INSERT INTO nathan_fleet_child_consents(invitation_id,parent_issuer,child_issuer,fingerprint,public_jwk,capabilities,owner_id,expires_at)
      SELECT ?,?,?,?,?,?,?,? WHERE ?>unixepoch() ON CONFLICT(invitation_id) DO NOTHING`)
      .bind(proposed.id, proposed.parentIssuer, proposed.childIssuer, proposed.fingerprint, JSON.stringify(jwk), choices, actor, proposed.expiresAt, proposed.expiresAt),
    env.DB.prepare(`SELECT 1 AS accepted FROM nathan_fleet_child_consents WHERE invitation_id=? AND parent_issuer=? AND child_issuer=?
      AND fingerprint=? AND capabilities=? AND owner_id=? AND withdrawn_at IS NULL AND expires_at>unixepoch()`)
      .bind(proposed.id, proposed.parentIssuer, proposed.childIssuer, proposed.fingerprint, choices, actor),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      VALUES(?,?,'fleet_child_consent',?,CASE WHEN changes()=1 THEN 'succeeded' ELSE 'already_recorded_or_expired' END)`)
      .bind(crypto.randomUUID(), actor, proposed.id)
  ]);
  if (!receipt.results.length) throw rejected("This invitation expired, was withdrawn, or already has different consent.");
  return { state: "awaiting_parent_acknowledgment" };
}

export const routes: StudioRoute[] = [
  { method: "GET", path: "/fleet/child/consents", action: "fleetChild.list", input: noInput,
    run: async ({ env }) => {
      const { results } = await env.DB.prepare(`SELECT invitation_id AS id,parent_issuer AS parentIssuer,fingerprint,capabilities,expires_at AS expiresAt,
        CASE WHEN withdrawn_at IS NOT NULL THEN 'withdrawn' WHEN expires_at<=unixepoch() THEN 'expired' ELSE 'awaiting_parent_acknowledgment' END AS state
        FROM nathan_fleet_child_consents WHERE child_issuer=? ORDER BY created_at DESC,rowid DESC LIMIT 100`).bind(fleetIssuer(env)).all<{ capabilities: string }>();
      return { childIssuer: fleetIssuer(env), parentIssuer: env.NATHAN_FLEET_PARENT_SERVICE ? env.NATHAN_FLEET_PARENT_ISSUER : null, consents: results.map(row => ({ ...row, capabilities: JSON.parse(row.capabilities) })) };
    } },
  { method: "POST", path: "/fleet/child/preview", action: "fleetChild.preview", input: offer, maxBytes: 4096,
    run: async ({ env }, proposed: EnrollmentOffer) => {
      await verifyParent(env, proposed);
      return { id: proposed.id, childIssuer: proposed.childIssuer, parentIssuer: proposed.parentIssuer, fingerprint: proposed.fingerprint, expiresAt: proposed.expiresAt };
    } },
  { method: "POST", path: "/fleet/child/consents", action: "fleetChild.consent", input: z.strictObject({ offer, capabilities }), maxBytes: 4096,
    run: (ctx, body) => recordConsent(ctx, body.offer, body.capabilities) },
  { method: "POST", path: "/fleet/child/withdraw", action: "fleetChild.withdraw", input: z.strictObject({ id: z.uuid() }), maxBytes: 256,
    run: async ({ env, actor }, { id }) => {
      const [result] = await env.DB.batch([
        env.DB.prepare("UPDATE nathan_fleet_child_consents SET withdrawn_at=unixepoch() WHERE invitation_id=? AND child_issuer=? AND withdrawn_at IS NULL RETURNING invitation_id")
          .bind(id, fleetIssuer(env)),
        env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
          VALUES(?,?,'fleet_child_withdraw',?,CASE changes() WHEN 1 THEN 'succeeded' ELSE 'not_pending' END)`).bind(crypto.randomUUID(), actor, id)
      ]);
      if (!result.results.length) throw rejected("No current consent matches this invitation.");
      return { state: "withdrawn" };
    } }
];
