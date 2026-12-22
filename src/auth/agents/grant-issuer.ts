import { SignJWT } from "jose";
import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import { audit } from "../admin-service.ts";
import { InitialGrant, validateInitialGrant } from "./initial-grants.ts";
import { currentStable } from "./stable.ts";
import { ownerIsAdmin } from "./api.ts";

const Receipt = z.object({
  grantId: z.string(), approvalRef: z.string(), expiresAt: z.number().int(), reviewDueAt: z.null()
});

export function grantDescription(value?: string | null) {
  if (!value) return "";
  const grant = InitialGrant.parse(JSON.parse(value));

  return "Allow for " + grant.ttlDays + " days without another approval — " +
    grant.permissions.map(p => p.action + " on " + p.resource).join(", ");
}

type Attestation = { operation: "suspend"; generation: number; principalId: string } |
  { operation: "issue"; approvalRef: string; approvedAt: number; requestDigest: string; evidence: string;
    grant: InitialGrant & { tenantId: string; grantId: string; principalId: string; issuer: string; generation: number } };

async function attest(env: AuthEnv, actor: string, intent: Attestation) {
  const { NATHAN_STEWARD_TENANT: tenantId, NATHAN_STEWARD_SIGNING_KEY: signing } = env;

  if (!tenantId || !signing) throw Error("Missing grant authority");
  const key = await crypto.subtle.importKey("pkcs8", Uint8Array.from(atob(signing), c => c.charCodeAt(0)), "Ed25519", false, ["sign"]);

  return new SignJWT({ tenantId, kind: "human", ...intent }).setProtectedHeader({ alg: "EdDSA", typ: "nathan-steward-manager+jwt" })
    .setIssuer(new URL(env.NATHAN_ISSUER).origin).setAudience("steward.grants.v1").setSubject(actor)
    .setJti(crypto.randomUUID()).setIssuedAt().setExpirationTime("15s").sign(key);
}

// Steward checks current access and independently resolves this approval before issuance.
// An ambiguous result is never retried with a different grant ID.
export async function issueInitialGrant(env: AuthEnv, actor: string, agentId: string, approvalRef: string, requestDigest: string) {
  try {
    const row = await env.DB.prepare("SELECT d.initial_grant,d.decided_at,d.challenge,a.generation FROM nathan_agent_decisions d " +
      "JOIN nathan_agents a ON a.id=d.agent_id AND a.owner_user_id=d.user_id AND a.state='active' AND a.pending_grant_ref=d.token_digest " +
      "WHERE d.token_digest=? AND d.request_digest=? AND d.agent_id=? AND d.user_id=? AND d.plan_id IS NULL AND d.decision='approve' " +
      "AND d.decided_at>unixepoch()-180").bind(approvalRef, requestDigest, agentId, actor)
      .first<{ initial_grant: string; decided_at: number; challenge: string; generation: number }>();

    if (!row || !env.STEWARD_ISSUER || !env.NATHAN_STEWARD_TENANT || !await currentStable(env, agentId) || !await ownerIsAdmin(env, actor))
      throw Error("Grant unavailable");
    const scope = InitialGrant.parse(JSON.parse(row.initial_grant));

    if (await validateInitialGrant(env, scope) !== row.initial_grant) throw Error("Grant changed");

    const grant = { ...scope, tenantId: env.NATHAN_STEWARD_TENANT, issuer: new URL(env.NATHAN_ISSUER).origin,
      principalId: agentId, generation: row.generation, grantId: "ng_" + approvalRef };

    const approvedAt = row.decided_at * 1000;
    const assertion = await attest(env, actor, { operation: "issue", approvalRef, requestDigest, grant, approvedAt, evidence: row.challenge });
    const receipt = Receipt.parse(await env.STEWARD_ISSUER.issue({ assertion, approvalRef }));

    if (receipt.approvalRef !== approvalRef || receipt.grantId !== grant.grantId ||
        receipt.expiresAt !== approvedAt + grant.ttlDays * 86400000) throw Error("Invalid grant receipt");

    const [activated] = await env.DB.batch([
      env.DB.prepare("UPDATE nathan_agents SET pending_grant_ref=NULL WHERE id=? AND state='active' AND generation=? AND pending_grant_ref=?")
        .bind(agentId, row.generation, approvalRef),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_initial_grant',?,'issued' WHERE changes()=1")
        .bind(crypto.randomUUID(), actor, agentId + " " + grant.grantId)
    ]);

    return activated.meta.changes === 1;
  } catch {
    await audit(env, actor, "agent_initial_grant", agentId, "reconciliation_required");

    return false;
  }
}

export async function revokeGrants(env: AuthEnv, actor: string, principalId: string, generation: number) {
  if (!env.STEWARD_GRANTS && !env.STEWARD_ISSUER || !generation) return;

  try {
    if (!env.STEWARD_ISSUER) throw Error("Steward management unavailable");
    const assertion = await attest(env, actor, { operation: "suspend", principalId, generation });

    await env.STEWARD_ISSUER.suspend({ assertion, issuer: new URL(env.NATHAN_ISSUER).origin, principalId, generation });
  } catch {
    await audit(env, actor, "agent_grant_suspend", principalId, "reconciliation_required");
  }
}
