import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import { agentsEnabled, ownerIsAdmin } from "./api.ts";
import { currentStable } from "./stable.ts";
import { InitialGrant, validateInitialGrant } from "./initial-grants.ts";

const digest = z.string().regex(/^[0-9a-f]{64}$/);
const tenantId = z.string().min(1).max(256);
const audience = z.literal("steward.grants.v1");

const enrollment = {
  issuer: z.string().max(512), principalId: z.string().regex(/^agt_[\w-]{16,60}$/),
  generation: z.number().int().positive()
};

const Reference = z.strictObject({ tenantId, approvalRef: digest });

const Manager = z.strictObject({
  tenantId, actorId: z.string().min(1).max(256),
  intent: z.discriminatedUnion("operation", [
    z.strictObject({ audience, operation: z.literal("issue"), approvalRef: digest }),
    z.strictObject({ audience, operation: z.literal("suspend"), ...enrollment })
  ])
});

const Target = z.strictObject({
  subject: z.strictObject({ tenantId, ...enrollment }), sessionId: digest.nullable(),
  permissions: InitialGrant.shape.permissions, operation: z.enum(["check", "issue"]), approvalRef: digest
});

type GrantReference = z.infer<typeof Reference>;

type GrantManager = z.infer<typeof Manager>;

type GrantTarget = z.infer<typeof Target>;

type Decision = {
  agent_id: string; generation: number; user_id: string; initial_grant: string;
  request_digest: string; challenge: string; decided_at: number; pending_grant_ref: string | null;
};

// Never return assertions, private credentials or arbitrary account rows to Steward.
// Only an immutable decision for the current generation can authorize a lookup.
async function resolve(env: AuthEnv, tenant: string, ref: string) {
  if (!agentsEnabled(env) || env.NATHAN_MCP_WRITE_ENABLED !== "true" || tenant !== env.NATHAN_STEWARD_TENANT) return null;
  const issuer = new URL(env.NATHAN_ISSUER).origin;

  const row = await env.DB.prepare(`SELECT d.agent_id,a.generation,d.user_id,d.initial_grant,
    d.request_digest,d.challenge,d.decided_at,a.pending_grant_ref
    FROM nathan_agent_decisions d JOIN nathan_agents a ON a.id=d.agent_id
      AND a.owner_user_id=d.user_id AND a.grant_ref=d.token_digest
    WHERE a.state='active' AND a.grant_tenant=? AND a.grant_issuer=? AND d.token_digest=?
      AND d.plan_id IS NULL AND d.decision='approve' AND d.initial_grant IS NOT NULL
      AND d.decided_at<=unixepoch() AND EXISTS(SELECT 1 FROM passkey
        WHERE userId=d.user_id AND credentialID=d.credential_id)`).bind(tenant, issuer, ref).first<Decision>();

  if (!row || !await ownerIsAdmin(env, row.user_id) || !await currentStable(env, row.agent_id)) return null;
  const scope = InitialGrant.parse(JSON.parse(row.initial_grant));
  const approvedAt = row.decided_at * 1000;
  const validUntil = Math.min(approvedAt + scope.ttlDays * 86400000, Date.now() + 5000);

  if (validUntil <= Date.now()) return null;
  const subject = { tenantId: tenant, issuer, principalId: row.agent_id, generation: row.generation };

  return { row, subject, scope, approvedAt, validUntil };
}

function pending(row: Decision, ref: string) {
  return row.pending_grant_ref === ref && row.decided_at * 1000 > Date.now() - 180000;
}

export function grantAuthority(env: AuthEnv) {
  return {
    async approval(input: GrantReference) {
      const parsed = Reference.safeParse(input);

      if (!parsed.success) return null;
      const { approvalRef, tenantId } = parsed.data;
      const record = await resolve(env, tenantId, approvalRef);

      if (!record) return null;
      const { row, subject, scope, approvedAt, validUntil } = record;

      return { approvalRef, operation: "issue", previousRef: null, approvedAt, validUntil, decision: "approved",
        grant: { ...scope, ...subject, grantId: "ng_" + approvalRef }, requestDigest: row.request_digest, evidence: row.challenge,
        approvers: [{ kind: "human", personId: row.user_id, method: "passkey" }] };
    },

    async manager(input: GrantManager) {
      const parsed = Manager.safeParse(input);

      if (!parsed.success || !agentsEnabled(env) || parsed.data.tenantId !== env.NATHAN_STEWARD_TENANT) return null;
      const { tenantId, actorId, intent } = parsed.data;

      if (intent.operation === "issue") {
        const record = await resolve(env, tenantId, intent.approvalRef);

        if (!record || record.row.user_id !== actorId || !pending(record.row, intent.approvalRef)) return null;

        return { allowed: true, validUntil: record.validUntil };
      }

      if (intent.issuer !== new URL(env.NATHAN_ISSUER).origin || !await ownerIsAdmin(env, actorId)) return null;

      const stopped = await env.DB.prepare("SELECT 1 FROM nathan_agents WHERE id=? AND state='suspended' AND generation=? AND suspended_by=?")
        .bind(intent.principalId, intent.generation, actorId).first();

      return stopped ? { allowed: true, validUntil: Date.now() + 5000 } : null;
    },

    async currentAccess(input: GrantTarget) {
      const parsed = Target.safeParse(input);

      if (!parsed.success) return null;
      const { subject, approvalRef, operation, sessionId, permissions } = parsed.data;
      const record = await resolve(env, subject.tenantId, approvalRef);

      if (!record || subject.issuer !== record.subject.issuer || subject.principalId !== record.subject.principalId ||
        subject.generation !== record.subject.generation) return null;
      const { scope, row } = record;
      let validUntil = record.validUntil;

      if (operation === "issue") {
        if (sessionId !== null || !pending(row, approvalRef) || JSON.stringify(permissions) !== JSON.stringify(scope.permissions)) return null;
      } else {
        if (!sessionId || row.pending_grant_ref !== null || permissions.length !== 1 ||
          !scope.permissions.some(p => p.action === permissions[0].action && p.resource === permissions[0].resource)) return null;

        const token = await env.DB.prepare(`SELECT t.expires_at FROM nathan_agent_tokens t JOIN nathan_agents a
          ON t.agent_id=a.id AND t.generation=a.generation AND t.jkt=a.jkt AND t.owner_user_id=a.owner_user_id
          WHERE a.id=? AND a.state='active' AND a.generation=? AND a.grant_ref=? AND t.token_digest=? AND t.expires_at>unixepoch()`)
          .bind(row.agent_id, row.generation, approvalRef, sessionId).first<{ expires_at: number }>();

        if (!token) return null;
        validUntil = Math.min(validUntil, token.expires_at * 1000);
      }

      try {
        await validateInitialGrant(env, { ...scope, permissions });
      } catch { return null; }

      if (validUntil <= Date.now()) return null;

      return { ...parsed.data, validUntil, ownerUserId: row.user_id, eligibleApproverIds: [row.user_id],
        classification: "ordinary", status: "active", decision: "allow" };
    }
  };
}
