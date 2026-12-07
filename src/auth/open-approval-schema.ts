import { z } from "zod";

const id = z.string().min(1).max(256).regex(/^[^\x00-\x1f\x7f]+$/);
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const seconds = z.number().int().nonnegative().safe();
const requestId = z.string().regex(/^nhc_[a-f0-9]{64}$/);
const groupId = z.string().regex(/^[a-z][a-z0-9_-]{0,79}$/);
const reason = z.string().max(500);
export const approvalSnapshotSchema = z.object({
  groupId, groupName: z.string().min(1).max(100), kind: z.enum(["rule", "generated"]), source: z.enum(["studio", "legacy"]),
  ruleVersion: z.number().int().min(1).safe(), fingerprint: z.string().regex(/^[a-f0-9]{16}$/),
  adds: z.array(id).max(20000), removes: z.array(id).max(20000), memberCount: z.number().int().min(0).max(20000),
  membersHash: digest, primaryOwnerId: id
}).refine(snapshot => {
  const all = [...snapshot.adds, ...snapshot.removes];
  return all.length > 0 && all.length <= 20000 && snapshot.removes.length <= snapshot.memberCount && new Set(all).size === all.length;
}, "A held change must contain distinct, nonoverlapping subjects");
export const approvalPermitSchema = z.object({
  id: z.string().min(1).max(200), requestId, requestRevision: z.number().int().min(1).safe(), actionDigest: digest,
  approverId: id, approvedAt: seconds, expiresAt: seconds, tenantId: z.string().min(1).max(128),
  issuer: z.string().url().max(2048), groupId, audience: z.literal("nathan.group.unfreeze")
});
export const approvalRequestSchema = z.object({
  id: requestId, submissionId: z.string().min(1).max(128), tenantId: z.string().min(1).max(128), issuer: z.string().url().max(2048), groupId,
  revision: z.number().int().min(1).safe(), state: z.enum(["pending", "approved", "rejected", "cancelled", "expired", "executing", "applied", "uncertain", "stale"]),
  actionDigest: digest, snapshot: approvalSnapshotSchema, requesterId: id, createdAt: seconds, updatedAt: seconds, expiresAt: seconds,
  decision: z.object({ decision: z.enum(["approve", "reject"]), actorId: id, at: seconds, reason: reason.optional(), assurance: z.object({
    method: z.literal("passkey"), profile: z.literal("nathan-recent-passkey-v1"), userVerification: z.literal("unknown"), assuredAt: seconds, sessionRef: digest
  }) }).optional(),
  permit: approvalPermitSchema.optional(),
  result: z.object({ result: z.enum(["applied", "uncertain", "stale", "rejected"]), at: seconds, receiptId: z.string().max(200).optional(), reason: reason.optional() }).optional(),
  history: z.array(z.object({ id: z.number().int().nonnegative().safe(), type: z.enum(["created", "approved", "rejected", "cancelled", "expired", "execution_claimed", "applied", "uncertain", "stale"]),
    actorId: id.optional(), at: seconds, reason: reason.optional() })).max(64)
});
export const approvalReplySchema = z.discriminatedUnion("ok", [
  z.object({ ok: z.literal(true), data: z.object({ request: approvalRequestSchema, permit: approvalPermitSchema.optional() }) }),
  z.object({ ok: z.literal(false), error: z.object({ code: z.string().max(80), message: z.string().max(500) }) })
]);
export const groupApprovalQuery = z.object({ id: groupId, requestId: requestId.optional() });
export const groupApprovalInput = z.object({ group: groupId, action: z.enum(["submit", "approve", "reject", "cancel", "execute"]),
  fingerprint: z.string().regex(/^[a-f0-9]{16}$/).optional(), requestId: requestId.optional(),
  revision: z.number().int().min(1).safe().optional(), reason: reason.optional() });
