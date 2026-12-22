import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import { eligibleApprovers } from "./authority.ts";
import { onboarding } from "./onboarding-policy.ts";
import type { PlannedStep } from "./plan-steps.ts";
import { audit } from "../admin-service.ts";
import { b64url, sha256Hex } from "./proofs.ts";
import type { Evidence } from "./decision.ts";

// OpenApproval v1 bounds initial approval by the earliest vote's proof lifetime.
// Round down for Nathan's second-resolution timestamps, never extending authority.
export const quorumDeadline = (verifiedAt: number) => Math.floor(verifiedAt / 1000) + 180;

const Digest = z.string().regex(/^[a-f0-9]{64}$/);

const Subject = z.strictObject({
  issuer: z.string(), tenantId: z.string(), requestId: z.string(), requestRevision: z.literal(1),
  agentId: z.string(), ownerId: z.string(), planDigest: Digest,
  tier: z.enum(["low", "high", "critical"]), expiresAt: z.number().int(),
  eligibleApproverIds: z.array(z.string()), adminIds: z.array(z.string()), onboarding: z.literal(true).optional()
});

type Subject = z.infer<typeof Subject>;

const Reply = z.object({ ok: z.literal(true), data: z.object({
  approvalId: z.string().min(1), gateRevision: z.int().positive(), status: z.string(), plan: Subject,
  executionState: z.string(), dispatchAllowed: z.boolean(), receiptDigest: Digest.optional(),
  registrationDigest: Digest.optional(), readinessDigest: Digest.optional(),
  claimId: z.string().min(1).optional(), permitId: z.string().min(1).optional(), permitExpiresAt: z.int().positive().optional()
}) });

type Binding = { approval_provider: string; approval_ref: string | null; approval_snapshot: string | null };

type RequestRow = Binding & { id: string; digest: string; tier: string; expires_at: number };

type Bound = { subject: Subject; approvalId: string };

type Activation = { registrationDigest: string; readinessDigest: string };

export type Claim = Bound & { claimId: string; gateRevision: number; expiresAt: number; activation?: Activation };

async function send(env: AuthEnv, command: string, plan: Subject, extra: Record<string, string | number | undefined | { actorId: string; kind: string; choice: string; method: string; userVerified: boolean; verifiedAt: number; requestDigest: string; evidenceDigest: string }>) {
  if (!env.NATHAN_PLAN_APPROVAL || !env.NATHAN_PLAN_SIGNING_KEY || env.NATHAN_PLAN_PROVIDER !== "openapproval")
    throw Error("Missing plan approval provider");

  const body = JSON.stringify({ version: 1, audience: "openapproval.nathan-plans", command, issuedAt: Date.now(), plan, ...extra });
  const privateKey = await crypto.subtle.importKey("pkcs8", Uint8Array.from(atob(env.NATHAN_PLAN_SIGNING_KEY), c => c.charCodeAt(0)), "Ed25519", false, ["sign"]);
  const sig = await crypto.subtle.sign("Ed25519", privateKey, new TextEncoder().encode(body));

  const response = await env.NATHAN_PLAN_APPROVAL.fetch(new Request("https://open-approval.internal/v1/nathan/plans/" + command, {
    method: "POST", body, redirect: "manual", headers: { "Content-Type": "application/json", "X-Nathan-Signature": b64url(new Uint8Array(sig)) }
  }));

  if (response.status !== 200) throw Error("OpenApproval refused this request");
  const { data } = Reply.parse(await response.json());

  if (JSON.stringify(Subject.parse(plan)) !== JSON.stringify(data.plan)) throw Error("Approval subject mismatch");

  if ("approvalId" in extra && extra.approvalId !== data.approvalId) throw Error("Wrong approval");

  return data;
}

// Onboarding is always administrator-only. A high-tier request belongs to
// the enrolled owner alone. Critical requests must also have another admin.
async function directoryFor(env: AuthEnv, steps: PlannedStep[], owner: string, tier: string) {
  const directory = await eligibleApprovers(env, steps);

  if (!onboarding(steps)) return directory;

  if ((tier !== "high" && tier !== "critical") || !directory.adminIds.includes(owner)) throw Error("Invalid onboarding authority");
  const adminIds = tier === "critical" ? directory.adminIds : [owner];

  return { adminIds, eligibleApproverIds: adminIds };
}

function matchSubject(subject: Subject, row: RequestRow, agent: { id: string; owner_user_id: string | null }, steps: PlannedStep[]) {
  if (subject.requestId !== row.id || subject.agentId !== agent.id || subject.planDigest !== row.digest ||
    subject.ownerId !== agent.owner_user_id || subject.tier !== row.tier || subject.expiresAt !== row.expires_at * 1000 ||
    Boolean(subject.onboarding) !== onboarding(steps)) throw Error("Stale plan");
}

function checkSubject(subject: Subject, row: RequestRow, agent: { id: string; owner_user_id: string | null }, steps: PlannedStep[]) {
  matchSubject(subject, row, agent, steps);

  if (subject.expiresAt <= Date.now()) throw Error("Stale plan");
}

async function checkDirectory(env: AuthEnv, subject: Subject, steps: PlannedStep[]) {
  const directory = await directoryFor(env, steps, subject.ownerId, subject.tier);

  if (JSON.stringify(subject.adminIds) !== JSON.stringify(directory.adminIds) ||
      JSON.stringify(subject.eligibleApproverIds) !== JSON.stringify(directory.eligibleApproverIds))
    throw Error("Stale directory");
}

// The original approval must be fresh to claim the registration. A staged
// authorization may outlive that proof window, but never the signed plan.
// Re-read the actual credentials and decisions, independent of login sessions.
async function checkVotes(env: AuthEnv, row: RequestRow, agentId: string, owner: string,
  eligible: string[], actor?: string) {
  const voters = await env.DB.prepare("SELECT d.user_id FROM nathan_agent_decisions d " +
    "JOIN passkey k ON k.userId=d.user_id AND k.credentialID=d.credential_id AND k.publicKey=d.credential_key " +
    "WHERE d.plan_id=? AND d.agent_id=? AND d.decision='approve' AND d.request_digest=? " +
    "AND d.decided_at BETWEEN max(?-900,unixepoch()-?) AND unixepoch()")
    .bind(row.id, agentId, row.digest, row.expires_at, actor ? 180 : 900).all<{ user_id: string }>();

  const people = new Set(voters.results.map(v => v.user_id));

  if ((actor && !people.has(actor)) || !people.has(owner) || people.size !== (row.tier === "critical" ? 2 : 1) ||
    Array.from(people).some(id => !eligible.includes(id))) throw Error("Insufficient onboarding votes");
}

export async function openPlan(env: AuthEnv, agent: { id: string; owner_user_id: string }, requestId: string,
  planDigest: string, tier: Subject["tier"], expiresAt: number, steps: PlannedStep[],
  beforeEnsure?: (subject: string | null) => Promise<void>): Promise<Binding> {
  if (!env.NATHAN_PLAN_PROVIDER && !env.NATHAN_PLAN_APPROVAL && !env.NATHAN_PLAN_SIGNING_KEY) {
    await beforeEnsure?.(null);

    return { approval_provider: "local", approval_ref: null, approval_snapshot: null };
  }

  if (!env.NATHAN_OPEN_APPROVAL_TENANT || env.NATHAN_PLAN_PROVIDER !== "openapproval") throw Error("Missing approval tenant");
  const { adminIds, eligibleApproverIds } = await directoryFor(env, steps, agent.owner_user_id, tier);

  if (!adminIds.length || (tier === "critical" && eligibleApproverIds.length < 2)) throw Error("Insufficient quorum");

  const subject: Subject = {
    issuer: new URL(env.NATHAN_ISSUER).origin, tenantId: env.NATHAN_OPEN_APPROVAL_TENANT, requestId, requestRevision: 1,
    agentId: agent.id, ownerId: agent.owner_user_id, planDigest, tier, expiresAt: expiresAt * 1000,
    eligibleApproverIds, adminIds
  };

  if (onboarding(steps)) subject.onboarding = true;

  const snapshot = JSON.stringify(subject);
  await beforeEnsure?.(snapshot);
  const record = await send(env, "ensure", subject, {});

  if (record.status !== "pending" || record.executionState !== "none" || record.dispatchAllowed) throw Error("Not a fresh gate");

  return { approval_provider: "openapproval", approval_ref: record.approvalId, approval_snapshot: snapshot };
}

function binding(env: AuthEnv, row: Binding) {
  if (row.approval_provider === "local" && row.approval_ref === null && row.approval_snapshot === null &&
    !env.NATHAN_PLAN_PROVIDER && !env.NATHAN_PLAN_APPROVAL && !env.NATHAN_PLAN_SIGNING_KEY) return null;

  if (row.approval_provider !== "openapproval" || !row.approval_ref) throw Error("Approval provider changed");

  const subject = Subject.parse(JSON.parse(row.approval_snapshot ?? ""));

  if (subject.issuer !== new URL(env.NATHAN_ISSUER).origin || subject.tenantId !== env.NATHAN_OPEN_APPROVAL_TENANT)
    throw Error("Approval tenant changed");

  return { subject, approvalId: row.approval_ref };
}

export async function claimPlan(env: AuthEnv, row: RequestRow,
  agent: { id: string; owner_user_id: string | null }, actorId: string, proof: Evidence & { verifiedAt: number }, steps: PlannedStep[],
  revalidate: () => Promise<boolean>): Promise<Claim | "pending" | null> {
  const bound = binding(env, row);

  if (!bound) {
    if (row.tier === "critical") throw Error("Critical requests require quorum");

    if (onboarding(steps) && (actorId !== agent.owner_user_id || row.tier !== "high" ||
        row.digest !== proof.requestDigest || row.expires_at * 1000 <= Date.now())) throw Error("Invalid onboarding authority");

    return null;
  }

  const { subject, approvalId } = bound;

  checkSubject(subject, row, agent, steps);

  if (subject.planDigest !== proof.requestDigest || !subject.eligibleApproverIds.includes(actorId)) throw Error("Stale plan");
  await checkDirectory(env, subject, steps);
  const status = await send(env, "status", subject, { approvalId });

  if (status.status !== "pending" || status.executionState !== "none" || status.dispatchAllowed || !await revalidate())
    throw Error("Stale approval");

  const decision = {
    actorId, kind: "human", choice: proof.choice, method: "passkey", userVerified: true, verifiedAt: proof.verifiedAt,
    requestDigest: proof.requestDigest, evidenceDigest: await sha256Hex(proof.challenge)
  };

  const vote = await send(env, "decide", subject, { approvalId, gateRevision: status.gateRevision, decision });

  if (vote.executionState !== "none" || vote.dispatchAllowed || vote.gateRevision <= status.gateRevision)
    throw Error("Invalid vote response");

  if (proof.choice === "deny") {
    if (vote.status !== "denied") throw Error("Denial not confirmed");

    return null;
  }

  if (vote.status === "pending" && row.tier === "critical" && await revalidate()) return "pending";

  if (vote.status !== "approved" || !await revalidate()) throw Error("Approval changed");
  await checkDirectory(env, subject, steps);

  if (subject.onboarding) {
    await checkVotes(env, row, agent.id, subject.ownerId, subject.adminIds, actorId);
  } else {
    const voters = await env.DB.prepare("SELECT d.user_id FROM nathan_agent_decisions d JOIN passkey k ON k.userId=d.user_id AND k.credentialID=d.credential_id " +
      "AND k.publicKey=d.credential_key WHERE d.plan_id=? AND d.decision='approve' AND d.request_digest=? AND d.decided_at BETWEEN unixepoch()-180 AND unixepoch()")
      .bind(row.id, row.digest).all<{ user_id: string }>();

    const people = new Set(voters.results.map(v => v.user_id));

    if (!people.has(actorId) || Array.from(people).some(id => !subject.eligibleApproverIds.includes(id)) ||
      (row.tier === "critical" && (people.size < 2 || !subject.adminIds.some(id => people.has(id))))) throw Error("Insufficient current votes");
  }

  const grant = await send(env, "claim", subject, { approvalId, gateRevision: vote.gateRevision });

  return dispatchPermit(bound, vote.gateRevision, grant);
}

function dispatchPermit(bound: Bound, revision: number, grant: z.infer<typeof Reply>["data"]): Claim {
  const now = Date.now();

  if (grant.status !== "approved" || grant.executionState !== "claimed" || !grant.dispatchAllowed ||
    !grant.permitId || !grant.claimId || !grant.permitExpiresAt || grant.gateRevision <= revision ||
    grant.permitExpiresAt <= now || grant.permitExpiresAt > bound.subject.expiresAt || grant.permitExpiresAt > now + 30000)
    throw Error("No fresh dispatch permit");

  return { ...bound, gateRevision: grant.gateRevision, claimId: grant.claimId, expiresAt: grant.permitExpiresAt };
}

/** Consume the registration claim while it is live. Staging never grants another write. */
export async function stagePlan(env: AuthEnv, claim: Claim, registrationDigest: string): Promise<Claim> {
  const { subject, approvalId, gateRevision, claimId } = claim;

  if (!subject.onboarding || subject.tier === "low" || claim.expiresAt <= Date.now() ||
    claim.expiresAt > subject.expiresAt || subject.issuer !== new URL(env.NATHAN_ISSUER).origin ||
    subject.tenantId !== env.NATHAN_OPEN_APPROVAL_TENANT) throw Error("Inactive onboarding claim");
  Digest.parse(registrationDigest);
  const staged = await send(env, "stage", subject, { approvalId, gateRevision, claimId, registrationDigest });

  if (staged.status !== "approved" || staged.executionState !== "staged" || staged.dispatchAllowed ||
    staged.claimId !== claimId || staged.registrationDigest !== registrationDigest || staged.readinessDigest ||
    staged.gateRevision <= gateRevision) throw Error("Registration staging refused");

  return { ...claim, gateRevision: staged.gateRevision };
}

/** Check staged authority before each credential handoff and again before activation. */
export async function checkStaged(env: AuthEnv, row: RequestRow & { claim_id: string | null },
  agent: { id: string; owner_user_id: string }, steps: PlannedStep[], registrationDigest: string) {
  if (!onboarding(steps) || row.expires_at * 1000 <= Date.now()) throw Error("Inactive onboarding plan");
  Digest.parse(registrationDigest);
  const bound = binding(env, row);

  if (!bound) {
    if (row.tier !== "high" || row.claim_id !== null) throw Error("Invalid local onboarding authority");
    const directory = await directoryFor(env, steps, agent.owner_user_id, row.tier);
    await checkVotes(env, row, agent.id, agent.owner_user_id, directory.adminIds);

    return null;
  }

  const { subject, approvalId } = bound;
  checkSubject(subject, row, agent, steps);
  const claimId = row.claim_id;

  if (!claimId) throw Error("No staged claim");
  const staged = await send(env, "status", subject, { approvalId });

  if (staged.status !== "approved" || staged.executionState !== "staged" || staged.dispatchAllowed ||
    staged.claimId !== claimId || staged.registrationDigest !== registrationDigest || staged.readinessDigest)
    throw Error("No matching staged registration");

  await checkDirectory(env, subject, steps);
  await checkVotes(env, row, agent.id, subject.ownerId, subject.adminIds);

  if (subject.expiresAt <= Date.now()) throw Error("Expired onboarding plan");

  return { bound, staged, claimId };
}

/** Only the activate response, never a status read or the first permit, can authorize activation. */
export async function claimActivation(env: AuthEnv, row: RequestRow & { claim_id: string | null },
  agent: { id: string; owner_user_id: string }, steps: PlannedStep[], registrationDigest: string, readinessDigest: string): Promise<Claim | null> {
  Digest.parse(readinessDigest);
  const authority = await checkStaged(env, row, agent, steps, registrationDigest);

  if (!authority) return null;
  const { bound, staged, claimId } = authority;
  const { subject, approvalId } = bound;

  const grant = await send(env, "activate", subject, {
    approvalId, gateRevision: staged.gateRevision, claimId, registrationDigest, readinessDigest
  });

  if (grant.claimId === claimId || grant.permitId === staged.permitId || grant.permitId === approvalId ||
    grant.registrationDigest !== registrationDigest || grant.readinessDigest !== readinessDigest)
    throw Error("Activation permit mismatch");

  return { ...dispatchPermit(bound, staged.gateRevision, grant), activation: { registrationDigest, readinessDigest } };
}

function matchActivation(reply: z.infer<typeof Reply>["data"], claimId: string, activation: Activation) {
  if (reply.status !== "approved" || reply.dispatchAllowed || reply.claimId !== claimId ||
    reply.registrationDigest !== activation.registrationDigest || reply.readinessDigest !== activation.readinessDigest)
    throw Error("Activation observation mismatch");
}

async function observe(env: AuthEnv, bound: Bound, claimId: string, receiptDigest: string, activation?: Activation) {
  if (bound.subject.onboarding && !activation) throw Error("Missing activation evidence");
  const observed = await send(env, "observe", bound.subject, { approvalId: bound.approvalId, claimId, receiptDigest });

  if (activation) matchActivation(observed, claimId, activation);

  if (observed.executionState !== "observed" || observed.receiptDigest !== receiptDigest) throw Error("Missing observation");
}

/** Settle a committed activation only. The original deadline fences dispatch,
 * while the ledger can still accept historical readback after that deadline. */
export async function reconcileObservation(env: AuthEnv, row: RequestRow & {
  claim_id: string | null; result: string | null; registration_digest?: string | null; readiness_digest?: string | null
}, agent: { id: string; owner_user_id: string }, steps: PlannedStep[]): Promise<void> {
  const bound = binding(env, row);

  if (!bound?.subject.onboarding || bound.subject.tier === "low" || !row.claim_id || !row.result)
    throw Error("Missing onboarding receipt");
  matchSubject(bound.subject, row, agent, steps);

  const activation = {
    registrationDigest: Digest.parse(row.registration_digest), readinessDigest: Digest.parse(row.readiness_digest)
  };

  const receiptDigest = await sha256Hex(row.result);
  const current = await send(env, "status", bound.subject, { approvalId: bound.approvalId });
  matchActivation(current, row.claim_id, activation);

  if (current.executionState === "observed" && current.receiptDigest === receiptDigest) return;

  if (current.executionState !== "claimed" || current.receiptDigest !== undefined) throw Error("Unconfirmed activation");
  await observe(env, bound, row.claim_id, receiptDigest, activation);
}

export async function settlePlan(env: AuthEnv, claim: Claim, completed: boolean, stored: string) {
  const { subject, approvalId, gateRevision, claimId } = claim;

  if (completed) await observe(env, claim, claimId, await sha256Hex(stored), claim.activation);
  else await send(env, "void", subject, { approvalId, gateRevision, claimId });
}


export async function voidPermit(env: AuthEnv, row: Binding & { id: string }, actor: string) {
  if (row.approval_provider !== "openapproval") return;

  try {
    const bound = binding(env, row);

    if (!bound || bound.subject.requestId !== row.id) throw Error("Missing binding");
    const { subject, approvalId } = bound;
    const current = await send(env, "status", subject, { approvalId });

    if (["denied", "expired", "voided"].includes(current.status) || current.executionState === "observed") return;
    const { gateRevision, claimId } = current;
    const result = await send(env, "void", subject, { approvalId, gateRevision, claimId });

    if (result.status !== "voided") throw Error("Revocation not confirmed");
  } catch {
    await audit(env, actor, "agent_plan", row.id, "permit_reconciliation_required");
  }
}

export async function revokeAgentPermits(env: AuthEnv, agentId: string, actor: string) {
  const rows = await env.DB.prepare("SELECT id,approval_provider,approval_ref,approval_snapshot FROM nathan_agent_plans " +
    "WHERE agent_id=? AND approval_provider='openapproval' AND state IN ('voided','running') AND expires_at>unixepoch()")
    .bind(agentId).all<Binding & { id: string }>();

  for (const row of rows.results) await voidPermit(env, row, actor);
}
