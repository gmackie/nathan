/** The second transaction of an approved plan has no browser session. It can
 * only activate the exact client committed by its first transaction. */
import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import type { Agent, PlanRow } from "./api.ts";
import { StoredSteps, readPlan, ownerIsAdmin } from "./api.ts";
import { audit } from "../admin-service.ts";
import { groupActorAssertion } from "../groups/commit-guard.ts";
import { currentStable } from "./stable.ts";
import { clientState, checkRegistration } from "./client-steps.ts";
import { forStep, planBatch, requirePlanAssertion, snapshotRows } from "./commit.ts";
import { onboarding, pinnedTarget } from "./onboarding-policy.ts";
import { planDigest, planTier, stepFingerprint } from "./plan-steps.ts";
import { claimActivation, checkStaged, reconcileObservation, stagePlan, voidPermit, type Claim } from "./permits.ts";
import { sha256Hex } from "./proofs.ts";

type Plan = PlanRow & {
  agent_id: string; generation: number; decided_by: string; claim_id: string | null; activation_claim: string | null;
  observation_pending: number; approval_provider: string; approval_ref: string | null; approval_snapshot: string | null;
};

const refusal = (status: number) => Response.json({ error: "Onboarding unavailable" }, { status, headers: { "Cache-Control": "no-store" } });
const load = (env: AuthEnv, id: string) => env.DB.prepare("SELECT * FROM nathan_agent_plans WHERE id=?").bind(id).first<Plan>();

const Receipt = z.object({ index: z.literal(0), outcome: z.literal("succeeded"), result: z.object({
  created: z.literal(true), disabled: z.literal(true), clientId: z.string(), issuer: z.string(), registration: z.string(),
  handoff: z.object({ id: z.string(), receiptId: z.string().optional(), keyThumbprint: z.string(), expiresAt: z.int() })
}) });

const reference = z.string().regex(/^[\w.-]{1,128}$/);

const Authorization = z.strictObject({
  delivered: z.literal(true), authorized: z.literal(true), readyToDeploy: z.literal(true),
  deliveryId: reference, authorizationId: reference, observedAt: z.int()
});

const Evidence = z.strictObject({
  delivered: z.literal(true), authorized: z.literal(true), deployed: z.literal(true), healthy: z.literal(true),
  deliveryId: reference, deploymentId: reference,
  observedAt: z.int()
});

/** Every setup mutation, including the registration reservation and privileged
 * grant, rechecks all voters and their exact decision credentials at commit. */
export async function guardOnboardingVoters(scoped: AuthEnv, p: { id: string; digest: string; tier: string }, agentId: string, owner: string) {
  // Decisions are unique per plan and person. A passkey lookup can match more
  // than one row, so it must only establish that the original key still exists.
  const votes = await snapshotRows(scoped, "SELECT d.user_id,d.credential_id,d.credential_key AS publicKey,d.challenge FROM nathan_agent_decisions d " +
    "WHERE d.plan_id=? AND d.agent_id=? AND d.request_digest=? AND d.decision='approve' AND EXISTS (" +
    "SELECT 1 FROM passkey k WHERE k.userId=d.user_id AND k.credentialID=d.credential_id AND k.publicKey=d.credential_key) " +
    "ORDER BY d.user_id", p.id, agentId, p.digest);

  const voters = new Set(votes.map(v => v.user_id));

  if (voters.size !== (p.tier === "critical" ? 2 : 1) || !voters.has(owner))
    throw Error("Missing owner or quorum");

  for (const vote of votes) {
    const userId = String(vote.user_id);

    if (!await ownerIsAdmin(scoped, userId)) throw Error("Revoked voter");
    requirePlanAssertion(scoped, groupActorAssertion(scoped, { userId, admin: true }, ""));
  }

  return votes;
}

async function snapshot(env: AuthEnv, p: Plan, deadline: number) {
  const steps = StoredSteps.parse(JSON.parse(p.steps));
  const index = steps.length - 2;
  const enabling = steps[index];
  const activation = steps[index + 1];
  const target = pinnedTarget(env, activation.arguments);

  if (!onboarding(steps) || !p.submission_digest || !p.result || !p.decided_by || p.state !== "running" ||
      !env.NATHAN_ONBOARDING || env.NATHAN_AGENTS_ENABLED !== "true" || env.NATHAN_MCP_WRITE_ENABLED !== "true" ||
      p.expires_at * 1000 <= Date.now() || !await currentStable(env, p.agent_id) ||
      p.tier !== planTier(steps) || p.digest !== await planDigest(p.id, p.agent_id, p.summary, steps))
    throw Error("Stale plan");

  const receipts = z.array(z.json()).length(index).parse(JSON.parse(p.result));
  const { result } = Receipt.parse(receipts[0]);
  const { clientId, handoff } = result;
  const scoped = forStep(env, p.decided_by, target.ownerId, { planId: p.id, index, fingerprint: enabling.fingerprint }, null, deadline);

  if (result.issuer !== target.issuer || result.registration !== target.app + "/" + target.stage ||
      target.keyThumbprint !== handoff.keyThumbprint || await checkRegistration(scoped, steps[0].arguments) ||
      await stepFingerprint(scoped, activation.tool, activation.arguments) !== activation.fingerprint ||
      await stepFingerprint(scoped, enabling.tool, enabling.arguments) !== enabling.fingerprint)
    throw Error("Reviewed scope changed");

  const [bound] = await snapshotRows(scoped,
    "SELECT o.revision,o.handoff_id,r.claim_token,r.linked_at,r.requested_by,a.owner_user_id,a.jkt,a.host,a.generation,a.stable_generation " +
    "FROM nathan_agent_onboarding o JOIN nathan_agent_client_revisions v ON o.client_id=v.client_id AND o.revision=v.revision " +
    "JOIN nathan_mcp_client_registrations r ON r.client_id=o.client_id JOIN oauthClient c ON c.clientId=o.client_id " +
    "JOIN nathan_agent_plans p ON p.id=o.plan_id JOIN nathan_agents a ON a.id=p.agent_id AND p.generation=a.generation " +
    "WHERE o.plan_id=? AND o.client_id=? AND o.handoff_id=? AND r.registration_key=? AND r.purpose='sign-in' AND o.app_id=? " +
    "AND c.disabled=1 AND c.requirePKCE=1 AND c.userId=p.decided_by AND r.requested_by=p.decided_by " +
    "AND r.studio_enable_required=1 AND r.studio_enable_reasons='fleet_setup' AND r.studio_enable_previous_redirects IS NULL " +
    "AND a.state='active' AND a.pending_grant_ref IS NULL AND o.readiness_digest IS NULL " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_client_apps WHERE client_id=c.clientId) " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_client_principals WHERE client_id=c.clientId) " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_mcp_service_clients WHERE client_id=c.clientId)", p.id, clientId, handoff.id, result.registration, target.app);

  if (!bound || bound.owner_user_id !== target.ownerId) throw Error("Registration changed");

  const votes = await guardOnboardingVoters(scoped, p, p.agent_id, target.ownerId);
  const grants = [];

  for (const step of steps.slice(1, index)) {
    const a = step.arguments;

    const rows = await snapshotRows(scoped, "SELECT g.id,u.id AS principal,u.emailVerified,u.role,u.banned,r.*,m.permission_key " +
      "FROM nathan_rbac_grants g JOIN user u ON u.id=g.principal_id JOIN nathan_rbac_roles r ON r.app_id=g.app_id AND r.key=g.role_key " +
      "LEFT JOIN nathan_rbac_role_permissions m ON m.app_id=r.app_id AND m.role_key=r.key " +
      "WHERE g.app_id=? AND g.role_key=? AND g.principal_type='user' AND lower(u.email)=? ORDER BY g.id,m.permission_key",
      target.app, String(a.role), String(a.email).trim().toLowerCase());

    if (!rows.length || rows[0].banned === 1 || rows[0].emailVerified !== 1) throw Error("Role grant changed");
    grants.push(rows);
  }

  const client = await clientState(scoped, clientId);

  const registrationDigest = await sha256Hex(JSON.stringify(["nathan.onboarding.v1", p.id, p.digest, p.agent_id, p.expires_at,
    p.result, p.submission_digest, p.claim_id, target, bound, client, grants, votes]));

  return { scoped, steps, target, receipts, clientId, handoff, registrationDigest, index };
}

export async function stageOnboarding(env: AuthEnv, planId: string, claim: Claim | null) {
  const p = await load(env, planId);

  if (!p || p.registration_digest || p.claim_id !== (claim?.claimId ?? null)) throw Error("Missing initial claim");
  const { scoped, registrationDigest } = await snapshot(env, p, claim?.expiresAt ?? p.expires_at * 1000);

  if (claim) await stagePlan(env, claim, registrationDigest);

  const [staged] = await planBatch(scoped, [
    env.DB.prepare("UPDATE nathan_agent_plans SET registration_digest=? WHERE id=? AND state='running' AND claim_id IS ? " +
      "AND digest=? AND steps=? AND result=? AND registration_digest IS NULL")
      .bind(registrationDigest, planId, p.claim_id, p.digest, p.steps, p.result),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_plan',?,'awaiting_readiness' WHERE changes()=1")
      .bind(crypto.randomUUID(), p.decided_by, planId + " registration=" + registrationDigest)
  ]);

  if (!staged.meta.changes) throw Error("Staging failed");
}

type Snapshot = Awaited<ReturnType<typeof snapshot>>;

/** Even locally stored onboarding envelopes require the enrolled agent. Recheck
 * the same activation snapshot and bind the single pickup to this generation. */
export async function pickupOnboarding(env: AuthEnv, agent: Agent, handoff: string, checkOnly = false): Promise<Response | AuthEnv | null> {
  const record = await env.DB.prepare("SELECT plan_id FROM nathan_agent_onboarding WHERE handoff_id=?")
    .bind(handoff).first<{ plan_id: string }>();

  if (!record) return null;
  const p = await load(env, record.plan_id);

  if (!p || p.agent_id !== agent.id || p.generation !== agent.generation || !p.registration_digest || p.activation_claim)
    return refusal(404);
  const current = await snapshot(env, p, p.expires_at * 1000);

  if (current.registrationDigest !== p.registration_digest || current.handoff.id !== handoff ||
    current.handoff.expiresAt * 1000 <= Date.now()) return refusal(404);
  await checkStaged(env, p, agent, current.steps, current.registrationDigest);
  requirePlanAssertion(current.scoped, {
    sql: "EXISTS(SELECT 1 FROM nathan_agent_plans WHERE id=? AND activation_claim IS NULL AND registration_digest=? " +
      "AND digest=? AND result=? AND steps=? AND unixepoch()<?)",
    params: [p.id, current.registrationDigest, p.digest, p.result, p.steps, current.handoff.expiresAt]
  });

  if (checkOnly) {
    const { keyThumbprint, app, stage, destination, childIssuer } = current.target;

    await planBatch(current.scoped, [env.DB.prepare("SELECT 1")]);

    return Response.json({ clientId: current.clientId, keyThumbprint, registration: app + "/" + stage, destination, childIssuer },
      { headers: { "Cache-Control": "no-store" } });
  }

  // Continue through the signed vault protocol when that was the deposit route.
  if (current.handoff.receiptId) {
    if (!env.LLAVERO_HANDOFFS || !env.NATHAN_LLAVERO_TENANT || !env.NATHAN_LLAVERO_SIGNING_KEY) return refusal(404);

    return current.scoped;
  }

  if (env.LLAVERO_HANDOFFS || env.NATHAN_LLAVERO_SIGNING_KEY || env.NATHAN_LLAVERO_TENANT) return refusal(404);

  const [removed] = await planBatch<{ clientId: string; keyThumbprint: string; sealed: string }>(current.scoped, [
    env.DB.prepare("DELETE FROM nathan_mcp_secret_handoffs WHERE id=? AND client_id=? AND key_thumbprint=? AND expires_at>unixepoch() " +
      "RETURNING client_id AS clientId,key_thumbprint AS keyThumbprint,sealed")
      .bind(handoff, current.clientId, current.target.keyThumbprint),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'mcp_secret_handoff',?,'picked_up' WHERE changes()=1")
      .bind(crypto.randomUUID(), "agent:" + agent.id, current.clientId + " plan=" + p.id),
    env.DB.prepare("UPDATE nathan_agent_onboarding SET picked_up_at=unixepoch() WHERE handoff_id=? AND changes()=1").bind(handoff)
  ]);

  return removed.results.length === 1 ? Response.json(removed.results[0], { headers: { "Cache-Control": "no-store" } }) : refusal(404);
}

// This private binding reads independent delivery and release records. Never
// fetch a caller URL, accept agent-supplied receipts or treat pickup as delivery.
async function readiness(env: AuthEnv, p: Plan, s: Snapshot, agent: Agent) {
  const { target, registrationDigest, clientId, handoff } = s;

  const input = { ...target, planId: p.id, planDigest: p.digest, registrationDigest, clientId,
    handoffId: handoff.id, agentId: p.agent_id, generation: p.generation, nonce: crypto.randomUUID() };

  if (!env.NATHAN_ONBOARDING) throw Error("No readiness service");

  const response = await env.NATHAN_ONBOARDING.fetch(new Request("https://onboarding.internal/v1/readiness", {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(8000), headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input)
  })).catch(() => null);

  // No write has been attempted. A transport failure can be retried with a
  // fresh nonce while an explicit negative decision stops this plan.
  if (!response || [502, 503, 504].includes(response.status)) return "unavailable" as const;

  if (response.status !== 200) throw Error("Missing release evidence");
  // Headers can arrive before an interruption. Only a transport failure is
  // retryable. A complete reply with malformed or negative evidence stops here.
  const body = await response.text().catch(() => null);

  if (body === null) return "unavailable" as const;
  const data = z.record(z.string(), z.json()).parse(JSON.parse(body));

  if (data.status === "pending" && Object.keys(data).length === 1) return null;

  const dispatch = data.status === "deployable";

  if (!dispatch && data.status !== "ready") throw Error("Readiness refused");
  delete data.status;

  for (const [key, value] of Object.entries(input)) {
    if (data[key] !== value) throw Error("Wrong release target");
    delete data[key];
  }

  if (dispatch) {
    const permit = Authorization.parse(data);
    const expires = Math.min(p.expires_at * 1000, permit.observedAt + 30000);

    if (permit.observedAt > Date.now() || expires <= Date.now()) throw Error("Stale release authorization");
    await checkStaged(env, p, agent, s.steps, registrationDigest);
    const fresh = await snapshot(env, p, expires);

    if (fresh.registrationDigest !== registrationDigest) throw Error("Changed before deployment");

    // The provider owns the actual release permit and must atomically check
    // it against the same target. An uncertain reply can only be read back.
    const [reserved] = await planBatch(fresh.scoped, [
      env.DB.prepare("UPDATE nathan_agent_onboarding SET release_authorization=?,delivery_id=? " +
        "WHERE plan_id=? AND release_authorization IS NULL AND picked_up_at IS NOT NULL AND EXISTS " +
        "(SELECT 1 FROM nathan_agent_plans WHERE id=? AND registration_digest=? AND activation_claim IS NULL)")
        .bind(permit.authorizationId, permit.deliveryId, p.id, p.id, registrationDigest),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
        "SELECT ?,?,'agent_plan',?,'deployment_requested' WHERE changes()=1").bind(crypto.randomUUID(), p.decided_by, p.id)
    ]);

    if (!reserved.meta.changes) return null;

    const receipt = await env.NATHAN_ONBOARDING.fetch(new Request("https://onboarding.internal/v1/deploy", {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(8000), headers: { "Content-Type": "application/json", "Idempotency-Key": registrationDigest },
      body: JSON.stringify({ ...input, ...permit, expiresAt: expires })
    })).catch(() => null);

    if (receipt && receipt.status !== 202) throw Error("Deployment refused");

    return null;
  }

  const proof = Evidence.parse(data);

  if (proof.observedAt > Date.now() || proof.observedAt < Date.now() - 30000) throw Error("Stale readback");

  return { ...proof, digest: await sha256Hex(JSON.stringify([input, proof])) };
}

async function activate(env: AuthEnv, p: Plan, s: Snapshot, proof: Exclude<Awaited<ReturnType<typeof readiness>>, null | "unavailable">, claim: Claim | null) {
  const { target, scoped, clientId, steps, index, receipts } = s;
  const actor = p.decided_by;

  const finished = JSON.stringify([...receipts,
    { index, outcome: "succeeded", result: { id: target.app, enabled: true } },
    { index: index + 1, outcome: "succeeded", result: { clientId, disabled: false, deliveryId: proof.deliveryId, deploymentId: proof.deploymentId } }
  ]);

  const change = (action: string, subject: string, outcome: string) => env.DB.prepare(
    "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)"
  ).bind(crypto.randomUUID(), actor, action, subject, outcome);

  const writes = [
    env.DB.prepare("UPDATE nathan_agent_onboarding SET readiness_digest=?,delivery_id=?,deployment_id=? WHERE plan_id=? AND readiness_digest IS NULL")
      .bind(proof.digest, proof.deliveryId, proof.deploymentId, p.id),
    env.DB.prepare("UPDATE oauthClient SET disabled=0 WHERE clientId=? AND disabled=1").bind(clientId),
    env.DB.prepare("UPDATE nathan_mcp_client_registrations SET studio_enable_required=0,studio_enable_reasons=NULL WHERE client_id=?").bind(clientId),
    env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE client_id=?").bind(clientId),
    env.DB.prepare("UPDATE nathan_applications SET enabled=1,updated_at=unixepoch() WHERE id=? AND enabled=0").bind(target.app),
    env.DB.prepare("INSERT INTO nathan_rbac_changes(kind,app_id,detail,actor) VALUES ('app.enabled',?,'{}',?)").bind(target.app, actor),
    change("application_enable", target.app, "succeeded"),
    change("oauth_client_enable_approval", clientId + " plan=" + p.id, "approved"),
    ...steps.slice(index).map((step, i) => change("mcp_write", step.tool + " plan=" + p.id + " agent:" + p.agent_id +
      " index=" + (index + i) + " fingerprint=" + step.fingerprint, "succeeded_agent_plan")),
    change("agent_plan", p.id + " readiness=" + proof.digest, "completed"),
    env.DB.prepare("UPDATE nathan_agent_plans SET state='completed',claim_id=?,result=?,observation_pending=? WHERE id=?")
      .bind(claim?.claimId ?? null, finished, claim ? 1 : 0, p.id)
  ];

  await planBatch(scoped, writes);
}

/** An interrupted observation only permits readback of the committed effects.
 * It can never call the deployment service or request another activation. */
async function observe(env: AuthEnv, p: Plan, agent: Agent) {
  const receipt = await env.DB.prepare("SELECT readiness_digest FROM nathan_agent_onboarding WHERE plan_id=?")
    .bind(p.id).first<{ readiness_digest: string }>();

  if (!receipt?.readiness_digest || !p.result || !p.claim_id || !p.registration_digest || p.state !== "completed" ||
    !p.observation_pending) throw Error("Missing activation receipt");
  const steps = StoredSteps.parse(JSON.parse(p.steps));

  if (await planDigest(p.id, p.agent_id, p.summary, steps) !== p.digest) throw Error("Changed observation subject");
  await reconcileObservation(env, { ...p, registration_digest: p.registration_digest, readiness_digest: receipt.readiness_digest }, agent, steps);
  await env.DB.batch([
    env.DB.prepare("UPDATE nathan_agent_plans SET observation_pending=0 WHERE id=? AND state='completed' AND claim_id=? " +
      "AND result=? AND digest=? AND observation_pending=1").bind(p.id, p.claim_id, p.result, p.digest),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_plan',?,'observed' WHERE changes()=1")
      .bind(crypto.randomUUID(), p.decided_by, p.id)
  ]);
}

export async function resumeOnboarding(env: AuthEnv, agent: Agent, planId: string): Promise<Response> {
  if (env.NATHAN_MCP_WRITE_ENABLED !== "true" || env.NATHAN_AGENTS_ENABLED !== "true") return refusal(403);
  const p = await load(env, planId);

  if (!p || p.agent_id !== agent.id || !p.submission_digest || p.generation !== agent.generation) return refusal(404);

  if (p.state === "completed" && p.observation_pending) {
    try { await observe(env, p, agent); }
    catch { return refusal(503); }

    return readPlan(env, agent, planId);
  }

  if (p.state !== "running" || !p.registration_digest || p.activation_claim || p.expires_at * 1000 <= Date.now())
    return readPlan(env, agent, planId);
  const lease = crypto.randomUUID();
  let claimed = false;

  try {
    const initial = await snapshot(env, p, p.expires_at * 1000);

    if (initial.registrationDigest !== p.registration_digest || initial.target.ownerId !== agent.owner_user_id)
      throw Error("Registration drift");

    const picked = await env.DB.prepare("SELECT 1 FROM nathan_agent_onboarding WHERE plan_id=? AND picked_up_at IS NOT NULL")
      .bind(p.id).first();

    if (!picked) return readPlan(env, agent, planId);
    const proof = await readiness(env, p, initial, agent);

    if (proof === "unavailable") return readPlan(env, agent, planId, refusal(503));

    if (!proof) return readPlan(env, agent, planId);

    const locked = await env.DB.prepare("UPDATE nathan_agent_plans SET activation_claim=? WHERE id=? AND state='running' AND " +
      "activation_claim IS NULL AND registration_digest=? AND expires_at>unixepoch()")
      .bind(lease, p.id, p.registration_digest).run();

    if (!locked.meta.changes) return readPlan(env, agent, planId);
    claimed = true;
    const claim = await claimActivation(env, p, agent, initial.steps, initial.registrationDigest, proof.digest);
    const deadline = Math.min(p.expires_at * 1000, claim?.expiresAt ?? Infinity, proof.observedAt + 30000);
    const fresh = await snapshot(env, p, deadline);

    if (fresh.registrationDigest !== p.registration_digest) throw Error("Concurrent change");

    const [live] = await snapshotRows(fresh.scoped, "SELECT id,steps,digest,result,claim_id,registration_digest,activation_claim,approval_snapshot,approval_ref,approval_provider " +
      "FROM nathan_agent_plans WHERE id=? AND state='running' AND activation_claim=?", p.id, lease);

    if (!live || live.steps !== p.steps || live.digest !== p.digest || live.result !== p.result || live.claim_id !== p.claim_id ||
        live.registration_digest !== p.registration_digest || live.approval_ref !== p.approval_ref ||
        live.approval_snapshot !== p.approval_snapshot || live.approval_provider !== p.approval_provider)
      throw Error("Plan changed");

    const [delivery] = await snapshotRows(fresh.scoped,
      "SELECT delivery_id,release_authorization FROM nathan_agent_onboarding WHERE plan_id=? AND picked_up_at IS NOT NULL", p.id);

    if (!delivery || (delivery.delivery_id !== null && delivery.delivery_id !== proof.deliveryId)) throw Error("Delivery changed");
    await activate(env, p, fresh, proof, claim);

    if (claim) {
      const saved = await load(env, p.id);

      if (!saved || saved.claim_id !== claim.claimId) throw Error("Activation readback failed");
      await observe(env, saved, agent);
    }
  } catch {
    const [stopped] = await env.DB.batch([
      env.DB.prepare("UPDATE nathan_agent_plans SET state='stopped' WHERE id=? AND state='running' AND activation_claim IS ? AND expires_at>unixepoch()")
        .bind(planId, claimed ? lease : null),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_plan',?,'activation_stopped' WHERE changes()=1")
        .bind(crypto.randomUUID(), p.decided_by, p.id)
    ]);

    if (stopped.meta.changes) await voidPermit(env, p, p.decided_by);
    else {
      // The deadline can pass during readiness or permit I/O. Let the same
      // transaction as a status read expire and audit the interrupted setup.
      const current = await load(env, planId);

      if (current?.state === "expired" || current?.state === "running") return readPlan(env, agent, planId);

      if (claimed) await audit(env, p.decided_by, "agent_plan", planId, "permit_reconciliation_required").catch(() => {});
    }

    return refusal(409);
  }

  return readPlan(env, agent, planId);
}
