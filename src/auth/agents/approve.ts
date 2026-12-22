import { mayReview, onboarding, validateOnboarding } from "./onboarding-policy.ts";
import { guardOnboardingVoters, stageOnboarding } from "./onboarding.ts";
import { grantDescription, issueInitialGrant } from "./grant-issuer.ts";
import { activateStable, checkStableReview, currentStable } from "./stable.ts";
import { claimPlan, quorumDeadline, settlePlan, voidPermit } from "./permits.ts";
import { adminAssurance } from "../bootstrap.ts";
import type { createAuth } from "../instance.ts";
import { appOwnerAssertion, ownedApp, eligibleApprovers } from "./authority.ts";
import { forStep } from "./commit.ts";
/**
 * /approve/agent/<token> and /approve/plan/<token>: a person approves an agent's enrollment or plan
 * with a fresh passkey (docs/agents.md).
 *
 * A current, verified administrator session can inspect the request. A separate
 * WebAuthn assertion binds one decision to this request, its digest and session.
 * The approval row, credential counter, evidence and audit change together.
 *
 * Initial setup runs under the approving administrator's verified session.
 * Conditional activation resumes only through the staged approval and independent release checks.
 * Each target fingerprint is recomputed immediately before its write. The first mismatch,
 * refusal or error stops the plan. The agent never holds the authority that runs it.
 */
import type { AuthEnv } from "../env.ts";
import { browserOrigin, mayUseAdminSurface } from "../env.ts";
import { audit } from "../admin-service.ts";
import { approver } from "../client-approval-page.ts";
import { readBoundedText } from "../bounded-body.mjs";
import { optionsFor, verifyDecision, type Evidence, type Signer } from "./decision.ts";
import { STEP_UP_SECONDS } from "../client-approval.ts";
import { constantTimeEqual } from "../../shared/security.mjs";
import { legacyMcpResource } from "../mcp-endpoints.ts";
import { runPlanStep } from "../mcp.ts";
import { z } from "zod";
import { agentsEnabled, ENROLL_APPROVAL_PATH, ownerIsAdmin, PLAN_APPROVAL_PATH, StoredSteps } from "./api.ts";
import type { Json } from "./json.ts";
import { approvalCode, effectiveTier, planDigest, planTier, stepFingerprint, stepRefusal } from "./plan-steps.ts";
import { b64url, sha256Hex } from "./proofs.ts";
import { agentStepUpPage, enrollDetailsPage, outcomePage, planDetailsPage } from "./pages.tsx";

const TOKEN = /^[A-Za-z0-9_-]{43}$/;
const GONE = "This approval link has expired, was already used, or was replaced. Ask the agent for a new one.";
const invalidDecision = () => outcomePage("Passkey required", "Reopen the link and confirm this decision with your own passkey.", false, 403);

/** A tool's answer that only asked for a person's approval link (nathan_client_set_disabled on a Studio-only client). */
const ApprovalOnly = z.object({ approvalRequired: z.literal(true) });

type Outcome = { index: number; outcome: "succeeded" | "stopped" | "failed"; reason?: string; error?: string; result?: Json };

type Who = Signer & { email: string };

const Reason = z.string().trim().min(1).max(300).regex(/^[^\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]+$/u);

// The signed reason stays on the decision row. The audit points to that row
// without copying potentially sensitive incident notes to other surfaces.
function emergencyReference(who: Who, proof: Evidence) {
  return who.emergencyReason && proof.choice === "approve" ? " emergency=" + proof.challenge : "";
}

export type ApprovalRow = { stable_expected_generation?: number | null; initial_grant?: string | null; kind: "enroll" | "plan"; agent_id: string; plan_id: string | null; created_at: number; expires_at: number };

export type AgentRow = { id: string; name: string; host: string; jkt: string; state: string; owner_user_id: string | null };

async function csrfFor(env: AuthEnv, sessionId: string, digest: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("nathan-agent-approval:" + sessionId + ":" + digest))));
}

/** All statements run inside one D1 batch. Only a fresh transition emits an audit row. */
function decision(env: AuthEnv, digest: string, who: Who, proof: Evidence, agent: AgentRow, expectedGeneration: number | null = null) {
  const guard = "EXISTS(SELECT 1 FROM nathan_agent_approvals o JOIN nathan_agent_decisions d USING(token_digest) " +
    "WHERE o.token_digest=?1 AND d.user_id=?2 AND d.challenge=?3)";

  const statement = (sql: string, ...extra: unknown[]) => env.DB.prepare(sql).bind(digest, who.userId, proof.challenge, ...extra);

  const useEvidence = statement(
    "INSERT OR IGNORE INTO nathan_agent_decisions(token_digest,user_id,challenge,request_digest,agent_id,plan_id,decision,credential_id,assertion,channel,emergency_reason,initial_grant,stable_expected_generation,credential_key) " +
    "SELECT ?1,?2,?3,?4,o.agent_id,o.plan_id,?5,?6,?7,?19,?20,o.initial_grant,o.stable_expected_generation,?8 FROM nathan_agent_approvals o JOIN nathan_agents a ON a.id=o.agent_id " +
    "JOIN passkey k ON k.userId=?2 AND k.credentialID=?6 AND k.publicKey=?8 AND k.counter=?9 " +
    "JOIN nathan_admin_assurance v ON v.user_id=?2 AND v.session_id=?10 AND v.verified_at=?11 AND v.method='passkey' " +
    "WHERE o.token_digest=?1 AND o.expires_at>unixepoch() AND ?12 BETWEEN max(o.created_at,unixepoch()-180) AND unixepoch() " +
    "AND v.verified_at BETWEEN unixepoch()-?13 AND unixepoch() AND a.id=?14 AND a.jkt=?15 AND a.host=?16 AND a.name=?17 AND a.owner_user_id IS ?18 " +
    "AND ((o.kind='enroll' AND a.state='pending' AND o.stable_expected_generation IS ?21) OR (o.kind='plan' AND a.state='active' AND EXISTS " +
    "(SELECT 1 FROM nathan_agent_plans p WHERE p.id=o.plan_id AND p.agent_id=a.id AND p.generation=a.generation " +
    "AND p.digest=?4 AND p.state='pending' AND coalesce(p.quorum_expires_at,p.expires_at)>unixepoch())))",
    proof.requestDigest, proof.choice, proof.credential, proof.assertion, proof.key, proof.counter, who.sessionId, who.verifiedAt,
    proof.issued, STEP_UP_SECONDS, agent.id, agent.jkt, agent.host, agent.name, agent.owner_user_id, who.native ? "native" : "browser",
    proof.choice === "approve" ? who.emergencyReason ?? null : null, expectedGeneration);

  const counter = statement("UPDATE passkey SET counter=?4 WHERE credentialID=?5 AND userId=?2 AND changes()=1 AND " + guard, proof.nextCounter, proof.credential);
  const settle = statement("DELETE FROM nathan_agent_approvals WHERE token_digest=?1 AND " + guard);

  return { guard, statement, useEvidence, counter, settle };
}

async function form(request: Request): Promise<URLSearchParams | null> {
  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded") return null;
  const raw = await readBoundedText(request, 16384);

  return raw === null ? null : new URLSearchParams(raw);
}

const agentView = (a: AgentRow) => ({ agentId: a.id, name: a.name, host: a.host, jkt: a.jkt });

export async function handleAgentApproval(request: Request, env: AuthEnv, auth: any): Promise<Response> {
  if (request.headers.has("Authorization") || request.headers.has("DPoP")) return invalidDecision();

  if (request.method !== "GET" && request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "GET, POST" } });
  const url = new URL(request.url);
  const enrollPath = url.pathname.startsWith(ENROLL_APPROVAL_PATH);
  const token = url.pathname.slice((enrollPath ? ENROLL_APPROVAL_PATH : PLAN_APPROVAL_PATH).length);

  if (!agentsEnabled(env) || !mayUseAdminSurface(env) || !TOKEN.test(token)) return outcomePage("Not found", "There is no approval here.", false, 404);

  if (request.method === "POST" && (request.headers.get("Origin") !== browserOrigin(env) || request.headers.get("Sec-Fetch-Site") === "cross-site"))
    return outcomePage("Request refused", "Decide on this page only. Nothing was changed.", false, 403);

  const what = enrollPath ? "enroll it so it can act for you" : "approve a plan of administrator changes";
  const visitor = await approver(request, env, auth);

  if (visitor.kind === "not_admin") return outcomePage("Administrator required", "Only an allowlisted Nathan administrator can decide this. Nothing was changed.", false, 403);

  if (visitor.kind === "enrollment") return outcomePage("Finish administrator setup", "Enroll the authenticators your installation requires under Account security, then open this link again.", false, 403);

  if (visitor.kind !== "ok") return request.method === "GET" ? agentStepUpPage(what)
    : outcomePage("Confirm it's you first", "Each decision needs its own passkey confirmation, made after the request. Open the link again. Nothing was changed.", false, 403);
  const who: Who = { ...visitor, emergencyReason: env.NATHAN_MCP_REQUIRE_AGENT_PLANS === "true" ? "" : undefined };

  const digest = await sha256Hex(token);
  const row = await env.DB.prepare("SELECT kind,agent_id,plan_id,created_at,expires_at,initial_grant,stable_expected_generation FROM nathan_agent_approvals WHERE token_digest=?").bind(digest).first<ApprovalRow>();

  if (!row || row.kind !== (enrollPath ? "enroll" : "plan") || row.expires_at <= Math.floor(Date.now() / 1000)) {
    if (row && row.expires_at <= Math.floor(Date.now() / 1000)) await env.DB.prepare("DELETE FROM nathan_agent_approvals WHERE token_digest=?").bind(digest).run();

    return outcomePage("Approval unavailable", GONE, false, 410);
  }

  const agent = await env.DB.prepare("SELECT id,name,host,jkt,state,owner_user_id FROM nathan_agents WHERE id=?").bind(row.agent_id).first<AgentRow>();

  if (!agent) return outcomePage("Approval unavailable", GONE, false, 410);
  const csrf = await csrfFor(env, who.sessionId, digest);

  let input: URLSearchParams | null = null;

  if (request.method === "POST") {
    input = await form(request);

    if (!input) return outcomePage("Request refused", "The form was malformed. Nothing was changed.", false, 400);

    if (!constantTimeEqual(input.get("csrf") ?? "", csrf)) return outcomePage("Request refused", "This page expired; open the link again. Nothing was changed.", false, 403);
    const choice = input.get("decision");

    if (input.getAll("decision").length !== 1) return invalidDecision();

    if (who.emergencyReason !== undefined && (choice === "preview" || choice === "approve")) {
      const reason = Reason.safeParse(input.get("reason"));

      if (!reason.success || input.getAll("reason").length !== 1 || (choice === "approve" && input.get("reason") !== reason.data))
        return outcomePage("Emergency reason required", "Enter a brief reason on one line, up to 300 characters.", false, 400);

      who.emergencyReason = reason.data;
      // Preview runs the usual target and eligibility checks, then renders a
      // challenge for the reason. It cannot sign, spend or change the request.

      if (choice === "preview") input = null;
    } else if (choice !== "approve" && choice !== "deny")
      return outcomePage("Request refused", "Choose Approve or Deny. Nothing was changed.", false, 400);
  }

  return enrollPath ? enrollment(request, env, who, digest, row, agent, csrf, url.pathname, input)
    : plan(request, env, auth, who, digest, row, agent, csrf, url.pathname, input);
}

export async function enrollmentDigest(env: AuthEnv, agent: AgentRow, row: ApprovalRow) {
  const expected = row.stable_expected_generation ?? null;
  await checkStableReview(env, agent, expected);

  return sha256Hex(JSON.stringify(["nathan-enroll-v2", new URL(env.NATHAN_ISSUER).origin, agentView(agent), agent.owner_user_id,
    row.created_at, row.expires_at, row.initial_grant ?? null, expected]));
}

/** Called only after the mobile audience, account, session and approval have been verified. */
export function decideFromMobile(request: Request, env: AuthEnv, auth: ReturnType<typeof createAuth>, who: Who,
  row: ApprovalRow, agent: AgentRow, digest: string, input: URLSearchParams) {
  return row.kind === "enroll" ? enrollment(request, env, who, digest, row, agent, "", "", input)
    : plan(request, env, auth, who, digest, row, agent, "", "", input);
}

async function enrollment(request: Request, env: AuthEnv, who: Who, digest: string, row: ApprovalRow, agent: AgentRow, csrf: string, action: string,
  input: URLSearchParams | null): Promise<Response> {
  if (agent.state !== "pending") return outcomePage("Approval unavailable", GONE, false, 410);

  if (agent.owner_user_id && agent.owner_user_id !== who.userId)
    return outcomePage("Owner required", "Only the original owner may restore this agent.", false, 403);
  const requestDigest = await enrollmentDigest(env, agent, row).catch(() => null);

  if (!requestDigest) return outcomePage("Review unavailable", "The registry changed or is unavailable. Request a fresh enrollment.", false, 503);

  if (!input) return enrollDetailsPage({ agent: agentView(agent), requestedAt: row.created_at, expiresAt: row.expires_at,
    initialGrant: grantDescription(row.initial_grant), restoring: agent.owner_user_id !== null, approverEmail: who.email }, csrf, action, await optionsFor(env, who, digest, requestDigest));
  const proof = await verifyDecision(env, who, digest, requestDigest, input);

  if (!proof) return invalidDecision();
  const expected = row.stable_expected_generation ?? null;
  const { guard, statement, useEvidence, counter, settle } = decision(env, digest, who, proof, agent, expected);
  const approve = input.get("decision") === "approve";

  // Commit evidence, the exact next generation and decision reference before
  // dispatch. The registry is checked on every use, including token issuance.
  const generation = expected === null ? null : expected + 1;

  const results = await env.DB.batch([
    useEvidence, counter,
    approve
      ? statement("UPDATE nathan_agents SET state='active',owner_user_id=?4,stable_generation=?6,stable_approval_ref=?10,pending_grant_ref=?7,grant_ref=?7,grant_tenant=?8,grant_issuer=?9,decided_at=unixepoch(),decided_by=?4,suspended_at=NULL,suspended_by=NULL " +
        "WHERE id=?5 AND state='pending' AND " + guard, who.userId, agent.id, generation, row.initial_grant ? digest : null,
          row.initial_grant ? env.NATHAN_STEWARD_TENANT ?? null : null, row.initial_grant ? new URL(env.NATHAN_ISSUER).origin : null, generation === null ? null : digest)
      : statement("UPDATE nathan_agents SET state='denied',decided_at=unixepoch(),decided_by=?4 WHERE id=?5 AND state='pending' AND " + guard, who.userId, agent.id),
    statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?4,?5,'agent_enroll',?6,?7 WHERE changes()=1 AND " + guard,
      crypto.randomUUID(), who.userId, agent.id + " jkt=" + agent.jkt + emergencyReference(who, proof), approve ? "approved" : "denied"),
    settle
  ]);

  if (!results[2].meta?.changes) return outcomePage("Approval unavailable", GONE, false, 410);

  if (approve && expected !== null && !await activateStable(env, agent, who.userId, digest, expected)) {
    const { suspendAgents } = await import("./manage.ts");
    await suspendAgents(env, who.userId, { agentId: agent.id, stableApproval: digest });

    return outcomePage("Registry unavailable", "Activation was not confirmed. Review the audit before restoring this agent.", false, 503);
  }

  if (approve && row.initial_grant && !await issueInitialGrant(env, who.userId, agent.id, digest, requestDigest)) {
    const { suspendAgents } = await import("./manage.ts");

    await suspendAgents(env, who.userId, { agentId: agent.id, pendingGrant: digest });

    return outcomePage("Agent suspended", "Steward did not confirm the initial grant. Review the audit before restoring the agent.", false, 503);
  }

  return approve
    ? outcomePage("Agent enrolled", "“" + agent.name + "” can now act for you by submitting plans. Suspend it on the Agents page (/agents) at any time.", true)
    : outcomePage("Enrollment denied", "The agent has no access.", true);
}

async function plan(request: Request, env: AuthEnv, auth: any, who: Who, digest: string, row: ApprovalRow, agent: AgentRow, csrf: string, action: string,
  input: URLSearchParams | null): Promise<Response> {
  const p = await env.DB.prepare("SELECT id,summary,steps,digest,tier,state,created_at,expires_at,generation,approval_provider,approval_ref,approval_snapshot FROM nathan_agent_plans WHERE id=? AND agent_id=?")
    .bind(row.plan_id, agent.id).first<{ id: string; generation: number; approval_provider: string; approval_ref: string | null; approval_snapshot: string | null; summary: string; steps: string; digest: string; tier: string; state: string; created_at: number; expires_at: number }>();

  if (!p || p.state !== "pending") return outcomePage("Approval unavailable", GONE, false, 410);
  const steps = StoredSteps.parse(JSON.parse(p.steps));

  const admin = await ownerIsAdmin(env, who.userId);
  const deferred = onboarding(steps);

  if (deferred && (!admin || !await mayReview(env, p.id, p.tier, agent.owner_user_id, who.userId)))
    return outcomePage("Approval unavailable", GONE, false, 403);

  const app = admin ? null : await ownedApp(env, steps);

  if (!admin && (!app || !who.native || !(await eligibleApprovers(env, steps)).eligibleApproverIds.includes(who.userId)))
    return outcomePage("Approval unavailable", GONE, false, 403);

  const voidPlan = async (reason: string) => {
    const [transition] = await env.DB.batch([
      env.DB.prepare("UPDATE nathan_agent_plans SET state='voided',decided_at=unixepoch(),decided_by=?,result=? WHERE id=? AND state='pending'")
        .bind(who.userId, JSON.stringify([{ outcome: "voided", reason }]), p.id),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_plan',?,'voided_changed' WHERE changes()=1")
        .bind(crypto.randomUUID(), who.userId, p.id + " " + reason),
      env.DB.prepare("DELETE FROM nathan_agent_approvals WHERE token_digest=? AND changes()=1").bind(digest)
    ]);

    if (!transition.meta?.changes) return outcomePage("Approval unavailable", GONE, false, 410);

    await voidPermit(env, p, who.userId);

    return outcomePage("The plan is out of date", "Something changed since the agent made this plan (" + reason + "), so it is void. Nothing was run. " +
      "Ask the agent for a new plan.", false, 409);
  };

  if (deferred) {
    try { await validateOnboarding(env, steps, agent.owner_user_id ?? ""); }
    catch { return voidPlan("onboarding destination changed"); }
  }

  if (p.digest !== await planDigest(p.id, agent.id, p.summary, steps) || p.tier !== planTier(steps)) return voidPlan("request changed");

  if (agent.state !== "active" || !await currentStable(env, agent.id) || !await ownerIsAdmin(env, agent.owner_user_id)) return voidPlan("the agent is no longer active");

  for (const [i, s] of steps.entries()) {
    if (await effectiveTier(env, s.tool, s.arguments) !== s.tier || await stepFingerprint(env, s.tool, s.arguments) !== s.fingerprint) return voidPlan("step " + (i + 1) + " target changed");
    const refusal = await stepRefusal(env, s.tool, s.arguments);

    if (refusal) return voidPlan("step " + (i + 1) + ": " + refusal);
  }

  if (!input) {
    const owner = await env.DB.prepare('SELECT "email" FROM "user" WHERE "id"=?').bind(agent.owner_user_id).first<{ email: string }>();

    return planDetailsPage({
      agent: agentView(agent), owner: owner?.email ?? "(unknown)", summary: p.summary, code: approvalCode(p.digest), tier: p.tier,
      steps: steps.map(s => ({ description: s.description, target: s.target, tier: s.tier, tool: s.tool,
        args: JSON.stringify(s.arguments.sealTo ? { ...s.arguments, sealTo: "(one-time public key)" } : s.arguments, null, 2) })),
      requestedAt: p.created_at, expiresAt: row.expires_at, approverEmail: who.email
    }, csrf, action, await optionsFor(env, who, digest, p.digest));
  }

  const proof = await verifyDecision(env, who, digest, p.digest, input);

  if (!proof) return invalidDecision();
  const { guard, statement, useEvidence, counter, settle } = decision(env, digest, who, proof, agent);
  const approve = input.get("decision") === "approve";

  // Persist the same shortened deadline for status, browser and native reviews
  // with the first critical vote, even if the subsequent provider call is interrupted.
  const verifiedAt = Date.now();
  const deadline = quorumDeadline(verifiedAt);
  const limitQuorum = approve && p.tier === "critical" && p.approval_provider === "openapproval";

  // Consume this exact assertion before attesting a vote to another service.
  // A pending quorum keeps the link alive for other humans only.
  const [accepted] = await env.DB.batch([
    useEvidence, counter,
    statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?4,?2,'agent_plan_vote',?5,?6 WHERE changes()=1 AND " + guard,
      crypto.randomUUID(), p.id + " agent=" + agent.id + (who.native ? " native" : " browser") + emergencyReference(who, proof), proof.choice),
    ...(limitQuorum ? [
      statement("UPDATE nathan_agent_plans SET quorum_expires_at=min(coalesce(quorum_expires_at,expires_at),?4) " +
        "WHERE id=?5 AND state='pending' AND changes()=1 AND " + guard, deadline, p.id),
      statement("UPDATE nathan_agent_approvals SET expires_at=min(expires_at,?4) " +
        "WHERE token_digest=?1 AND changes()=1 AND " + guard, deadline)
    ] : [])
  ]);

  if (!accepted.meta.changes) return outcomePage("Approval unavailable", GONE, false, 410);

  const revalidate = async () => {
    if (!await currentStable(env, agent.id) || !await ownerIsAdmin(env, agent.owner_user_id) ||
        !(await adminAssurance(env, who.userId, who.sessionId, true)).ok) return false;

    const current = await env.DB.prepare("SELECT 1 FROM nathan_agent_plans p JOIN nathan_agents a ON a.id=p.agent_id AND a.generation=p.generation " +
      "WHERE p.id=? AND p.state='pending' AND coalesce(p.quorum_expires_at,p.expires_at)>unixepoch() AND p.digest=? AND p.steps=? AND a.state='active' AND a.owner_user_id=?")
      .bind(p.id, p.digest, p.steps, agent.owner_user_id).first();

    if (!current) return false;

    for (const step of steps) {
      if (await effectiveTier(env, step.tool, step.arguments) !== step.tier ||
        await stepFingerprint(env, step.tool, step.arguments) !== step.fingerprint ||
        await stepRefusal(env, step.tool, step.arguments)) return false;
    }

    return true;
  };

  let claim;

  try { claim = await claimPlan(env, p, agent, who.userId, { ...proof, verifiedAt }, steps, revalidate); }
  catch {
    await voidPlan("the approval provider did not confirm authorization");

    return outcomePage("No permit", "The approval provider could not authorize execution. No step ran.", false, 503);
  }

  if (claim === "pending") {
    await audit(env, who.userId, "agent_plan", p.id + " agent=" + agent.id, "awaiting_quorum");

    return outcomePage("Decision recorded", "Waiting for another eligible approver.", true, 202);
  }

  const [transition] = await env.DB.batch([
    statement("UPDATE nathan_agent_plans SET state=?4,claim_id=?8,decided_at=unixepoch(),decided_by=?5 WHERE id=?6 AND digest=?7 " +
      "AND state='pending' AND coalesce(quorum_expires_at,expires_at)>unixepoch() AND steps=?9 AND " + guard,
      approve ? "running" : "denied", who.userId, p.id, p.digest, claim?.claimId ?? null, p.steps),
    statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?4,?5,'agent_plan',?6,?7 WHERE changes()=1 AND " + guard,
      crypto.randomUUID(), who.userId, p.id + " agent=" + agent.id + " code=" + approvalCode(p.digest), approve ? "approved" : "denied"),
    settle
  ]);

  if (!transition.meta.changes) {
    if (claim) await voidPermit(env, p, who.userId);

    return outcomePage("Approval unavailable", GONE, false, 410);
  }

  if (!approve) return outcomePage("Plan denied", "Nothing was run. The agent can see this when it checks the plan.", true);

  // Run initial setup through the verified MCP write path. Conditional enables stay staged.
  const principal = { resource: legacyMcpResource(env), actor: who.userId, clientId: "agent:" + agent.id, sessionId: who.sessionId,
    expiresAt: Math.floor(Date.now() / 1000) + 300, scopes: ["nathan:admin"] };

  const outcomes: Outcome[] = [];
  let final = "completed";

  for (const [index, s] of steps.entries()) {
    try {
      const live = await env.DB.prepare("SELECT 1 FROM nathan_agents WHERE id=? AND state='active' AND generation=? AND owner_user_id=?")
        .bind(agent.id, p.generation, agent.owner_user_id).first();

      if (!live || (claim && claim.expiresAt <= Date.now()) || !await currentStable(env, agent.id) || !await ownerIsAdmin(env, agent.owner_user_id) || (admin && !await ownerIsAdmin(env, who.userId)) || !(await adminAssurance(env, who.userId, who.sessionId, true)).ok) {
        outcomes.push({ index, outcome: "stopped", reason: "The agent or administrator lost access" }); final = "stopped"; break; }

      if (deferred && index === steps.length - 2) {
        await stageOnboarding(env, p.id, claim);

        return outcomePage("Onboarding approved", "The new client and application remain disabled until verified delivery and deployment. " +
          "The agent can resume this exact plan without another approval.", true);
      }

      const step = { planId: p.id, index, fingerprint: s.fingerprint };
      const scoped = forStep(env, who.userId, agent.owner_user_id ?? "", step, app ? appOwnerAssertion(who.userId, app) : null, claim?.expiresAt);

      if (deferred) await guardOnboardingVoters(scoped, p, agent.id, agent.owner_user_id ?? "");

      if (app && await ownedApp(scoped, [s]) !== app) throw Error("Owner authority changed");

      if (await stepFingerprint(scoped, s.tool, s.arguments) !== s.fingerprint) {
        outcomes.push({ index, outcome: "stopped", reason: "The target changed after approval" }); final = "stopped"; break;
      }

      const refusal = await stepRefusal(env, s.tool, s.arguments);

      if (refusal) { outcomes.push({ index, outcome: "stopped", reason: refusal }); final = "stopped"; break; }

      const result = await runPlanStep(s.tool, s.arguments, scoped, auth, principal, step, async value => {
        outcomes.push({ index, outcome: "succeeded", result: value });

        const saved = await env.DB.prepare("UPDATE nathan_agent_plans SET result=? WHERE id=? AND state='running'")
          .bind(JSON.stringify(outcomes), p.id).run();

        if (!saved.meta.changes) throw Error("Plan no longer running");
      });

      if (ApprovalOnly.safeParse(result).success) {
        outcomes.push({ index, outcome: "stopped", reason: "This step needs its own client approval link" }); final = "stopped"; break;
      }
    } catch {
      const last = outcomes.at(-1);

      if (last?.index === index) last.reason = "Step committed. Reconcile the receipt and audit before continuing.";
      else outcomes.push({ index, outcome: "failed", error: "Step failed. Check the audit before retrying." });
      final = "failed";
      break;
    }
  }

  // A creation batch may have stored a sealed handoff and then lost its
  // acknowledgement. Prefer that receipt in the terminal write itself, even
  // when an intervening read would fail. Never dispatch another step.
  const last = outcomes.at(-1);
  const reconcile = "Step committed. Reconcile the receipt and audit before continuing.";
  let stored = JSON.stringify(outcomes);
  let uncertain = false;

  try {
    const saved = await env.DB.prepare("UPDATE nathan_agent_plans SET state=?,result=CASE " +
      "WHEN ?=1 AND json_array_length(result)=? AND json_extract(result,'$[#-1].index')=? " +
      "AND json_extract(result,'$[#-1].outcome')='succeeded' THEN json_set(result,'$[#-1].reason',?) ELSE ? END " +
      "WHERE id=? AND state='running' AND claim_id IS ? RETURNING result")
      .bind(final, last?.outcome === "failed" ? 1 : 0, outcomes.length, last?.index ?? -1, reconcile, stored, p.id, claim?.claimId ?? null)
      .first<{ result: string }>();

    if (!saved) throw Error("Plan state changed");

    if (saved.result !== stored && last) {
      stored = saved.result;
      last.outcome = "succeeded";
      last.reason = reconcile;
      delete last.error;
    }

    await audit(env, who.userId, "agent_plan", p.id + " ran=" + outcomes.filter(o => o.outcome === "succeeded").length + "/" + steps.length, final);
  } catch {
    uncertain = true;
  }

  // A failed local audit cannot prevent settlement. Observe only a completed
  // execution whose exact receipt can be read back under the original claim.
  if (claim) {
    try {
      const readback = await env.DB.prepare("SELECT result FROM nathan_agent_plans WHERE id=? AND state=? AND claim_id=?")
        .bind(p.id, final, claim.claimId).first<{ result: string }>();

      await settlePlan(env, claim, final === "completed" && readback?.result === stored, stored);
    } catch {
      uncertain = true;
      await audit(env, who.userId, "agent_plan", p.id, "permit_reconciliation_required").catch(() => {});
    }
  }

  if (uncertain) {
    await audit(env, who.userId, "agent_plan", p.id, "reconciliation_required").catch(() => {});

    return outcomePage("Check the plan", "An audit or receipt could not be confirmed. Reconcile the stored results before retrying.", false, 503);
  }

  const lines = steps.map((s, i) => {
    const o = outcomes.find(x => x.index === i);

    return (i + 1) + ". " + s.description + " — " + (o ? o.outcome + (o.reason ? " (" + o.reason + ")" : o.error ? " (" + o.error + ")" : "") : "not run");
  });

  return outcomePage(final === "completed" ? "Plan approved and run" : "Plan stopped",
    final === "completed" ? "Every step ran. The agent can read the results." : "Nathan stopped at the first problem. Steps before it ran; nothing after it did.",
    final === "completed", 200, lines);
}
