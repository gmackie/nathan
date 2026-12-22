import { validateInitialGrant } from "./initial-grants.ts";
import { currentStable, prepareStable } from "./stable.ts";
import { ACTIVATE, Activation, onboarding, validateOnboarding } from "./onboarding-policy.ts";
import { openPlan } from "./permits.ts";
/**
 * The agent API (docs/agents.md). JSON over HTTPS, opt-in with NATHAN_AGENTS_ENABLED=true.
 *
 *   POST /agents/enroll   {proof}              a pending agent and a passkey approval link
 *   POST /agents/token    {assertion}          a 5-minute DPoP-bound access token (active agents)
 *   GET  /agents/me                            the agent's own state           (DPoP)
 *   POST /agents/plans    {summary, steps}     a pending plan and its approval link (DPoP)
 *   GET  /agents/plans/<id>                    the plan's state and step results  (DPoP)
 *
 * An agent never holds write authority: a plan runs only when an administrator approves it with a
 * fresh passkey (./approve.ts), inside that administrator's verified session.
 */
import { z } from "zod";
import { notifyPhone } from "./push.ts";
import { mayUseAdminSurface, type AuthEnv } from "../env.ts";
import { isAdminPrincipal } from "../admin-service.ts";
import { readBoundedText } from "../bounded-body.mjs";
import { adminOnlyMcpResource, legacyMcpResource, siteMcpEnabled } from "../mcp-endpoints.ts";
import { JsonRecord, JsonValue, type Json, type JsonObject } from "./json.ts";
import { CompactJws, ProofError, PublicJwk, randomToken, sha256Hex, verifyAssertion, verifyDpop, verifyEnrollment } from "./proofs.ts";
import { MAX_STEPS, PlanStepError, approvalCode, planDigest, planSteps, planTier, type Tier } from "./plan-steps.ts";

export const ENROLL_APPROVAL_PATH = "/approve/agent/";
export const PLAN_APPROVAL_PATH = "/approve/plan/";
export const APPROVAL_TTL_SECONDS = 600;
export const PLAN_TTL_SECONDS = 900;
export const TOKEN_TTL_SECONDS = 300;
const MAX_PENDING_PLANS = 5;
const MAX_PENDING_ENROLLMENTS = 50;

const HEADERS = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" };

const json = (body: JsonObject, status = 200) => new Response(JSON.stringify(body), { status, headers: HEADERS });

const fail = (status: number, error: string) => json({ error }, status);

export const agentsEnabled = (env: AuthEnv) => env.NATHAN_AGENTS_ENABLED === "true" && mayUseAdminSurface(env);

const origin = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin;

/** Where an administrator's browser opens approvals (the Access host in shared Access mode). */
export const approvalOrigin = (env: AuthEnv) => new URL(env.NATHAN_ADMIN_ORIGIN ?? env.NATHAN_ISSUER).origin;

const EnrollBody = z.strictObject({ proof: CompactJws });
const TokenBody = z.object({ assertion: CompactJws });

export const PlanBody = z.strictObject({ summary: z.string().trim().min(1).max(300).regex(/^[^\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]*$/), steps:
  z.array(z.strictObject({ tool: z.string(), arguments: JsonRecord.optional() })).min(1).max(MAX_STEPS) });

export const PlanId = z.string().regex(/^pln_[A-Za-z0-9_-]{16,60}$/);
const AccessToken = z.string().regex(/^DPoP (nat_[A-Za-z0-9_-]{43})$/).transform(header => header.slice(5));

/** A plan's steps as stored (./plan-steps.ts PlannedStep). */
export const StoredSteps = z.array(z.object({
  tool: z.string(), arguments: z.record(z.string(), z.json()), target: z.string(), fingerprint: z.string(),
  tier: z.enum(["low", "high", "critical"]), description: z.string()
}));

async function limited(env: AuthEnv, key: string, max: number) {
  const bucket = Math.floor(Date.now() / 60000);

  const row = await env.DB.prepare("INSERT INTO nathan_mcp_limits(id,request_count,expires_at) VALUES (?,1,?) " +
    "ON CONFLICT(id) DO UPDATE SET request_count=request_count+1 RETURNING request_count")
    .bind(key + ":" + bucket, (bucket + 2) * 60).first<{ request_count: number }>();

  return !row || row.request_count > max;
}

/** The request's JSON body decoded with `schema`, or null. */
async function body<T>(request: Request, schema: z.ZodType<T>): Promise<T | null> {
  if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/json") return null;

  const raw = await readBoundedText(request, 65536);

  if (raw === null) return null;

  try {
    const parsed = schema.safeParse(JSON.parse(raw));

    return parsed.success ? parsed.data : null;
  } catch { return null; }
}

/** An owner who may still act through an agent: a verified, unbanned, allowlisted administrator. */
export async function ownerIsAdmin(env: AuthEnv, userId: string | null) {
  if (!userId) return false;

  const u = await env.DB.prepare('SELECT "id","email","emailVerified","role","banned" FROM "user" WHERE "id"=?').bind(userId)
    .first<{ id: string; email: string; emailVerified: number; role: string; banned: number | null }>();

  return Boolean(u && u.banned !== 1 && await isAdminPrincipal({ ...u, emailVerified: u.emailVerified === 1 }, env));
}

async function enroll(request: Request, env: AuthEnv) {
  if (await limited(env, "agent-enroll:" + (request.headers.get("CF-Connecting-IP") ?? "unknown"), 10)) return fail(429, "Too many enrollment requests");

  const input = await body(request, EnrollBody);

  if (!input) return fail(400, "Send JSON {proof}");

  let proof;

  try { proof = await verifyEnrollment(env, input.proof, origin(env) + "/agents/enroll"); }
  catch (error) { return fail(400, error instanceof ProofError ? error.message : "Invalid proof"); }

  await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_agent_approvals WHERE expires_at<=unixepoch()"),
    // Expired restorations retain the original owner and suspension history.
    // Keep Stable's unique key binding available for a later request.
    env.DB.prepare("UPDATE nathan_agents SET state=CASE WHEN owner_user_id IS NULL THEN 'denied' ELSE 'suspended' END " +
      "WHERE state='pending' AND (owner_user_id IS NOT NULL OR stable_issuer IS NOT NULL) AND NOT EXISTS " +
      "(SELECT 1 FROM nathan_agent_approvals WHERE agent_id=nathan_agents.id AND kind='enroll')"),
    env.DB.prepare("DELETE FROM nathan_agents WHERE state='pending' AND owner_user_id IS NULL AND stable_issuer IS NULL AND NOT EXISTS " +
      "(SELECT 1 FROM nathan_agent_approvals WHERE agent_id=nathan_agents.id AND kind='enroll')")
  ]);

  let initialGrant;

  try { initialGrant = await validateInitialGrant(env, proof.initialGrant); }
  catch { return fail(400, "The requested initial grant is unavailable"); }

  const existing = await env.DB.prepare("SELECT id,state FROM nathan_agents WHERE jkt=?").bind(proof.jkt).first<{ id: string; state: string }>();

  if (existing?.state === "active") return fail(409, "This key is already enrolled; request a token");

  const registry = env.STABLE || env.STABLE_SERVICE_TOKEN ? origin(env) : null;
  const agentId = existing?.id ?? randomToken("agt_").slice(0, 36);
  const token = randomToken("");
  const digest = await sha256Hex(token);

  // Replace a pending request and the label it describes in one transaction. Never
  // rewrite a link that won a race to activation, even if it was pending at lookup.
  const [changed] = await env.DB.batch([
    env.DB.prepare("INSERT INTO nathan_agents(id,name,host,jkt,public_jwk,state,stable_issuer) " +
      "SELECT ?,?,?,?,?,'pending',? WHERE (SELECT count(*) FROM nathan_agent_approvals WHERE kind='enroll' AND expires_at>unixepoch() AND agent_id<>?)<? " +
      "ON CONFLICT(jkt) DO UPDATE SET state='pending',name=excluded.name,host=excluded.host,stable_issuer=excluded.stable_issuer " +
      "WHERE nathan_agents.id=excluded.id AND nathan_agents.state<>'active' " +
      "AND (nathan_agents.stable_issuer IS NULL OR nathan_agents.stable_issuer=excluded.stable_issuer) " +
      "AND ((nathan_agents.owner_user_id IS NULL AND nathan_agents.stable_issuer IS NULL) OR nathan_agents.host=excluded.host)")
      .bind(agentId, proof.name, proof.host, proof.jkt, JSON.stringify(proof.jwk), registry, agentId, MAX_PENDING_ENROLLMENTS),
    env.DB.prepare("INSERT OR REPLACE INTO nathan_agent_approvals(token_digest,kind,agent_id,created_at,expires_at,initial_grant) " +
      "SELECT ?,'enroll',?,unixepoch(),unixepoch()+?,? WHERE changes()=1").bind(digest, agentId, APPROVAL_TTL_SECONDS, initialGrant),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT ?,?,'agent_enroll',?,'requested' WHERE changes()=1").bind(crypto.randomUUID(), "agent:" + agentId, agentId + " jkt=" + proof.jkt)
  ]);

  if (!changed.meta.changes) return fail(429, "Too many pending enrollments or enrollment changed. Try again.");

  if (registry) {
    try {
      const expected = await prepareStable(env, agentId);

      const pinned = await env.DB.prepare("UPDATE nathan_agent_approvals SET stable_expected_generation=? " +
        "WHERE token_digest=? AND agent_id=? AND kind='enroll' AND expires_at>unixepoch() AND stable_expected_generation IS NULL")
        .bind(expected, digest, agentId).run();

      if (!pinned.meta.changes) return fail(409, "Enrollment changed");
    } catch {
      await env.DB.prepare("DELETE FROM nathan_agent_approvals WHERE token_digest=?").bind(digest).run();

      return fail(503, "Agent registry unavailable or binding changed");
    }
  }

  await notifyPhone(env, agentId, ownerIsAdmin);

  return json({
    agentId, state: "pending", keyThumbprint: proof.jkt, approvalUrl: approvalOrigin(env) + ENROLL_APPROVAL_PATH + token,
    expiresAt: Math.floor(Date.now() / 1000) + APPROVAL_TTL_SECONDS,
    note: "Ask a Nathan administrator to open the enrollment in gmacko within 10 minutes, compare the host and key thumbprint, " +
      "and approve with their passkey. They become this agent's owner. Reserve approvalUrl for browser recovery."
  }, 202);
}

async function enrolledKey(env: AuthEnv, agentId: string) {
  const row = await env.DB.prepare("SELECT public_jwk,generation FROM nathan_agents WHERE id=? AND state='active' AND pending_grant_ref IS NULL").bind(agentId).first<{ public_jwk: string; generation: number }>();

  if (!row) return null;

  const key = PublicJwk.safeParse(JSON.parse(row.public_jwk));

  return key.success ? { key: key.data, generation: row.generation } : null;
}

async function token(request: Request, env: AuthEnv) {
  const input = await body(request, TokenBody);

  if (!input) return fail(400, "Send JSON {assertion}");

  let verified;

  try { verified = await verifyAssertion(env, input.assertion, origin(env) + "/agents/token", id => enrolledKey(env, id)); }
  catch (error) { return fail(401, error instanceof ProofError ? error.message : "Invalid assertion"); }

  const { agentId, generation } = verified;
  const resource = verified.resource ?? origin(env) + "/agents";

  if (resource !== origin(env) + "/agents" && resource !== adminOnlyMcpResource(env) && (siteMcpEnabled(env) || resource !== legacyMcpResource(env)))
    return fail(400, "Invalid agent resource");

  if (await limited(env, "agent:" + agentId, 60)) return fail(429, "Rate limit exceeded");

  const agent = await env.DB.prepare("SELECT owner_user_id,jkt FROM nathan_agents WHERE id=? AND state='active'").bind(agentId).first<{ owner_user_id: string; jkt: string }>();

  if (!agent || !await ownerIsAdmin(env, agent.owner_user_id)) return fail(403, "This agent's owner is no longer an administrator");

  if (!await currentStable(env, agentId)) return fail(403, "Agent registry unavailable or authorization changed");
  const access = randomToken("nat_");

  const [, inserted] = await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_agent_tokens WHERE expires_at<=unixepoch()"),
    env.DB.prepare("INSERT INTO nathan_agent_tokens(token_digest,agent_id,jkt,expires_at,owner_user_id,resource,generation) " +
      "SELECT ?,id,jkt,unixepoch()+?,owner_user_id,?,generation FROM nathan_agents WHERE id=? AND jkt=? AND owner_user_id=? AND generation=? AND state='active' AND pending_grant_ref IS NULL")
      .bind(await sha256Hex(access), TOKEN_TTL_SECONDS, resource, agentId, agent.jkt, agent.owner_user_id, generation)
  ]);

  if (!inserted.meta.changes) return fail(401, "Enrollment changed");

  return json({ access_token: access, token_type: "DPoP", expires_in: TOKEN_TTL_SECONDS, resource,
    principal_kind: "agent", sub: agentId, act: { sub: agent.owner_user_id } });
}

export type Agent = { sessionId?: string; id: string; name: string; host: string; jkt: string; owner_user_id: string; generation: number };

/** Resolve the opaque token against this exact resource, owner, key and activation. */
export async function agentCaller(request: Request, env: AuthEnv, resource: string): Promise<Agent | Response> {
  if (!agentsEnabled(env)) return fail(401, "Agent access unavailable");

  if (request.headers.has("Origin")) return fail(403, "Browser requests are not allowed");

  const access = AccessToken.safeParse(request.headers.get("Authorization") ?? "");

  if (!access.success) return fail(401, "DPoP access token required");

  const agent = await env.DB.prepare("SELECT a.id,a.name,a.host,a.jkt,a.owner_user_id,a.generation FROM nathan_agent_tokens t JOIN nathan_agents a ON a.id=t.agent_id " +
    "WHERE t.token_digest=? AND t.expires_at>unixepoch() AND a.state='active' AND a.jkt=t.jkt AND t.resource=? " +
    "AND a.generation=t.generation AND a.pending_grant_ref IS NULL AND a.owner_user_id=t.owner_user_id").bind(await sha256Hex(access.data), resource).first<Agent>();

  if (!agent) return fail(401, "Token expired, revoked or unknown");

  const proof = CompactJws.safeParse(request.headers.get("DPoP") ?? "");

  if (!proof.success) return fail(401, "DPoP proof required");

  try { await verifyDpop(env, proof.data, request.method, request.url, access.data, agent.jkt); }
  catch (error) { return fail(401, error instanceof ProofError ? error.message : "Invalid DPoP proof"); }

  if (await limited(env, "agent:" + agent.id, 60)) return fail(429, "Rate limit exceeded");

  if (!await ownerIsAdmin(env, agent.owner_user_id)) return fail(403, "This agent's owner is no longer an administrator");

  if (!await currentStable(env, agent.id)) return fail(403, "Agent registry unavailable or authorization changed");

  return { ...agent, sessionId: await sha256Hex(access.data) };
}

export type PlanRow = { id: string; summary: string; steps: string; digest: string; tier: Tier; state: string; created_at: number; expires_at: number;
  submission_digest?: string | null; observation_pending?: number; registration_digest?: string | null; quorum_expires_at?: number | null; decided_at: number | null; result: string | null };

/** What an agent may see of a plan; never the approval token. */
export function planView(row: PlanRow): JsonObject {
  const steps = StoredSteps.parse(JSON.parse(row.steps));
  const result: Json = row.result === null ? null : JsonValue.parse(JSON.parse(row.result));

  const resumable = (row.state === "running" && row.registration_digest) ||
    (row.state === "completed" && row.submission_digest && row.observation_pending === 1);

  return {
    planId: row.id, state: resumable ? "awaiting_readiness" : row.state, tier: row.tier, summary: row.summary, approvalCode: approvalCode(row.digest),
    createdAt: row.created_at, expiresAt: row.state === "pending" ? row.quorum_expires_at ?? row.expires_at : row.expires_at, decidedAt: row.decided_at,
    steps: steps.map((s, index) => ({ index, tool: s.tool, target: s.target, tier: s.tier, description: s.description })),
    result
  };
}

class SubmissionConflict extends Error {}

// The provider can commit "ensure" and then lose its reply. Reserve the
// identity first, before any remote request, without creating an inbox item.
// A retry must resolve the same input and current target fingerprints.
async function reserveSubmission(env: AuthEnv, agent: Agent, id: string, submission: string, digest: string) {
  const [, saved] = await env.DB.batch<{ expires_at: number }>([
    env.DB.prepare("INSERT INTO nathan_agent_submissions(plan_id,agent_id,submission_digest,plan_digest,expires_at) " +
      "SELECT ?,id,?,?,unixepoch()+? FROM nathan_agents WHERE id=? AND state='active' AND generation=? " +
      "AND owner_user_id=? AND jkt=? AND host=? AND pending_grant_ref IS NULL AND " +
      "(SELECT count(*) FROM nathan_agent_submissions s WHERE s.agent_id=? AND s.expires_at>unixepoch() " +
      "AND NOT EXISTS(SELECT 1 FROM nathan_agent_plans p WHERE p.id=s.plan_id)) + " +
      "(SELECT count(*) FROM nathan_agent_plans WHERE agent_id=? AND state='pending') < ? ON CONFLICT(plan_id) DO NOTHING")
      .bind(id, submission, digest, PLAN_TTL_SECONDS, agent.id, agent.generation, agent.owner_user_id, agent.jkt, agent.host,
        agent.id, agent.id, MAX_PENDING_PLANS),
    env.DB.prepare("SELECT expires_at FROM nathan_agent_submissions WHERE plan_id=? AND agent_id=? " +
      "AND submission_digest=? AND plan_digest=? AND expires_at>unixepoch()").bind(id, agent.id, submission, digest)
  ]);

  const expires = saved.results[0]?.expires_at;

  if (!expires || expires * 1000 <= Date.now()) throw new SubmissionConflict();

  // Freeze the actual subject built by the provider adapter, including its
  // tenant and quorum directory. Reject switching to or from a local gate.
  const beforeEnsure = async (subject: string | null) => {
    const pin = await sha256Hex(subject ?? "local");

    const pinned = await env.DB.prepare("UPDATE nathan_agent_submissions SET subject_digest=? WHERE plan_id=? " +
      "AND (subject_digest IS NULL OR subject_digest=?) AND submission_digest=? AND plan_digest=? AND expires_at=? AND expires_at>unixepoch() " +
      "AND EXISTS(SELECT 1 FROM nathan_agents WHERE id=? AND state='active' AND generation=? " +
      "AND owner_user_id=? AND jkt=? AND host=? AND pending_grant_ref IS NULL)")
      .bind(pin, id, pin, submission, digest, expires, agent.id, agent.generation, agent.owner_user_id, agent.jkt, agent.host).run();

    if (!pinned.meta.changes || expires * 1000 <= Date.now()) throw new SubmissionConflict();
  };

  return { expires, beforeEnsure };
}

export async function submitPlan(env: AuthEnv, agent: Agent, input: z.infer<typeof PlanBody> | null) {
  if (env.NATHAN_MCP_WRITE_ENABLED !== "true") return fail(403, "MCP writes are disabled on this deployment");

  if (!input) return fail(400, "Send JSON {summary, steps} with a one-line summary of up to 300 characters");

  await env.DB.prepare("UPDATE nathan_agent_plans SET state='expired' WHERE state='pending' AND coalesce(quorum_expires_at,expires_at)<=unixepoch()").run();

  // A retry has the same plan identity, including after token replacement.
  // Never reissue an approval URL or bind new input to an existing ID.
  const last = input.steps.at(-1);
  const activate = last?.tool === ACTIVATE ? Activation.safeParse(last.arguments) : null;

  if (activate && !activate.success) return fail(400, "Invalid onboarding request");
  const submission = activate ? await sha256Hex(JSON.stringify([agent.generation, agent.owner_user_id, agent.host, agent.jkt, input])) : null;

  const planId = activate
    ? "pln_" + (await sha256Hex(JSON.stringify([origin(env), agent.id, activate.data.requestId]))).slice(0, 40)
    : randomToken("pln_").slice(0, 36);

  const retry = async () => {
    const found = await env.DB.prepare("SELECT submission_digest FROM nathan_agent_plans WHERE id=? AND agent_id=?")
      .bind(planId, agent.id).first<{ submission_digest: string }>();

    if (!found) return null;

    return found.submission_digest === submission ? readPlan(env, agent, planId) : fail(409, "Request ID already used for another plan");
  };

  if (activate) {
    const previous = await retry();

    if (previous) return previous;
  }

  const pending = await env.DB.prepare("SELECT count(*) AS n FROM nathan_agent_plans WHERE agent_id=? AND state='pending'").bind(agent.id).first<{ n: number }>();

  if ((pending?.n ?? 0) >= MAX_PENDING_PLANS) return fail(429, "Too many pending plans; wait for decisions or let them expire");

  // Resolve the shared MCP validator after dispatch to avoid a module initialization cycle.
  const { checkToolInput } = await import("../mcp.ts");
  let steps;

  try {
    steps = await planSteps(env, input.steps, (tool, args) => checkToolInput(env, tool, args));

    if (onboarding(steps)) await validateOnboarding(env, steps, agent.owner_user_id);
  }
  catch (error) { return fail(400, error instanceof PlanStepError ? error.message : "Invalid plan"); }

  const tier = planTier(steps);
  const digest = await planDigest(planId, agent.id, input.summary, steps);
  const approval = randomToken("");
  let expires = Math.floor(Date.now() / 1000) + PLAN_TTL_SECONDS;

  if (!activate && env.STEWARD_GRANTS) {
    const { useStandingGrant } = await import("./grants.ts");

    if (await useStandingGrant(env, agent, { id: planId, summary: input.summary, steps, digest, expires }))
      return readPlan(env, agent, planId);
  }

  let gate;

  try {
    const reservation = submission ? await reserveSubmission(env, agent, planId, submission, digest) : null;
    expires = reservation?.expires ?? expires;
    gate = await openPlan(env, agent, planId, digest, tier, expires, steps, reservation?.beforeEnsure);

    if (reservation && expires * 1000 <= Date.now()) throw new SubmissionConflict();
  } catch (error) {
    if (error instanceof SubmissionConflict) return fail(409, "Onboarding request expired, changed or unavailable");

    return fail(503, "Approval provider unavailable");
  }

  const [inserted] = await env.DB.batch([
    env.DB.prepare("INSERT INTO nathan_agent_plans(id,agent_id,summary,steps,digest,tier,state,created_at,expires_at,generation,approval_provider,approval_ref,approval_snapshot,submission_digest) " +
      "SELECT ?,id,?,?,?,?,'pending',unixepoch(),?,generation,?,?,?,? FROM nathan_agents " +
      "WHERE id=? AND state='active' AND owner_user_id=? AND generation=? AND jkt=? " +
      "AND (? IS NULL OR (host=? AND pending_grant_ref IS NULL AND ?>unixepoch())) " +
      "AND (SELECT count(*) FROM nathan_agent_plans WHERE agent_id=? AND state='pending')<? ON CONFLICT(id) DO NOTHING")
      .bind(planId, input.summary, JSON.stringify(steps), digest, tier, expires, gate.approval_provider, gate.approval_ref, gate.approval_snapshot, submission, agent.id, agent.owner_user_id,
        agent.generation, agent.jkt, submission, agent.host, expires, agent.id, MAX_PENDING_PLANS),
    env.DB.prepare("INSERT INTO nathan_agent_approvals(token_digest,kind,agent_id,plan_id,created_at,expires_at) " +
      "SELECT ?,'plan',agent_id,id,created_at,expires_at FROM nathan_agent_plans WHERE id=? AND changes()=1")
      .bind(await sha256Hex(approval), planId),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_plan',?,'requested' WHERE changes()=1")
      .bind(crypto.randomUUID(), "agent:" + agent.id, planId + " tier=" + tier + " steps=" + steps.map(s => s.tool).join(","))
  ]);

  if (!inserted.meta.changes) return (activate && await retry()) || fail(409, "Enrollment or pending plan limit changed");

  const row = await env.DB.prepare("SELECT * FROM nathan_agent_plans WHERE id=?").bind(planId).first<PlanRow>();

  if (!row) return fail(500, "The plan was not stored");

  await notifyPhone(env, planId, ownerIsAdmin, steps, activate && tier !== "critical" ? agent.owner_user_id : undefined);

  return json({ ...planView(row), approvalUrl: approvalOrigin(env) + PLAN_APPROVAL_PATH + approval,
    note: "Ask an eligible reviewer to open this plan in gmacko before it expires, check every step and approval code " + approvalCode(digest) +
      ", and approve with their passkey. Reserve approvalUrl for browser recovery. After quorum Nathan runs the steps. Poll GET /agents/plans/" + planId + " for the result." }, 202);
}

export async function readPlan(env: AuthEnv, agent: Agent, requested: string, whileRunning?: Response) {
  const planId = PlanId.safeParse(requested);

  if (!planId.success) return fail(404, "Unknown plan");

  await env.DB.batch([
    env.DB.prepare("UPDATE nathan_agent_plans SET state='expired' WHERE id=? AND agent_id=? " +
      "AND (submission_digest IS NULL OR generation=?) AND state='pending' AND coalesce(quorum_expires_at,expires_at)<=unixepoch()")
      .bind(planId.data, agent.id, agent.generation),
    // A reservation or a disabled client may have committed before the first
    // receipt. Audit only a running onboarding transition, even without results.
    env.DB.prepare("UPDATE nathan_agent_plans SET state='expired' WHERE id=? AND agent_id=? AND generation=? " +
      "AND state='running' AND submission_digest IS NOT NULL AND expires_at<=unixepoch()")
      .bind(planId.data, agent.id, agent.generation),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_plan',id," +
      "CASE WHEN approval_provider='openapproval' THEN 'permit_reconciliation_required' ELSE 'reconciliation_required' END " +
      "FROM nathan_agent_plans WHERE changes()=1 AND id=?")
      .bind(crypto.randomUUID(), "agent:" + agent.id, planId.data)
  ]);

  const row = await env.DB.prepare("SELECT * FROM nathan_agent_plans WHERE id=? AND agent_id=? AND (submission_digest IS NULL OR generation=?)")
    .bind(planId.data, agent.id, agent.generation).first<PlanRow>();

  // A transient service error is retryable only while the plan is still live.
  if (whileRunning && row?.state === "running") return whileRunning;

  return row ? json(planView(row)) : fail(404, "Unknown plan");
}

export async function agentStatus(env: AuthEnv, agent: Agent) {
  const owner = await env.DB.prepare('SELECT "email" FROM "user" WHERE "id"=?').bind(agent.owner_user_id).first<{ email: string }>();

  return json({ agentId: agent.id, name: agent.name, host: agent.host, keyThumbprint: agent.jkt, state: "active", owner: owner?.email ?? null });
}

export async function handleAgentApi(request: Request, env: AuthEnv): Promise<Response> {
  if (!agentsEnabled(env)) return fail(404, "Agents are not enabled on this issuer");

  const path = new URL(request.url).pathname;

  if (request.headers.get("Origin")) return fail(403, "Agents call this API directly, not from a browser");

  if (path === "/agents/enroll") return request.method === "POST" ? enroll(request, env) : fail(405, "POST only");

  if (path === "/agents/token") return request.method === "POST" ? token(request, env) : fail(405, "POST only");

  const agent = await agentCaller(request, env, origin(env) + "/agents");

  if (agent instanceof Response) return agent;

  if (path === "/agents/handoff" && request.method === "POST") {
    const { pickupAgentHandoff } = await import("./custody.ts");

    return pickupAgentHandoff(env, agent, await body(request, z.strictObject({ handoff: z.string(), checkOnly: z.literal(true).optional() })) ?? undefined);
  }

  if (path === "/agents/me" && request.method === "GET") return agentStatus(env, agent);

  if (path === "/agents/plans" && request.method === "POST") return submitPlan(env, agent, await body(request, PlanBody));

  const resume = /^\/agents\/plans\/(pln_[A-Za-z0-9_-]{16,60})\/resume$/.exec(path);

  if (resume && request.method === "POST") {
    if (!await body(request, z.strictObject({}))) return fail(400, "Resume takes no evidence or arguments");
    const { resumeOnboarding } = await import("./onboarding.ts");

    return resumeOnboarding(env, agent, resume[1]);
  }

  if (path.startsWith("/agents/plans/") && request.method === "GET") return readPlan(env, agent, path.slice("/agents/plans/".length));

  return fail(404, "Unknown agent API route");
}
