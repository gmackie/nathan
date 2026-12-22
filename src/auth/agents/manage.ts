import { revokeGrants } from "./grant-issuer.ts";
import { revokeAgentPermits } from "./permits.ts";
import { suspendStable } from "./stable.ts";
/**
 * /agents: every agent, and a one-tap Suspend for an agent or for every agent on a host label
 * (docs/agents.md). For a signed-in allowlisted administrator. Suspending needs no passkey, so
 * stopping a misbehaving agent is never slowed down; it revokes the agent's tokens and voids its
 * pending plans and approvals at once. Restoring is a new enrollment, approved with a passkey.
 */
import type { AuthEnv } from "../env.ts";
import { browserOrigin, mayUseAdminSurface } from "../env.ts";
import { liveAdminSession } from "../email-sign-in-policy.ts";
import { adminAssurance, isUpstreamSession } from "../bootstrap.ts";
import { readBoundedText } from "../bounded-body.mjs";
import { isAdminPrincipal } from "../admin-service.ts";
import { withoutReviewSession } from "../review-login.ts";
import { constantTimeEqual } from "../../shared/security.mjs";
import { z } from "zod";
import { agentsEnabled } from "./api.ts";
import { approver, type Approver } from "../client-approval-page.ts";
import { STEP_UP_SECONDS } from "../client-approval.ts";
import { optionsFor, verifyDecision } from "./decision.ts";
import { b64url, sha256Hex } from "./proofs.ts";
import { agentsListPage, agentStepUpPage, outcomePage, reviewPage, type AgentListRow, type PendingReview } from "./pages.tsx";

/** Better Auth's session for this browser: its id and the signed-in user (kept whole for the administrator check). */
const SignedIn = z.object({ session: z.object({ id: z.string().min(1) }), user: z.object({ id: z.string().min(1), email: z.string() }).passthrough() });

async function csrfFor(env: AuthEnv, sessionId: string) {
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);

  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode("nathan-agents:" + sessionId))));
}

/** Suspends the matching agents and cuts everything they hold. Returns how many were suspended. */
export async function suspendAgents(env: AuthEnv, actor: string, where: { agentId: string; pendingGrant?: string; stableApproval?: string } | { host: string }) {
  const [clause, ...values] = "agentId" in where
    ? where.stableApproval ? ["id=? AND state='active' AND stable_approval_ref=?", where.agentId, where.stableApproval]
      : (where.pendingGrant ? ["id=? AND pending_grant_ref=?", where.agentId, where.pendingGrant] : ["id=?", where.agentId])
    : ["host=?", where.host];

  // A pending agent that never had an owner is denied rather than suspended (it held nothing).
  const suspended = await env.DB.prepare("UPDATE nathan_agents SET state=CASE WHEN owner_user_id IS NULL THEN 'denied' ELSE 'suspended' END," +
    "suspended_at=unixepoch(),suspended_by=? " +
    "WHERE " + clause + " AND state IN ('active','pending') RETURNING id,generation,stable_generation").bind(actor, ...values).all<{ id: string; generation: number; stable_generation: number | null }>();

  // The cutoff trigger revokes tokens, voids requests and audits in this same statement.
  for (const agent of suspended.results) {
    await revokeGrants(env, actor, agent.id, agent.generation);
    await revokeAgentPermits(env, agent.id, actor);

    if (agent.stable_generation !== null) await suspendStable(env, agent.id, agent.stable_generation, actor);
  }

  return suspended.results.length;
}

const pending = "SELECT challenge,user_id AS actor,agent_id AS agent,plan_id AS plan,decided_at AS decided";
const waiting = " FROM nathan_agent_decisions WHERE emergency_reason IS NOT NULL AND emergency_reviewer IS NULL";

/** Reviewing an emergency vote never enters the approval or execution paths. */
async function reviewEmergency(env: AuthEnv, who: Extract<Approver, { kind: "ok" }>, id: string, csrf: string, form: URLSearchParams | null) {
  const row = await env.DB.prepare(pending + ",emergency_reason AS reason,request_digest AS digest,credential_id AS credential" +
    waiting + " AND challenge=?").bind(id).first<PendingReview & { reason: string; digest: string; credential: string }>();

  if (!row) return outcomePage("Review unavailable", "This review is no longer pending.", false, 410);

  if (row.actor === who.userId) return outcomePage("Another administrator required", "You cannot review your own approval.", false, 403);

  const subject = await sha256Hex(JSON.stringify(["nathan.emergency.review.v1", id, row.digest, row.actor, row.agent, row.plan, row.decided, row.reason]));

  if (!form) return reviewPage(row, csrf, await optionsFor(env, who, id, subject), who.email);
  const proof = await verifyDecision(env, who, id, subject, form);

  if (!proof || proof.choice !== "approve" || proof.credential === row.credential)
    return outcomePage("Passkey required", "Confirm the review with your own passkey.", false, 403);

  const [updated] = await env.DB.batch([
    env.DB.prepare(`UPDATE nathan_agent_decisions
      SET emergency_reviewer=?, emergency_reviewed_at=unixepoch(), emergency_review_evidence=?
      WHERE challenge=? AND emergency_reviewer IS NULL AND emergency_reason=? AND request_digest=?
        AND user_id=? AND user_id<>? AND credential_id<>? AND agent_id=? AND plan_id IS ? AND decided_at=?
        AND EXISTS(SELECT 1 FROM passkey WHERE userId=? AND credentialID=? AND publicKey=? AND counter=?)
        AND EXISTS(SELECT 1 FROM nathan_admin_assurance WHERE user_id=? AND session_id=? AND method='passkey'
          AND verified_at=? AND verified_at BETWEEN unixepoch()-? AND unixepoch())
        AND ? BETWEEN unixepoch()-180 AND unixepoch()`)
      .bind(who.userId, JSON.stringify({ subject, challenge: proof.challenge, assertion: proof.assertion }), id, row.reason,
        row.digest, row.actor, who.userId, proof.credential, row.agent, row.plan, row.decided, who.userId, proof.credential, proof.key,
        proof.counter, who.userId, who.sessionId, who.verifiedAt, STEP_UP_SECONDS, proof.issued),
    env.DB.prepare("UPDATE passkey SET counter=? WHERE changes()=1 AND userId=? AND credentialID=? AND publicKey=? AND counter=?")
      .bind(proof.nextCounter, who.userId, proof.credential, proof.key, proof.counter),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT ?,?,'agent_emergency_review',?,'reviewed' WHERE changes()=1`)
      .bind(crypto.randomUUID(), who.userId, (row.plan ?? row.agent) + " emergency=" + id)
  ]);

  return updated.meta.changes
    ? outcomePage("Review recorded", "Your follow-up review was recorded in the security audit.", true)
    : outcomePage("Review unavailable", "Reopen the Agents page and check the current status.", false, 409);
}

export async function handleAgentsPage(request: Request, env: AuthEnv, auth: any): Promise<Response> {
  if (!agentsEnabled(env) || !mayUseAdminSurface(env)) return outcomePage("Not found", "Agents are not enabled on this issuer.", false, 404);

  if (request.method !== "GET" && request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "GET, POST" } });
  const signedIn = SignedIn.safeParse(await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers })));

  if (!signedIn.success || !await isAdminPrincipal(signedIn.data.user, env))
    return outcomePage("Administrator required", "Sign in as an allowlisted Nathan administrator to manage agents.", false, 403);

  const user = signedIn.data.user, sessionId = signedIn.data.session.id;

  if (!await liveAdminSession(env.DB, user.id, sessionId) ||
    (await isUpstreamSession(env.DB, sessionId) && !(await adminAssurance(env, user.id, sessionId, true)).ok))
    return outcomePage("Administrator required", "Sign in locally as a Nathan administrator.", false, 403);
  const csrf = await csrfFor(env, sessionId);
  const review = new URL(request.url).searchParams.get("review");
  const reviewer = review ? await approver(request, env, auth) : null;

  if (review !== null) {
    if (!/^[A-Za-z0-9_-]{43}$/.test(review) || request.headers.has("Authorization") || request.headers.has("DPoP"))
      return outcomePage("Review unavailable", "Open the request on the Agents page.", false, 400);

    if (reviewer?.kind !== "ok" || reviewer.userId !== user.id || reviewer.sessionId !== sessionId)
      return request.method === "GET" && reviewer?.kind === "step_up"
        ? agentStepUpPage("review emergency access", "Nathan")
        : outcomePage("Passkey required", "Sign in with your administrator passkey to review.", false, 403);

    if (request.method === "GET") return reviewEmergency(env, reviewer, review, csrf, null);
  }

  let notice: string | null = null;

  if (request.method === "POST") {
    if (request.headers.get("Origin") !== browserOrigin(env) || request.headers.get("Sec-Fetch-Site") === "cross-site")
      return outcomePage("Request refused", "Use the Agents page. Nothing was changed.", false, 403);

    if (request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded")
      return outcomePage("Request refused", "The form was malformed. Nothing was changed.", false, 400);
    const raw = await readBoundedText(request, review ? 16384 : 2048);

    if (raw === null) return outcomePage("Request refused", "The form was malformed. Nothing was changed.", false, 400);
    const form = new URLSearchParams(raw);

    if (!constantTimeEqual(form.get("csrf") ?? "", csrf)) return outcomePage("Request refused", "This page expired; reload it. Nothing was changed.", false, 403);

    if (review && reviewer?.kind === "ok") return reviewEmergency(env, reviewer, review, csrf, form);

    const action = form.get("action"), agentId = form.get("agent") ?? "", host = form.get("host") ?? "";
    let count: number;

    if (action === "suspend" && /^agt_[A-Za-z0-9_-]{16,60}$/.test(agentId)) count = await suspendAgents(env, user.id, { agentId });
    else if (action === "suspend-host" && host.length > 0 && host.length <= 120) count = await suspendAgents(env, user.id, { host });
    else return outcomePage("Request refused", "Choose an agent or a host to suspend. Nothing was changed.", false, 400);
    notice = count ? "Suspended " + count + (count === 1 ? " agent" : " agents") + ". Their access stopped immediately." : "Nothing to suspend.";
  }

  const rows = await env.DB.prepare('SELECT a.id,a.name,a.host,a.jkt,a.state,a.created_at,u."email" AS owner FROM nathan_agents a ' +
    'LEFT JOIN "user" u ON u."id"=a.owner_user_id ORDER BY a.state=\'active\' DESC, a.created_at DESC LIMIT 200').all<{
      id: string; name: string; host: string; jkt: string; state: string; created_at: number; owner: string | null }>();

  const list: AgentListRow[] = (rows.results ?? []).map(r => ({ agentId: r.id, name: r.name, host: r.host, jkt: r.jkt, state: r.state, owner: r.owner, createdAt: r.created_at }));

  // Outstanding reviews remain visible after an operator rolls back cutover.
  const queue = await env.DB.prepare(pending + waiting + " ORDER BY user_id=?, decided_at LIMIT 100").bind(user.id).all<PendingReview>();

  return agentsListPage(list, csrf, notice, queue.results, user.id);
}
