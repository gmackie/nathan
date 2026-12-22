/** Steward authorizes a single ordinary operation. All other requests require human review. */
import { SignJWT } from "jose";
import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import { setApplicationEnabled, setOAuthClientDisabledWithMcp } from "../admin-service.ts";
import { groupActorAssertion } from "../groups/commit-guard.ts";
import { ownedApp } from "./authority.ts";
import { forGrant, snapshotRows } from "./commit.ts";
import { currentStable } from "./stable.ts";
import { stepFingerprint, stepRefusal, type PlannedStep } from "./plan-steps.ts";
import type { Agent } from "./api.ts";

const reference = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._:-]{0,191}$/);

const Permission = z.object({
  allowed: z.literal(true), tenantId: z.string(), issuer: z.string(), principalId: z.string(),
  generation: z.number().int().positive(), sessionId: z.string(), resource: z.string(), action: z.string(),
  approvalRef: reference, grantId: reference, validUntil: z.number().int().positive()
});

function intent(step: PlannedStep) {
  if (step.tool === "nathan_app_set_enabled") return { resource: step.target, action: step.arguments.enabled ? "app.enable" : "app.disable" };

  if (step.tool === "nathan_client_set_disabled") return { resource: step.target, action: step.arguments.disabled ? "client.disable" : "client.enable" };

  return null;
}

async function check(env: AuthEnv, agent: Agent, step: PlannedStep, planDigest: string) {
  const pair = intent(step);
  const { STEWARD_GRANTS: binding, NATHAN_STEWARD_SIGNING_KEY: signing, NATHAN_STEWARD_TENANT: tenantId } = env;

  if (!pair || !binding || !signing || !tenantId || !agent.sessionId || !await currentStable(env, agent.id)) return null;
  const issuer = new URL(env.NATHAN_ISSUER).origin;
  const key = await crypto.subtle.importKey("pkcs8", Uint8Array.from(atob(signing), c => c.charCodeAt(0)), "Ed25519", false, ["sign"]);

  const assertion = await new SignJWT({ tenantId, generation: agent.generation, sid: agent.sessionId, owner: agent.owner_user_id,
    operation: "check", planDigest, ...pair }).setProtectedHeader({ alg: "EdDSA", typ: "nathan-steward+jwt" })
    .setAudience("steward.grants.v1").setIssuer(issuer).setSubject(agent.id).setJti(crypto.randomUUID()).setIssuedAt().setExpirationTime("15s").sign(key);

  const parsed = Permission.safeParse(await binding.check({ assertion, ...pair }));

  if (!parsed.success) return null;
  const grant = parsed.data;

  if (grant.tenantId !== tenantId || grant.issuer !== issuer || grant.principalId !== agent.id || grant.generation !== agent.generation ||
      grant.sessionId !== agent.sessionId || grant.resource !== pair.resource || grant.action !== pair.action || grant.validUntil <= Date.now()) return null;

  return grant;
}

type GrantOutcome = { index: number; outcome: "succeeded" | "stopped"; reason?: string; result?: Awaited<ReturnType<typeof setApplicationEnabled> | ReturnType<typeof setOAuthClientDisabledWithMcp>> };

type Request = { id: string; summary: string; steps: PlannedStep[]; digest: string; expires: number };

export async function useStandingGrant(env: AuthEnv, agent: Agent, request: Request) {
  const { steps, id, digest, expires, summary } = request;
  const [step] = steps;

  if (!env.STEWARD_GRANTS || steps.length !== 1 || !intent(step) || !agent.sessionId) return false;
  let grant;

  try {
    if (!await ownedApp(env, steps)) return false;
    grant = await check(env, agent, step, digest);
  } catch { return false; }

  if (!grant) return false;
  const { grantId, approvalRef } = grant;
  const actor = "agent:" + agent.id;
  const target = id + " " + step.tool + " grant=" + grantId + " approval=" + approvalRef + " fingerprint=" + step.fingerprint;

  const [created] = await env.DB.batch([
    env.DB.prepare("INSERT INTO nathan_agent_plans(id,agent_id,summary,steps,digest,tier,state,expires_at,generation,approval_provider,approval_ref,decided_at,decided_by) " +
      "SELECT ?,id,?,?,?,?,'running',?,generation,'steward',?,unixepoch(),? FROM nathan_agents WHERE id=? AND state='active' AND generation=? AND owner_user_id=?")
      .bind(id, summary, JSON.stringify(steps), digest, step.tier, expires, approvalRef, actor, agent.id, agent.generation, agent.owner_user_id),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_grant',?,'attempted' WHERE changes()=1")
      .bind(crypto.randomUUID(), actor, target)
  ]);

  if (!created.meta.changes) throw Error("Agent no longer active");
  let state = "stopped";
  let outcome: GrantOutcome = { index: 0, outcome: "stopped", reason: "Authorization or destination changed. Reconcile before retrying." };

  try {
    const scoped = forGrant(env, [
      groupActorAssertion(env, { userId: agent.owner_user_id, admin: true }, ""),
      { sql: "EXISTS(SELECT 1 FROM nathan_agents a JOIN nathan_agent_tokens t ON a.id=t.agent_id AND a.generation=t.generation " +
        "JOIN nathan_agent_plans p ON p.agent_id=a.id AND p.generation=a.generation WHERE p.id=? AND p.digest=? AND p.state='running' " +
        "AND p.approval_provider='steward' AND p.approval_ref=? AND p.expires_at>unixepoch() AND a.id=? AND a.state='active' " +
        "AND t.token_digest=? AND t.expires_at>unixepoch() AND t.owner_user_id=a.owner_user_id AND t.jkt=a.jkt)",
        params: [id, digest, approvalRef, agent.id, agent.sessionId] }
    ], async () => {
      const current = await check(env, agent, step, digest);

      if (!current || current.grantId !== grantId || current.approvalRef !== approvalRef) throw Error("Grant expired");

      return Math.min(current.validUntil, Date.now() + 5000);
    });

    const app = await ownedApp(scoped, steps);
    const blocked = await snapshotRows(scoped, "SELECT name FROM nathan_mcp_admin_tool_settings WHERE off=1 AND name=?", step.tool);

    if (!app || blocked.length || await stepFingerprint(scoped, step.tool, step.arguments) !== step.fingerprint ||
      await stepRefusal(scoped, step.tool, step.arguments)) throw Error("Target changed");
    const privileged = await snapshotRows(scoped, "SELECT key FROM nathan_agent_role_policy WHERE app_id=? AND requires_quorum=1", app);

    if (privileged.length) throw Error("Privileged application");
    const args = step.arguments;

    const result = step.tool === "nathan_app_set_enabled" ? await setApplicationEnabled(scoped, String(args.id), args.enabled === true, actor)
      : await setOAuthClientDisabledWithMcp(scoped, String(args.clientId), args.disabled === true, actor, actor);

    if ("approvalRequired" in result) throw Error("Requires an additional approval");
    outcome = { index: 0, outcome: "succeeded", result };
    state = "completed";
  } catch {
    // Never resubmit a possibly committed operation as a second human request.
  }

  await env.DB.batch([
    env.DB.prepare("UPDATE nathan_agent_plans SET state=?,result=? WHERE id=? AND state='running'").bind(state, JSON.stringify([outcome]), id),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'agent_grant',?,? WHERE changes()=1")
      .bind(crypto.randomUUID(), actor, target, state)
  ]);

  return true;
}
