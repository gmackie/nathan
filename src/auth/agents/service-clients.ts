/** Server-only context from the executor, never an MCP tool argument. */
import type { AuthEnv } from "../env.ts";
import { personReasons } from "../client-approval.ts";
import { approvedStep, planBatch } from "./commit.ts";
import { stepFingerprint } from "./plan-steps.ts";

export type ApprovedStep = { planId: string; index: number; fingerprint: string };

// A new, operator-marked sign-in client can use the signed activation plan
// itself as the human decision. Never consume a changed-live or admin mark.
async function enableFirstSignIn(env: AuthEnv, clientId: string, actor: string, step?: ApprovedStep) {
  if (!step || approvedStep(env) !== step) return null;
  const { reasons } = await personReasons(env, clientId);

  if (reasons.length !== 1 || reasons[0] !== "fleet_setup") return null;
  const args = { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId };

  if (await stepFingerprint(env, "nathan_client_set_disabled", args) !== step.fingerprint) throw Error("Client changed");

  const [enabled] = await planBatch(env, [
    env.DB.prepare("UPDATE oauthClient SET disabled=0 WHERE clientId=?1 AND disabled=1 AND requirePKCE=1 " +
      "AND NOT EXISTS(SELECT 1 FROM oauthClientResource WHERE clientId=?1) " +
      "AND NOT EXISTS(SELECT 1 FROM nathan_client_principals WHERE client_id=?1) " +
      "AND EXISTS(SELECT 1 FROM nathan_mcp_client_registrations WHERE client_id=?1 AND purpose='sign-in' " +
      "AND studio_enable_required=1 AND studio_enable_reasons='fleet_setup' AND studio_enable_previous_redirects IS NULL)")
      .bind(clientId),
    env.DB.prepare("UPDATE nathan_mcp_client_registrations SET studio_enable_required=0,studio_enable_reasons=NULL " +
      "WHERE client_id=? AND changes()=1").bind(clientId),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT ?,?,'oauth_client_enable_approval',?,'approved' WHERE changes()=1").bind(crypto.randomUUID(), actor, clientId),
    env.DB.prepare("DELETE FROM nathan_oauth_client_approvals WHERE client_id=? AND changes()=1").bind(clientId)
  ]);

  if (!enabled.meta.changes) throw Error("Client requires its dedicated human approval");

  return { clientId, disabled: false };
}

/** Returns null for an ordinary client, whose existing Studio restrictions still apply. */
export async function enableMcpServiceClient(env: AuthEnv, clientId: string, actor: string, step?: ApprovedStep) {
  const service = await env.DB.prepare("SELECT revision,sealed FROM nathan_mcp_service_clients JOIN nathan_agent_client_revisions USING(client_id) WHERE client_id=?")
    .bind(clientId).first<{ revision: string; sealed: number }>();

  if (!service) return enableFirstSignIn(env, clientId, actor, step);

  if (!step || service.sealed !== 1 || env.NATHAN_AGENTS_ENABLED !== "true")
    throw Error("Enabling an MCP service client requires a sealed handoff and an approved plan");

  const args = { clientId, disabled: false, confirm: "CONFIRM ENABLE " + clientId };
  const tool = "nathan_client_set_disabled";

  if (await stepFingerprint(env, tool, args) !== step.fingerprint) throw Error("The service client changed after approval");

  // Every client or resource-link mutation advances revision. No concurrent
  // writer can use the authorization between setting and consuming it in D1.
  const [, enabled] = await planBatch(env, [
    env.DB.prepare(
      "UPDATE nathan_mcp_service_clients SET enable_plan=?1 WHERE client_id=?2 AND sealed=1 " +
      "AND EXISTS (SELECT 1 FROM nathan_agent_client_revisions WHERE client_id=?2 AND revision=?3) " +
      "AND EXISTS (SELECT 1 FROM nathan_agent_plans p JOIN nathan_agents a ON a.id=p.agent_id AND a.generation=p.generation AND a.state='active' " +
      "JOIN nathan_agent_decisions d ON d.plan_id=p.id AND d.agent_id=p.agent_id AND d.request_digest=p.digest " +
      "JOIN json_each(p.steps) s ON s.key=?4 WHERE p.id=?1 AND p.state='running' AND p.expires_at>unixepoch() " +
      "AND p.decided_by=?5 AND d.user_id=?5 AND d.decision='approve' " +
      "AND json_extract(s.value,'$.tool')=?6 AND json_extract(s.value,'$.fingerprint')=?7 " +
      "AND json_extract(s.value,'$.arguments.clientId')=?2 AND json_type(s.value,'$.arguments.disabled')='false' " +
      "AND json_extract(s.value,'$.arguments.confirm')=?8) " +
      "AND EXISTS (SELECT 1 FROM oauthClient c WHERE c.clientId=?2 AND c.disabled=1)"
    ).bind(step.planId, clientId, service.revision, step.index, actor, tool, step.fingerprint, args.confirm),
    env.DB.prepare(
      "UPDATE oauthClient SET disabled=0,updatedAt=? WHERE clientId=? AND disabled=1 AND " +
      "EXISTS (SELECT 1 FROM nathan_mcp_service_clients WHERE client_id=? AND enable_plan=?) RETURNING clientId"
    ).bind(new Date().toISOString(), clientId, clientId, step.planId),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT ?,?,'oauth_client_enable',?,'succeeded' WHERE changes()=1")
      .bind(crypto.randomUUID(), actor, clientId + " plan=" + step.planId + " step=" + step.index)
  ]);

  if (!enabled.results.length) throw Error("Service client activation requires the current approved plan step");

  return { clientId, disabled: false };
}
