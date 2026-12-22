import { eligibleApprovers } from "./authority.ts";
import type { PlannedStep } from "./plan-steps.ts";
import type { AuthEnv } from "../env.ts";
import { allowRequests } from "../request-limit.ts";
import { gmackoClientReady } from "./mobile-client.ts";

type Recipient = { token: string; platform: string; user_id: string };

type IsAdmin = (env: AuthEnv, userId: string) => Promise<boolean>;

// The inbox is authoritative. Failures to enqueue a wake-up must never cause a
// retry of the committed request, or expose a device token in logs or responses.
export async function notifyPhone(env: AuthEnv, id: string, isAdmin: IsAdmin, steps?: PlannedStep[], ownerOnly?: string) {
  const queue = env.NATHAN_AGENT_PUSH;

  if (!queue) return;

  try {
    if (!await gmackoClientReady(env)) return;

    // Initial enrollment has no owner. Bound unsolicited notifications across all
    // source addresses. Restores go to the original owner. Plans go to eligible reviewers.
    const enrollment = id.startsWith("agt_");

    if (enrollment && !await allowRequests(env, "agent-push-enroll", "issuer", 1, 300)) return;

    const eligible = ownerOnly ? [ownerOnly] : steps ? (await eligibleApprovers(env, steps)).eligibleApproverIds : [];

    const devices = await env.DB.prepare(`
      SELECT d.token,d.platform,d.user_id FROM nathan_agent_push d
      JOIN nathan_agents a ON ((?=1 AND (a.owner_user_id=d.user_id OR a.owner_user_id IS NULL))
        OR d.user_id IN (SELECT value FROM json_each(?)))
      JOIN nathan_agent_approvals o ON o.agent_id=a.id
      LEFT JOIN nathan_agent_plans p ON p.id=o.plan_id AND p.agent_id=a.id AND p.generation=a.generation
      WHERE coalesce(o.plan_id,a.id)=? AND o.expires_at>unixepoch() AND d.updated_at>unixepoch()-2592000
        AND ((o.kind='enroll' AND a.state='pending') OR
             (o.kind='plan' AND a.state='active' AND p.state='pending' AND p.expires_at>unixepoch()))
      ORDER BY d.updated_at DESC LIMIT 20
    `).bind(enrollment ? 1 : 0, JSON.stringify(eligible), id).all<Recipient>();

    const users = new Set(devices.results.map(device => device.user_id));

    for (const user of users) {
      if (enrollment && !await isAdmin(env, user)) continue;

      if (!enrollment && !await allowRequests(env, "agent-push-plan", user, 5)) continue;

      await Promise.allSettled(devices.results.filter(d => d.user_id === user).map(({ token, platform }) =>
        queue.send({ token, platform, data: { id } })));
    }
  } catch {
    // Polling the inbox continues if the optional push queue is unavailable.
  }
}
