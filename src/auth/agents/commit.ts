import type { AuthEnv } from "../env.ts";
import type { JsonObject } from "./json.ts";
import { groupActorAssertion, type GroupAssertion } from "../groups/commit-guard.ts";
import type { ApprovedStep } from "./service-clients.ts";

// Only the executor receives a scoped environment. Reuse the same SQL that
// produced its fingerprint inside the service's mutation transaction.
const checks = new WeakMap<AuthEnv, GroupAssertion[]>();
const contexts = new WeakMap<AuthEnv, ApprovedStep>();

export const approvedStep = (env: AuthEnv) => contexts.get(env);

const renewals = new WeakMap<AuthEnv, () => Promise<number>>();

export function forGrant(env: AuthEnv, assertions: GroupAssertion[], renew: () => Promise<number>): AuthEnv {
  const scoped = { ...env };
  checks.set(scoped, assertions);
  renewals.set(scoped, renew);

  return scoped;
}

export function forStep(env: AuthEnv, actor: string, owner: string, step: ApprovedStep, ownerAccess: GroupAssertion | null = null, deadline?: number): AuthEnv {
  const scoped = { ...env };

  const assertions = [
    ownerAccess ?? groupActorAssertion(env, { userId: actor, admin: true }, ""),
    { sql: "unixepoch('subsec') * 1000 < ?", params: [deadline ?? Number.MAX_SAFE_INTEGER] },
    groupActorAssertion(env, { userId: owner, admin: true }, ""),
    {
      sql: "EXISTS(SELECT 1 FROM nathan_agent_plans p JOIN nathan_agents a ON p.agent_id=a.id " +
        "JOIN nathan_agent_decisions d ON d.plan_id=p.id JOIN json_each(p.steps) s ON s.key=? " +
        "WHERE p.id=? AND p.state='running' AND p.expires_at>unixepoch() AND a.state='active' AND p.generation=a.generation " +
        "AND a.owner_user_id=? AND p.decided_by=? AND d.user_id=p.decided_by AND d.decision='approve' " +
        "AND json_array_length(COALESCE(p.result,'[]'))=s.key " +
        "AND d.request_digest=p.digest AND json_extract(s.value,'$.fingerprint')=?)",
      params: [step.index, step.planId, owner, actor, step.fingerprint]
    }
  ];

  checks.set(scoped, assertions);
  contexts.set(scoped, step);

  return scoped;
}

export function requirePlanAssertion(env: AuthEnv, assertion: GroupAssertion) {
  const assertions = checks.get(env);

  if (!assertions) throw Error("Missing plan context");
  assertions.push(assertion);
}

export async function snapshotRows(env: AuthEnv, sql: string, ...binds: string[]): Promise<JsonObject[]> {
  const rows = (await env.DB.prepare(sql).bind(...binds).all<JsonObject>()).results;
  const assertions = checks.get(env);

  if (!assertions) return rows;

  if (!rows.length) {
    assertions.push({ sql: "NOT EXISTS(" + sql + ")", params: binds });

    return rows;
  }

  // Column names come only from Nathan's fixed SELECT statements. Compare
  // every value, including nulls, and preserve the original ORDER BY.
  const fields = Object.keys(rows[0]);

  if (fields.some(field => !/^[A-Za-z_][A-Za-z0-9_]*$/.test(field))) throw Error("Invalid approval snapshot");
  const columns = fields.map(field => '"' + field + '"').join(",");
  const values = JSON.stringify(rows.map(row => fields.map(field => row[field])));
  assertions.push({ sql: "(SELECT json_group_array(json_array(" + columns + ")) FROM (" + sql + "))=?",
    params: [...binds, values] });

  return rows;
}

export async function planBatch<T = unknown>(env: AuthEnv, writes: D1PreparedStatement[]) {
  const assertions = checks.get(env);

  if (!assertions) return env.DB.batch<T>(writes);

  const renew = renewals.get(env);

  if (renew) assertions.push({ sql: "unixepoch('subsec') * 1000 < ?", params: [await renew()] });

  // A false assertion raises a CHECK violation, rolling back the entire D1 batch.
  const ids = assertions.map(() => crypto.randomUUID());

  const guard = assertions.map((test, i) => env.DB.prepare(
    "INSERT INTO nathan_group_operation_assertions(id,valid) VALUES (?,CASE WHEN (" + test.sql + ") THEN 1 ELSE 0 END)"
  ).bind(ids[i], ...test.params));

  const cleanup = ids.map(id => env.DB.prepare("DELETE FROM nathan_group_operation_assertions WHERE id=?").bind(id));
  const results = await env.DB.batch<T>([...guard, ...writes, ...cleanup]);

  return results.slice(guard.length, guard.length + writes.length);
}
