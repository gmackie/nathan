/** Optional Stable registry. A linked identity never falls back to local-only authentication. */
import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import { audit } from "../admin-service.ts";

const RecordSchema = z.object({
  issuer: z.string(), agentId: z.string(), host: z.string(), jkt: z.string(), ownerUserId: z.string().nullable(),
  state: z.enum(["pending", "active", "suspended"]), generation: z.number().int().positive(),
  approvalRef: z.string().nullish(), approvedBy: z.string().nullish()
});

async function call<T extends { agentId: string }>(env: AuthEnv, command: string, input: T) {
  if (!env.STABLE || !env.STABLE_SERVICE_TOKEN) throw Error("Stable is unavailable");
  const issuer = new URL(env.NATHAN_ISSUER).origin;

  const response = await env.STABLE.fetch(new Request("https://stable.internal/v1/nathan/" + command, {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(5000), body: JSON.stringify({ issuer, ...input }),
    headers: { "Content-Type": "application/json", Authorization: "Bearer " + env.STABLE_SERVICE_TOKEN }
  }));

  if (command === "current" && response.status === 404) return null;

  if (response.status !== 200) throw Error("Stable rejected the request");
  const record = RecordSchema.parse(await response.json());

  if (record.issuer !== issuer || record.agentId !== input.agentId) throw Error("Stable identity changed");

  return record;
}

type Device = { id: string; host: string; jkt: string; owner_user_id: string | null };

type Binding = Device & { stable_issuer: string | null; stable_generation: number | null; stable_approval_ref: string | null };

const issuerOf = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin;

const binding = (env: AuthEnv, id: string) => env.DB.prepare(
  "SELECT id,host,jkt,owner_user_id,stable_issuer,stable_generation,stable_approval_ref,state,suspended_by FROM nathan_agents WHERE id=?")
  .bind(id).first<Binding & { state: string; suspended_by: string | null }>();

function matches(record: z.infer<typeof RecordSchema>, agent: Binding) {
  return record.state === "active" && record.generation === agent.stable_generation &&
    record.host === agent.host && record.jkt === agent.jkt && record.ownerUserId === agent.owner_user_id &&
    !!agent.stable_approval_ref && record.approvalRef === agent.stable_approval_ref && record.approvedBy === agent.owner_user_id;
}

/** A signed enrollment request can create only an inert, unowned registry entry. */
export async function prepareStable(env: AuthEnv, agentId: string) {
  const agent = await binding(env, agentId);

  if (!agent || agent.state !== "pending" || agent.stable_issuer !== issuerOf(env)) throw Error("Enrollment changed");
  let record = await call(env, "current", { agentId });

  // Retry an interrupted suspension against the previous decision only. Never
  // replace another actor's activation or infer success from a conflict.
  if (record && matches(record, agent) && agent.suspended_by && agent.stable_generation !== null) {
    await suspendStable(env, agentId, agent.stable_generation, agent.suspended_by);
    record = await call(env, "current", { agentId });
  }

  if (!record && agent.stable_generation === null)
    record = await call(env, "enroll", { agentId, host: agent.host, jkt: agent.jkt, ownerUserId: null });

  if (!record || record.state === "active" || record.host !== agent.host || record.jkt !== agent.jkt ||
    (record.ownerUserId !== null && record.ownerUserId !== agent.owner_user_id)) throw Error("Stable binding changed");

  return record.generation;
}

export async function checkStableReview(env: AuthEnv, agent: Device, generation: number | null) {
  const local = await binding(env, agent.id);

  if (!local || local.state !== "pending") throw Error("Enrollment changed");

  if (generation === null && !local.stable_issuer && !env.STABLE && !env.STABLE_SERVICE_TOKEN) return;

  if (generation === null || local.stable_issuer !== issuerOf(env)) throw Error("Stable review unavailable");
  const record = await call(env, "current", { agentId: agent.id });

  if (!record || record.generation !== generation || record.state === "active" || record.host !== agent.host || record.jkt !== agent.jkt ||
    (record.ownerUserId !== null && record.ownerUserId !== agent.owner_user_id)) throw Error("Stable review expired");
}

/** The local decision is already durable. No authentication succeeds until
 * current() confirms this exact decision and its resulting generation. */
export async function activateStable(env: AuthEnv, agent: Device, ownerUserId: string, approvalRef: string, expectedGeneration: number) {
  const local = await binding(env, agent.id);

  if (!local || local.state !== "active" || local.stable_approval_ref !== approvalRef || local.stable_generation !== expectedGeneration + 1)
    return false;

  const activation = { agentId: agent.id, host: agent.host, jkt: agent.jkt, ownerUserId, expectedGeneration, approvalRef, approvedBy: ownerUserId };

  try {
    await call(env, "activate", activation);
  } catch {
    // A lost response is ambiguous. Never send a second activation.
  }

  if (await currentStable(env, agent.id, approvalRef)) return true;

  // A concurrent suspension may have found the old suspended generation
  // before a restoration reached Stable. Reconcile only our own activation.
  const after = await binding(env, agent.id);

  if (after?.state === "suspended" && after.stable_approval_ref === approvalRef && after.suspended_by)
    await suspendStable(env, agent.id, expectedGeneration + 1, after.suspended_by);

  return false;
}

export async function currentStable(env: AuthEnv, agentId: string, approvalRef?: string): Promise<boolean> {
  const local = await binding(env, agentId);

  if (!local || local.state !== "active" || (approvalRef && local.stable_approval_ref !== approvalRef)) return false;

  if (local.stable_generation === null) return !local.stable_issuer && !env.STABLE && !env.STABLE_SERVICE_TOKEN;

  if (local.stable_issuer !== issuerOf(env)) return false;

  try {
    const record = await call(env, "current", { agentId });

    return !!record && matches(record, local);
  } catch {
    return false;
  }
}

export async function suspendStable(env: AuthEnv, agentId: string, expectedGeneration: number, suspendedBy: string) {
  try {
    const local = await binding(env, agentId);
    const prior = await call(env, "current", { agentId });

    if (!local || local.state === "active" || local.stable_issuer !== issuerOf(env) || local.stable_generation !== expectedGeneration ||
        !prior || prior.host !== local.host || prior.jkt !== local.jkt) throw Error("Stable suspension changed");

    if (prior.state === "suspended" && prior.ownerUserId === local.owner_user_id && prior.generation === expectedGeneration + 1) return true;

    // Fence an activation still in flight, including the first activation of an unowned key.
    const before = prior.state !== "active" && prior.generation === expectedGeneration - 1 &&
      (prior.ownerUserId === null || prior.ownerUserId === local.owner_user_id);

    if (!before && !matches(prior, local)) throw Error("Stable approval changed");

    if (before && prior.state === "suspended") throw Error("Restoration unconfirmed");
    const command = { agentId, expectedGeneration: prior.generation, suspendedBy };
    const record = await call(env, "suspend", command);

    if (record?.state !== "suspended" || record.generation !== prior.generation + 1 ||
        record.jkt !== local.jkt || record.host !== local.host || record.ownerUserId !== prior.ownerUserId) throw Error("Suspension not confirmed");
  } catch {
    // Local revocation has committed. A registry outage must never undo it.
    await audit(env, suspendedBy, "agent_registry_suspend", agentId, "reconciliation_required");

    return false;
  }

  return true;
}
