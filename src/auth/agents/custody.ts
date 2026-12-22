/** Llavero NathanHandoffs private binding. Never log a request, response or signature. */
import { z } from "zod";
import type { Agent } from "./api.ts";
import type { AuthEnv } from "../env.ts";
import type { Json } from "./json.ts";
import { groupActorAssertion } from "../groups/commit-guard.ts";
import { approvedStep, planBatch, snapshotRows } from "./commit.ts";
import { b64url, PublicJwk, sha256Hex, thumbprint } from "./proofs.ts";
import { currentStable } from "./stable.ts";

const SigningKey = PublicJwk.extend({ d: z.string().regex(/^[A-Za-z0-9_-]{43}$/) }).strip();
const Tenant = z.string().regex(/^[A-Za-z0-9_-]{1,128}$/);
const Receipt = z.strictObject({ receiptId: z.string().regex(/^rcp_[A-Za-z0-9_-]{1,196}$/) });
const Pickup = z.strictObject({ handoff: z.string().regex(/^nh_[A-Za-z0-9_-]{22}$/), checkOnly: z.literal(true).optional() });
const Envelope = z.strictObject({ sealed: z.string().max(16384), clientId: z.string(), keyThumbprint: z.string() });
const encoder = new TextEncoder();
const privateHeaders = { "Content-Type": "application/json", "Cache-Control": "private, no-store", "X-Content-Type-Options": "nosniff" };
const refused = () => Response.json({ error: "unavailable" }, { status: 404, headers: privateHeaders });
const issuer = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin + "/api/auth";

type Deposit = { handoffId: string; clientId: string; keyThumbprint: string; expiresAt: number; sealed: string };

type Recipient = { issuer: string; tenant: string; agentId: string };

type Claim = Recipient & Omit<Deposit, "sealed"> & { receiptId: string; envelopeDigest: string };

async function send(env: AuthEnv, action: "deposit" | "pickup", payload: (Deposit & Recipient) | Omit<Claim, "envelopeDigest">) {
  if (!env.LLAVERO_HANDOFFS || !env.NATHAN_LLAVERO_SIGNING_KEY) throw Error("Custody unavailable");
  const body = JSON.stringify(payload);

  if (encoder.encode(body).length > 16384) throw Error("Custody request too large");
  const key = SigningKey.parse(JSON.parse(env.NATHAN_LLAVERO_SIGNING_KEY));
  const signing = await crypto.subtle.importKey("jwk", key, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const path = "/v1/nathan/handoffs/" + action;
  const timestamp = String(Date.now());
  const nonce = b64url(crypto.getRandomValues(new Uint8Array(24)));
  const message = ["llavero-executor/v1", "POST", path, "nathan", timestamp, nonce, await sha256Hex(body)].join("\n");
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signing, encoder.encode(message));

  const response = await env.LLAVERO_HANDOFFS.fetch(new Request("https://llavero.internal" + path, {
    method: "POST", redirect: "manual", body, headers: {
      "Content-Type": "application/json", "X-Llavero-Executor": "nathan", "X-Llavero-Timestamp": timestamp,
      "X-Llavero-Nonce": nonce, "X-Llavero-Signature": b64url(new Uint8Array(signature))
    }
  }));

  if (response.status !== 200) throw Error("Custody unavailable");

  return response.json();
}

/** The stored plan provides the identity and intended recipient, never MCP arguments or an agent header. */
export async function depositHandoff(env: AuthEnv, deposit: Deposit) {
  const step = approvedStep(env);

  if (!step || (env.LLAVERO_HANDOFFS === undefined && env.NATHAN_LLAVERO_TENANT === undefined &&
    env.NATHAN_LLAVERO_SIGNING_KEY === undefined)) return null;

  try {
    const tenant = Tenant.parse(env.NATHAN_LLAVERO_TENANT);
    const { handoffId, clientId, keyThumbprint, expiresAt } = deposit;

    // Capture this authorization and client revision again at commit. A
    // change during deposit leaves an unreachable envelope that expires.
    const [grant] = await snapshotRows(env,
      "SELECT a.id,a.generation,a.owner_user_id,a.jkt,a.host,a.stable_generation,p.digest,v.revision," +
      "json_extract(s.value,'$.arguments.sealTo.x') AS x,json_extract(s.value,'$.arguments.sealTo.y') AS y " +
      "FROM nathan_agent_plans p JOIN nathan_agents a ON p.agent_id=a.id AND p.generation=a.generation " +
      "JOIN nathan_agent_decisions d ON d.plan_id=p.id AND d.agent_id=a.id AND d.user_id=p.decided_by AND d.request_digest=p.digest " +
      "JOIN json_each(p.steps) s ON s.key=CAST(? AS INTEGER) JOIN nathan_agent_client_revisions v ON v.client_id=? " +
      "WHERE p.id=? AND p.state='running' AND p.expires_at>unixepoch() AND a.state='active' AND d.decision='approve' " +
      "AND json_extract(s.value,'$.fingerprint')=? AND json_extract(s.value,'$.tool') IN " +
      "('nathan_client_register','nathan_machine_client_create','nathan_directory_client_create')",
      String(step.index), clientId, step.planId, step.fingerprint);

    if (!grant || await thumbprint(PublicJwk.parse({ kty: "EC", crv: "P-256", x: grant.x, y: grant.y })) !== keyThumbprint)
      throw Error("Unapproved recipient");
    const binding = { issuer: issuer(env), tenant, agentId: String(grant.id) };

    if (!binding.issuer.startsWith("https://")) throw Error("An HTTPS issuer is required");
    const message = { ...binding, ...deposit };
    // A lost acknowledgement can be recovered with the same bytes and a
    // new signature. A pickup is never retried.
    const raw = await send(env, "deposit", message).catch(() => send(env, "deposit", message));
    const { receiptId } = Receipt.parse(raw);

    return {
      handoff: { id: handoffId, receiptId, keyThumbprint, expiresAt, pickup: new URL(binding.issuer).origin + "/agents/handoff" },
      statements: [
        env.DB.prepare("DELETE FROM nathan_agent_handoffs WHERE expires_at<=unixepoch() OR client_id=?").bind(clientId),
        env.DB.prepare("INSERT INTO nathan_agent_handoffs(handoff_id,client_id,plan_id,step_index,digest,agent_id,generation," +
          "owner_user_id,jkt,host,stable_generation,issuer,tenant,receipt_id,key_thumbprint,envelope_digest,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")
          .bind(handoffId, clientId, step.planId, step.index, grant.digest, grant.id, grant.generation, grant.owner_user_id,
            grant.jkt, grant.host, grant.stable_generation, binding.issuer, tenant, receiptId, keyThumbprint, await sha256Hex(deposit.sealed), expiresAt),
        env.DB.prepare("UPDATE nathan_mcp_service_clients SET sealed=1 WHERE client_id=?").bind(clientId)
      ]
    };
  } catch { throw Error("Agent credential deposit unavailable"); }
}

/** Only called after resource-bound token, fresh DPoP proof, owner and Stable checks in agentCaller. */
export async function pickupAgentHandoff(env: AuthEnv, agent: Agent, input: Json | undefined): Promise<Response> {
  try {
    const { handoff, checkOnly } = Pickup.parse(input);
    const { pickupOnboarding } = await import("./onboarding.ts");
    const local = await pickupOnboarding(env, agent, handoff, checkOnly);

    if (local instanceof Response) return local;

    if (checkOnly) return refused();
    const tenant = Tenant.parse(env.NATHAN_LLAVERO_TENANT);
    const owner = groupActorAssertion(env, { userId: agent.owner_user_id, admin: true }, "");

    const current = "handoff_id=? AND issuer=? AND tenant=? AND expires_at>unixepoch() AND agent_id=? AND generation=? AND owner_user_id=? " +
      "AND EXISTS (SELECT 1 FROM nathan_agents a JOIN nathan_agent_plans p ON p.agent_id=a.id AND p.generation=a.generation " +
      "JOIN nathan_agent_decisions d ON d.plan_id=p.id AND d.agent_id=a.id AND d.request_digest=p.digest AND d.user_id=p.decided_by " +
      "WHERE p.id=nathan_agent_handoffs.plan_id AND p.digest=nathan_agent_handoffs.digest AND ((p.submission_digest IS NULL AND p.state IN ('completed','stopped','failed')) OR (p.state='running' AND p.registration_digest IS NOT NULL AND p.expires_at>unixepoch())) " +
      "AND d.decision='approve' AND a.id=nathan_agent_handoffs.agent_id AND a.jkt=? AND a.state='active' " +
      "AND a.jkt=nathan_agent_handoffs.jkt AND a.host=nathan_agent_handoffs.host AND a.stable_generation IS nathan_agent_handoffs.stable_generation " +
      "AND a.generation=nathan_agent_handoffs.generation AND a.owner_user_id=nathan_agent_handoffs.owner_user_id " +
      "AND json_extract(p.result,'$['||step_index||'].outcome')='succeeded' " +
      "AND json_extract(p.result,'$['||step_index||'].result.clientId')=nathan_agent_handoffs.client_id " +
      "AND json_extract(p.result,'$['||step_index||'].result.handoff.receiptId')=receipt_id " +
      "AND json_extract(p.result,'$['||step_index||'].result.handoff.id')=handoff_id) AND (" + owner.sql + ")";

    const params = [handoff, issuer(env), tenant, agent.id, agent.generation, agent.owner_user_id, agent.jkt, ...owner.params];

    // Fence a lost response as consumed. Never sign caller-supplied metadata.
    const [reservation] = await planBatch<Claim>(local ?? env, [
      env.DB.prepare("UPDATE nathan_agent_handoffs SET claimed_at=unixepoch() WHERE claimed_at IS NULL AND " + current +
      " RETURNING issuer,tenant,agent_id AS agentId,client_id AS clientId,handoff_id AS handoffId,key_thumbprint AS keyThumbprint," +
      "expires_at AS expiresAt,receipt_id AS receiptId,envelope_digest AS envelopeDigest").bind(...params)
    ]);

    const row = reservation.results[0];

    if (!row) return refused();
    const { envelopeDigest, ...claim } = row;
    const envelope = Envelope.parse(await send(env, "pickup", claim));

    if (envelope.clientId !== row.clientId || envelope.keyThumbprint !== row.keyThumbprint ||
      await sha256Hex(envelope.sealed) !== envelopeDigest || !await currentStable(env, agent.id)) return refused();

    // The vault round trip can outlive a voter, grant or passkey. Rebuild
    // all staged assertions and consume only while they still hold in D1.
    const fresh = local ? await pickupOnboarding(env, agent, handoff) : null;

    if ((local && !fresh) || fresh instanceof Response) return refused();

    const [consumed] = await planBatch(fresh ?? env, [
      env.DB.prepare("DELETE FROM nathan_agent_handoffs WHERE claimed_at IS NOT NULL AND " + current + " RETURNING handoff_id").bind(...params),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
        "SELECT ?,?,'llavero_handoff_pickup',?,'succeeded' WHERE changes()=1").bind(crypto.randomUUID(), "agent:" + agent.id, row.clientId),
      env.DB.prepare("UPDATE nathan_agent_onboarding SET picked_up_at=unixepoch() WHERE handoff_id=? AND changes()=1").bind(handoff)
    ]);

    return consumed.results.length ? Response.json(envelope, { headers: privateHeaders }) : refused();
  } catch { return refused(); }
}
