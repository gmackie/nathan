import { grantDescription } from "./grant-issuer.ts";
import { createLocalJWKSet, jwtVerify } from "jose";
import { z } from "zod";
import { adminAssurance, isUpstreamSession } from "../bootstrap.ts";
import { readBoundedText } from "../bounded-body.mjs";
import { liveAdminSession } from "../email-sign-in-policy.ts";
import type { AuthEnv } from "../env.ts";
import type { createAuth } from "../instance.ts";
import { reviewSession } from "../review-login.ts";
import { mayReview, onboarding } from "./onboarding-policy.ts";
import { agentsEnabled, ownerIsAdmin, StoredSteps } from "./api.ts";
import { decideFromMobile, enrollmentDigest, type AgentRow, type ApprovalRow } from "./approve.ts";
import { optionsFor } from "./decision.ts";
import { suspendAgents } from "./manage.ts";
import { approvalScopes, GMACKO_CLIENT_ID, gmackoClientReady, mobileAudience } from "./mobile-client.ts";
import { planDigest } from "./plan-steps.ts";
import { eligibleApprovers } from "./authority.ts";
import { AgentId } from "./proofs.ts";

type Auth = ReturnType<typeof createAuth>;

type Item = AgentRow & ApprovalRow & { token_digest: string; summary: string | null; tier: string | null; steps: string | null; digest: string | null };

const result = <T extends object>(data: T, status = 200) => Response.json(data, { status, headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" } });
const refuse = (status = 403) => result({ error: "Approval unavailable" }, status);
const Submit = z.strictObject({ decision: z.enum(["approve", "deny"]), issued: z.number().int(), digest: z.string(), assertion: z.json() });
const Suspend = z.union([z.strictObject({ agentId: AgentId }), z.strictObject({ host: z.string().min(1).max(120) })]);
const Push = z.strictObject({ platform: z.enum(["ios", "android"]), token: z.string().min(16).max(512).regex(/^[a-zA-Z0-9:_\[\].-]+$/) });

async function principal(request: Request, env: AuthEnv, auth: Auth) {
  const bearer = /^Bearer ([-._A-Za-z0-9]{32,16384})$/.exec(request.headers.get("Authorization") ?? "");

  if (!bearer || !await gmackoClientReady(env)) return null;
  const issuer = new URL(env.NATHAN_ISSUER).origin + "/api/auth";
  const audience = mobileAudience(env);

  try {
    const keys = await auth.api.getJwks();

    const { payload } = await jwtVerify(bearer[1], createLocalJWKSet(keys), {
      issuer, audience, typ: "at+jwt", algorithms: ["EdDSA", "RS256", "ES256"], maxTokenAge: 300,
      requiredClaims: ["iat", "exp", "sid", "client_id", "sub", "principal_kind", "scope"]
    });

    const claims = z.object({ sid: z.string().min(1), sub: z.string().min(1), scope: z.string(), iat: z.number(), exp: z.number(),
      principal_kind: z.literal("user"), client_id: z.literal(GMACKO_CLIENT_ID), cnf: z.never().optional(), act: z.never().optional() }).parse(payload);

    if (claims.exp - claims.iat > 300 || !approvalScopes(claims.scope.split(" ")) ||
      [payload.aud].flat().some(aud => aud !== audience && aud !== issuer + "/oauth2/userinfo")) return null;

    if (!await liveAdminSession(env.DB, claims.sub, claims.sid) || await reviewSession(env, claims.sid)) return null;
    const admin = await ownerIsAdmin(env, claims.sub);
    const assured = await adminAssurance(env, claims.sub, claims.sid, true);

    if (!assured.ok && await isUpstreamSession(env.DB, claims.sid)) return null;

    const row = await env.DB.prepare("SELECT a.verified_at,u.email FROM nathan_admin_assurance a JOIN user u ON u.id=a.user_id " +
      "WHERE a.method='passkey' AND a.session_id=? AND a.user_id=? AND a.verified_at BETWEEN unixepoch()-900 AND unixepoch()")
      .bind(claims.sid, claims.sub).first<{ verified_at: number; email: string }>();

    return { admin, userId: claims.sub, sessionId: claims.sid, email: row?.email ?? "", verifiedAt: assured.ok ? row?.verified_at ?? 0 : 0, native: true };
  } catch {
    return null;
  }
}

const query = "SELECT o.*,a.id,a.jkt,a.name,a.host,a.owner_user_id,a.state,p.summary,p.steps,p.digest,p.tier FROM nathan_agent_approvals o " +
  "JOIN nathan_agents a ON a.id=o.agent_id LEFT JOIN nathan_agent_plans p ON o.plan_id=p.id AND p.agent_id=a.id AND p.generation=a.generation " +
  "WHERE o.expires_at>unixepoch() AND NOT EXISTS(SELECT 1 FROM nathan_agent_decisions d WHERE d.token_digest=o.token_digest AND d.user_id=?1) AND ((o.kind='enroll' AND a.state='pending' AND (a.owner_user_id IS NULL OR a.owner_user_id=?1)) " +
  "OR (a.state='active' AND p.state='pending' AND coalesce(p.quorum_expires_at,p.expires_at)>unixepoch())) ";

async function visible(env: AuthEnv, row: Item, who: { admin: boolean; userId: string }) {
  if (row.plan_id && row.steps && onboarding(StoredSteps.parse(JSON.parse(row.steps))))
    return who.admin && mayReview(env, row.plan_id, row.tier ?? "", row.owner_user_id, who.userId);

  if (who.admin) return true;

  if (!row.plan_id || !row.steps) return false;
  const directory = await eligibleApprovers(env, StoredSteps.parse(JSON.parse(row.steps)));

  return directory.eligibleApproverIds.includes(who.userId);
}

function item(row: Item) {
  const steps = row.steps ? StoredSteps.parse(JSON.parse(row.steps)) : [];

  const grant = grantDescription(row.initial_grant);

  return {
    id: row.plan_id ?? row.id, kind: row.kind, agentId: row.id, name: row.name, host: row.host, jkt: row.jkt,
    summary: row.summary ?? ((row.owner_user_id ? "Restore this agent" : "Enroll this agent") + (grant ? ". " + grant : "")), tier: row.tier ?? "high",
    expiresAt: row.expires_at, steps: steps.map(s => ({ description: s.description, tier: s.tier, tool: s.tool, arguments: s.arguments }))
  };
}

async function body(request: Request) {
  if (request.headers.get("Content-Type")?.split(";")[0] !== "application/json") return null;
  const raw = await readBoundedText(request, 16384);

  try { return z.json().parse(JSON.parse(raw ?? "")); } catch { return null; }
}

export async function handleMobile(request: Request, env: AuthEnv, auth: Auth): Promise<Response> {
  if (!agentsEnabled(env) || !env.NATHAN_GMACKO_REDIRECT_URI) return refuse(404);

  if (request.headers.has("Origin") || request.headers.has("Cookie")) return refuse();
  const who = await principal(request, env, auth);

  if (!who) return refuse(401);
  const path = new URL(request.url).pathname.slice("/agents/mobile".length);

  if (path === "/suspend" && request.method === "POST") {
    if (!who.admin) return refuse();
    const input = Suspend.safeParse(await body(request));

    return input.success ? result({ suspended: await suspendAgents(env, who.userId, input.data) }) : refuse(400);
  }

  if (!who.verifiedAt) return refuse();

  if (path === "/push" && request.method === "POST") {
    const registration = Push.safeParse(await body(request));

    if (!registration.success) return refuse(400);

    await env.DB.prepare("INSERT INTO nathan_agent_push(token,platform,user_id) VALUES (?,?,?) ON CONFLICT(token) DO UPDATE SET " +
      "updated_at=unixepoch(),user_id=excluded.user_id,platform=excluded.platform")
      .bind(registration.data.token, registration.data.platform, who.userId).run();

    return result({ registered: true });
  }

  if (path === "" && request.method === "GET") {
    const requests = await env.DB.prepare(query + "ORDER BY o.created_at DESC LIMIT 100").bind(who.userId).all<Item>();
    const inbox = [];

    for (const row of requests.results) {
      if (await visible(env, row, who)) inbox.push(item(row));
    }

    if (!who.admin) return result({ requests: inbox, agents: [] });
    const agents = await env.DB.prepare("SELECT id AS agentId,name,host,state FROM nathan_agents WHERE state IN ('active','suspended') ORDER BY name LIMIT 200").all();

    return result({ requests: inbox, agents: agents.results });
  }

  const match = /^\/requests\/((?:pln|agt)_[A-Za-z0-9_-]{16,60})$/.exec(path);

  if (!match) return refuse(404);
  const row = await env.DB.prepare(query + "AND coalesce(p.id,a.id)=?").bind(who.userId, match[1]).first<Item>();

  if (!row || !await visible(env, row, who)) return refuse(410);

  const digest = row.plan_id ? await planDigest(row.plan_id, row.id, row.summary ?? "", StoredSteps.parse(JSON.parse(row.steps ?? "[]")))
    : await enrollmentDigest(env, row, row).catch(() => null);

  if (digest === null) return refuse(503);

  if (row.plan_id && row.digest !== digest) return refuse(409);

  if (request.method === "GET") return result({ request: item(row), digest, options: await optionsFor(env, who, row.token_digest, digest) });

  if (request.method !== "POST") return refuse(405);
  const parsed = Submit.safeParse(await body(request));

  if (!parsed.success || parsed.data.digest !== digest) return refuse(409);

  const response = await decideFromMobile(request, env, auth, who, row, row, row.token_digest,
    new URLSearchParams({ decision: parsed.data.decision, assertion: JSON.stringify(parsed.data.assertion), issued: String(parsed.data.issued) }));

  if (!response.ok) return refuse(response.status);

  const state = row.plan_id ? await env.DB.prepare("SELECT state FROM nathan_agent_plans WHERE id=?").bind(row.plan_id).first()
    : await env.DB.prepare("SELECT state FROM nathan_agents WHERE id=?").bind(row.id).first();

  return result({ decision: parsed.data.decision, ...state });
}
