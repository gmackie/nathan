/**
 * NATH-65: the group owners' surface on the issuer: the /groups page and its JSON API. Owners do not
 * need to be Nathan administrators, so this is not Studio:
 * - every call needs a signed-in, unblocked account (review sessions excluded);
 * - writes and previews need same-origin JSON and a passkey verification on this session within the
 *   last 15 minutes (owner decision: every owner action is stepped up), else 403 step_up_required;
 * - the service (./service.ts) decides what the account may see and do: only groups it owns, with
 *   the primary/secondary split, and audits every write and refusal.
 */
import type { AuthEnv } from "../env";
import { readBoundedText } from "../bounded-body.mjs";
import { applyGroupOperation, groupDetail, listGroups, previewRule, GroupRefusal, GROUP_OPERATIONS } from "./service";
import { groupApprovalState, applyGroupApproval, ApprovalRefusal } from "../open-approval";

const HEADERS = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const OWNER_OPERATIONS = new Set(GROUP_OPERATIONS.filter(op => !["group.create", "generator.upsert", "generator.delete", "work.run"].includes(op)));
const STEP_UP_SECONDS = 900;
const json = (data: unknown, status = 200) => new Response(JSON.stringify(status < 400 ? { ok: true, data } : data), { status, headers: HEADERS });
const fail = (status: number, code: string, message: string) => json({ ok: false, error: { code, message } }, status);

async function recentPasskey(env: AuthEnv, userId: string, sessionId: string) {
  return Boolean(await env.DB.prepare("SELECT 1 AS ok FROM nathan_admin_assurance WHERE session_id=? AND user_id=? AND method='passkey' " +
    "AND verified_at BETWEEN unixepoch()-? AND unixepoch()").bind(sessionId, userId, STEP_UP_SECONDS).first());
}

export type OwnerSession = { user: { id: string; email: string; banned?: unknown }; session: { id: string } } | null;

/** Handles /groups/api/*. The caller resolved the session (null when signed out). */
export async function handleOwnerGroupsApi(request: Request, env: AuthEnv, url: URL, session: OwnerSession): Promise<Response> {
  if (!session?.user?.id || !session.session?.id) return fail(401, "unauthenticated", "Sign in to manage your groups");
  const account = await env.DB.prepare('SELECT "banned" AS banned FROM "user" WHERE "id"=?').bind(session.user.id).first<{ banned: unknown }>();
  if (!account || account.banned === 1 || account.banned === "1") return fail(403, "blocked", "This account is blocked");
  const actor = { userId: session.user.id, admin: false };
  const write = request.method === "POST";
  if (write) {
    if (request.headers.get("Origin") !== new URL(env.NATHAN_ISSUER).origin || request.headers.get("Sec-Fetch-Site") === "cross-site")
      return fail(403, "cross_origin", "Cross-origin requests are refused");
    if (!request.headers.get("Content-Type")?.startsWith("application/json")) return fail(415, "unsupported_media_type", "Send JSON");
    if (!await recentPasskey(env, session.user.id, session.session.id))
      return fail(403, "step_up_required", "Confirm it's you with your passkey to change groups");
  } else if (request.method !== "GET") return fail(405, "method_not_allowed", "Use GET or POST");
  try {
    const path = url.pathname.slice("/groups/api".length);
    if (!write && path === "/session") return json({ email: session.user.email, steppedUp: await recentPasskey(env, session.user.id, session.session.id) });
    if (!write && path === "/open-approval") return json(await groupApprovalState(env, { ...actor, sessionId: session.session.id },
      { id: url.searchParams.get("id"), ...(url.searchParams.has("requestId") ? { requestId: url.searchParams.get("requestId") } : {}) }));
    // The level ladder (names only) so owners can pick level bounds in the rule builder.
    if (!write && path === "/levels") return json({ levels: (await env.DB.prepare("SELECT level FROM nathan_level_ladder ORDER BY rank").all<{ level: string }>()).results.map(r => r.level) });
    if (!write && path === "/list") return json(await listGroups(env, actor, { search: url.searchParams.get("search") ?? undefined }));
    if (!write && path === "/detail") return json(await groupDetail(env, actor, url.searchParams.get("id"),
      { offset: Number(url.searchParams.get("offset") ?? 0), search: url.searchParams.get("search") ?? undefined }));
    if (!write) return fail(404, "not_found", "Not found");
    const raw = await readBoundedText(request, 32768);
    if (raw === null) return fail(413, "payload_too_large", "Request too large");
    let body: any;
    try { body = JSON.parse(raw); } catch { return fail(400, "invalid_json", "Invalid JSON"); }
    if (!body || typeof body !== "object" || Array.isArray(body)) return fail(400, "invalid_json", "Invalid JSON");
    if (path === "/open-approval") return json(await applyGroupApproval(env, { ...actor, sessionId: session.session.id }, body));
    if (path === "/preview") return json(await previewRule(env, actor, body));
    if (path === "/apply") {
      if (!OWNER_OPERATIONS.has(body.op)) return fail(403, "forbidden", "Only administrators can do that, in Identity Studio");
      return json(await applyGroupOperation(env, actor, body));
    }
    return fail(404, "not_found", "Not found");
  } catch (error) {
    if (error instanceof ApprovalRefusal) return fail(error.status, error.code, error.message);
    if (error instanceof GroupRefusal) {
      const status = [403, 404, 429].includes(error.status) ? error.status : 409;
      return fail(status, status === 404 ? "not_found" : status === 403 ? "forbidden" : status === 429 ? "rate_limited" : "operation_rejected", error.message);
    }
    if (error instanceof Error && /too large/i.test(error.message)) return fail(413, "payload_too_large", "Request too large");
    return fail(500, "unavailable", "Groups are unavailable right now");
  }
}
