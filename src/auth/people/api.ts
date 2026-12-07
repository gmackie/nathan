/**
 * NATH-67: /people/api/*, the JSON API behind the people pages (src/ui/pages/people/).
 * - every call needs a signed-in, unblocked account (review sessions excluded by the caller);
 *   the service decides whether the account is a member and what it may see;
 * - writes need same-origin and JSON (the photo upload sends the image itself, at most 96 KB);
 * - members edit only their own fields, so no step-up: nothing here grants access.
 * Photos are served with nosniff, a sandbox CSP and a private cache keyed by their etag.
 */
import type { AuthEnv } from "../env";
import { readBoundedBytes, readBoundedText } from "../bounded-body.mjs";
import { MAX_PHOTO_BYTES, requestToday } from "../../shared/people.mjs";
import { applyPeopleOperation, myProfile, orgChart, peopleFacets, peopleToday, personProfile, photoOf, searchPeople, setPhoto, PeopleRefusal, type Viewer } from "./service";

const HEADERS = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff" };
const json = (data: unknown, status = 200) => new Response(JSON.stringify(status < 400 ? { ok: true, data } : data), { status, headers: HEADERS });
const fail = (status: number, code: string, message: string) => json({ ok: false, error: { code, message } }, status);
const PHOTO_TYPES = new Set(["image/jpeg", "image/png", "image/webp"]);

export type PeopleSession = { user: { id: string; email: string }; session: { id: string } } | null;

/** Handles /people/api/*. `admin` is whether the account is a Nathan administrator. */
export async function handlePeopleApi(request: Request, env: AuthEnv, url: URL, session: PeopleSession, admin: boolean): Promise<Response> {
  if (!session?.user?.id || !session.session?.id) return fail(401, "unauthenticated", "Sign in to see the people directory");
  const account = await env.DB.prepare('SELECT "banned" AS banned FROM "user" WHERE "id"=?').bind(session.user.id).first<{ banned: unknown }>();
  if (!account || account.banned === 1 || account.banned === "1") return fail(403, "blocked", "This account is blocked");
  const viewer: Viewer = { userId: session.user.id, admin };
  const path = url.pathname.slice("/people/api".length);
  const today = requestToday(url.searchParams.get("today"), Date.now());
  try {
    if (request.method === "GET") {
      if (path === "/me") return json(await myProfile(env, viewer, today));
      if (path === "/search") return json(await searchPeople(env, viewer, {
        search: url.searchParams.get("q") ?? undefined, department: url.searchParams.get("department") ?? undefined,
        location: url.searchParams.get("location") ?? undefined, offset: Number(url.searchParams.get("offset") ?? 0), today }));
      if (path === "/facets") return json(await peopleFacets(env, viewer));
      if (path === "/person") return json(await personProfile(env, viewer, url.searchParams.get("id"), today));
      if (path === "/chart") return json(await orgChart(env, viewer, url.searchParams.get("id"), today));
      if (path === "/today") return json(await peopleToday(env, viewer, today));
      if (path === "/photo") {
        const photo = await photoOf(env, viewer, url.searchParams.get("id"));
        return new Response(photo.bytes, { headers: {
          "Content-Type": photo.contentType, "Content-Disposition": "inline", "X-Content-Type-Options": "nosniff",
          "Content-Security-Policy": "default-src 'none'; sandbox", "Cross-Origin-Resource-Policy": "same-origin",
          // The page asks with ?v=<etag>, so a changed photo is a new URL.
          "Cache-Control": url.searchParams.get("v") === photo.etag ? "private, max-age=86400" : "private, no-cache", ETag: '"' + photo.etag + '"'
        } });
      }
      return fail(404, "not_found", "Not found");
    }
    if (request.method !== "POST") return fail(405, "method_not_allowed", "Use GET or POST");
    if (request.headers.get("Origin") !== new URL(env.NATHAN_ISSUER).origin || request.headers.get("Sec-Fetch-Site") === "cross-site")
      return fail(403, "cross_origin", "Cross-origin requests are refused");
    const type = request.headers.get("Content-Type")?.split(";")[0].trim().toLowerCase() ?? "";
    if (path === "/photo") {
      if (!PHOTO_TYPES.has(type)) return fail(415, "unsupported_media_type", "Upload a JPEG, PNG or WebP image");
      const bytes = await readBoundedBytes(request, MAX_PHOTO_BYTES);
      if (bytes === null) return fail(413, "payload_too_large", "Photos can be at most 96 KB");
      return json(await setPhoto(env, viewer, type, bytes));
    }
    if (path !== "/apply") return fail(404, "not_found", "Not found");
    if (type !== "application/json") return fail(415, "unsupported_media_type", "Send JSON");
    const raw = await readBoundedText(request, 8192);
    if (raw === null) return fail(413, "payload_too_large", "Request too large");
    let body: any;
    try { body = JSON.parse(raw); } catch { return fail(400, "invalid_json", "Invalid JSON"); }
    if (!body || typeof body !== "object" || Array.isArray(body)) return fail(400, "invalid_json", "Invalid JSON");
    return json(await applyPeopleOperation(env, viewer, body, today));
  } catch (error) {
    if (error instanceof PeopleRefusal) return fail(error.status, error.code, error.message);
    return fail(500, "unavailable", "The people directory is unavailable right now");
  }
}
