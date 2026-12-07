/**
 * NATH-67: the people directory (Pingboard-style): directory search, profiles, org chart, who's out,
 * celebrations and the fields members edit about themselves.
 *
 * Who is in the directory ("members"): active accounts (not blocked, not deprovisioned by SCIM)
 * that, by default, have HR directory data (a nathan_user_profiles row from SCIM, HRIS or Studio).
 * Administrators can widen it to every active account. Only members (and Nathan administrators)
 * may look; members see only other members, so on a shared or consumer instance an ordinary sign-up
 * never sees the roster.
 *
 * Field visibility is applied here, on the server: hidden fields never reach the JSON. Values are
 * personal data: audit rows name the account and what kind of change, never the values.
 */
import type { AuthEnv } from "../env";
import { audit } from "../admin-service";
import { FIELD_LABELS, MAX_PHOTO_BYTES, MAX_UPCOMING_TIME_OFF, OPTIONAL_FIELDS, PeopleInputError, TIME_OFF_LABELS,
  addDays, daysBetween, likePattern, lineValue, photoType, profileInput, statusInput, timeOffInput, upcomingMonthDays, visibleFields } from "../../shared/people.mjs";

export class PeopleRefusal extends Error {
  constructor(message: string, readonly status = 409, readonly code = "operation_rejected") { super(message); }
}
const notFound = () => new PeopleRefusal("Person not found", 404, "not_found");

export type PeopleSettings = {
  enabled: boolean; population: "directory" | "everyone"; visible: string[];
  birthdays: boolean; anniversaries: boolean; newHireDays: number;
};
export type Viewer = { userId: string; admin: boolean };

export async function peopleSettings(env: AuthEnv): Promise<PeopleSettings> {
  const row = await env.DB.prepare("SELECT enabled, population, visible_json, birthdays, anniversaries, new_hire_days FROM nathan_people_settings WHERE id=1")
    .first<any>();
  return {
    enabled: row ? row.enabled === 1 : true,
    population: row?.population === "everyone" ? "everyone" : "directory",
    visible: [...visibleFields(row?.visible_json ?? null)],
    birthdays: row ? row.birthdays === 1 : true,
    anniversaries: row ? row.anniversaries === 1 : true,
    newHireDays: row ? Number(row.new_hire_days) : 30
  };
}

/** SQL condition: account `a` is in the directory. */
function memberSql(a: string, settings: PeopleSettings) {
  return "(coalesce(" + a + ".\"banned\",0) NOT IN (1,'1') " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_scim_users d WHERE d.user_id=" + a + ".\"id\" AND d.link_state='deprovisioned' AND d.override_cause IS NULL)" +
    (settings.population === "directory" ? " AND EXISTS(SELECT 1 FROM nathan_user_profiles hp WHERE hp.user_id=" + a + ".\"id\")"
      // Without HR data, only verified addresses: an unverified sign-up must not join (or read) the roster.
      : " AND " + a + ".\"emailVerified\" IN (1,'1')") + ")";
}

/** Settings, after checking the directory is on and the viewer may look (a member, or an administrator). */
export async function viewerContext(env: AuthEnv, viewer: Viewer) {
  const settings = await peopleSettings(env);
  if (!settings.enabled) throw new PeopleRefusal("The people directory is turned off for this organization", 404, "people_disabled");
  const member = Boolean(await env.DB.prepare('SELECT 1 AS ok FROM "user" u WHERE u."id"=? AND ' + memberSql("u", settings)).bind(viewer.userId).first());
  if (!member && !viewer.admin) throw new PeopleRefusal("The people directory is for members of this organization. Ask an administrator to add you.", 403, "not_member");
  return { settings, member, visible: new Set(settings.visible) };
}

// A SCIM source that sends no display name leaves the email as the account name; that is the email.
const NAME_IS_EMAIL = 'lower(trim(coalesce(u."name",\'\')))=lower(u."email")';
const CARD_COLUMNS = 'u."id" AS id, u."name" AS name, (' + NAME_IS_EMAIL + ') AS name_is_email, p.title AS title, p.department AS department, pp.location AS location, ' +
  "pp.pronouns AS pronouns, pp.status_emoji AS status_emoji, pp.status_text AS status_text, pp.status_until AS status_until, ph.etag AS photo, " +
  "(SELECT t.kind FROM nathan_people_time_off t WHERE t.user_id=u.\"id\" AND t.starts_on<=?1 AND t.ends_on>=?1 ORDER BY t.starts_on LIMIT 1) AS out_kind, " +
  "(SELECT t.ends_on FROM nathan_people_time_off t WHERE t.user_id=u.\"id\" AND t.starts_on<=?1 AND t.ends_on>=?1 ORDER BY t.starts_on LIMIT 1) AS out_until";
const CARD_FROM = '"user" u LEFT JOIN nathan_user_profiles p ON p.user_id=u."id" LEFT JOIN nathan_people_profiles pp ON pp.user_id=u."id" ' +
  'LEFT JOIN nathan_people_photos ph ON ph.user_id=u."id"';

type Card = { id: string; name: string; title: string | null; department: string | null; location?: string | null; pronouns?: string | null;
  photo: string | null; status: { emoji: string | null; text: string | null; until: number | null } | null;
  out: { kind: string; label: string; until: string } | null };

function card(row: any, visible: Set<string>, now: number): Card {
  const status = (row.status_text || row.status_emoji) && (row.status_until === null || row.status_until > now)
    ? { emoji: row.status_emoji ?? null, text: row.status_text ?? null, until: row.status_until ?? null } : null;
  return {
    // A name that is just the email is shown only when email is.
    id: row.id, name: row.name && !(Number(row.name_is_email) === 1 && !visible.has("email")) ? row.name : "Unnamed member", title: row.title ?? null, department: row.department ?? null,
    ...(visible.has("location") ? { location: row.location ?? null } : {}),
    ...(visible.has("pronouns") ? { pronouns: row.pronouns ?? null } : {}),
    photo: row.photo ?? null, status,
    out: row.out_kind ? { kind: row.out_kind, label: TIME_OFF_LABELS[row.out_kind as keyof typeof TIME_OFF_LABELS] ?? "Away", until: row.out_until } : null
  };
}
const nowSeconds = () => Math.floor(Date.now() / 1000);
const PAGE = 48;

/** The directory: search by name, title, department, location or skill; filter by department and location. */
export async function searchPeople(env: AuthEnv, viewer: Viewer, q: { search?: string; department?: string; location?: string; offset?: number; today: string }) {
  const { settings, visible } = await viewerContext(env, viewer);
  const where = [memberSql("u", settings)];
  const params: unknown[] = [q.today];
  const search = lineValue(q.search ?? null, "Search", 100);
  if (search) {
    const fields = [visible.has("email") ? 'lower(coalesce(u."name",\'\'))' : "CASE WHEN " + NAME_IS_EMAIL + ' THEN \'\' ELSE lower(coalesce(u."name",\'\')) END', "lower(coalesce(p.title,''))", "lower(coalesce(p.department,''))"];
    if (visible.has("location")) fields.push("lower(coalesce(pp.location,''))");
    if (visible.has("skills")) fields.push("lower(coalesce(pp.skills_json,''))");
    if (visible.has("email")) fields.push('lower(u."email")');
    params.push(likePattern(search));
    where.push("(" + fields.map(f => f + " LIKE ?" + params.length + " ESCAPE '\\'").join(" OR ") + ")");
  }
  const department = lineValue(q.department ?? null, "Department", 128);
  if (department) { params.push(department); where.push("p.department=?" + params.length + " COLLATE NOCASE"); }
  const location = visible.has("location") ? lineValue(q.location ?? null, "Location", 80) : null;
  if (location) { params.push(location); where.push("pp.location=?" + params.length + " COLLATE NOCASE"); }
  const offset = Number.isInteger(q.offset) && q.offset! > 0 && q.offset! <= 4800 ? q.offset! : 0;
  const condition = where.join(" AND ");
  const [rows, total] = await env.DB.batch([
    env.DB.prepare("SELECT " + CARD_COLUMNS + " FROM " + CARD_FROM + " WHERE " + condition +
      ' ORDER BY lower(coalesce(u."name",\'\')), u."id" LIMIT ' + (PAGE + 1) + " OFFSET " + offset).bind(...params),
    // ?1 (today) is only used by the card columns; name it here too so the parameter list matches.
    env.DB.prepare("SELECT count(*) AS n FROM " + CARD_FROM + " WHERE ?1 IS NOT NULL AND " + condition).bind(...params)
  ]);
  const now = nowSeconds();
  const list = (rows.results as any[]);
  return { people: list.slice(0, PAGE).map(r => card(r, visible, now)), total: Number((total.results[0] as any)?.n ?? 0),
    offset, more: list.length > PAGE };
}

/** Departments and (when shown) locations among members, for the directory filters. */
export async function peopleFacets(env: AuthEnv, viewer: Viewer) {
  const { settings, visible } = await viewerContext(env, viewer);
  const member = memberSql("u", settings);
  const queries = [env.DB.prepare('SELECT p.department AS value, count(*) AS n FROM "user" u JOIN nathan_user_profiles p ON p.user_id=u."id" ' +
    "WHERE p.department IS NOT NULL AND " + member + " GROUP BY p.department COLLATE NOCASE ORDER BY lower(p.department) LIMIT 200")];
  if (visible.has("location")) queries.push(env.DB.prepare('SELECT pp.location AS value, count(*) AS n FROM "user" u JOIN nathan_people_profiles pp ON pp.user_id=u."id" ' +
    "WHERE pp.location IS NOT NULL AND " + member + " GROUP BY pp.location COLLATE NOCASE ORDER BY lower(pp.location) LIMIT 200"));
  const [departments, locations] = await env.DB.batch(queries);
  const total = await env.DB.prepare('SELECT count(*) AS n FROM "user" u WHERE ' + member).first<{ n: number }>();
  return { departments: departments.results, locations: locations?.results ?? null, total: Number(total?.n ?? 0) };
}

async function memberCard(env: AuthEnv, settings: PeopleSettings, visible: Set<string>, id: string, today: string) {
  const row = await env.DB.prepare("SELECT " + CARD_COLUMNS + " FROM " + CARD_FROM + ' WHERE u."id"=?2 AND ' + memberSql("u", settings))
    .bind(today, id).first<any>();
  return row ? card(row, visible, nowSeconds()) : null;
}

/** Direct reports of `ids` who are members, with how many reports each of them has. */
async function reportsOf(env: AuthEnv, settings: PeopleSettings, visible: Set<string>, managerId: string, today: string) {
  const member = memberSql("u", settings);
  const rows = (await env.DB.prepare("SELECT " + CARD_COLUMNS + ", p.manager_user_id AS manager, " +
    '(SELECT count(*) FROM nathan_user_profiles r JOIN "user" u2 ON u2."id"=r.user_id WHERE r.manager_user_id=u."id" AND ' + memberSql("u2", settings) + ") AS reports " +
    "FROM " + CARD_FROM + " WHERE p.manager_user_id=?2 AND " + member + ' ORDER BY lower(coalesce(u."name",\'\')) LIMIT 500').bind(today, managerId).all<any>()).results;
  const now = nowSeconds();
  return rows.map(r => ({ ...card(r, visible, now), reports: Number(r.reports) }));
}

/** The management chain above `id`, nearest first, stopping at a non-member (at most 32 levels). */
async function chainOf(env: AuthEnv, settings: PeopleSettings, visible: Set<string>, id: string, today: string) {
  const ids = (await env.DB.prepare(
    "WITH RECURSIVE up(id, depth) AS (SELECT manager_user_id, 1 FROM nathan_user_profiles WHERE user_id=? AND manager_user_id IS NOT NULL " +
    "UNION ALL SELECT p.manager_user_id, up.depth+1 FROM up JOIN nathan_user_profiles p ON p.user_id=up.id WHERE p.manager_user_id IS NOT NULL AND up.depth<32) " +
    "SELECT id FROM up ORDER BY depth").bind(id).all<{ id: string }>()).results.map(r => r.id);
  const chain: Card[] = [];
  const seen = new Set([id]);
  for (const managerId of ids) {
    if (seen.has(managerId)) break;
    seen.add(managerId);
    const c = await memberCard(env, settings, visible, managerId, today);
    if (!c) break;
    chain.push(c);
  }
  return chain;
}

/** One person's profile, with only the fields members may see. */
export async function personProfile(env: AuthEnv, viewer: Viewer, id: unknown, today: string) {
  if (typeof id !== "string" || !id || id.length > 256) throw notFound();
  const { settings, visible } = await viewerContext(env, viewer);
  const row = await env.DB.prepare("SELECT " + CARD_COLUMNS + ', u."email" AS email, pp.phone, pp.timezone, pp.bio, pp.skills_json, pp.birthday, ' +
    "p.level, p.division, p.organization, p.employee_type, p.cost_center, p.employee_number, p.start_date, p.manager_user_id " +
    "FROM " + CARD_FROM + ' WHERE u."id"=?2 AND ' + memberSql("u", settings)).bind(today, id).first<any>();
  if (!row) throw notFound();
  const self = id === viewer.userId;
  const show = (field: string) => visible.has(field);
  let skills: string[] = [];
  try { skills = JSON.parse(row.skills_json ?? "[]"); } catch { skills = []; }
  const details: { field: string; label: string; value: string }[] = [];
  const hr: [string, unknown][] = [["level", row.level], ["division", row.division], ["organization", row.organization],
    ["employeeType", row.employee_type], ["costCenter", row.cost_center], ["employeeNumber", row.employee_number]];
  for (const [field, value] of hr) if (show(field) && value) details.push({ field, label: FIELD_LABELS[field as keyof typeof FIELD_LABELS], value: String(value) });
  const timeOff = (await env.DB.prepare("SELECT id, kind, starts_on, ends_on FROM nathan_people_time_off WHERE user_id=? AND ends_on>=? AND starts_on<=? ORDER BY starts_on LIMIT 20")
    .bind(id, today, addDays(today, 60)).all<any>()).results
    .map(t => ({ ...(self ? { id: t.id } : {}), kind: t.kind, label: TIME_OFF_LABELS[t.kind as keyof typeof TIME_OFF_LABELS], startsOn: t.starts_on, endsOn: t.ends_on }));
  const [chain, reports] = await Promise.all([chainOf(env, settings, visible, id, today), reportsOf(env, settings, visible, id, today)]);
  return {
    person: card(row, visible, nowSeconds()),
    self,
    email: show("email") ? row.email : null,
    phone: show("phone") ? row.phone ?? null : null,
    timezone: show("timezone") ? row.timezone ?? null : null,
    bio: show("bio") ? row.bio ?? null : null,
    skills: show("skills") ? skills : [],
    birthday: settings.birthdays ? row.birthday ?? null : null,
    startDate: show("startDate") ? row.start_date ?? null : null,
    details,
    chain,
    reports,
    timeOff
  };
}

/**
 * Org chart around a person: the chain above them and their reports (each with a report count, so
 * the chart can expand on demand). Without an id: the top of the organization, members whose manager
 * is not a member.
 */
export async function orgChart(env: AuthEnv, viewer: Viewer, id: string | null, today: string) {
  const { settings, visible } = await viewerContext(env, viewer);
  if (id) {
    if (id.length > 256) throw notFound();
    const person = await memberCard(env, settings, visible, id, today);
    if (!person) throw notFound();
    const [chain, reports] = await Promise.all([chainOf(env, settings, visible, id, today), reportsOf(env, settings, visible, id, today)]);
    return { root: null, person, chain, reports };
  }
  const member = memberSql("u", settings);
  const rows = (await env.DB.prepare("SELECT " + CARD_COLUMNS + ", " +
    '(SELECT count(*) FROM nathan_user_profiles r JOIN "user" u2 ON u2."id"=r.user_id WHERE r.manager_user_id=u."id" AND ' + memberSql("u2", settings) + ") AS reports " +
    "FROM " + CARD_FROM + " WHERE " + member + ' AND NOT EXISTS(SELECT 1 FROM "user" m WHERE m."id"=p.manager_user_id AND ' + memberSql("m", settings) + ") " +
    'ORDER BY reports DESC, lower(coalesce(u."name",\'\')) LIMIT 200').bind(today).all<any>()).results;
  const now = nowSeconds();
  // People with no manager and no reports are listed separately, so the chart shows the real tops.
  const tops = rows.map(r => ({ ...card(r, visible, now), reports: Number(r.reports) }));
  return { root: tops.filter(t => t.reports > 0), unplaced: tops.filter(t => t.reports === 0).length, person: null, chain: [], reports: [] };
}

/** Who's out today and soon, upcoming birthdays and anniversaries, and new hires. */
export async function peopleToday(env: AuthEnv, viewer: Viewer, today: string) {
  const { settings, visible } = await viewerContext(env, viewer);
  const member = memberSql("u", settings);
  const now = nowSeconds();
  const soon = addDays(today, 14);
  const queries = [
    env.DB.prepare("SELECT " + CARD_COLUMNS + ", t.kind AS off_kind, t.starts_on AS off_from, t.ends_on AS off_to FROM nathan_people_time_off t " +
      'JOIN "user" u ON u."id"=t.user_id LEFT JOIN nathan_user_profiles p ON p.user_id=u."id" LEFT JOIN nathan_people_profiles pp ON pp.user_id=u."id" ' +
      'LEFT JOIN nathan_people_photos ph ON ph.user_id=u."id" WHERE t.ends_on>=?1 AND t.starts_on<=?2 AND ' + member + " ORDER BY t.starts_on, lower(coalesce(u.\"name\",'')) LIMIT 100")
      .bind(today, soon)
  ];
  const window = upcomingMonthDays(today, 14);
  const monthDays = [...window.keys()];
  const placeholders = monthDays.map((_, i) => "?" + (i + 2)).join(",");
  if (settings.birthdays) queries.push(env.DB.prepare("SELECT " + CARD_COLUMNS + ", pp.birthday AS md FROM " + CARD_FROM +
    " WHERE pp.birthday IN (" + placeholders + ") AND " + member + " LIMIT 100").bind(today, ...monthDays));
  if (settings.anniversaries && visible.has("startDate")) queries.push(env.DB.prepare("SELECT " + CARD_COLUMNS + ", p.start_date AS start FROM " + CARD_FROM +
    " WHERE substr(p.start_date,6) IN (" + placeholders + ") AND p.start_date<?1 AND " + member + " LIMIT 100").bind(today, ...monthDays));
  const newHires = settings.newHireDays > 0 && visible.has("startDate");
  if (newHires) queries.push(env.DB.prepare("SELECT " + CARD_COLUMNS + ", p.start_date AS start FROM " + CARD_FROM +
    " WHERE p.start_date>=?2 AND p.start_date<=?3 AND " + member + " ORDER BY p.start_date DESC LIMIT 50").bind(today, addDays(today, -settings.newHireDays), addDays(today, 14)));
  const results = await env.DB.batch(queries);
  let i = 0;
  const off = (results[i++].results as any[]).map(r => ({ person: card(r, visible, now), kind: r.off_kind,
    label: TIME_OFF_LABELS[r.off_kind as keyof typeof TIME_OFF_LABELS], startsOn: r.off_from, endsOn: r.off_to }));
  const birthdays = settings.birthdays ? (results[i++].results as any[]).map(r => ({ person: card(r, visible, now), date: r.md, inDays: window.get(r.md) ?? 0 }))
    .sort((a, b) => a.inDays - b.inDays) : [];
  const anniversaries = settings.anniversaries && visible.has("startDate") ? (results[i++].results as any[]).map(r => {
    const inDays = window.get(r.start.slice(5)) ?? 0;
    return { person: card(r, visible, now), startDate: r.start, years: Number(addDays(today, inDays).slice(0, 4)) - Number(r.start.slice(0, 4)), inDays };
  }).filter(a => a.years >= 1).sort((a, b) => a.inDays - b.inDays) : [];
  const hires = newHires ? (results[i++].results as any[]).map(r => ({ person: card(r, visible, now), startDate: r.start, startsIn: daysBetween(today, r.start) })) : [];
  return {
    today,
    outToday: off.filter(o => o.startsOn <= today),
    outSoon: off.filter(o => o.startsOn > today),
    birthdays, anniversaries, newHires: hires,
    features: { birthdays: settings.birthdays, anniversaries: settings.anniversaries && visible.has("startDate"), newHires }
  };
}

/** The viewer's own editable fields (all of them, whatever members may see) and directory state. */
export async function myProfile(env: AuthEnv, viewer: Viewer, today: string) {
  const { settings, member } = await viewerContext(env, viewer);
  const row = await env.DB.prepare('SELECT u."name" AS name, pp.*, ph.etag AS photo FROM "user" u LEFT JOIN nathan_people_profiles pp ON pp.user_id=u."id" ' +
    'LEFT JOIN nathan_people_photos ph ON ph.user_id=u."id" WHERE u."id"=?').bind(viewer.userId).first<any>();
  let skills: string[] = [];
  try { skills = JSON.parse(row?.skills_json ?? "[]"); } catch { skills = []; }
  const timeOff = (await env.DB.prepare("SELECT id, kind, starts_on, ends_on FROM nathan_people_time_off WHERE user_id=? AND ends_on>=? ORDER BY starts_on LIMIT 50")
    .bind(viewer.userId, today).all<any>()).results
    .map(t => ({ id: t.id, kind: t.kind, label: TIME_OFF_LABELS[t.kind as keyof typeof TIME_OFF_LABELS], startsOn: t.starts_on, endsOn: t.ends_on }));
  const now = nowSeconds();
  return {
    id: viewer.userId, member, name: row?.name ?? null,
    profile: { pronouns: row?.pronouns ?? null, phone: row?.phone ?? null, location: row?.location ?? null, timezone: row?.timezone ?? null,
      bio: row?.bio ?? null, skills, birthday: row?.birthday ?? null },
    status: row && (row.status_text || row.status_emoji) && (row.status_until === null || row.status_until > now)
      ? { emoji: row.status_emoji ?? null, text: row.status_text ?? null, until: row.status_until ?? null } : null,
    photo: row?.photo ?? null,
    timeOff,
    settings: { visible: settings.visible, birthdays: settings.birthdays, fields: OPTIONAL_FIELDS.map(f => ({ field: f, label: FIELD_LABELS[f as keyof typeof FIELD_LABELS] })) }
  };
}

async function requireMember(env: AuthEnv, viewer: Viewer) {
  const ctx = await viewerContext(env, viewer);
  if (!ctx.member) throw new PeopleRefusal("Only people in the directory have a profile to edit", 403, "not_member");
  return ctx;
}
const input = <T,>(fn: () => T): T => {
  try { return fn(); } catch (error) { if (error instanceof PeopleInputError) throw new PeopleRefusal(error.message, 400, "validation_failed"); throw error; }
};
const ensureRow = (env: AuthEnv, userId: string) => env.DB.prepare("INSERT OR IGNORE INTO nathan_people_profiles(user_id) VALUES (?)").bind(userId);

/** Member writes: profile fields, status, time off and photo removal. Photo upload is separate (binary body). */
export async function applyPeopleOperation(env: AuthEnv, viewer: Viewer, body: any, today: string) {
  await requireMember(env, viewer);
  const op = body?.op;
  const me = viewer.userId;
  if (op === "profile.set") {
    const p = input(() => profileInput(body.profile));
    await env.DB.batch([ensureRow(env, me), env.DB.prepare("UPDATE nathan_people_profiles SET pronouns=?, phone=?, location=?, timezone=?, bio=?, skills_json=?, birthday=?, updated_at=unixepoch() WHERE user_id=?")
      .bind(p.pronouns, p.phone, p.location, p.timezone, p.bio, JSON.stringify(p.skills), p.birthday, me)]);
    await audit(env, me, "people_profile_set", me, "succeeded");
    return { saved: true };
  }
  if (op === "status.set") {
    const s = input(() => statusInput(body.status ?? {}, nowSeconds()));
    await env.DB.batch([ensureRow(env, me), env.DB.prepare("UPDATE nathan_people_profiles SET status_emoji=?, status_text=?, status_until=?, updated_at=unixepoch() WHERE user_id=?")
      .bind(s?.emoji ?? null, s?.text ?? null, s?.until ?? null, me)]);
    return { status: s };
  }
  if (op === "timeoff.add") {
    const t = input(() => timeOffInput(body.timeOff, today));
    const count = await env.DB.prepare("SELECT count(*) AS n FROM nathan_people_time_off WHERE user_id=? AND ends_on>=?").bind(me, today).first<{ n: number }>();
    if (Number(count?.n ?? 0) >= MAX_UPCOMING_TIME_OFF) throw new PeopleRefusal("You have the most upcoming time off Nathan keeps (" + MAX_UPCOMING_TIME_OFF + "). Remove some first.");
    const id = crypto.randomUUID();
    await env.DB.prepare("INSERT INTO nathan_people_time_off(id,user_id,kind,starts_on,ends_on) VALUES (?,?,?,?,?)").bind(id, me, t.kind, t.startsOn, t.endsOn).run();
    return { id };
  }
  if (op === "timeoff.remove") {
    if (typeof body.id !== "string" || body.id.length > 64) throw notFound();
    const result = await env.DB.prepare("DELETE FROM nathan_people_time_off WHERE id=? AND user_id=?").bind(body.id, me).run();
    if (!result.meta.changes) throw new PeopleRefusal("Time off not found", 404, "not_found");
    return { removed: true };
  }
  if (op === "photo.remove") {
    await env.DB.prepare("DELETE FROM nathan_people_photos WHERE user_id=?").bind(me).run();
    await audit(env, me, "people_photo_removed", me, "succeeded");
    return { removed: true };
  }
  throw new PeopleRefusal("Unknown people operation", 400, "validation_failed");
}

/** Stores the member's photo (already read with a byte limit). */
export async function setPhoto(env: AuthEnv, viewer: Viewer, declaredType: string, bytes: Uint8Array) {
  await requireMember(env, viewer);
  if (bytes.length > MAX_PHOTO_BYTES) throw new PeopleRefusal("Photos can be at most 96 KB", 413, "payload_too_large");
  const type = photoType(bytes);
  if (!type || type !== declaredType) throw new PeopleRefusal("Upload a JPEG, PNG or WebP image", 415, "unsupported_media_type");
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes as Uint8Array<ArrayBuffer>));
  const etag = [...digest.slice(0, 9)].map(b => b.toString(16).padStart(2, "0")).join("");
  await env.DB.prepare("INSERT INTO nathan_people_photos(user_id,content_type,bytes,etag) VALUES (?,?,?,?) " +
    "ON CONFLICT(user_id) DO UPDATE SET content_type=excluded.content_type, bytes=excluded.bytes, etag=excluded.etag, updated_at=unixepoch()")
    .bind(viewer.userId, type, bytes, etag).run();
  await audit(env, viewer.userId, "people_photo_set", viewer.userId, "succeeded");
  return { photo: etag };
}

/** A member's photo bytes, for another member. */
export async function photoOf(env: AuthEnv, viewer: Viewer, id: unknown) {
  if (typeof id !== "string" || !id || id.length > 256) throw notFound();
  const { settings } = await viewerContext(env, viewer);
  const row = await env.DB.prepare('SELECT ph.content_type, ph.bytes, ph.etag FROM nathan_people_photos ph JOIN "user" u ON u."id"=ph.user_id WHERE ph.user_id=? AND ' +
    memberSql("u", settings)).bind(id).first<{ content_type: string; bytes: ArrayBuffer | number[]; etag: string }>();
  if (!row) throw notFound();
  const bytes = row.bytes instanceof ArrayBuffer ? new Uint8Array(row.bytes) : Uint8Array.from(row.bytes as number[]);
  return { contentType: row.content_type, bytes, etag: row.etag };
}

// ---- Studio (administrators) -----------------------------------------------------------------------

export async function peopleAdminSettings(env: AuthEnv) {
  const settings = await peopleSettings(env);
  const [members, everyone, photos] = await env.DB.batch([
    env.DB.prepare('SELECT count(*) AS n FROM "user" u WHERE ' + memberSql("u", { ...settings, population: "directory" })),
    env.DB.prepare('SELECT count(*) AS n FROM "user" u WHERE ' + memberSql("u", { ...settings, population: "everyone" })),
    env.DB.prepare("SELECT count(*) AS n FROM nathan_people_photos")
  ]);
  return {
    ...settings,
    fields: OPTIONAL_FIELDS.map(f => ({ field: f, label: FIELD_LABELS[f as keyof typeof FIELD_LABELS] })),
    counts: { directory: Number((members.results[0] as any).n), everyone: Number((everyone.results[0] as any).n), photos: Number((photos.results[0] as any).n) }
  };
}

export async function setPeopleSettings(env: AuthEnv, body: any, actor: string) {
  try {
    if (body?.confirm !== "CONFIRM PEOPLE SETTINGS") throw new PeopleRefusal("Explicit confirmation required");
    if (typeof body.enabled !== "boolean" || typeof body.birthdays !== "boolean" || typeof body.anniversaries !== "boolean")
      throw new PeopleRefusal("Invalid people settings");
    if (!["directory", "everyone"].includes(body.population)) throw new PeopleRefusal("Invalid directory population");
    if (!Array.isArray(body.visible) || body.visible.some((f: unknown) => typeof f !== "string" || !OPTIONAL_FIELDS.includes(f)))
      throw new PeopleRefusal("Unknown field in visible fields");
    if (!Number.isInteger(body.newHireDays) || body.newHireDays < 0 || body.newHireDays > 365) throw new PeopleRefusal("New-hire window must be 0 to 365 days");
    const visible = OPTIONAL_FIELDS.filter(f => body.visible.includes(f));
    await env.DB.prepare("INSERT INTO nathan_people_settings(id,enabled,population,visible_json,birthdays,anniversaries,new_hire_days,updated_by,updated_at) " +
      "VALUES (1,?,?,?,?,?,?,?,unixepoch()) ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, population=excluded.population, visible_json=excluded.visible_json, " +
      "birthdays=excluded.birthdays, anniversaries=excluded.anniversaries, new_hire_days=excluded.new_hire_days, updated_by=excluded.updated_by, updated_at=unixepoch()")
      .bind(body.enabled ? 1 : 0, body.population, JSON.stringify(visible), body.birthdays ? 1 : 0, body.anniversaries ? 1 : 0, body.newHireDays, actor).run();
    await audit(env, actor, "people_settings_set", (body.enabled ? "on" : "off") + ":" + body.population, "succeeded");
    return peopleAdminSettings(env);
  } catch (error) {
    await audit(env, actor, "people_settings_set", "rejected", "rejected").catch(() => {});
    throw error;
  }
}
