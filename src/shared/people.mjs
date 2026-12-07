/**
 * NATH-67: pure helpers for the people directory (src/auth/people/): validation of the fields
 * members edit about themselves, photo checks, field visibility and calendar windows. No I/O, so
 * the Worker and the tests share them.
 *
 * Everything a member enters is personal data: it never goes to logs, tokens, audit targets or the
 * RBAC change feed.
 */
import { isCalendarDate } from "./directory-attributes.mjs";

export class PeopleInputError extends Error {}
const refuse = (/** @type {string} */ message) => new PeopleInputError(message);
const CONTROL = /[\x00-\x08\x0b-\x1f\x7f]/;
const LINE_CONTROL = /[\x00-\x1f\x7f]/;

/** Optional fields an administrator can show or hide. Name, title, department, manager and reports always show. */
export const OPTIONAL_FIELDS = Object.freeze(["email", "phone", "pronouns", "location", "timezone", "bio", "skills",
  "level", "division", "organization", "employeeType", "costCenter", "employeeNumber", "startDate"]);
export const FIELD_LABELS = Object.freeze({
  email: "Email", phone: "Phone", pronouns: "Pronouns", location: "Location", timezone: "Time zone", bio: "About",
  skills: "Skills", level: "Level", division: "Division", organization: "Organization", employeeType: "Employee type",
  costCenter: "Cost center", employeeNumber: "Employee number", startDate: "Start date"
});
export const DEFAULT_VISIBLE = Object.freeze(["pronouns", "location", "timezone", "bio", "skills", "level", "division",
  "organization", "employeeType", "startDate"]);
export const TIME_OFF_KINDS = Object.freeze(["out", "vacation", "remote", "travel"]);
export const TIME_OFF_LABELS = Object.freeze({ out: "Out of office", vacation: "Vacation", remote: "Working remotely", travel: "Traveling" });
export const MAX_SKILLS = 20;
export const MAX_PHOTO_BYTES = 98304;
export const MAX_TIME_OFF_DAYS = 90;
export const MAX_UPCOMING_TIME_OFF = 30;

/** The visible-field list from settings JSON, keeping only known fields. @param {unknown} json */
export function visibleFields(json) {
  let list;
  try { list = typeof json === "string" ? JSON.parse(json) : json; } catch { list = null; }
  if (!Array.isArray(list)) return new Set(DEFAULT_VISIBLE);
  return new Set(list.filter(f => typeof f === "string" && OPTIONAL_FIELDS.includes(f)));
}

/**
 * One line of text, trimmed; null clears. @param {unknown} value @param {string} label @param {number} max
 * @returns {string|null}
 */
export function lineValue(value, label, max) {
  if (value === null || value === undefined) return null;
  if (typeof value !== "string") throw refuse(label + " must be text");
  const text = value.trim();
  if (!text) return null;
  if (text.length > max || LINE_CONTROL.test(text)) throw refuse(label + " must be one line of at most " + max + " characters");
  return text;
}

/** The fields a member edits about themselves, validated. @param {any} body */
export function profileInput(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw refuse("Invalid profile");
  const bioRaw = body.bio;
  let bio = null;
  if (bioRaw !== null && bioRaw !== undefined) {
    if (typeof bioRaw !== "string") throw refuse("About must be text");
    const text = bioRaw.replace(/\r\n/g, "\n").trim();
    if (text.length > 600 || CONTROL.test(text)) throw refuse("About must be at most 600 characters");
    bio = text || null;
  }
  const phone = lineValue(body.phone, "Phone", 40);
  if (phone && !/^[+0-9 ().\-ext]+$/i.test(phone)) throw refuse("Phone may contain digits, spaces, + ( ) . - and ext");
  const timezone = lineValue(body.timezone, "Time zone", 64);
  if (timezone && !/^[A-Za-z]+(?:\/[A-Za-z0-9_+\-]+){0,2}$|^UTC$/.test(timezone)) throw refuse("Time zone must be an IANA name such as Europe/London");
  let birthday = null;
  if (body.birthday !== null && body.birthday !== undefined && body.birthday !== "") {
    if (typeof body.birthday !== "string" || !/^\d\d-\d\d$/.test(body.birthday) || !isCalendarDate("2000-" + body.birthday))
      throw refuse("Birthday must be a month and day (MM-DD)");
    birthday = body.birthday;
  }
  const skillsRaw = body.skills ?? [];
  if (!Array.isArray(skillsRaw) || skillsRaw.length > MAX_SKILLS) throw refuse("Add at most " + MAX_SKILLS + " skills");
  const seen = new Set(), skills = [];
  for (const raw of skillsRaw) {
    const skill = lineValue(raw, "Each skill", 40);
    if (!skill || seen.has(skill.toLowerCase())) continue;
    seen.add(skill.toLowerCase());
    skills.push(skill);
  }
  return {
    pronouns: lineValue(body.pronouns, "Pronouns", 40), phone, location: lineValue(body.location, "Location", 80),
    timezone, bio, skills, birthday
  };
}

/** A status: an optional emoji, text up to 80 characters and an optional expiry (unix seconds). @param {any} body @param {number} now */
export function statusInput(body, now) {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw refuse("Invalid status");
  const text = lineValue(body.text, "Status", 80);
  const emoji = lineValue(body.emoji, "Status emoji", 16);
  if (emoji && /[A-Za-z0-9<>&"']/.test(emoji)) throw refuse("Status emoji must be an emoji");
  let until = null;
  if (body.until !== null && body.until !== undefined) {
    if (!Number.isInteger(body.until) || body.until <= now || body.until > now + 366 * 86400) throw refuse("Status must end within a year");
    until = body.until;
  }
  if (!text && !emoji) return null;
  return { emoji, text, until };
}

/** Adds days to a YYYY-MM-DD date. @param {string} date @param {number} days */
export function addDays(date, days) {
  const d = new Date(date + "T00:00:00Z");
  d.setUTCDate(d.getUTCDate() + days);
  return d.toISOString().slice(0, 10);
}
/** Whole days from a to b (YYYY-MM-DD). @param {string} a @param {string} b */
export const daysBetween = (a, b) => Math.round((Date.parse(b + "T00:00:00Z") - Date.parse(a + "T00:00:00Z")) / 86400000);

/** A time-off entry, validated against today (YYYY-MM-DD). @param {any} body @param {string} today */
export function timeOffInput(body, today) {
  if (!body || typeof body !== "object" || Array.isArray(body)) throw refuse("Invalid time off");
  if (!TIME_OFF_KINDS.includes(body.kind)) throw refuse("Choose out of office, vacation, remote or traveling");
  if (!isCalendarDate(body.startsOn) || !isCalendarDate(body.endsOn)) throw refuse("Give start and end dates");
  if (body.endsOn < body.startsOn) throw refuse("The end date must be on or after the start date");
  if (daysBetween(body.startsOn, body.endsOn) + 1 > MAX_TIME_OFF_DAYS) throw refuse("Time off can be at most " + MAX_TIME_OFF_DAYS + " days at a time");
  if (body.endsOn < today) throw refuse("Time off must not be over already");
  if (daysBetween(today, body.startsOn) > 730) throw refuse("Time off must start within two years");
  return { kind: /** @type {string} */ (body.kind), startsOn: /** @type {string} */ (body.startsOn), endsOn: /** @type {string} */ (body.endsOn) };
}

/**
 * The image type of uploaded photo bytes by magic number, or null. Only JPEG, PNG and WebP; the
 * declared Content-Type must agree. @param {Uint8Array} bytes
 */
export function photoType(bytes) {
  if (bytes.length < 16) return null;
  if (bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) return "image/jpeg";
  if ([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a].every((b, i) => bytes[i] === b)) return "image/png";
  const ascii = (/** @type {number} */ from, /** @type {number} */ to) => String.fromCharCode(...bytes.slice(from, to));
  if (ascii(0, 4) === "RIFF" && ascii(8, 12) === "WEBP") return "image/webp";
  return null;
}

/**
 * Month-day keys (MM-DD) for the `days` days starting at `today`, mapped to how many days away
 * they are. Feb 29 dates show on Feb 28 in years without one. @param {string} today @param {number} days
 */
export function upcomingMonthDays(today, days) {
  /** @type {Map<string, number>} */
  const out = new Map();
  for (let i = 0; i < days; i++) {
    const date = addDays(today, i);
    const md = date.slice(5);
    if (!out.has(md)) out.set(md, i);
    const year = Number(date.slice(0, 4));
    const leap = (year % 4 === 0 && year % 100 !== 0) || year % 400 === 0;
    if (md === "02-28" && !leap && !out.has("02-29")) out.set("02-29", i);
  }
  return out;
}

/** Today (YYYY-MM-DD) for the request: the client's local date if it is within a day of UTC, else UTC. @param {unknown} client @param {number} nowMs */
export function requestToday(client, nowMs) {
  const utc = new Date(nowMs).toISOString().slice(0, 10);
  if (typeof client === "string" && isCalendarDate(client) && Math.abs(daysBetween(utc, client)) <= 1) return client;
  return utc;
}

/** LIKE pattern for a search term, with the escape character `\`. @param {string} term */
export const likePattern = term => "%" + term.toLowerCase().replace(/[\\%_]/g, c => "\\" + c) + "%";
