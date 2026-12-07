/**
 * NATH-67: the people pages talk only to /people/api/* on the issuer (src/auth/people/api.ts),
 * same-origin with the session cookie. Each call sends the browser's local date so "today" (who's
 * out, birthdays) follows the member's day; the server accepts it only within a day of UTC.
 */
import { ApiError } from "../studio/api.ts";

export const PEOPLE_API = "/people/api";

export function localToday(now = new Date()): string {
  const pad = (n: number) => String(n).padStart(2, "0");
  return now.getFullYear() + "-" + pad(now.getMonth() + 1) + "-" + pad(now.getDate());
}

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(PEOPLE_API + path, { credentials: "same-origin", cache: "no-store", redirect: "error", ...init });
  } catch {
    throw new ApiError("network", "Nathan could not be reached. Check your connection and try again.", 0);
  }
  const body = await response.json().catch(() => null) as any;
  if (body && body.ok === true && response.ok) return body.data as T;
  throw new ApiError(typeof body?.error?.code === "string" ? body.error.code : "unexpected",
    typeof body?.error?.message === "string" ? body.error.message : "Request failed (" + response.status + ")", response.status);
}
function query(params: Record<string, string | number | null | undefined>) {
  const q = new URLSearchParams({ today: localToday() });
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null && v !== "" && v !== 0) q.set(k, String(v));
  return "?" + q.toString();
}

export type Status = { emoji: string | null; text: string | null; until: number | null };
export type Card = {
  id: string; name: string; title: string | null; department: string | null; location?: string | null; pronouns?: string | null;
  photo: string | null; status: Status | null; out: { kind: string; label: string; until: string } | null; reports?: number;
};
export type TimeOff = { id?: string; kind: string; label: string; startsOn: string; endsOn: string };
export type Person = {
  person: Card; self: boolean; email: string | null; phone: string | null; timezone: string | null; bio: string | null;
  skills: string[]; birthday: string | null; startDate: string | null; details: { field: string; label: string; value: string }[];
  chain: Card[]; reports: (Card & { reports: number })[]; timeOff: TimeOff[];
};
export type Me = {
  id: string; member: boolean; name: string | null;
  profile: { pronouns: string | null; phone: string | null; location: string | null; timezone: string | null; bio: string | null; skills: string[]; birthday: string | null };
  status: Status | null; photo: string | null; timeOff: TimeOff[];
  settings: { visible: string[]; birthdays: boolean; fields: { field: string; label: string }[] };
};
export type Today = {
  today: string;
  outToday: { person: Card; kind: string; label: string; startsOn: string; endsOn: string }[];
  outSoon: { person: Card; kind: string; label: string; startsOn: string; endsOn: string }[];
  birthdays: { person: Card; date: string; inDays: number }[];
  anniversaries: { person: Card; startDate: string; years: number; inDays: number }[];
  newHires: { person: Card; startDate: string; startsIn: number }[];
  features: { birthdays: boolean; anniversaries: boolean; newHires: boolean };
};
export type Chart = { root: (Card & { reports: number })[] | null; unplaced?: number; person: Card | null; chain: Card[]; reports: (Card & { reports: number })[] };

const post = <T,>(path: string, body: BodyInit, type: string) =>
  call<T>(path, { method: "POST", headers: { "Content-Type": type }, body });
const apply = <T,>(body: Record<string, unknown>) => post<T>("/apply" + query({}), JSON.stringify(body), "application/json");

export const people = {
  me: () => call<Me>("/me" + query({})),
  search: (q: { q?: string; department?: string; location?: string; offset?: number }) =>
    call<{ people: Card[]; total: number; offset: number; more: boolean }>("/search" + query(q)),
  facets: () => call<{ departments: { value: string; n: number }[]; locations: { value: string; n: number }[] | null; total: number }>("/facets" + query({})),
  person: (id: string) => call<Person>("/person" + query({ id })),
  chart: (id?: string | null) => call<Chart>("/chart" + query({ id })),
  today: () => call<Today>("/today" + query({})),
  saveProfile: (profile: Me["profile"]) => apply<{ saved: boolean }>({ op: "profile.set", profile }),
  setStatus: (status: { emoji?: string | null; text?: string | null; until?: number | null } | null) =>
    apply<{ status: Status | null }>({ op: "status.set", status: status ?? {} }),
  addTimeOff: (timeOff: { kind: string; startsOn: string; endsOn: string }) => apply<{ id: string }>({ op: "timeoff.add", timeOff }),
  removeTimeOff: (id: string) => apply<{ removed: boolean }>({ op: "timeoff.remove", id }),
  removePhoto: () => apply<{ removed: boolean }>({ op: "photo.remove" }),
  uploadPhoto: (blob: Blob) => post<{ photo: string }>("/photo", blob, blob.type)
};

export const photoUrl = (id: string, etag: string) => PEOPLE_API + "/photo?" + new URLSearchParams({ id, v: etag }).toString();

/**
 * A square photo at most 256px and 96 KB, made in the browser from the chosen file: a centred square
 * crop, as WebP (JPEG where the browser cannot encode WebP), lowering quality until it fits.
 */
export async function squarePhoto(file: File, size = 256, maxBytes = 98304): Promise<Blob> {
  const bitmap = await createImageBitmap(file);
  const side = Math.min(bitmap.width, bitmap.height);
  const canvas = document.createElement("canvas");
  canvas.width = canvas.height = Math.min(size, side);
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("This browser cannot resize photos");
  ctx.drawImage(bitmap, (bitmap.width - side) / 2, (bitmap.height - side) / 2, side, side, 0, 0, canvas.width, canvas.height);
  bitmap.close?.();
  for (const quality of [0.86, 0.76, 0.64, 0.5, 0.4]) {
    for (const type of ["image/webp", "image/jpeg"]) {
      const blob = await new Promise<Blob | null>(resolve => canvas.toBlob(resolve, type, quality));
      if (blob && blob.type === type && blob.size <= maxBytes) return blob;
    }
  }
  throw new Error("That photo is too detailed to shrink below 96 KB. Try another one.");
}

/** "Mar 4" style, from YYYY-MM-DD or MM-DD. */
export function shortDate(date: string): string {
  const md = date.length === 5 ? "2000-" + date : date;
  const d = new Date(md + "T00:00:00Z");
  return d.toLocaleDateString(undefined, { month: "short", day: "numeric", timeZone: "UTC" });
}
export function longDate(date: string): string {
  return new Date(date + "T00:00:00Z").toLocaleDateString(undefined, { year: "numeric", month: "long", day: "numeric", timeZone: "UTC" });
}
export function dateRange(from: string, to: string): string {
  return from === to ? shortDate(from) : shortDate(from) + " – " + shortDate(to);
}
export function initials(name: string): string {
  const parts = name.trim().split(/\s+/).filter(Boolean);
  return ((parts[0]?.[0] ?? "") + (parts.length > 1 ? parts[parts.length - 1][0] : "")).toUpperCase() || "?";
}
/** Local time in an IANA zone, or null when the browser does not know it. */
export function localTime(timezone: string, now = new Date()): string | null {
  try { return now.toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit", timeZone: timezone }); }
  catch { return null; }
}
/** How long someone has been here, from their start date. */
export function tenure(startDate: string, today: string): string | null {
  const months = (Number(today.slice(0, 4)) - Number(startDate.slice(0, 4))) * 12 + Number(today.slice(5, 7)) - Number(startDate.slice(5, 7))
    - (Number(today.slice(8, 10)) < Number(startDate.slice(8, 10)) ? 1 : 0);
  if (months < 0) return null;
  if (months < 1) return "Joined this month";
  if (months < 12) return months + (months === 1 ? " month" : " months");
  const years = Math.floor(months / 12);
  return years + (years === 1 ? " year" : " years");
}
