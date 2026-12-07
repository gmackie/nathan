/**
 * NATH-65: the owners' page talks only to /groups/api/* on the issuer (src/auth/groups/owner-api.ts),
 * same-origin with the session cookie. Writes need a passkey verification on this session within 15
 * minutes: when the server answers step_up_required, the page asks the person to confirm with their
 * passkey (a click, so the browser allows WebAuthn) and retries the call once. Nothing is logged or stored.
 */
import { ApiError } from "../studio/api.ts";
import type { GroupClient } from "./GroupWorkspace.tsx";

export const OWNER_API = "/groups/api";

async function call<T>(path: string, init?: RequestInit): Promise<T> {
  let response: Response;
  try {
    response = await fetch(OWNER_API + path, { credentials: "same-origin", cache: "no-store", redirect: "error", ...init });
  } catch {
    throw new ApiError("network", "Nathan could not be reached. Check your connection and try again.", 0);
  }
  const body = await response.json().catch(() => null) as any;
  if (body && body.ok === true && response.ok) return body.data as T;
  throw new ApiError(typeof body?.error?.code === "string" ? body.error.code : "unexpected",
    typeof body?.error?.message === "string" ? body.error.message : "Request failed (" + response.status + ")", response.status);
}
const query = (params: Record<string, string | number | undefined>) => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== "" && v !== 0) q.set(k, String(v));
  const s = q.toString();
  return s ? "?" + s : "";
};
const post = <T,>(path: string, body: unknown) =>
  call<T>(path, { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });

export const ownerSession = () => call<{ email: string; steppedUp: boolean }>("/session");

/** The owners' GroupClient; `stepUp` resolves true once the person confirmed with a passkey. */
export function ownerGroupClient(stepUp: () => Promise<boolean>): GroupClient {
  const write = async <T,>(path: string, body: unknown): Promise<T> => {
    try { return await post<T>(path, body); }
    catch (error) {
      if (error instanceof ApiError && error.code === "step_up_required" && await stepUp()) return post<T>(path, body);
      throw error;
    }
  };
  return {
    admin: false,
    list: q => call("/list" + query(q ?? {})),
    detail: (id, page) => call("/detail" + query({ id, offset: page?.offset, search: page?.search })),
    levels: async () => (await call<{ levels: string[] }>("/levels")).levels,
    preview: body => write("/preview", body),
    apply: body => write("/apply", body),
    approval: {
      get: (id, requestId) => call("/open-approval" + query({ id, requestId })),
      command: body => write("/open-approval", body)
    }
  };
}
