import { z } from "zod";
import { list } from "./client-approval.ts";

const scopes = ["openid", "profile", "email", "offline_access"] as const;
const selection = z.array(z.enum(scopes)).min(1).max(scopes.length);

/** Keep the existing default for callers that do not select narrower scopes. */
export function signInScopes(input: Parameters<typeof selection.safeParse>[0]): readonly string[] {
  if (input === undefined) return scopes;
  const result = selection.safeParse(input);

  if (!result.success || !result.data.includes("openid") || new Set(result.data).size !== result.data.length)
    throw Error("Sign-in scopes must include openid and may include profile, email and offline_access once each");

  return result.data;
}

export const signInGrants = (allowed: readonly string[]) =>
  allowed.includes("offline_access") ? ["authorization_code", "refresh_token"] : ["authorization_code"];

export function matchesSignInPolicy(row: { scopes: string | null; grantTypes: string | null }, allowed: readonly string[]) {
  const same = (actual: string[], expected: readonly string[]) => actual.length === expected.length && expected.every(v => actual.includes(v));

  return same(list(row.scopes), allowed) && same(list(row.grantTypes), signInGrants(allowed));
}
