import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";

// A marker inside Better Auth's RelayState, never a public redirect endpoint.
export const SAML_AUTHORIZATION_RETURN = "/sign-in/sso/return";

/** Called only after a successful SAML ACS has issued a new session. */
export async function resumeSamlAuthorization(
  location: string | null | undefined, origin: string, secret: string, createdAt: Date
) {
  if (!location) return;
  const target = new URL(location, origin);

  if (target.origin !== origin || target.pathname !== SAML_AUTHORIZATION_RETURN) return;
  const query = target.searchParams;

  if (target.hash || !await verifyOAuthQueryParams(query.toString(), secret))
    return origin + "/sign-in?error=invalid_authorization";

  // Mirror the provider's fresh-login handling. Leave consent, account
  // selection, PKCE and all client validation to the authorization endpoint.
  const issuedAt = Number(query.get("ba_iat"));

  if (issuedAt > 0 && createdAt.getTime() >= issuedAt) {
    query.delete("max_age");
    const prompts = query.get("prompt")?.split(" ");

    if (prompts?.includes("login")) {
      const remaining = prompts.filter(p => p !== "login");

      if (remaining.length) query.set("prompt", remaining.join(" "));
      else query.delete("prompt");
    }
  }

  for (const key of ["sig", "exp", "ba_param", "ba_iat", "ba_pl"]) query.delete(key);

  return origin + "/api/auth/oauth2/authorize?" + query;
}
