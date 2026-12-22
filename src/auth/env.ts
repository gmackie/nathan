/** Request-local, verified Access email. A deployed binding cannot supply this symbol. */
export const managementEmail = Symbol("managementEmail");
export const ownerInvitation = Symbol("ownerInvitation");

export type ParentProof = { publicKey: { kty: "EC"; crv: "P-256"; x: string; y: string }; assertion: string };

export interface AuthEnv {
  [managementEmail]?: string;
  [ownerInvitation]?: string;
  NATHAN_FLEET_OWNER_SETUP?: string;
  NATHAN_FLEET_PARENT?: string;
  NATHAN_FLEET_PARENT_ISSUER?: string;
  NATHAN_FLEET_PARENT_SERVICE?: {
    proveInvitation(input: unknown): Promise<ParentProof | null>;
  };
  DB: D1Database;
  /** Disabled by default. An explicit group allowlist is required on both sides of the private bridge. */
  NATHAN_OPEN_APPROVAL_ENABLED?: string;
  NATHAN_OPEN_APPROVAL_TENANT?: string;
  NATHAN_OPEN_APPROVAL_GROUPS?: string;
  NATHAN_OPEN_APPROVAL_SECRET?: string;
  OPEN_APPROVAL?: { fetch(request: Request): Promise<Response> };
  SCIM_DIRECTORY?: DurableObjectNamespace;
  /** NATH-11: SCIM requests per minute per connection (default 600). */
  NATHAN_SCIM_RATE_LIMIT?: string;
  NATHAN_INSTALL_ACTIVE?: string;
  CF_VERSION_METADATA?: WorkerVersionMetadata;
  /** Dedicated application's ID, pinned separately in its service bindings. */
  NATHAN_APP_ID?: string;
  NATHAN_MCP_WRITE_ENABLED?: string;
  /** Opt in to agent principals and phone-approved plans (docs/agents.md). Plans also need NATHAN_MCP_WRITE_ENABLED. */
  NATHAN_AGENTS_ENABLED?: string;
  NATHAN_ONBOARDING_TARGETS?: string;
  NATHAN_ONBOARDING?: { fetch(request: Request): Promise<Response> };
  LLAVERO_HANDOFFS?: { fetch(request: Request): Promise<Response> };
  NATHAN_LLAVERO_TENANT?: string;
  NATHAN_LLAVERO_SIGNING_KEY?: string;
  STABLE?: { fetch(request: Request): Promise<Response> };
  STABLE_SERVICE_TOKEN?: string;
  STEWARD_ISSUER?: {
    issue(input: { assertion: string; approvalRef: string }): Promise<{ grantId: string; approvalRef: string; expiresAt: number | null; reviewDueAt: number | null }>;
    suspend(input: { assertion: string; issuer: string; principalId: string; generation: number }): Promise<void>;
  };
  STEWARD_GRANTS?: { check(input: { assertion: string; resource: string; action: string }): Promise<Record<string, string | number | boolean | null>> };
  NATHAN_STEWARD_SIGNING_KEY?: string;
  NATHAN_STEWARD_TENANT?: string;
  NATHAN_PLAN_PROVIDER?: "openapproval";
  NATHAN_PLAN_SIGNING_KEY?: string;
  NATHAN_PLAN_APPROVAL?: { fetch(request: Request): Promise<Response> };
  /** Optional association files. Signer and application must match the pinned issuer. */
  NATHAN_GMACKO_IOS_APP_ID?: string;
  NATHAN_GMACKO_ANDROID_PACKAGE?: string;
  NATHAN_GMACKO_ANDROID_ORIGIN?: string;
  NATHAN_AGENT_PUSH?: { send(message: { token: string; platform: string; data: { id: string } }): Promise<void> };
  /** Optional exact HTTPS universal link for the public gmacko client. No default. */
  NATHAN_GMACKO_REDIRECT_URI?: string;
  /** Optional cutover after agents are enrolled. Retire administrator bearer writes and the first-party callback. */
  NATHAN_MCP_REQUIRE_AGENT_PLANS?: string;
  /** Opt in to member tools on the issuer's registered-client MCP endpoint. */
  NATHAN_MCP_BY_ROLE_ENABLED?: string;
  /** Reserve the issuer's /mcp for a mounted application using the remote MCP grant service. */
  NATHAN_MCP_SITE_ENABLED?: string;
  /** Opt-in Beta MCP extensions; absent or any value other than "true" leaves them disabled. */
  NATHAN_MCP_TASKS_ENABLED?: string;
  NATHAN_MCP_EVENTS_ENABLED?: string;
  /** NATH-59: "false" turns off the built-in nathan-mcp client on this issuer (default on). */
  NATHAN_MCP_FIRST_PARTY_CLIENT?: string;
  BETTER_AUTH_SECRET: string;
  NATHAN_CONFIG_KEY?: string;
  NATHAN_SECURITY_PROFILE?: "standard"|"business"|"high";
  NATHAN_BOOTSTRAP_REQUIRED?: string;
  NATHAN_ADMIN_STEPUP_REQUIRED?: string;
  NATHAN_ADMIN_STEPUP_METHOD?: string;
  /** Enables authenticator app verification on the dedicated Access-protected management host. */
  NATHAN_MANAGEMENT_AUTHENTICATORS?: "passkey-or-totp";
  NATHAN_ISSUER: string;
  NATHAN_DATAFLARE_PROJECT?: string;
  NATHAN_DATAFLARE_SERVER_KEY?: string;
  /** Dedicated installation. NATHAN_ISSUER is the management origin; the named app binding serves NATHAN_APP_ORIGIN. */
  NATHAN_APP_ORIGIN?: string;
  /** Shared issuer's optional Access-protected Studio origin, https://admin.<issuer host>. */
  NATHAN_ADMIN_ORIGIN?: string;
  NATHAN_ACCESS_TEAM_DOMAIN?: string;
  NATHAN_ACCESS_AUD?: string;
  /** NATH-43: what users see this identity provider called (TOTP issuer, appName, passkey name); default "Nathan". */
  NATHAN_INSTANCE_NAME?: string;
  /** NATH-43: passkey relying-party display name override (defaults to NATHAN_INSTANCE_NAME); the rpID is the issuer hostname. */
  NATHAN_PASSKEY_RP_NAME?: string;
  NATHAN_REALM_APEX?: string;
  NATHAN_ADMIN_EMAILS: string;
  ENABLE_PASSWORD: string;
  /** NATH-49: "true" enables passwordless email sign-in codes when email delivery is configured. */
  ENABLE_EMAIL_OTP?: string;
  /**
   * NATH-52: "single-app" lets the pinned app worker run email sign-in over the
   * service binding and draw its own UI. Unset on a shared IdP (id.gmac.io).
   */
  AUTH_MODE?: string;
  ENTERPRISE_SSO: string;
  GOOGLE_CLIENT_ID?: string;
  GOOGLE_CLIENT_SECRET?: string;
  GITHUB_CLIENT_ID?: string;
  GITHUB_CLIENT_SECRET?: string;
  // NATH-9: optional JSON credential bundles written by `nathan providers add <id> --apply`.
  NATHAN_PROVIDER_GOOGLE?: string;
  NATHAN_PROVIDER_GITHUB?: string;
  NATHAN_PROVIDER_APPLE?: string;
  NATHAN_PROVIDER_DISCORD?: string;
  NATHAN_PROVIDER_TWITCH?: string;
  NATHAN_PROVIDER_TWITTER?: string;
  NATHAN_APPEARANCE?: string;
  /** Operator-installed, sanitized PNGs keyed by validated appearance.logo id (base64). */
  NATHAN_EMAIL_LOGOS?: string;
  SEND_EMAIL?: SendEmail;
  RESEND_API_KEY?: string;
  EMAIL_FROM?: string;
  NATHAN_PAIRWISE_SECRET?: string;
}

/** Browser redirects and same-origin checks use the verified entrypoint. Protocol audiences
 * and downstream application configuration always use NATHAN_ISSUER. */
export function browserOrigin(env: AuthEnv): string {
  return new URL(env[managementEmail] && env.NATHAN_ADMIN_ORIGIN ? env.NATHAN_ADMIN_ORIGIN : env.NATHAN_ISSUER).origin;
}

/** Shared issuers allow self-service enrollment before an administrator grant. */
export function allowsAdminTotp(env: AuthEnv) {
  return env.NATHAN_APP_ID === undefined && env.NATHAN_APP_ORIGIN === undefined &&
    env.NATHAN_SECURITY_PROFILE === "standard" && env.NATHAN_ADMIN_STEPUP_REQUIRED === "true" &&
    env.NATHAN_ADMIN_STEPUP_METHOD === "passkey-or-totp";
}

/**
 * Shared-issuer Access mode (NATHAN_ADMIN_ORIGIN set) keeps every administrator surface on the
 * Access-verified host: only requests carrying management ingress's verified email marker may use
 * them. Without NATHAN_ADMIN_ORIGIN, Nathan's own administrator checks decide (behaviour unchanged).
 */
export function mayUseAdminSurface(env: AuthEnv) {
  return env.NATHAN_ADMIN_ORIGIN === undefined || Boolean(env[managementEmail]);
}

/**
 * Fleet operator rights on a parent (NATHAN_FLEET_PARENT=true). The email marker is set only by
 * management ingress after Access JWT verification.
 *   - Shared Access mode (NATHAN_ADMIN_ORIGIN) and dedicated installations: the marker must match.
 *   - Nathan-admin-only mode (no NATHAN_ADMIN_ORIGIN; Access optional): the email must be on the
 *     deployment allowlist (NATHAN_ADMIN_EMAILS). This is a necessary condition only; the Studio API
 *     (studio-api/authorize.ts) also requires a current verified administrator (isAdminPrincipal) and
 *     a forced recent step-up (adminAssurance with requireRecentVerification) for every fleet action.
 * Anything else fails closed.
 */
export function isFleetOperator(env: AuthEnv, email: unknown) {
  if (env.NATHAN_FLEET_PARENT !== "true" || typeof email !== "string") return false;
  const normalized = email.trim().toLowerCase();
  if (!normalized) return false;
  const marker = env[managementEmail];
  if (env.NATHAN_ADMIN_ORIGIN !== undefined || env.NATHAN_APP_ID !== undefined || env.NATHAN_APP_ORIGIN !== undefined)
    return marker === normalized;
  // Nathan-admin-only mode relies on the forced step-up, which legacy manual installations
  // (no completed bootstrap enrollment) cannot prove: they get no fleet rights at all.
  if (env.NATHAN_BOOTSTRAP_REQUIRED !== "true") return false;
  if (marker !== undefined && marker !== normalized) return false;
  return (env.NATHAN_ADMIN_EMAILS ?? "").split(",").some(entry => entry.trim().toLowerCase() === normalized);
}
