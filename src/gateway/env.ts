export interface GatewayEnv {
  SESSIONS: D1Database;
  UPSTREAM: Fetcher;
  NATHAN_ISSUER: string;
  PUBLIC_ORIGIN: string;
  APPLICATION_ID: string;
  OIDC_CLIENT_ID: string;
  OIDC_CLIENT_SECRET: string;
  SESSION_ENCRYPTION_KEY: string;
  SESSION_TTL_SECONDS?: string;
  REQUIRE_AAL2?: string;
  ACCEPTED_ACRS?: string;
  /** NATH-13: service binding to the identity Worker's NathanVerifier entrypoint, pinned to
   * APPLICATION_ID with binding props { applicationId }. */
  NATHAN?: NathanAccessService;
  /** NATH-13: >= 32 random bytes base64url, shared only with this gateway's upstream Worker. */
  NATHAN_PRINCIPAL_KEY?: string;
  /** NATH-13: seconds to reuse a session's resolved access, 0..60 (default 30). */
  ACCESS_CACHE_TTL_SECONDS?: string;
  /** The exact MCP resource `<PUBLIC_ORIGIN>/mcp` this gateway accepts Nathan bearer
   * tokens for. Unset: `/mcp` is an ordinary session-protected path, exactly as before. */
  MCP_RESOURCE?: string;
  /** Space-separated scopes the gateway advertises in its protected-resource metadata (e.g. "wiki:read wiki:edit"). */
  MCP_SCOPES?: string;
}

export type AccessDecision = { allowed: boolean; reason?: string; roles: string[]; permissions: string[]; groups?: string[];
  roleDefinitions?: GrantedRole[]; email?: string | null };

/** A role the user holds on the app and the permissions it gives (identity Worker's resolveAccess). */
export type GrantedRole = { role: string; permissions: string[] };

/** The NathanVerifier.mcpGrant answer the gateway relies on (src/auth/mcp-oauth.ts mcpGrantStatus). */
export type McpGrantStatus = { active: boolean; sub?: string; clientId?: string; resource?: string; scopes?: string[];
  /** Whether the resource's tool catalog is enforced; the gateway cannot enforce it yet and refuses. */
  tools?: { enforced?: boolean } };

export interface NathanAccessService {
  resolveAccess(input: { applicationId: string; subject: string }): Promise<AccessDecision>;
  mcpGrant?(input: { token: string; resource: string }): Promise<McpGrantStatus>;
}
