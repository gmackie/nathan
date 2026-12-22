import { isText } from "../shared/security.mjs";
import type { AuthEnv } from "./env";
import { validateAudience } from "../shared/token-claims.mjs";
import { MEMBER_GROUP_WRITE_SCOPE } from "../mcp/member-tools.mjs";

export const MCP_PATH = "/mcp";
export const ADMIN_MCP_PATH = "/admin/mcp";
export const MCP_METADATA_PATH = "/.well-known/oauth-protected-resource";
export const MEMBER_MCP_SCOPE = "nathan:member";
export const GROUP_OWNER_MCP_SCOPE = "nathan:groups.manage";

export const legacyMcpResource = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin + MCP_PATH;
export const adminOnlyMcpResource = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin + ADMIN_MCP_PATH;
export const nathanMcpResources = (env: AuthEnv) => [legacyMcpResource(env), adminOnlyMcpResource(env)] as const;
export const siteMcpEnabled = (env: AuthEnv) => env.NATHAN_MCP_SITE_ENABLED === "true";
export const roleMcpEnabled = (env: AuthEnv) => !siteMcpEnabled(env) && env.NATHAN_MCP_BY_ROLE_ENABLED === "true";
export const isSiteMcpResource = (env: AuthEnv, resource: string) => siteMcpEnabled(env) && resource === legacyMcpResource(env);

export const mcpSensitiveScopes = (env: AuthEnv, resource: string): string[] =>
  isSiteMcpResource(env, resource) ? [MEMBER_GROUP_WRITE_SCOPE] : [];

/** Add this deployment's second MCP audience when Better Auth has seeded it. */
export function ensureMcpClientLink(env: AuthEnv, clientId: string, resource: string) {
  return env.DB.prepare('INSERT OR IGNORE INTO "oauthClientResource"("id","clientId","resourceId","createdAt") ' +
    'SELECT ?,?,"identifier",? FROM "oauthResource" WHERE "identifier"=?')
    .bind(crypto.randomUUID(), clientId, new Date().toISOString(), resource);
}

export function validateMcpAudience(env: AuthEnv, value: string): string {
  if (isText(value) && siteMcpEnabled(env) && value === legacyMcpResource(env)) return value;

  return validateAudience(value, new URL(env.NATHAN_ISSUER).origin);
}
