/**
 * Studio API v1 input schemas for MCP server management (the routes in ./mcp.ts and the admin
 * tool switch in ./mcp-server.ts). Kept beside ./schemas.ts, whose rules apply here too: the
 * schemas describe shape (types, bounds, identifier syntax) and import nothing but zod and the
 * shared primitives, and the service functions remain the authority. Query values are strings.
 */
import { z } from "zod";
import { emailAddress, mcpScopeCatalog } from "./schemas";

const text = (max: number) => z.string().max(max);
const confirm = text(600);
/** An HTTPS resource identifier (the MCP endpoint URL); the service checks the audience rules. */
const identifier = z.string().min(1).max(2048);
const scopeName = text(200);
const toolName = text(128);
const clientId = text(200);
const search = text(100);
const offset = z.string().regex(/^\d{1,6}$/).refine(value => Number(value) <= 100000);
const limit = (max: number) => z.string().regex(/^\d{1,3}$/).refine(value => Number(value) >= 1 && Number(value) <= max);

// ---- reads ----------------------------------------------------------------------------------------

export const mcpServersQuery = z.looseObject({ q: search.optional(), offset: offset.optional(), limit: limit(50).optional() });
export const mcpServerQuery = z.looseObject({ identifier });
export const mcpClientsQuery = z.looseObject({ identifier: identifier.optional(), q: search.optional(), offset: offset.optional(), limit: limit(100).optional() });
export const mcpConnectionsQuery = z.looseObject({ identifier, q: search.optional(), client: clientId.optional(), offset: offset.optional(), limit: limit(100).optional() });

// ---- scopes ---------------------------------------------------------------------------------------

const scopeMetadata = {
  label: text(200).optional(), description: text(500).optional(), group: text(100).optional(),
  requires: z.array(scopeName).max(20).optional(), sensitive: z.boolean().optional(), adminOnly: z.boolean().optional()
};
export const mcpScopeInput = z.discriminatedUnion("op", [
  z.looseObject({ op: z.literal("scope.create"), identifier, scope: scopeName, permissionDescription: text(200).optional(), ...scopeMetadata }),
  z.looseObject({ op: z.literal("scope.update"), identifier, scope: scopeName, confirm: confirm.optional(), ...scopeMetadata }),
  z.looseObject({ op: z.literal("scope.delete"), identifier, scope: scopeName, confirm }),
  z.looseObject({ op: z.literal("alias.set"), identifier, alias: scopeName, scopes: z.array(scopeName).min(1).max(200) }),
  z.looseObject({ op: z.literal("alias.remove"), identifier, alias: scopeName, confirm }),
  z.looseObject({ op: z.literal("full.set"), identifier, full: scopeName.nullable(), confirm: confirm.optional() })
]);

// ---- tools ----------------------------------------------------------------------------------------

const toolFields = {
  title: text(80).optional(), description: text(500).optional(), effect: z.enum(["read", "write", "destructive"]).optional(),
  /** `nathan` is reserved and refused by the service; the schema names it so the refusal is the service's. */
  provider: z.enum(["app", "nathan"]).optional(),
  scopes: z.array(scopeName).max(20).optional(), enabled: z.boolean().optional()
};
/** A manifest's `tools`: tool name -> record (src/shared/mcp-tools.mjs validateToolManifest). */
export const mcpToolManifest = z.record(z.string().max(128), z.looseObject(toolFields));
export const mcpToolInput = z.discriminatedUnion("op", [
  z.looseObject({ op: z.literal("tool.create"), identifier, name: toolName, ...toolFields }),
  z.looseObject({ op: z.literal("tool.update"), identifier, name: toolName, source: z.enum(["studio", "manifest"]).optional(), ...toolFields }),
  z.looseObject({ op: z.literal("tool.delete"), identifier, name: toolName, confirm }),
  z.looseObject({ op: z.literal("enforcement.set"), identifier, enabled: z.boolean(), confirm }),
  z.looseObject({ op: z.literal("served.clear"), identifier }),
  z.looseObject({ op: z.literal("sync"), identifier, tools: mcpToolManifest, dryRun: z.boolean().optional(), prune: z.boolean().optional(),
    removeScopes: z.boolean().optional(), enable: z.boolean().optional(), confirmPrune: confirm.optional(), confirmRelax: confirm.optional() })
]);

// ---- clients --------------------------------------------------------------------------------------

export const mcpClientInput = z.discriminatedUnion("op", [
  z.looseObject({ op: z.literal("client.remove"), clientId, confirm }),
  z.looseObject({ op: z.literal("client.revoke"), identifier, clientId, confirm })
]);

// ---- consent preview ------------------------------------------------------------------------------

export const mcpConsentPreviewInput = z.looseObject({
  identifier,
  draft: z.looseObject({
    name: text(200).optional(), full: scopeName.nullable().optional(), aliases: z.record(z.string().max(200), z.array(scopeName).max(200)).optional(),
    scopes: mcpScopeCatalog.optional(), permissions: z.record(z.string().max(200), text(200)).optional()
  }).optional(),
  /** Space-separated scopes the example client asks for; every scope when omitted. */
  scope: text(4096).optional(),
  clientName: text(64).optional(), redirectUri: text(512).optional(),
  email: emailAddress.optional(), viewer: z.enum(["member", "administrator"]).optional()
});

// ---- Nathan's own admin MCP server ------------------------------------------------------------------

/** The switch can only turn a tool off (`tool.off`) or return it to what the deployment allows (`tool.restore`). */
export const mcpAdminToolInput = z.discriminatedUnion("op", [
  z.looseObject({ op: z.literal("tool.off"), name: toolName, confirm }),
  z.looseObject({ op: z.literal("tool.restore"), name: toolName, confirm })
]);

export type McpScopeInput = z.infer<typeof mcpScopeInput>;
export type McpToolInput = z.infer<typeof mcpToolInput>;
export type McpClientInput = z.infer<typeof mcpClientInput>;
export type McpConsentPreviewInput = z.infer<typeof mcpConsentPreviewInput>;
export type McpAdminToolInput = z.infer<typeof mcpAdminToolInput>;
