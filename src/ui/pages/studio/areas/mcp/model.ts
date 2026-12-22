import { routeHref } from "../../routing.ts";
import type { PickedScope, RecordStatus } from "../../kit.tsx";

// Record IDs are exact HTTPS URLs. These two route IDs cannot collide with one.
export const NATHAN_MCP_SERVER = "nathan";
export const ALL_MCP_SERVERS = "all";
export const mcpServerHref = (id?: string, tab?: string) => routeHref({ area: "mcp", page: "servers", id, tab });

export interface PageInfo { offset: number; limit: number; total: number }

export type McpCounts = { scopes: number; tools: number; clients: number; connections: number };

export interface McpEnforcement {
  enabled: boolean;
  gate: "recent" | "stale" | "never";
  gateSeenAt: number | null;
  state: "off" | "enforced" | "unverified";
}

export interface McpCatalog {
  state: "empty" | "attention" | "ready";
  tools: number;
  callable: number;
  off: number;
  unmapped: number;
  missingScope: number;
  unavailable: number;
  servedNotInCatalog: number;
}

export interface McpServerIdentity { identifier: string; app: string; name: string; enabled: boolean; updatedAt: number }

export interface McpServerRow extends McpServerIdentity {
  endpoint: string;
  counts: McpCounts;
  catalog: McpCatalog;
  enforcement: McpEnforcement;
}

export interface McpServersPage extends PageInfo { servers: McpServerRow[] }

export function singleServerHref(page: McpServersPage | undefined, query: string): string | null {
  const only = page?.servers[0];

  return !query && page?.offset === 0 && page.total === 1 && only ? mcpServerHref(only.identifier) : null;
}

export interface McpRegistration {
  identifier: string;
  name: string;
  app: string;
  scopes: { scope: string }[];
}

export function gateSnippet({ identifier, name, scopes }: McpRegistration): string {
  const path = new URL(identifier).pathname;

  return `import { nathanMcp } from "./nathan/sdk/mcp.mjs";

let mcp;

// Call this from your Worker's fetch handler and return its result when defined.
export function handleNathanMcp(request, env, handleApplicationMcp) {
  mcp ??= nathanMcp(env, {
    resource: ${JSON.stringify(identifier)},
    resourceName: ${JSON.stringify(name)},
    scopes: ${JSON.stringify(scopes.map(scope => scope.scope))}
  });

  if (new URL(request.url).pathname !== ${JSON.stringify(path)} && !mcp.isMetadataRequest(request)) return;
  return mcp.handle(request, user => handleApplicationMcp(request, user));
}`;
}

export interface McpScope extends PickedScope {
  group: string;
  requires: string[];
  adminOnly: boolean;
  hasMetadata: boolean;
  tools: string[];
}

export type McpEffect = "read" | "write" | "destructive";

export interface McpTool {
  name: string;
  title: string;
  description: string;
  effect: McpEffect;
  scopes: string[];
  enabled: boolean;
  state: "ok" | "off" | "unmapped" | "missing_scope" | "unavailable";
  missingScopes: string[];
}

export interface McpAddress {
  endpoint: string;
  applicationRoot: string;
  conventional: boolean;
  protectedResourceMetadataUrls: string[];
  authorizationServer: string;
  authorizationServerMetadataUrl: string;
  tokenIssuer: string;
  hostMatchesApplication: boolean;
}

export interface McpDetail {
  server: McpServerIdentity;
  application: { id: string; hostname: string; enabled: boolean } | null;
  address: McpAddress;
  scopes: McpScope[];
  full: string | null;
  aliases: Record<string, string[]>;
  tools: McpTool[];
  served: { notInCatalog: string[]; updatedAt: number | null };
  counts: McpCounts;
  catalog: McpCatalog;
  enforcement: McpEnforcement;
  limits: { tools: number; toolScopes: number; toolTitle: number; toolDescription: number; sensitiveScopes?: string[] };
}

export const enabledStatus = (enabled: boolean): RecordStatus => enabled
  ? { label: "Enabled", variant: "success" }
  : { label: "Disabled", variant: "neutral" };

export function enforcementStatus(enforcement: McpEnforcement): RecordStatus {
  if (!enforcement.enabled) return { label: "Tool rules off", variant: "neutral" };

  return { label: "Tool rules on · gate unverified", variant: "warning" };
}

export function selectedScopes(names: readonly string[], scopes: readonly McpScope[]): PickedScope[] {
  const byName = new Map(scopes.map(scope => [scope.scope, scope]));

  return names.map(scope => byName.get(scope) ?? { scope, label: scope, sensitive: false, description: "Scope no longer exists" });
}

/** Send only fields this form edited so a different administrator's latest changes can stand. */
export function editedFields<T extends Record<string, string | boolean | string[]>>(before: T, after: T): Partial<T> {
  const changes: Partial<T> = {};

  for (const key in after) {
    if (!Object.hasOwn(after, key)) continue;
    const value = after[key];

    if (Array.isArray(value) ? JSON.stringify(value) !== JSON.stringify(before[key]) : value !== before[key]) changes[key] = value;
  }

  return changes;
}
