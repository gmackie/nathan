/**
 * NATH-24 Studio API v1: remote MCP servers and their connections (NATH-14).
 *
 * `/mcp` is the original overview and operation pair and is unchanged. `/mcp/servers*` is MCP
 * server management (src/auth/mcp-management.ts): a page per server, with its scopes, its tool
 * catalog, its clients and its connections. Each write area is its own route and action.
 */
import { mcpOverview, applyMcpOperation } from "../mcp-oauth";
import { mcpServerList, mcpServerDetail, mcpServerClients, mcpServerConnections, mcpConsentPreview,
  applyMcpScopeOperation, applyMcpToolOperation, applyMcpClientOperation } from "../mcp-management";
import type { StudioRoute } from "./router";
import { rejected, studioError } from "./http";
import { noInput, mcpInput } from "./schemas";
import { mcpServersQuery, mcpServerQuery, mcpClientsQuery, mcpConnectionsQuery, mcpScopeInput, mcpToolInput, mcpClientInput, mcpConsentPreviewInput } from "./schemas-mcp";

export function mcpRefusalMessage(error: unknown) {
  // These messages can quote the admin's own input (e.g. "Unknown permission <scope>"); cap them.
  return error instanceof Error && /^(Invalid|Unknown|Explicit|Give|Too many)/.test(error.message) ? error.message.slice(0, 200) : "MCP change rejected";
}

const refusal: NonNullable<StudioRoute["refusal"]> = error => rejected(mcpRefusalMessage(error));

/** A read of something that is not there is 404; a malformed query the schema let through is 400. */
const readRefusal: NonNullable<StudioRoute["refusal"]> = error => {
  if (error instanceof Error && /^Unknown /.test(error.message)) return studioError(404, "not_found", "Unknown MCP server");

  if (error instanceof Error && /^Invalid /.test(error.message)) return studioError(400, "validation_failed", error.message.slice(0, 200));

  return studioError(503, "unavailable", "MCP servers are unavailable");
}

export const routes: StudioRoute[] = [
  { method: "GET", path: "/mcp", action: "mcp.read", input: noInput, run: ({ env }) => mcpOverview(env) },
  { method: "POST", path: "/mcp", action: "mcp.apply", input: mcpInput, maxBytes: 65536,
    refusal, run: ({ env, actor }, body) => applyMcpOperation(env, body, actor) },

  { method: "GET", path: "/mcp/servers", action: "mcp.servers.read", input: mcpServersQuery, refusal: readRefusal,
    run: ({ env }, query) => mcpServerList(env, query) },
  { method: "GET", path: "/mcp/servers/detail", action: "mcp.servers.detail.read", input: mcpServerQuery, refusal: readRefusal,
    run: ({ env }, query) => mcpServerDetail(env, query) },
  { method: "GET", path: "/mcp/servers/clients", action: "mcp.servers.clients.read", input: mcpClientsQuery, refusal: readRefusal,
    run: ({ env }, query) => mcpServerClients(env, query) },
  { method: "GET", path: "/mcp/servers/connections", action: "mcp.servers.connections.read", input: mcpConnectionsQuery, refusal: readRefusal,
    run: ({ env }, query) => mcpServerConnections(env, query) },

  { method: "POST", path: "/mcp/servers/scopes", action: "mcp.servers.scopes.apply", input: mcpScopeInput, maxBytes: 16384,
    refusal, run: ({ env, actor }, body) => applyMcpScopeOperation(env, body, actor) },
  { method: "POST", path: "/mcp/servers/tools", action: "mcp.servers.tools.apply", input: mcpToolInput, maxBytes: 262144,
    refusal, run: ({ env, actor }, body) => applyMcpToolOperation(env, body, actor) },
  { method: "POST", path: "/mcp/servers/clients", action: "mcp.servers.clients.apply", input: mcpClientInput, maxBytes: 4096,
    refusal, run: ({ env, actor }, body) => applyMcpClientOperation(env, body, actor) },
  // A read with a body (the draft catalog). It issues no ticket and stores nothing.
  { method: "POST", path: "/mcp/servers/consent-preview", action: "mcp.servers.consent.preview", input: mcpConsentPreviewInput, maxBytes: 131072,
    refusal, run: ({ env }, body) => mcpConsentPreview(env, body) }
];
