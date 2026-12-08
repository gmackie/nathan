/**
 * MCP: the remote MCP servers that use Nathan for sign-in and consent, and Nathan's own MCP
 * server.
 *
 * A server is a record of the Servers page: `#/mcp/servers/<id>/<tab>`. A remote server's ID is
 * its https endpoint (encoded once by routeHref); Nathan's own server has the fixed ID "nathan",
 * which no endpoint can equal. Today only Nathan's own server has a page; the remote servers are
 * managed from the list.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./mcp/).
 */
import { Plug } from "@phosphor-icons/react/dist/ssr/Plug";
import { PlugsConnected } from "@phosphor-icons/react/dist/ssr/PlugsConnected";
import { LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet } from "../api.ts";
import { EmptyState } from "../kit.tsx";
import { Mcp } from "../panels/Mcp.tsx";
import { McpServer } from "../panels/McpServer.tsx";
import { routeHref } from "../routing.ts";
import { areaIcon } from "./icon.tsx";
import type { FoundRecord, StudioArea } from "./types.ts";

/** The record ID of Nathan's own MCP server. */
export const NATHAN_MCP_SERVER = "nathan";

// A remote server has no page of its own yet, so a result opens the list.
const findServers = async (): Promise<FoundRecord[]> => (await apiGet<{ resources: any[] }>("/mcp")).resources
  .map(r => ({ id: String(r.identifier), title: String(r.name || r.identifier), detail: [r.identifier, r.app ?? ""].join(" "), href: routeHref({ area: "mcp", page: "servers" }) }));

export const mcpArea: StudioArea = {
  id: "mcp", label: "MCP", icon: areaIcon(Plug),
  pages: [
    { id: "servers", label: "Remote MCP servers", icon: areaIcon(PlugsConnected), keywords: "mcp servers scopes connections consent",
      render: () => <Mcp />, find: { label: "MCP servers", load: findServers },
      record: ctx => ctx.id === NATHAN_MCP_SERVER ? <McpServer tabId={ctx.tab} /> : (
        <EmptyState title="This server has no page yet" description="Remote MCP servers are managed from the list for now."
          action={<LinkButton variant="primary" href={routeHref({ area: "mcp", page: "servers" })}>Open remote MCP servers</LinkButton>} />
      ),
      pinned: [{ id: NATHAN_MCP_SERVER, label: "Nathan's MCP server", icon: areaIcon(Plug), keywords: "mcp workspace tools tasks events resources prompts capabilities" }] }
  ],
  // `#/mcp-server/<tab>` was the MCP workspace: Nathan's own server, with its tab in the second segment.
  legacy: [
    { hash: "mcp", page: "servers" },
    { hash: "mcp-server", page: "servers", id: NATHAN_MCP_SERVER, slot: "tab" }
  ]
};
