/**
 * MCP: the remote MCP servers that use Nathan for sign-in and consent, and Nathan's own MCP
 * server.
 *
 * A server is a record of the Servers page: `#/mcp/servers/<id>/<tab>`. A remote server's ID is
 * its https endpoint (encoded once by routeHref); Nathan's own server has the fixed ID "nathan",
 * which no endpoint can equal.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./mcp/).
 */
import { Plug } from "@phosphor-icons/react/dist/ssr/Plug";
import { PlugsConnected } from "@phosphor-icons/react/dist/ssr/PlugsConnected";
import { LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet } from "../api.ts";
import { Panel } from "../kit.tsx";
import { McpServer } from "../panels/McpServer.tsx";
import { areaIcon } from "./icon.tsx";
import { Clients } from "./mcp/Connections.tsx";
import { ALL_MCP_SERVERS, NATHAN_MCP_SERVER, mcpServerHref, type McpServersPage } from "./mcp/model.ts";
import { ServerList } from "./mcp/ServerList.tsx";
import { ServerPage } from "./mcp/ServerPage.tsx";
import type { FoundRecord, StudioArea } from "./types.ts";

export { NATHAN_MCP_SERVER } from "./mcp/model.ts";

const findServers = async (q: string): Promise<FoundRecord[]> =>
  (await apiGet<McpServersPage>("/mcp/servers", { q: q.slice(0, 100), limit: 6 })).servers
    .map(r => ({ id: r.identifier, title: r.name || r.identifier, detail: [r.identifier, r.app].join(" "), href: mcpServerHref(r.identifier) }));

export const mcpArea: StudioArea = {
  id: "mcp", label: "MCP", icon: areaIcon(Plug),
  pages: [
    { id: "servers", label: "Remote MCP servers", icon: areaIcon(PlugsConnected), keywords: "mcp servers scopes connections consent",
      render: ctx => <ServerList key="landing" issuerOrigin={ctx.issuerOrigin} openSingle />, find: { label: "MCP servers", remote: true, load: findServers },
      record: ctx => {
        if (ctx.id === NATHAN_MCP_SERVER) return <McpServer tabId={ctx.tab} />;

        if (ctx.id !== ALL_MCP_SERVERS) return <ServerPage key={ctx.id} id={ctx.id} tab={ctx.tab} />;

        return ctx.tab === "clients" ? <Panel title="MCP client registrations">
          <LinkButton variant="secondary" href={mcpServerHref(ALL_MCP_SERVERS)}>Back to remote MCP servers</LinkButton>
          <Clients />
        </Panel> : <ServerList key="all" issuerOrigin={ctx.issuerOrigin} />;
      },
      pinned: [{ id: NATHAN_MCP_SERVER, label: "Nathan's MCP server", icon: areaIcon(Plug), keywords: "mcp workspace tools tasks events resources prompts capabilities" }] }
  ],
  // `#/mcp-server/<tab>` was the MCP workspace: Nathan's own server, with its tab in the second segment.
  legacy: [
    { hash: "mcp", page: "servers" },
    { hash: "mcp-server", page: "servers", id: NATHAN_MCP_SERVER, slot: "tab" }
  ]
};
