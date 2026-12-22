import { useEffect, useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet } from "../../api.ts";
import { Code, Panel, ResourceList, useLoad } from "../../kit.tsx";
import { AddServer } from "./AddServer.tsx";
import { ALL_MCP_SERVERS, enabledStatus, enforcementStatus, mcpServerHref, singleServerHref, type McpServersPage } from "./model.ts";

const PAGE_SIZE = 25;

export function ServerList({ issuerOrigin, openSingle }: { issuerOrigin: string; openSingle?: boolean }) {
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [adding, setAdding] = useState(false);
  const [browsing, setBrowsing] = useState(false);
  const page = useLoad(() => apiGet<McpServersPage>("/mcp/servers", { q: query.slice(0, 100), offset, limit: PAGE_SIZE }), [query, offset]);
  const emptyRegistry = page.data?.total === 0 && !query;
  const shortcut = openSingle && !browsing && !page.loading ? singleServerHref(page.data, query) : null;
  const addServer = () => { setBrowsing(true); setAdding(true); };

  useEffect(() => {
    if (shortcut) location.replace(shortcut);
  }, [shortcut]);

  if (shortcut) return <Panel title="Remote MCP servers"><p role="status">Opening MCP server…</p></Panel>;

  return <Panel title="Remote MCP servers">
    <ResourceList label="MCP servers" rows={page.data?.servers} error={page.error} rowKey={r => r.identifier} rowLabel={r => r.name}
      query={query} onQueryChange={q => { setBrowsing(true); setQuery(q); setOffset(0); }} searchPlaceholder="Server name, endpoint or application"
      paging={{ offset, limit: PAGE_SIZE, total: page.data?.total, onPage: pageOffset => { setBrowsing(true); setOffset(pageOffset); } }} rowHref={r => mcpServerHref(r.identifier)}
      columns={[
        { key: "name", label: "Server", render: r => <strong>{r.name}</strong> },
        { key: "endpoint", label: "Endpoint", render: r => <Code>{r.endpoint}</Code> },
        { key: "app", label: "Application" },
        { key: "state", label: "Status", render: r => {
          const status = enabledStatus(r.enabled);
          const rules = enforcementStatus(r.enforcement);

          return <div className="nathan-stack-tight"><Badge variant={status.variant}>{status.label}</Badge><Badge variant={rules.variant}>{rules.label}</Badge></div>;
        } },
        { key: "tools", label: "Tools", render: r => r.counts.tools },
        { key: "connections", label: "Connections", render: r => r.counts.connections }
      ]}
      actions={<>
        {!emptyRegistry ? <Button variant="primary" onClick={addServer}>Add MCP server</Button> : null}
        <LinkButton variant="secondary" href={mcpServerHref(ALL_MCP_SERVERS, "clients")}>Registered clients</LinkButton>
      </>}
      empty={{ title: "No remote MCP servers", description: "Add an application’s MCP endpoint to manage its tools, scopes and connections.",
        action: <Button variant="primary" onClick={addServer}>Add MCP server</Button> }} />
    {adding ? <AddServer issuerOrigin={issuerOrigin} onClose={() => setAdding(false)} /> : null}
  </Panel>;
}
