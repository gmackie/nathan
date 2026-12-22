import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { mcp } from "../../confirmations/mcp.ts";
import { Code, Prose, RefreshButton, ResourceList, Row, Section, useAction, useLoad, when } from "../../kit.tsx";
import { routeHref } from "../../routing.ts";
import type { PageInfo } from "./model.ts";

const PAGE_SIZE = 25;

interface McpClient {
  clientId: string;
  clientName: string;
  connections: number;
  firstUsedAt: number | null;
  registeredAt: number;
  expiresAt: number;
  redirectUris: string[];
}

export interface ClientFilter { clientId: string; clientName: string }

interface McpConnection {
  id: string;
  userId: string;
  email: string | null;
  name: string | null;
  clientId: string;
  clientName: string;
  scope: string;
  createdAt: number;
  expiresAt: number;
}

function useRegistryPage<T extends PageInfo>(path: string, identifier: string | undefined, client: string | undefined, onChange?: () => void) {
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const page = useLoad(() => apiGet<T>(path, { identifier, client, q: query.slice(0, 100), offset, limit: PAGE_SIZE }), [identifier, client, query, offset]);

  const reload = async () => {
    const updated = await page.reload();

    if (updated && offset > 0 && offset >= updated.total) setOffset(Math.floor(Math.max(0, updated.total - 1) / PAGE_SIZE) * PAGE_SIZE);
    onChange?.();
  };

  return { page, reload, query, onQueryChange: (q: string) => { setQuery(q); setOffset(0); },
    paging: { offset, limit: PAGE_SIZE, total: page.data?.total, onPage: setOffset } };
}

export function Clients({ identifier, onChange, onConnections }: { identifier?: string; onChange?: () => void; onConnections?: (client: ClientFilter) => void }) {
  const { page, reload, query, onQueryChange, paging } = useRegistryPage<PageInfo & { clients: McpClient[] }>("/mcp/servers/clients", identifier, undefined, onChange);
  const action = useAction();
  const busy = action.outcome.kind === "busy";

  const remove = (row: McpClient) => action.run(confirm => apiPost("/mcp/servers/clients", { op: "client.remove", clientId: row.clientId, confirm }),
    { confirm: mcp.clientRemove(row.clientId), message: "Client registration removed", after: reload });

  const revoke = (server: string, row: McpClient) => action.run(confirm => apiPost("/mcp/servers/clients", { op: "client.revoke", identifier: server, clientId: row.clientId, confirm }),
    { confirm: mcp.clientRevoke(server, row.clientId), message: "Client connections revoked on this server", after: reload });

  return <Section title={identifier ? "Connected clients" : "Registered clients"} description="Client names are self-reported. Check the client ID and redirect URLs to identify a registration.">
    <ResourceList label="MCP clients" rows={page.data?.clients} error={page.error} rowKey={r => r.clientId} rowLabel={r => r.clientName || r.clientId}
      query={query} onQueryChange={onQueryChange} searchPlaceholder="Client name or ID" paging={paging}
      columns={[
        { key: "clientName", label: "Client", render: r => <><strong>{r.clientName || "Unnamed client"}</strong><br /><Code>{r.clientId}</Code></> },
        { key: "connections", label: "Connections" },
        { key: "registeredAt", label: "Registered", render: r => when(r.registeredAt) },
        { key: "expiresAt", label: "Expires", render: r => when(r.expiresAt) },
        { key: "redirectUris", label: "Redirect URLs", render: r => r.redirectUris.length ? <details><summary>Show URLs</summary>
          <ul className="nathan-studio-list">{r.redirectUris.map(uri => <li key={uri}><Code>{uri}</Code></li>)}</ul></details> : "—" }
      ]}
      rowMenu={r => [
        onConnections && { label: "View connections", onSelect: () => onConnections(r) },
        identifier && { label: "Revoke connections on this server", destructive: true, disabled: busy, onSelect: () => void revoke(identifier, r) } || false,
        { label: "Remove registration everywhere", destructive: true, disabled: busy, onSelect: () => void remove(r) }
      ]}
      actions={<RefreshButton onClick={() => void reload()} />} empty={{ title: identifier ? "No connected clients" : "No registered clients" }} />
    {action.view}
  </Section>;
}

export function Connections({ identifier, client, clearClient, onChange }: { identifier: string; client: ClientFilter | null; clearClient: () => void; onChange: () => void }) {
  const { page, reload, query, onQueryChange, paging } = useRegistryPage<PageInfo & { connections: McpConnection[] }>("/mcp/servers/connections", identifier, client?.clientId, onChange);
  const action = useAction();

  const revoke = (row: McpConnection) => action.run(confirm => apiPost("/mcp", { op: "grant.revoke", grantId: row.id, confirm }),
    { confirm: mcp.revoke(row.id), message: "Connection revoked", after: reload });

  return <Section title="Connections">
    {client ? <Row><Prose>Showing connections from <strong>{client.clientName || client.clientId}</strong>.</Prose>
      <Button variant="secondary" size="sm" onClick={clearClient}>Show all connections</Button></Row> : null}
    <ResourceList label="MCP connections" rows={page.data?.connections} error={page.error} rowKey={r => r.id}
      rowLabel={r => [r.email ?? r.userId, r.clientName].join(" · ")}
      query={query} onQueryChange={onQueryChange} searchPlaceholder="Person or client" paging={paging}
      rowHref={r => routeHref({ area: "people", page: "directory", id: r.userId })}
      columns={[
        { key: "person", label: "Person", render: r => <><strong>{r.name || r.email || r.userId}</strong>{r.name && r.email ? <><br />{r.email}</> : null}</> },
        { key: "client", label: "Client", render: r => <><strong>{r.clientName || "Unnamed client"}</strong><br /><Code>{r.clientId}</Code></> },
        { key: "scope", label: "Approved scopes", render: r => <Code>{r.scope.split(/\s+/).join(", ")}</Code> },
        { key: "createdAt", label: "Connected", render: r => when(r.createdAt) },
        { key: "expiresAt", label: "Expires", render: r => when(r.expiresAt) }
      ]}
      rowMenu={r => [{ label: "Revoke connection", destructive: true, disabled: action.outcome.kind === "busy", onSelect: () => void revoke(r) }]}
      actions={<RefreshButton onClick={() => void reload()} />} empty={{ title: "No active connections" }} />
    {action.view}
  </Section>;
}
