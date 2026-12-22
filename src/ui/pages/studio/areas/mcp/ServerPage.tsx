import { useState } from "react";
import { LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { mcp } from "../../confirmations/mcp.ts";
import { CopyField, Facts, Loaded, Notice, Panel, RecordPage, RefreshButton, RowMenu, Section, useAction, useLoad } from "../../kit.tsx";
import { routeHref } from "../../routing.ts";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import { GateSetup } from "./AddServer.tsx";
import { Clients, Connections, type ClientFilter } from "./Connections.tsx";
import { ALL_MCP_SERVERS, enabledStatus, enforcementStatus, mcpServerHref, type McpDetail } from "./model.ts";
import { Scopes } from "./Scopes.tsx";
import { GateState, Tools } from "./Tools.tsx";

const breadcrumbs = [{ label: "Remote MCP servers", href: mcpServerHref(ALL_MCP_SERVERS) }];

export function ServerPage({ id, tab }: { id: string; tab: string | null }) {
  const server = useLoad(() => apiGet<McpDetail>("/mcp/servers/detail", { identifier: id }), [id]);
  const refresh = () => { void server.reload(); };

  return server.data ? <ServerRecord detail={server.data} tab={tab} onChange={refresh} />
    : <Panel title="MCP server"><Loaded state={server}>{() => null}</Loaded>
      {server.error ? <><RefreshButton label="Retry" onClick={refresh} />
        <LinkButton href={mcpServerHref(ALL_MCP_SERVERS)} variant="secondary">Back to remote MCP servers</LinkButton></> : null}</Panel>;
}

export function ServerRecord({ detail, tab, onChange }: { detail: McpDetail; tab: string | null; onChange: () => void }) {
  const { server } = detail;
  const identifier = server.identifier;
  const [client, setClient] = useState<ClientFilter | null>(null);
  const action = useAction();
  const busy = action.outcome.kind === "busy";

  const changeStatus = () => {
    const enabled = !server.enabled;

    return action.run(confirm => apiPost("/mcp", { op: "resource.status", identifier, enabled, confirm }),
      { confirm: enabled ? mcp.enable(identifier) : mcp.disable(identifier), message: enabled ? "Server enabled" : "Server disabled", after: onChange });
  };

  const remove = () => action.run(confirm => apiPost("/mcp", { op: "resource.remove", identifier, confirm }),
    { confirm: mcp.remove(identifier), message: "MCP server removed", after: () => { location.hash = mcpServerHref(ALL_MCP_SERVERS); } });

  return <RecordPage route={{ area: "mcp", page: "servers", id: identifier }} tab={tab} breadcrumbs={breadcrumbs}
    title={server.name} status={[enabledStatus(server.enabled), enforcementStatus(detail.enforcement)]}
    description={<CopyField label="MCP endpoint" value={detail.address.endpoint} />}
    actions={<>
      <RefreshButton label="Refresh server" onClick={onChange} />
      <RowMenu label="Server actions" actions={[
        { label: server.enabled ? "Disable server" : "Enable server", destructive: server.enabled, disabled: busy, onSelect: () => void changeStatus() },
        { label: "Remove server", destructive: true, disabled: busy, onSelect: () => void remove() }
      ]} />
    </>}
    tabs={[
      { id: "overview", label: "Overview", render: () => <Overview detail={detail} /> },
      { id: "scopes", label: "Scopes", render: () => <Scopes detail={detail} onChange={onChange} /> },
      { id: "tools", label: "Tools", render: () => <Tools detail={detail} onChange={onChange} /> },
      { id: "clients", label: "Clients", render: () => <Clients identifier={identifier} onChange={onChange}
        onConnections={selected => { setClient(selected); location.hash = mcpServerHref(identifier, "connections"); }} /> },
      { id: "connections", label: "Connections", render: () => <Connections key={client?.clientId ?? "all"} identifier={identifier} client={client}
        clearClient={() => setClient(null)} onChange={onChange} /> },
      { id: "activity", label: "Activity", render: () => <RecordActivity id={identifier} /> }
    ]}>{action.view}</RecordPage>;
}

function Overview({ detail }: { detail: McpDetail }) {
  const { server, address, application } = detail;
  const appHref = routeHref({ area: "applications", page: "protected", id: server.app });

  return <>
    <Section title="Application and addresses">
      {application ? <LinkButton href={appHref} variant="secondary">Open {application.id}</LinkButton> : null}
      {application?.enabled === false ? <Notice title="Application disabled" tone="alert">Clients cannot use this server while its application is disabled.</Notice> : null}
      <CopyField label="Application root" value={address.applicationRoot} />
      {!application ? <Notice title="Application unavailable" tone="alert">This server references {server.app}.</Notice>
        : <CopyField label="Application hostname" value={application.hostname} description={address.hostMatchesApplication ? "The endpoint uses this hostname."
          : "The endpoint is on a different host. Verify that it is the intended MCP server for this application."} />}
      <CopyField label="Authorization server" value={address.authorizationServer} />
      {address.protectedResourceMetadataUrls.map((url, index) => <CopyField key={url} label={index ? "Root protected resource metadata" : "Protected resource metadata"} value={url} />)}
      <CopyField label="Authorization server metadata" value={address.authorizationServerMetadataUrl} />
    </Section>
    <Section title="Status">
      <GateState detail={detail} />
      <Facts label="Server totals" value={detail.counts} />
    </Section>
    <Section title="Connect the Worker">
      <details><summary>Worker setup</summary><GateSetup registration={{ identifier: server.identifier, name: server.name, app: server.app, scopes: detail.scopes }}
        tokenIssuer={address.tokenIssuer} /></details>
    </Section>
  </>;
}
