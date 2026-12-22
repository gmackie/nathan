import { useEffect, useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { apps as confirmations } from "../../confirmations.ts";
import { Code, CopyField, EmptyState, Form, Loaded, Panel, Prose, RecordPage, RefreshButton, ResourceList,
  Row, RowMenu, Section, SelectField, TextField, Wizard, useAction, useFields, useLoad, type RecordTab } from "../../kit.tsx";
import { routeHref } from "../../routing.ts";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import { mcpServerHref } from "../mcp/model.ts";
import { ApplicationAccess, DirectoryClient } from "./Access.tsx";
import { ApiResources } from "./ApiResources.tsx";
import { ClientList } from "./Clients.tsx";
import { SamlApplications } from "./SamlApplications.tsx";
import {
  ALL_APPLICATIONS, applicationHref, clientHref, displayName, enabledStatus, type Application, type ApplicationDetail, type ApplicationPage
} from "./model.ts";

export function ApplicationIndex({ single = false, access = false }: { single?: boolean; access?: boolean }) {
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [adding, setAdding] = useState(false);
  const list = useLoad(async () => ({ ...await apiGet<ApplicationPage>("/applications", { q: query, limit: 25, offset }), query }), [query, offset]);
  const only = list.data?.query === "" && list.data.page.total === 1 ? list.data.applications[0]?.id : undefined;
  useEffect(() => {
    if (single && only && !query && !adding && offset === 0) location.replace(applicationHref(only));
  }, [single, only, query, adding, offset]);

  return <Panel title={access ? "Roles and access" : "Applications"}>
    <ResourceList label="Applications" rows={list.data?.applications} error={list.error} rowKey={row => row.id}
      rowHref={row => applicationHref(row.id, access ? "access" : undefined)} query={query}
      onQueryChange={next => { setQuery(next.slice(0, 200)); setOffset(0); }} paging={list.data ? { ...list.data.page, onPage: setOffset } : undefined}
      columns={[
        { key: "name", label: "Application", render: displayName }, { key: "hostname", label: "Hostname" },
        { key: "enabled", label: "Access policy", render: row => <Badge variant={enabledStatus(row.enabled).variant}>{enabledStatus(row.enabled).label}</Badge> },
        { key: "clients", label: "Clients", render: row => row.counts.clients },
        { key: "mcpServers", label: "MCP servers", render: row => row.counts.mcpServers }
      ]} actions={<Row>
        {!access ? <Button variant="primary" onClick={() => setAdding(true)}>Add application</Button> : null}
        {!access ? <LinkButton href={clientHref()} variant="secondary">Unlinked clients{list.data?.unlinkedClients ? ` (${list.data.unlinkedClients})` : ""}</LinkButton> : null}
        <RefreshButton onClick={() => void list.reload()} />
      </Row>} empty={{ title: "No applications", description: "Add an application to organize its sign-in clients, access policy and integrations." }} />
    {access ? <DirectoryClient /> : <Row><LinkButton variant="secondary" href={routeHref({ area: "sign-in", page: "domains" })}>Manage verified domains</LinkButton></Row>}
    {adding ? <AddApplication close={(app, tab) => {
      if (app) location.hash = applicationHref(app, tab);
      setAdding(false);
    }} /> : null}
  </Panel>;
}

const FIRST_TAB = { "sign-in": "OIDC client", access: "Access policy", api: "API audience or machine client", mcp: "MCP server", saml: "SAML application" } as const;

function AddApplication({ close }: { close: (app?: string, tab?: string) => void }) {
  const f = useFields<{ id: string; hostname: string; tab: keyof typeof FIRST_TAB }>({ id: "", hostname: "", tab: "sign-in" });
  const [saved, setSaved] = useState<string>();
  const { id, hostname, tab } = f.values;
  const valid = /^[a-z][a-z0-9-]{0,62}$/.test(id.trim()) && /^[a-z0-9.-]+$/.test(hostname.trim());

  return <Wizard open title="Add application" submitLabel="Save application policy" resultTitle="Application policy saved" doneLabel="Set up integration"
    onClose={done => close(done ? saved : undefined, tab)} steps={[
      { id: "policy", title: "Application policy", valid, render: () => <>
        <TextField label="Application ID" placeholder="billing" {...f.text("id")} />
        <TextField label="Hostname" placeholder="billing.example.com" {...f.text("hostname")} />
      </> },
      { id: "integration", title: "First integration", render: () => <>
        <SelectField label="Set up" value={tab} options={FIRST_TAB} onChange={value => f.set("tab", value)} />
        <Prose>New application policies start disabled and require approved users or groups. Saving an existing ID updates its hostname.</Prose>
      </> }
    ]} onSubmit={async () => {
      const result = await apiPost<{ id: string }>("/apps", { id: id.trim(), hostname: hostname.trim() });
      setSaved(result.id);

      return result;
    }} result={result => <>
      <CopyField label="Application ID" value={result.id} />
      <Prose>Next, configure {FIRST_TAB[tab].toLowerCase()} and review who can access this application.</Prose>
    </>} />;
}

export function AppRecord({ id, tab, issuerOrigin }: { id: string; tab: string | null; issuerOrigin: string }) {
  const detail = useLoad(() => apiGet<ApplicationDetail>("/applications/detail", { id }), [id]);
  const action = useAction();
  const after = () => { void detail.reload(); };
  const data = detail.data;
  const app = data?.application;

  const tabs: RecordTab[] = data ? [
    { id: "sign-in", label: "Sign-in", render: () => <>
      <AppSettings key={`${data.application.name}/${data.application.hostname}`} app={data.application} after={after} />
      <ClientList app={data.application} issuerOrigin={issuerOrigin} onChange={after} />
    </> },
    { id: "access", label: "Access", render: () => <ApplicationAccess id={id} onChange={after} /> },
    { id: "api", label: "API", render: () => <ApiResources id={id} audiences={data.audiences} after={after} /> },
    { id: "mcp", label: "MCP", render: () => <Section title="MCP servers">
      <ResourceList label="Application MCP servers" rows={data.mcpServers} rowKey={row => row.identifier} rowHref={row => mcpServerHref(row.identifier)}
        columns={[
          { key: "name", label: "Server" }, { key: "identifier", label: "Endpoint", render: row => <Code>{row.identifier}</Code> },
          { key: "enabled", label: "Status", render: row => <Badge variant={enabledStatus(row.enabled).variant}>{enabledStatus(row.enabled).label}</Badge> },
          { key: "clients", label: "Clients" }, { key: "connections", label: "Connections" }
        ]} actions={<LinkButton href={mcpServerHref()} variant="secondary">Manage MCP servers</LinkButton>} empty={{ title: "No MCP server registered" }} />
    </Section> },
    { id: "saml", label: "SAML", render: () => <SamlApplications app={data.application} /> },
    { id: "branding", label: "Branding", render: () => <AppBranding data={data} /> },
    { id: "activity", label: "Activity", render: () => <RecordActivity id={id} /> }
  ] : [];

  return <RecordPage route={{ area: "applications", page: "protected", id }} tab={tab} title={app ? displayName(app) : id} description={app?.hostname}
    status={app ? enabledStatus(app.enabled) : undefined} tabs={tabs} breadcrumbs={[{ label: "Applications", href: applicationHref(ALL_APPLICATIONS) }]}
    actions={app ? <RowMenu label={`Actions for ${displayName(app)}`} actions={[
      { label: app.enabled ? "Disable access policy" : "Enable access policy", destructive: app.enabled,
        onSelect: () => void action.run(confirm => apiPost("/apps/status", { id, enabled: !app.enabled, confirm }),
          { confirm: confirmations.status(id, !app.enabled), message: app.enabled ? "Access policy disabled" : "Access policy enabled", after }) }
    ]} /> : undefined}>
    <Loaded state={detail}>{() => null}</Loaded>
    {action.view}
  </RecordPage>;
}

function AppSettings({ app, after }: { app: Application; after: () => void }) {
  const action = useAction();
  const f = useFields({ name: app.name ?? "", hostname: app.hostname });
  const name = f.values.name.trim();
  const hostname = f.values.hostname.trim();

  return <Section title="Application settings">
    <CopyField label="Application ID" value={app.id} />
    <Form onSubmit={() => void action.run(() => apiPost("/applications/name", { id: app.id, name: name || null }), { message: "Display name saved", after })}>
      <TextField label="Display name" {...f.text("name")} />
      <Row><Button type="submit" variant="secondary" disabled={name === (app.name ?? "")}>Save display name</Button></Row>
    </Form>
    <Form onSubmit={() => void action.run(() => apiPost("/apps", { id: app.id, hostname }), { message: "Hostname saved", after })}>
      <TextField label="Hostname" {...f.text("hostname")} />
      <Row><Button type="submit" variant="secondary" disabled={!hostname || hostname === app.hostname}>Save hostname</Button></Row>
    </Form>
    {action.view}
  </Section>;
}

function AppBranding({ data }: { data: ApplicationDetail }) {
  const clients = data.clients.filter(c => c.interactive && !c.adminMcp);

  return <Section title="Hosted sign-in branding">
    <Prose>Choose the OAuth client whose hosted sign-in and consent you want to customize.</Prose>
    {clients.length ? <ResourceList label="Clients with hosted sign-in" rows={clients} rowKey={row => row.id} rowHref={row => clientHref(row.id, "branding")}
      columns={[{ key: "name", label: "Client", render: displayName }, { key: "id", label: "Client ID" }]}
      empty={{ title: "No hosted sign-in clients" }} /> : <EmptyState title="No hosted sign-in clients" action={<LinkButton
      variant="secondary" href={applicationHref(data.application.id, "sign-in")}>Open sign-in clients</LinkButton>} />}
  </Section>;
}
