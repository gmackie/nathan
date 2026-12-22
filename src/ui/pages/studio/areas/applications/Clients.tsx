import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { apiGet, apiPost } from "../../api.ts";
import { clients as actions } from "../../confirmations.ts";
import { AreaField, Code, CopyField, Panel, Prose, RefreshButton, ResourceList, Row, Section, SelectField,
  TextField, Wizard, useAction, useFields, useLoad } from "../../kit.tsx";
import { applicationHref, clientHref, displayName, enabledStatus, uriLines, type AppIdentity, type ClientPage, type ClientRow } from "./model.ts";

const LINKS = { unlinked: "Unlinked", linked: "Linked", all: "All clients" } as const;

type LinkFilter = keyof typeof LINKS;

export function ClientIndex({ issuerOrigin }: { issuerOrigin: string }) {
  return <Panel title="OIDC clients"><ClientList issuerOrigin={issuerOrigin} /></Panel>;
}

export function ClientList({ app, issuerOrigin, onChange }: { app?: AppIdentity; issuerOrigin: string; onChange?: () => void }) {
  const [link, setLink] = useState<LinkFilter>("unlinked");
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [creating, setCreating] = useState(false);
  const [linking, setLinking] = useState(false);
  const list = useLoad(() => apiGet<ClientPage>("/clients", { app: app?.id, link: app || link === "all" ? undefined : link, q: query, offset, limit: 25 }), [app?.id, link, query, offset]);
  const action = useAction();
  const changed = () => { void list.reload(); onChange?.(); };

  const setDisabled = (row: ClientRow) => action.run(() => apiPost("/clients/status", { clientId: row.id, disabled: !row.disabled }),
    { confirm: actions.status(row.id, !row.disabled), message: row.disabled ? "Client enabled" : "Client disabled", after: changed });

  return <Section title={app ? "Linked sign-in clients" : "Client registrations"}>
    {!app ? <SelectField label="Show clients" options={LINKS} value={link} onChange={filter => { setOffset(0); setLink(filter); }} /> : null}
    <ResourceList label="OIDC clients" rows={list.data?.clients} error={list.error} rowKey={row => row.id} rowHref={row => clientHref(row.id)}
      query={query} onQueryChange={q => { setOffset(0); setQuery(q.slice(0, 200)); }}
      paging={list.data ? { ...list.data.page, onPage: setOffset } : undefined}
      actions={<Row>
        <Button variant="primary" onClick={() => setCreating(true)}>Register client</Button>
        {app ? <Button variant="secondary" onClick={() => setLinking(true)}>Link existing client</Button> : null}
        <RefreshButton onClick={changed} />
      </Row>} columns={[
        { key: "name", label: "Client", render: displayName },
        { key: "id", label: "Client ID", render: row => <Code>{row.id}</Code> },
        { key: "origin", label: "Registration", render: row => row.origin.replaceAll("-", " ") },
        { key: "disabled", label: "Status", render: row => <Badge variant={enabledStatus(!row.disabled).variant}>{enabledStatus(!row.disabled).label}</Badge> },
        ...(!app ? [{ key: "application", label: "Application", render: (row: ClientRow) => row.application
          ? <a className="nathan-studio-link" href={applicationHref(row.application.id)}>{displayName(row.application)}</a> : "Unlinked" }] : [])
      ]} rowMenu={row => [
        { label: row.disabled ? "Enable client" : "Disable client", destructive: !row.disabled, onSelect: () => void setDisabled(row) },
        app && row.linkable ? { label: "Unlink from application", onSelect: () => void action.run(() => apiPost("/applications/clients",
          { op: "unlink", clientId: row.id, app: app.id }), { confirm: actions.unlink(row.id, app.id), message: "Client unlinked", after: changed }) } : null
      ]} empty={{ title: app ? "No linked clients" : "No clients in this view" }} />
    {action.view}
    {creating ? <ClientWizard app={app} issuerOrigin={issuerOrigin} onClose={created => {
      setCreating(false);

      if (created) location.hash = clientHref(created);
    }} /> : null}
    {linking && app ? <ClientChooser title="Link existing client" unlinked close={() => setLinking(false)} choose={async row => {
      await apiPost("/applications/clients", { op: "link", clientId: row.id, app: app.id });
      changed();
    }} /> : null}
  </Section>;
}

/** Select an existing client by its name or ID. The caller supplies the mutation and owns refresh. */
export function ClientChooser({ title, unlinked, excluded, choose, close }: {
  title: string; unlinked?: boolean; excluded?: readonly string[]; choose: (client: ClientRow) => Promise<void>; close: () => void;
}) {
  const [query, setQuery] = useState("");
  const [offset, setOffset] = useState(0);
  const [pending, setPending] = useState(false);
  const action = useAction();
  const list = useLoad(() => apiGet<ClientPage>("/clients", { q: query, link: unlinked ? "unlinked" : undefined, offset, limit: 20 }), [query, offset, unlinked]);
  const rows = list.data?.clients.filter(row => (!unlinked || row.linkable) && !excluded?.includes(row.id));

  const select = (row: ClientRow) => {
    if (pending) return;
    setPending(true);
    void action.run(() => choose(row), { message: "Client linked", after: close }).finally(() => setPending(false));
  };

  return <Dialog.Root open onOpenChange={open => { if (!open && !pending) close(); }}>
    <Dialog size="lg" className="nathan-studio-dialog">
      <Dialog.Title>{title}</Dialog.Title>
      <Dialog.Description>Search for an existing OAuth client and select it.</Dialog.Description>
      <ResourceList label="Available clients" rows={rows} error={list.error} rowKey={row => row.id}
        onRowClick={pending ? undefined : select} query={query} onQueryChange={q => { setOffset(0); setQuery(q.slice(0, 200)); }}
        paging={list.data ? { ...list.data.page, onPage: setOffset } : undefined}
        columns={[{ key: "name", label: "Client", render: displayName }, { key: "id", label: "Client ID" }]}
        empty={{ title: "No eligible client on this page" }} />
      {action.view}
      <Row><Button variant="secondary" disabled={pending} onClick={close}>Cancel</Button></Row>
    </Dialog>
  </Dialog.Root>;
}

const ORDINARY = { external: "Web application", spa: "Single-page application", native: "Native application", worker: "Cloudflare Worker", gateway: "Nathan gateway" } as const;
const ALL = { ...ORDINARY, mcp: "Nathan administrator MCP client (public)" } as const;

type ClientKind = keyof typeof ALL;

const isClientKind = (value: string): value is ClientKind => Object.hasOwn(ALL, value);

interface CreatedClient { id: string; secret?: string; applicationNote?: string }

export function ClientWizard({ app, issuerOrigin, onClose, initialKind = "external" }: {
  app?: AppIdentity; issuerOrigin: string; onClose: (id?: string) => void; initialKind?: Exclude<ClientKind, "mcp">;
}) {
  const f = useFields<{ name: string; kind: ClientKind; redirects: string }>({ name: "", kind: initialKind, redirects: "" });
  const [created, setCreated] = useState<string>();
  const { name, kind, redirects } = f.values;
  const publicClient = kind === "spa" || kind === "native" || kind === "mcp";
  const redirectUris = uriLines(redirects);
  const issuer = issuerOrigin + "/api/auth";

  return <Wizard open title="Register OAuth client" resultTitle="Client registered (disabled)" doneLabel="Open client"
    onClose={saved => onClose(saved ? created : undefined)} submitLabel="Register disabled client" steps={[
      { id: "kind", title: "Client type", valid: name.trim().length > 0 && name.trim().length <= 100, render: () => <>
        <SelectField<string> label="Client type" options={app ? ORDINARY : ALL} value={kind} onChange={v => { if (isClientKind(v)) f.set("kind", v); }} />
        <TextField label="Client name" placeholder={app ? displayName(app) : "My application"} {...f.text("name")} />
      </> },
      { id: "redirects", title: "Redirect URIs", valid: redirectUris.length >= 1 && redirectUris.length <= (kind === "gateway" ? 1 : 5),
        render: () => <AreaField label={kind === "gateway" ? "Exact gateway callback URI" : "Exact redirect URIs (one per line)"}
          placeholder={kind === "gateway" ? "https://app.example.com/__nathan/callback" : kind === "native" ? "io.example.app:/oauth" : "https://app.example.com/oauth/callback"}
          description="Register the complete callback used by the application." {...f.text("redirects")} /> },
      { id: "review", title: "Review", render: () => <>
        <Prose>{app ? `The client will be linked explicitly to ${displayName(app)}.` : "You can link the client to an application from its record."}</Prose>
        <Prose>Configure PKCE with S256 before enabling the client. {publicClient ? "This client uses no client secret." : "Store the client secret in a secrets manager."}</Prose>
        <ul className="nathan-studio-list">{redirectUris.map((uri, index) => <li key={index}><Code>{uri}</Code></li>)}</ul>
      </> }
    ]} onSubmit={async () => {
      const result = kind === "mcp"
        ? await apiPost<{ clientId: string }>("/clients/admin-mcp", { name: name.trim(), redirectUris }).then((r): CreatedClient => ({ id: r.clientId }))
        : await apiPost<{ client_id: string; client_secret?: string; applicationNote?: string }>("/clients", { name: name.trim(),
          kind: kind === "spa" ? "external" : kind, redirectUris, publicClient, startDisabled: true, ...(app && { application: app.id }) })
          .then((r): CreatedClient => ({ id: r.client_id, secret: r.client_secret, applicationNote: r.applicationNote }));

      setCreated(result.id);

      return result;
    }} result={result => <>
      <CopyField label="Client ID" value={result.id} />
      {result.secret ? <CopyField label="Client secret (shown once)" value={result.secret} /> : null}
      <CopyField label="OIDC settings" value={JSON.stringify({ issuer, client_id: result.id,
        redirect_uri: redirectUris[0], response_type: "code", code_challenge_method: "S256" }, null, 2)} />
      {result.applicationNote ? <Prose>{result.applicationNote}</Prose> : null}
      {app ? <Prose>Use the application’s Access tab to grant roles before enabling its access policy.</Prose> : null}
    </>} />;
}
