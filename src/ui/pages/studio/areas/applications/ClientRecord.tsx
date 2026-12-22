import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { clients as confirmations, tokens as tokenConfirmations } from "../../confirmations.ts";
import {
  ApplicationPicker, AreaField, CheckField, Code, CopyField, Form, Loaded, Prose, RecordPage, Row, RowMenu,
  Section, TextField, useAction, useFields, useLoad, type PickedApplication, type RecordTab
} from "../../kit.tsx";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import { AppearanceEditor } from "./AppearanceEditor.tsx";
import { applicationHref, clientHref, displayName, enabledStatus, uriLines, type Capability, type ClientDetail, type ClientDetails, type ClientImpact } from "./model.ts";

type DestructiveChange = "redirects" | "rotate" | "delete";

type RunChange = (op: DestructiveChange, payload?: { redirectUris: string[] }) => Promise<void>;

export function ClientRecord({ id, tab }: { id: string; tab: string | null }) {
  const state = useLoad(() => apiGet<ClientDetail>("/clients/detail", { id }), [id]);
  const action = useAction();
  const data = state.data;
  const c = data?.client;
  const after = () => { void state.reload(); };

  const deactivate = () => c && action.run(() => apiPost("/clients/status", { clientId: id, disabled: !c.disabled }), {
    confirm: confirmations.status(id, !c.disabled), message: c.disabled ? "Client enabled" : "Client disabled", after
  });

  const runChange: RunChange = async (op, payload) => {
    let impact: ClientImpact;

    try { impact = await apiGet<ClientImpact>("/clients/impact", { id }); }
    catch (error) {
      await action.run(async () => { throw error; });

      return;
    }

    await action.run(confirm => apiPost(`/clients/${op}`, { clientId: id, ...payload, confirm }), {
      confirm: confirmations.impact(op, id, impact),
      secret: op === "rotate", message: op === "rotate" ? "Client secret rotated" : op === "delete" ? "Client deleted" : "Redirect URIs updated",
      after: () => { if (op === "delete") location.hash = c?.application ? applicationHref(c.application.id, "sign-in") : clientHref(); else after(); }
    });
  };

  const tabs: RecordTab[] = data ? [
    { id: "settings", label: "Settings", render: () => <ClientSettings data={data} after={after} /> },
    { id: "redirects", label: "Redirect URIs", render: () => <RedirectSettings key={data.client.redirectUris.join("\n")}
      client={data.client} capability={data.capabilities.redirects} runChange={runChange} /> },
    { id: "sign-out", label: "Sign-out", render: () => <LogoutSettings key={`${data.client.endSession}/${data.client.postLogoutRedirectUris.join("\n")}`}
      client={data.client} capability={data.capabilities.logout} after={after} /> },
    { id: "branding", label: "Branding", render: () => <AppearanceEditor key={JSON.stringify(data.client.appearance)} client={data.client} capability={data.capabilities.appearance} after={after} /> },
    { id: "activity", label: "Activity", render: () => <RecordActivity id={id} /> }
  ] : [];

  return <RecordPage route={{ area: "applications", page: "clients", id }} tab={tab} title={c ? displayName(c) : id}
    description={c ? c.origin.replaceAll("-", " ") : undefined} status={c ? enabledStatus(!c.disabled) : undefined} tabs={tabs}
    breadcrumbs={[{ label: "Applications", href: applicationHref() }, c?.application
      ? { label: displayName(c.application), href: applicationHref(c.application.id, "sign-in") }
      : { label: "OIDC clients", href: clientHref() }]}
    actions={data ? <RowMenu label={`Actions for ${id}`} actions={[
      { label: data.client.disabled ? "Enable client" : "Disable client", destructive: !data.client.disabled, onSelect: () => void deactivate() },
      data.capabilities.rotate.allowed ? { label: "Rotate client secret", destructive: true, onSelect: () => void runChange("rotate") } : null,
      data.capabilities.delete.allowed ? { label: "Delete client", destructive: true, onSelect: () => void runChange("delete") } : null
    ]} /> : undefined}>
    {action.view}
    <Loaded state={state}>{() => null}</Loaded>
  </RecordPage>;
}

function ClientSettings({ data, after }: { data: ClientDetail; after: () => void }) {
  const c = data.client;
  const [name, setName] = useState(c.name ?? "");
  const [app, setApp] = useState<PickedApplication | null>(null);
  const action = useAction();
  const principalKind = c.principalKind === "agent" ? "auto" : "agent";

  const setPrincipalKind = () => action.run(confirm => apiPost("/tokens", { op: "client.kind", clientId: c.id, kind: principalKind, confirm }),
    { confirm: tokenConfirmations.clientKind(c.id, principalKind), message: "Principal kind updated", after });

  const link = () => {
    if (!app) return;
    void action.run(() => apiPost("/applications/clients", { op: "link", app: app.id, clientId: c.id }),
      { message: "Client linked", after: () => { setApp(null); after(); } });
  };

  return <>
    <Section title="Registration">
      <CopyField label="Client ID" value={c.id} />
      <Prose>{c.public ? "Public client" : "Confidential client"}{c.authMethod ? <> · <Code>{c.authMethod}</Code></> : null}</Prose>
      {c.grantTypes.length ? <Prose>Grants <Code>{c.grantTypes.join(", ")}</Code></Prose> : null}
      {c.resources.length ? <ul className="nathan-studio-list">{c.resources.map(resource => <li key={resource}><Code>{resource}</Code></li>)}</ul> : null}
      {data.capabilities.rename.allowed ? <Form onSubmit={() => void action.run(() => apiPost("/clients/rename", { clientId: c.id, name: name.trim() }),
        { message: "Client renamed", after })}>
        <TextField label="Client name" value={name} onChange={setName} />
        <Row><Button type="submit" variant="secondary" disabled={!name.trim() || name.trim() === c.name}>Rename client</Button></Row>
      </Form> : null}
      {c.interactive && !c.adminMcp ? <Row>
        <Prose>{c.principalKind === "agent" ? "Marked as an agent" : "Principal kind is classified by grant"}</Prose>
        <Button variant="secondary" onClick={() => void setPrincipalKind()}>{principalKind === "agent" ? "Mark as agent" : "Classify by grant"}</Button>
      </Row> : null}
    </Section>
    <Section title="Application link">
      {c.application ? <Row>
        <a className="nathan-studio-link" href={applicationHref(c.application.id, "sign-in")}>{displayName(c.application)}</a>
        {data.capabilities.link.allowed ? <Button variant="secondary" onClick={() => {
          const appId = c.application!.id;
          void action.run(() => apiPost("/applications/clients", { op: "unlink", clientId: c.id, app: appId }),
            { confirm: confirmations.unlink(c.id, appId), message: "Client unlinked", after });
        }}>Unlink client</Button> : null}
      </Row> : data.capabilities.link.allowed ? <Form onSubmit={link}>
        <ApplicationPicker label="Application" value={app} onChange={setApp} required />
        <Row><Button type="submit" variant="primary" disabled={!app}>Link client</Button></Row>
      </Form> : <Prose>{data.capabilities.link.reason ?? "This registration belongs to Nathan."}</Prose>}
    </Section>
    {action.view}
  </>;
}

function RedirectSettings({ client, capability, runChange }: { client: ClientDetails; capability: Capability; runChange: RunChange }) {
  const [text, setText] = useState(client.redirectUris.join("\n"));
  const redirects = uriLines(text);
  const limit = client.gateway ? 1 : 5;
  const valid = redirects.length > 0 && redirects.length <= limit && text !== client.redirectUris.join("\n");

  return <Section title="Redirect URIs">
    {capability.allowed ? <Form onSubmit={() => { if (valid) void runChange("redirects", { redirectUris: redirects }); }}>
      <AreaField label="Exact redirect URIs (one per line)" value={text} onChange={setText}
        description={client.gateway ? "A gateway client uses one exact /__nathan/callback URI." : "Register up to five complete callback URIs."} />
      <Row><Button type="submit" variant="primary" disabled={!valid}>Replace redirect URIs</Button></Row>
    </Form> : <>
      <Prose>{capability.reason ?? "Redirects are unavailable for this client."}</Prose>
      {client.redirectUris.map(uri => <CopyField key={uri} label="Redirect URI" value={uri} />)}
    </>}
  </Section>;
}

function LogoutSettings({ client, capability, after }: { client: ClientDetails; capability: Capability; after: () => void }) {
  const action = useAction();
  const f = useFields({ endSession: client.endSession, uris: client.postLogoutRedirectUris.join("\n") });
  const uris = f.values.endSession ? uriLines(f.values.uris) : [];

  return <Section title="Sign-out settings">
    {capability.allowed ? <Form onSubmit={() => {
      if (uris.length > 5) return;
      void action.run(() => apiPost("/clients/logout", { clientId: client.id, endSession: f.values.endSession, postLogoutRedirectUris: uris }),
        { message: "Sign-out settings saved", after });
    }}>
      <CheckField label="Allow this client to end a Nathan session" {...f.check("endSession")} />
      {f.values.endSession ? <AreaField label="Exact post-logout redirect URIs (one per line)" {...f.text("uris")} /> : null}
      <Row><Button type="submit" variant="primary" disabled={uris.length > 5}>Save sign-out settings</Button></Row>
    </Form> : <Prose>{capability.reason ?? "Sign-out settings are unavailable for this client."}</Prose>}
    {client.backchannelLogoutUri ? <CopyField label="Back-channel logout URL" value={client.backchannelLogoutUri} /> : null}
    {action.view}
  </Section>;
}
