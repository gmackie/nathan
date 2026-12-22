import type { JsonObject } from "../../../../../shared/json";
import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { samlIdp as confirmations, type Confirmation } from "../../confirmations.ts";
import { ApplicationPicker, AreaField, CheckField, Code, CopyField, EmptyState, Form, Loaded, Notice, Panel,
  Prose, RecordPage, ResourceList, Row, RowMenu, Section, SelectField, TextField, useAction, useFields, useLoad,
  when, type PickedApplication } from "../../kit.tsx";
import { routeHref } from "../../routing.ts";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import { applicationHref, displayName, enabledStatus, uriLines, type AppIdentity } from "./model.ts";

const BITS = { "2048": "RSA 2048", "3072": "RSA 3072", "4096": "RSA 4096" } as const;
const NAMEID = { persistent: "Persistent app-specific identifier", email: "Verified email address" } as const;

interface SigningKey { id: string; status: string; sha256: string; bits: number; notAfter: string; activatableAt?: number }

interface SamlProvider {
  id: string; name: string; appId: string; entityId: string; acsUrls: string[]; acsIndexes: number[];
  nameIdFormat: keyof typeof NAMEID; attributes: { name: string; source: string }[];
  certificates: { sha256: string; notAfter: string }[]; requirePasskey: boolean; wantRequestsSigned: boolean; signResponse: boolean;
  allowIdpInitiated: boolean; defaultRelayState: string | null; enabled: boolean;
}

interface IdpOverview { idp: { entityId: string; ssoUrl: string; metadataUrl: string }; keys: SigningKey[]; serviceProviders: SamlProvider[]; warnings: string[] }

interface ImportedMetadata {
  entityId: string; acsUrls: string[]; acsIndexes: number[]; nameIdFormat: keyof typeof NAMEID;
  wantRequestsSigned: boolean; certificates: string[]; warnings: string[];
}

const href = (id?: string, tab?: string) => routeHref({ area: "applications", page: "saml", id, tab });
const load = () => apiGet<IdpOverview>("/saml-idp");

export function SamlIndex() {
  return <Panel title="SAML applications"><SamlApplications /></Panel>;
}

export function SamlApplications({ app }: { app?: AppIdentity }) {
  const state = useLoad(load);
  const [creating, setCreating] = useState(false);
  const action = useAction();
  const after = () => { void state.reload(); };
  const providers = state.data?.serviceProviders.filter(sp => !app || sp.appId === app.id);

  return <>
    <Section title="Service providers">
      <ResourceList label="SAML service providers" rows={providers} error={state.error} rowKey={row => row.id}
        rowHref={row => href(row.id)} filter={(row, query) => `${row.name} ${row.id} ${row.entityId}`.toLowerCase().includes(query)}
        columns={[
          { key: "name", label: "Service provider", render: displayName }, { key: "entityId", label: "Entity ID" },
          ...(!app ? [{ key: "appId", label: "Application" }] : []),
          { key: "enabled", label: "Status", render: row => <Badge variant={enabledStatus(row.enabled).variant}>{enabledStatus(row.enabled).label}</Badge> }
        ]} actions={<Button variant="primary" onClick={() => setCreating(!creating)}>{creating ? "Close registration" : "Register service provider"}</Button>}
        rowMenu={row => [{ label: row.enabled ? "Disable service provider" : "Enable service provider", destructive: row.enabled,
          onSelect: () => void action.run(confirm => apiPost("/saml-idp", { op: "sp.status", id: row.id, enabled: !row.enabled, confirm }),
            { confirm: confirmations.status(row.id, !row.enabled), message: row.enabled ? "Service provider disabled" : "Service provider enabled", after }) }]}
        empty={{ title: "No SAML service providers" }} />
      {action.view}
    </Section>
    {creating ? <ServiceProviderEditor app={app} after={id => { setCreating(false); location.hash = href(id); }} /> : null}
    {app ? <Prose><a className="nathan-studio-link" href={href()}>Manage instance signing keys</a></Prose> : null}
    {!app ? <Loaded state={state}>{data => <IdpKeys data={data} after={after} />}</Loaded> : null}
  </>;
}

export function SamlRecord({ id, tab }: { id: string; tab: string | null }) {
  const state = useLoad(load);
  const sp = state.data?.serviceProviders.find(row => row.id === id);
  const action = useAction();
  const after = () => { void state.reload(); };

  const toggle = () => sp && action.run(confirm => apiPost("/saml-idp", { op: "sp.status", id, enabled: !sp.enabled, confirm }),
    { confirm: confirmations.status(id, !sp.enabled), message: sp.enabled ? "Service provider disabled" : "Service provider enabled", after });

  return <RecordPage route={{ area: "applications", page: "saml", id }} tab={tab} title={sp ? displayName(sp) : id}
    status={sp ? enabledStatus(sp.enabled) : undefined} breadcrumbs={[
      { label: "Applications", href: applicationHref() }, { label: "SAML applications", href: href() }
    ]} actions={sp ? <RowMenu label={`Actions for ${id}`} actions={[
      { label: sp.enabled ? "Disable service provider" : "Enable service provider", destructive: sp.enabled, onSelect: () => void toggle() }
    ]} /> : undefined} tabs={sp ? [
      { id: "setup", label: "Setup", render: () => <>
        <Section title="Service provider setup">
          <Prose>Application <a className="nathan-studio-link" href={applicationHref(sp.appId, "saml")}>{sp.appId}</a></Prose>
          <CopyField label="IdP metadata URL" value={state.data!.idp.metadataUrl} />
          <CopyField label="Entity ID" value={sp.entityId} />
          <CopyField label="Assertion consumer service URLs" value={sp.acsUrls.join("\n")} />
        </Section>
        <ServiceProviderEditor key={JSON.stringify(sp)} sp={sp} after={after} />
      </> },
      { id: "certificates", label: "Certificates", render: () => <Section title="Service provider signing certificates">
        <ResourceList label="Certificates" rows={sp.certificates} rowKey={cert => cert.sha256} columns={[
          { key: "sha256", label: "SHA-256", render: cert => <Code>{cert.sha256}</Code> }, { key: "notAfter", label: "Expires", render: cert => when(cert.notAfter) }
        ]} empty={{ title: "No service provider certificates" }} />
        <Prose><a className="nathan-studio-link" href={href()}>Manage the identity provider’s signing keys</a></Prose>
      </Section> },
      { id: "activity", label: "Activity", render: () => <RecordActivity id={id} /> }
    ] : undefined}>
    <Loaded state={state}>{() => sp ? null : <EmptyState title="Unknown service provider" />}</Loaded>
    {action.view}
  </RecordPage>;
}

function IdpKeys({ data, after }: { data: IdpOverview; after: () => void }) {
  const [bits, setBits] = useState<keyof typeof BITS>("2048");
  const action = useAction();

  const mutate = (body: JsonObject, confirmation: Confirmation) => action.run(confirm => apiPost("/saml-idp", { ...body, confirm }),
    { confirm: confirmation, message: "Signing keys updated", after });

  return <Section title="Identity provider and signing keys">
    {data.warnings.length ? <Notice title="Signing keys need attention" tone="alert"><ul className="nathan-studio-list">
      {data.warnings.map(warning => <li key={warning}>{warning}</li>)}
    </ul></Notice> : null}
    <CopyField label="IdP metadata URL" value={data.idp.metadataUrl} />
    <CopyField label="IdP entity ID" value={data.idp.entityId} />
    <CopyField label="Single sign-on URL" value={data.idp.ssoUrl} />
    <ResourceList label="Signing keys" rows={data.keys} rowKey={key => key.id}
      columns={[
        { key: "sha256", label: "SHA-256", render: row => <Code>{row.sha256}</Code> }, { key: "status", label: "Status" },
        { key: "bits", label: "RSA bits" }, { key: "notAfter", label: "Expires", render: row => when(row.notAfter) },
        { key: "activatableAt", label: "Activatable from", render: row => when(row.activatableAt) }
      ]} rowMenu={row => [
        row.status === "next" ? { label: "Activate key", disabled: Boolean(row.activatableAt && row.activatableAt * 1000 > Date.now()),
          onSelect: () => void mutate({ op: "key.activate", sha256: row.sha256 }, confirmations.activate()) } : null,
        row.status === "previous" || row.status === "next" ? { label: "Retire key", destructive: true,
          onSelect: () => void mutate({ op: "key.retire", sha256: row.sha256 }, confirmations.retire()) } : null
      ]} empty={{ title: "No signing keys" }} />
    <Prose>Wait for service providers to read the new metadata before activating the next key.</Prose>
    <Form onSubmit={() => void mutate({ op: "key.generate", bits: Number(bits) }, confirmations.generate())}>
      <SelectField label="Key size" value={bits} options={BITS} onChange={setBits} />
      <Row><Button type="submit" variant="secondary">Generate key</Button></Row>
    </Form>
    {action.view}
  </Section>;
}

function ServiceProviderEditor({ app, sp, after }: { app?: AppIdentity; sp?: SamlProvider; after: (id: string) => void }) {
  const [bound, setBound] = useState<PickedApplication | null>(sp ? { id: sp.appId, hostname: "", enabled: false } : null);

  const f = useFields({ id: sp?.id ?? "", name: sp?.name ?? "", entity: sp?.entityId ?? "",
    acs: sp?.acsUrls.map((url, i) => `${sp.acsIndexes[i]} ${url}`).join("\n") ?? "",
    nameId: sp?.nameIdFormat ?? "persistent",
    attrs: sp?.attributes.map(attr => `${attr.name}=${attr.source}`).join("\n") ?? "", certificates: "",
    signed: sp?.wantRequestsSigned ?? false, signResponse: sp?.signResponse ?? false, passkey: sp?.requirePasskey ?? false,
    idpInit: sp?.allowIdpInitiated ?? false, relay: sp?.defaultRelayState ?? "", xml: "", url: "" });

  const action = useAction();

  const preview = () => action.run(() => apiPost<ImportedMetadata>("/saml-idp", { op: "sp.preview", metadataUrl: f.values.url.trim() || undefined, metadataXml: f.values.xml.trim() || undefined }),
    { message: "Metadata loaded into the form", details: result => result.warnings.length ? <ul className="nathan-studio-list">
      {result.warnings.map(warning => <li key={warning}>{warning}</li>)}
    </ul> : undefined, after: r => f.setValues(existing => ({ ...existing, entity: r.entityId,
      acs: r.acsUrls.map((url, i) => `${r.acsIndexes[i]} ${url}`).join("\n"), nameId: r.nameIdFormat, signed: r.wantRequestsSigned,
      certificates: r.certificates.map(c => `-----BEGIN CERTIFICATE-----\n${c}\n-----END CERTIFICATE-----`).join("\n") })) });

  const [replaceCertificates, setReplaceCertificates] = useState(false);
  const v = f.values;
  const id = v.id.trim();
  const appId = app?.id ?? bound?.id;
  const mustReplace = Boolean(sp?.certificates.length && !v.certificates.trim() && !replaceCertificates);

  const save = () => {
    if (!id || !appId || mustReplace) return;

    const entries = uriLines(v.acs).map(line => {
      const pair = /^(\d{1,5})\s+(\S+)$/.exec(line);

      return pair ? { index: Number(pair[1]), url: pair[2] } : { index: null, url: line };
    });

    const certificates = v.certificates.split("-----END CERTIFICATE-----").map(c => c.trim()).filter(Boolean).map(c => `${c}\n-----END CERTIFICATE-----`);

    const attributes = uriLines(v.attrs).map(value => {
      const i = value.lastIndexOf("=");

      return { name: value.slice(0, i).trim(), source: value.slice(i + 1).trim() };
    });

    void action.run(confirm => apiPost("/saml-idp", { op: sp ? "sp.update" : "sp.create", confirm, id, name: v.name.trim(), appId,
      entityId: v.entity.trim(), acsUrls: entries.map(entry => entry.url), acsIndexes: entries.some(entry => entry.index !== null) ? entries.map(entry => entry.index) : undefined,
      nameIdFormat: v.nameId, certificates, attributes, wantRequestsSigned: v.signed, signResponse: v.signResponse, requirePasskey: v.passkey,
      allowIdpInitiated: v.idpInit, defaultRelayState: v.idpInit ? v.relay || null : null }), {
      confirm: sp ? confirmations.update(id) : confirmations.create(id), message: sp ? "Service provider updated" : "Service provider registered (disabled)", after: () => after(id)
    });
  };

  return <Section title={sp ? "Edit service provider" : "Register service provider"}>
    <Form onSubmit={() => void preview()}>
      <TextField label="Service provider metadata URL (HTTPS)" {...f.text("url")} />
      <AreaField label="Or paste service provider metadata XML" {...f.text("xml")} />
      <Row><Button type="submit" variant="secondary" disabled={!v.url.trim() && !v.xml.trim()}>Read metadata into form</Button></Row>
    </Form>
    <Form onSubmit={save}>
      {sp ? <Code>{id}</Code> : <TextField label="Service provider ID" {...f.text("id")} />}
      <TextField label="Display name" {...f.text("name")} />
      {!app ? <ApplicationPicker label="Bound application" value={bound} onChange={setBound} required /> : <Prose>Bound application {displayName(app)}</Prose>}
      <TextField label="Service provider entity ID" {...f.text("entity")} />
      <AreaField label="Exact HTTPS ACS URLs (one per line, optionally index and URL)" {...f.text("acs")} />
      <SelectField label="NameID format" value={v.nameId} options={NAMEID} onChange={value => f.set("nameId", value)} />
      <AreaField label="Attribute mappings (AttributeName=source)" description="Supported sources are email, name, roles, groups, permissions and persistent_id." {...f.text("attrs")} />
      <CheckField label="Require signed AuthnRequests" {...f.check("signed")} />
      <AreaField label="Service provider certificates (PEM)" {...f.text("certificates")} />
      {mustReplace ? <Prose>Re-import the registered certificates to keep trusting them, or confirm their removal below.</Prose> : null}
      {sp?.certificates.length && !v.certificates.trim() ? <CheckField label="Remove the existing signing certificates" checked={replaceCertificates} onChange={setReplaceCertificates} /> : null}
      <CheckField label="Also sign the SAML response" {...f.check("signResponse")} />
      <CheckField label="Require verified passkey sign-in" {...f.check("passkey")} />
      <CheckField label="Allow identity-provider-initiated sign-in" {...f.check("idpInit")} />
      {v.idpInit ? <TextField label="Default RelayState (optional)" {...f.text("relay")} /> : null}
      <Row><Button type="submit" variant="primary" disabled={!id || !appId || !v.name.trim() || !v.entity.trim() || !v.acs.trim() || mustReplace}>
        {sp ? "Save service provider" : "Create disabled service provider"}
      </Button></Row>
    </Form>
    {action.view}
  </Section>;
}
