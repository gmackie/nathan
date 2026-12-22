import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import { saml } from "../../confirmations.ts";
import {
  AreaField, Code, CopyField, EmptyState, Form, Loaded, Notice, Panel, Prose, RecordPage, RefreshButton,
  ResourceList, Row, RowMenu, Section, SelectField, TextField, Wizard, useAction, useFields, useLoad, when, type RecordTab
} from "../../kit.tsx";
import { signInCrumbs, signInHref } from "./links.ts";

const PROTOCOLS = { oidc: "OpenID Connect (OIDC)", saml: "SAML 2.0" } as const;
const PRESETS = { okta: "Okta", entra: "Microsoft Entra ID", google: "Google Workspace", generic: "Other SAML 2.0 IdP" } as const;
const PROVISIONING = { "invitation-only": "Existing Nathan users in the verified domain", "just-in-time": "Create users in the verified domain at sign-in" } as const;

type ProvisioningMode = keyof typeof PROVISIONING;

interface SsoProvider {
  id: string;
  issuer: string;
  domain: string;
  organizationId: string | null;
  saml: boolean | number;
  domainVerified: boolean | number;
}

interface SigningCertificate {
  sha256: string;
  role: string;
  notAfter: string;
  expired: boolean;
  expiringSoon: boolean;
}

interface SAMLSetup {
  entityId: string;
  acsUrl: string;
  metadataUrl: string;
}

interface SAMLMetadata {
  idp: { entityID: string; ssoUrl: string | null; ssoPostUrl: string | null };
  certificates: SigningCertificate[];
  warnings: string[];
}

interface SAMLConnection extends SAMLMetadata {
  providerId: string;
  domain: string;
  domainVerified: boolean;
  enabled: boolean;
  provisioning: ProvisioningMode;
  sp: SAMLSetup;
}

interface EnterpriseConnection {
  id: string;
  protocol: "saml" | "oidc";
  domain: string;
  issuer: string;
  organizationId: string | null;
  domainVerified: boolean;
  saml?: SAMLConnection;
}

async function loadEnterprise() {
  const [sso, managed] = await Promise.all([
    apiGet<{ providers: SsoProvider[] }>("/sso"),
    apiGet<{ enterpriseSso: boolean; connections: SAMLConnection[] }>("/saml")
  ]);

  const rows = new Map<string, EnterpriseConnection>(sso.providers.map(p => [p.id, {
    id: p.id, protocol: p.saml ? "saml" : "oidc", domain: p.domain, domainVerified: Boolean(p.domainVerified),
    issuer: p.issuer, organizationId: p.organizationId
  }]));

  for (const connection of managed.connections) {
    rows.set(connection.providerId, {
      id: connection.providerId, protocol: "saml", domain: connection.domain, domainVerified: connection.domainVerified,
      issuer: connection.idp.entityID, organizationId: rows.get(connection.providerId)?.organizationId ?? null, saml: connection
    });
  }

  return { available: managed.enterpriseSso, connections: [...rows.values()].sort((a, b) => a.id.localeCompare(b.id)) };
}

export async function findConnections() {
  return (await loadEnterprise()).connections.map(c => ({ id: c.id, title: c.id, detail: c.protocol + " " + c.domain, href: signInHref("oidc", c.id) }));
}

const domainStatus = (verified: boolean) => ({ label: verified ? "Domain verified" : "Domain unverified", variant: verified ? "success" as const : "warning" as const });
const connectionStatus = (enabled: boolean) => ({ label: enabled ? "Enabled" : "Disabled", variant: enabled ? "success" as const : "neutral" as const });

export function Enterprise({ origin }: { origin: string }) {
  const list = useLoad(loadEnterprise);
  const [adding, setAdding] = useState(false);
  const add = <Button variant="primary" disabled={!list.data?.available} onClick={() => setAdding(true)}>Add connection</Button>;

  return <Panel title="Enterprise connections">
    {list.data?.available === false ? <Notice title="Enterprise SSO is off" tone="alert">
      Set <Code>ENTERPRISE_SSO=true</Code> on the identity Worker to use these connections.
    </Notice> : null}
    <ResourceList label="Enterprise connections" rows={list.data?.connections} error={list.error}
      rowKey={c => c.id} rowHref={c => signInHref("oidc", c.id)}
      filter={(c, query) => `${c.id} ${c.domain} ${c.protocol} ${c.issuer}`.toLowerCase().includes(query)}
      actions={<Row>{add}<RefreshButton onClick={() => void list.reload()} /></Row>}
      columns={[
        { key: "id", label: "Connection" }, { key: "protocol", label: "Protocol", render: c => c.protocol.toUpperCase() },
        { key: "domain", label: "Email domain" },
        { key: "domainVerified", label: "Verification", render: c => <Badge variant={domainStatus(c.domainVerified).variant}>{domainStatus(c.domainVerified).label}</Badge> },
        { key: "enabled", label: "SAML status", render: c => c.saml ? <Badge variant={connectionStatus(c.saml.enabled).variant}>{connectionStatus(c.saml.enabled).label}</Badge> : "—" }
      ]} empty={{ title: "No enterprise connections", description: "Add an OIDC or SAML connection to use a corporate identity provider." }} />
    {adding ? <AddConnection origin={origin} done={id => {
      setAdding(false);

      if (id) location.hash = signInHref("oidc", id, "domains");
    }} /> : null}
  </Panel>;
}

interface DNSChallenge { txtHost: string; txtValue?: string }

interface RegisteredConnection { providerId: string; callback?: string; verification?: DNSChallenge; sp?: SAMLSetup }

function Challenge({ challenge }: { challenge: DNSChallenge }) {
  return <>
    <CopyField label="DNS TXT name" value={challenge.txtHost} />
    {challenge.txtValue ? <CopyField label="DNS TXT value" value={challenge.txtValue} /> : <Prose>Request a new TXT challenge to obtain the value.</Prose>}
  </>;
}

function ServiceProviderValues({ sp }: { sp: SAMLSetup }) {
  return <>
    <CopyField label="SP entity ID and metadata URL" value={sp.entityId} />
    <CopyField label="Assertion consumer service URL" value={sp.acsUrl} />
  </>;
}

function AddConnection({ origin, done }: { origin: string; done: (id?: string) => void }) {
  const f = useFields<{
    protocol: keyof typeof PROTOCOLS; id: string; domain: string; issuer: string; clientId: string; clientSecret: string;
    preset: keyof typeof PRESETS; provisioning: ProvisioningMode; metadataUrl: string; metadataXml: string;
  }>({ protocol: "oidc", id: "", domain: "", issuer: "", clientId: "", clientSecret: "",
    preset: "okta", provisioning: "invitation-only", metadataUrl: "", metadataXml: "" });

  const preview = useAction();
  const v = f.values;
  const id = v.id.trim();
  const domain = v.domain.trim().toLowerCase();
  const isSaml = v.protocol === "saml";
  const callback = `${origin}/api/auth/sso/callback/${encodeURIComponent(id)}`;
  const metadataUrl = `${origin}/api/auth/sso/saml2/sp/metadata?providerId=${encodeURIComponent(id)}`;
  const sp = { entityId: metadataUrl, metadataUrl, acsUrl: `${origin}/api/auth/sso/saml2/sp/acs/${encodeURIComponent(id)}` };
  const metadata = () => ({ metadataUrl: v.metadataUrl.trim() || undefined, metadataXml: v.metadataXml.trim() || undefined });
  const [created, setCreated] = useState<string>();

  return <Wizard open title="Add enterprise connection" submitLabel={isSaml ? "Create disabled connection" : "Register provider"}
    resultTitle={isSaml ? "SAML connection created (disabled)" : "OIDC provider registered"} doneLabel="Open domain verification"
    onClose={saved => done(saved ? created : undefined)} steps={[
      { id: "protocol", title: "Protocol", render: () => <SelectField label="Protocol" options={PROTOCOLS} value={v.protocol} onChange={x => f.set("protocol", x)} /> },
      { id: "identity", title: "Connection details", valid: /^[a-z][a-z0-9-]{1,62}$/.test(id) && domain.length > 0, render: () => <>
        <TextField label="Connection ID" placeholder="acme-identity" {...f.text("id")} />
        <TextField label="Corporate email domain" placeholder="acme.example" {...f.text("domain")} />
      </> },
      { id: "configuration", title: isSaml ? "IdP metadata" : "OIDC credentials",
        valid: isSaml ? Boolean(v.metadataUrl.trim() || v.metadataXml.trim()) : Boolean(v.issuer.trim() && v.clientId.trim() && v.clientSecret),
        description: isSaml ? <Prose>New SAML connections start disabled. Verify the email domain before enabling sign-in.</Prose> : undefined,
        render: () => isSaml ? <>
          <ServiceProviderValues sp={sp} />
          <SelectField label="Identity provider" options={PRESETS} value={v.preset} onChange={x => f.set("preset", x)} />
          <SelectField label="Account provisioning" options={PROVISIONING} value={v.provisioning} onChange={x => f.set("provisioning", x)} />
          <TextField label="IdP metadata URL (HTTPS)" {...f.text("metadataUrl")} />
          <AreaField label="Or paste IdP metadata XML" {...f.text("metadataXml")} />
          <Row><Button type="button" variant="secondary" disabled={!v.metadataUrl.trim() && !v.metadataXml.trim()}
            onClick={() => void preview.run(() => apiPost<SAMLMetadata>("/saml/preview", { providerId: id, ...metadata() }), {
              message: "Metadata checked", details: result => <>
                <Prose>{result.idp.entityID} · {result.certificates.length} signing {result.certificates.length === 1 ? "certificate" : "certificates"}</Prose>
                {result.warnings.map(warning => <Prose key={warning}>{warning}</Prose>)}
              </> })}>Check metadata</Button></Row>
          {preview.view}
        </> : <>
          <CopyField label="Callback URL" value={callback} />
          <TextField label="Issuer URL" placeholder="https://login.example.com" {...f.text("issuer")} />
          <TextField label="Client ID" {...f.text("clientId")} />
          <TextField label="Client secret" type="password" autoComplete="new-password" {...f.text("clientSecret")} />
        </> },
      ...(isSaml ? [{ id: "review", title: "Review connection", render: () => <Prose>{saml.create(id, domain).question}</Prose> }] : [])
    ]} onSubmit={async () => {
      f.set("clientSecret", "");

      const result = isSaml
        ? await apiPost<RegisteredConnection>("/saml/connections", { providerId: id, domain, attributePreset: v.preset, provisioning: v.provisioning, ...metadata() })
        : await apiPost<RegisteredConnection>("/sso/oidc", { providerId: id, domain, issuer: v.issuer.trim(), clientId: v.clientId.trim(), clientSecret: v.clientSecret });

      setCreated(result.providerId);

      return result;
    }} result={result => <>
      {result.sp ? <ServiceProviderValues sp={result.sp} /> : null}
      {result.callback ? <CopyField label="Callback URL" value={result.callback} /> : null}
      {result.verification ? <Challenge challenge={result.verification} /> : null}
      <Prose>Publish the verification record in your domain’s DNS, then verify ownership from the Domains tab.</Prose>
    </>} />;
}

export function EnterpriseRecord({ id, tab, origin }: { id: string; tab: string | null; origin: string }) {
  const list = useLoad(loadEnterprise);
  const status = useAction();
  const c = list.data?.connections.find(row => row.id === id);
  const after = () => { void list.reload(); };
  const managed = c?.saml;

  const tabs: RecordTab[] = c ? [
    { id: "setup", label: "Setup", render: () => <Section title="Identity provider setup">
      <CopyField label={c.protocol === "saml" ? "IdP entity ID" : "OIDC issuer"} value={c.issuer} />
      {managed ? <ServiceProviderValues sp={managed.sp} /> : c.protocol === "oidc"
        ? <CopyField label="Callback URL" value={`${origin}/api/auth/sso/callback/${encodeURIComponent(id)}`} /> : null}
      {c.organizationId ? <CopyField label="Organization ID" value={c.organizationId} /> : null}
    </Section> },
    { id: "domains", label: "Domains", render: () => <DomainVerification connection={c} after={after} /> }
  ] : [];

  if (managed) {
    tabs.push({ id: "certificates", label: "Certificates", render: () => <Certificates connection={managed} after={after} /> },
      { id: "provisioning", label: "Provisioning", render: () => <Provisioning connection={managed} after={after} /> });
  }

  if (c) tabs.push({ id: "activity", label: "Activity", render: () => <RecordActivity id={id} kind="connection" /> });

  return <RecordPage route={{ area: "sign-in", page: "oidc", id }} tab={tab} breadcrumbs={signInCrumbs("oidc", "Enterprise connections")}
    title={id} description={c ? `${c.protocol.toUpperCase()} · ${c.domain}` : undefined} tabs={tabs}
    status={c ? [domainStatus(c.domainVerified), ...(managed ? [connectionStatus(managed.enabled)] : [])] : undefined}
    actions={managed ? <RowMenu label={`Actions for ${id}`} actions={[{
      label: managed.enabled ? "Disable connection" : "Enable connection",
      destructive: managed.enabled, disabled: !managed.enabled && (!c?.domainVerified || !list.data?.available),
      onSelect: () => void status.run(confirm => apiPost("/saml/status", { providerId: id, enabled: !managed.enabled, confirm }),
        { confirm: saml.status(id, !managed.enabled), message: managed.enabled ? "Connection disabled" : "Connection enabled", after })
    }]} /> : undefined}>
    {status.view}
    <Loaded state={list}>{() => !c ? <EmptyState title="Unknown enterprise connection" /> : <>
      {list.data?.available === false ? <Notice title="Enterprise SSO is off" tone="alert">This deployment has enterprise sign-in disabled.</Notice> : null}
      {managed?.warnings.length ? <Notice title="Connection needs attention" tone="alert"><ul className="nathan-studio-list">
        {managed.warnings.map(warning => <li key={warning}>{warning}</li>)}
      </ul></Notice> : null}
    </>}</Loaded>
  </RecordPage>;
}

function DomainVerification({ connection, after }: { connection: EnterpriseConnection; after: () => void }) {
  const action = useAction();
  const body = { providerId: connection.id };

  return <Section title={connection.domain}>
    <Prose>Publish the DNS TXT challenge to prove ownership of this email domain before users can sign in.</Prose>
    <Row>
      <Button variant="secondary" onClick={() => void action.run(() => apiPost<DNSChallenge>("/sso/token", body), {
        message: "TXT challenge issued", details: result => <Challenge challenge={result} />
      })}>Request TXT challenge</Button>
      <Button variant="primary" onClick={() => void action.run(() => apiPost("/sso/verify", body), { message: "Domain verified", after })}>Verify DNS ownership</Button>
    </Row>
    {action.view}
  </Section>;
}

function Certificates({ connection, after }: { connection: SAMLConnection; after: () => void }) {
  const action = useAction();
  const [certificate, setCertificate] = useState("");

  return <Section title="Signing certificates">
    <Prose>Trust a replacement certificate before changing the signing key at the identity provider.</Prose>
    <ResourceList label="Signing certificates" rows={connection.certificates} rowKey={r => r.sha256}
      rowMenu={r => [{ label: "Retire certificate", destructive: true, disabled: connection.certificates.length <= 1,
        onSelect: () => void action.run(confirm => apiPost("/saml/certificates/retire", { providerId: connection.providerId, sha256: r.sha256, confirm }),
          { confirm: saml.retire(connection.providerId), message: "Certificate retired", after }) }]}
      empty={{ title: "No signing certificates" }} columns={[
        { key: "sha256", label: "SHA-256 fingerprint", render: r => <Code>{r.sha256}</Code> },
        { key: "role", label: "Role" }, { key: "notAfter", label: "Expires", render: r => when(r.notAfter) },
        { key: "status", label: "Status", render: r => <Badge variant={r.expired ? "error" : r.expiringSoon ? "warning" : "success"}>
          {r.expired ? "Expired" : r.expiringSoon ? "Expiring soon" : "Valid"}
        </Badge> }
      ]} />
    <Form onSubmit={() => void action.run(() => apiPost("/saml/certificates", { providerId: connection.providerId, certificate }), {
      message: "Certificate trusted", after: () => { setCertificate(""); after(); }
    })}>
      <AreaField label="Next signing certificate (PEM)" value={certificate} onChange={setCertificate} />
      <Row><Button type="submit" variant="secondary" disabled={!certificate.trim()}>Trust next certificate</Button></Row>
    </Form>
    {action.view}
  </Section>;
}

function Provisioning({ connection, after }: { connection: SAMLConnection; after: () => void }) {
  const action = useAction();
  const [mode, setMode] = useState(connection.provisioning);
  const id = connection.providerId;

  return <Section title="Account provisioning">
    <Form onSubmit={() => void action.run(confirm => apiPost("/saml/provisioning", { providerId: id, provisioning: mode, confirm }),
      { confirm: saml.provisioning(id, mode), message: "Provisioning mode updated", after })}>
      <SelectField label="Provisioning mode" options={PROVISIONING} value={mode} onChange={setMode} />
      <Row><Button type="submit" variant="primary" disabled={mode === connection.provisioning}>Save provisioning mode</Button></Row>
    </Form>
    {action.view}
  </Section>;
}
