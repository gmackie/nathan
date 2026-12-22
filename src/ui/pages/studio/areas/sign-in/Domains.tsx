import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { clients, realm as confirmations } from "../../confirmations.ts";
import {
  AreaField, CheckField, Code, CopyField, EmptyState, Loaded, Panel, Prose, RefreshButton, ResourceList,
  Row, Section, SelectField, TextField, Wizard, useAction, useFields, useLoad
} from "../../kit.tsx";

const KINDS = {
  web: "Web application", worker: "Cloudflare Worker with OIDC integration",
  gateway: "Nathan gateway for a private Worker", external: "External application"
} as const;

interface RealmClient {
  hostname: string;
  kind: keyof typeof KINDS;
  callbackUri: string;
  status: string;
  clientId: string | null;
}

interface VerifiedRealm {
  apex: string;
  issuer: string;
  accountId: string;
  zoneId: string;
}

const loadRealm = () => apiGet<{ realm: VerifiedRealm | null; clients: RealmClient[] }>("/realm/clients");
const label = (row: RealmClient) => row.status === "registered" ? "Enabled" : row.status === "disabled" ? "Disabled" : row.status;

export function SignInDomains() {
  const list = useLoad(loadRealm);
  const action = useAction();
  const [registering, setRegistering] = useState<"one" | "batch" | null>(null);

  return <Panel title="Domains">
    {action.view}
    <Loaded state={list}>{data => data.realm ? <>
      <Section title={data.realm.apex} description={<Prose>Register an exact hostname to use this verified domain’s issuer.</Prose>}>
        <CopyField label="Issuer URL" value={data.realm.issuer} />
        <CopyField label="Cloudflare account ID" value={data.realm.accountId} />
        <CopyField label="Cloudflare zone ID" value={data.realm.zoneId} />
      </Section>
      <Section title="Registered hostnames">
        <ResourceList label="Registered hostnames" rows={data.clients} rowKey={row => row.hostname}
          filter={(row, query) => `${row.hostname} ${row.clientId ?? ""}`.toLowerCase().includes(query)}
          actions={<Row>
            <Button variant="primary" onClick={() => setRegistering("one")}>Register hostname</Button>
            <Button variant="secondary" onClick={() => setRegistering("batch")}>Register reviewed hostnames</Button>
            <RefreshButton onClick={() => void list.reload()} />
          </Row>}
          rowMenu={row => {
            const clientId = row.clientId;

            if (!clientId || !["disabled", "registered"].includes(row.status)) return [];
            const disable = row.status === "registered";

            return [{ label: disable ? "Disable client" : "Enable client", destructive: disable,
              onSelect: () => void action.run(() => apiPost("/clients/status", { clientId, disabled: disable }), {
                confirm: clients.status(clientId, disable), message: disable ? "Client disabled" : "Client enabled", after: () => { void list.reload(); }
              }) }];
          }} columns={[
            { key: "hostname", label: "Hostname" }, { key: "kind", label: "Application type", render: row => KINDS[row.kind] ?? row.kind },
            { key: "callbackUri", label: "Callback URL", render: row => <Code>{row.callbackUri}</Code> },
            { key: "status", label: "Status", render: row => <Badge variant={row.status === "registered" ? "success" : "neutral"}>{label(row)}</Badge> },
            { key: "clientId", label: "Client ID", render: row => row.clientId ? <Code>{row.clientId}</Code> : "—" }
          ]} empty={{ title: "No registered hostnames", description: "Each application must be registered explicitly before it can use this issuer." }} />
      </Section>
      {registering ? <RegisterDomain apex={data.realm.apex} batch={registering === "batch"} onClose={saved => {
        setRegistering(null);

        if (saved) void list.reload();
      }} /> : null}
    </> : <EmptyState title="No verified domain configured" description="Verify domain ownership through the Cloudflare installer or Nathan CLI first." />}</Loaded>
  </Panel>;
}

interface NewDomainClient {
  hostname: string;
  callback_uri: string;
  client_id?: string;
  clientId?: string;
  client_secret?: string;
  clientSecret?: string;
}

interface DomainOutcome { hostname: string; client?: NewDomainClient; error?: string }

function RegisterDomain({ apex, batch, onClose }: { apex: string; batch: boolean; onClose: (saved: boolean) => void }) {
  const f = useFields<{ hosts: string; kind: keyof typeof KINDS; callbackPath: string; publicClient: boolean }>({ hosts: "", kind: "web", callbackPath: "/auth/callback", publicClient: false });
  const { hosts, kind, callbackPath, publicClient } = f.values;

  const changeKind = (next: keyof typeof KINDS) => f.setValues(v => ({
    ...v, kind: next, callbackPath: next === "gateway" ? "/__nathan/callback" : "/auth/callback", publicClient: next !== "gateway" && v.publicClient
  }));

  const confirmation = batch ? confirmations.batch() : confirmations.register();

  return <Wizard open title={confirmation.title} onClose={onClose} submitLabel={confirmation.confirmLabel} resultTitle="Hostname registration results"
    steps={[
      { id: "hostnames", title: batch ? "Approved hostnames" : "Hostname", valid: Boolean(hosts.trim()), render: () => batch
        ? <AreaField label="Approved hostnames (one per line)" rows={6} placeholder={`${apex}\napp.${apex}`} {...f.text("hosts")} />
        : <TextField label="Root or subdomain hostname" placeholder={apex} {...f.text("hosts")} />,
        description: batch ? <Prose>Paste up to 20 hostnames reviewed in the installer or with <Code>nathan domains discover</Code>.</Prose> : undefined },
      { id: "callback", title: "Application callback", valid: Boolean(callbackPath.trim()), render: () => <>
        <SelectField label="Application type" value={kind} onChange={changeKind} options={KINDS} />
        <TextField label="Exact application callback path" {...f.text("callbackPath")} />
        {kind !== "gateway" ? <CheckField label="Public OIDC client (PKCE, no secret)" {...f.check("publicClient")} /> : null}
      </> },
      { id: "review", title: "Review registration", render: () => <>
        <Prose>{confirmation.question}</Prose>
        <ul className="nathan-studio-list">{hosts.split("\n").map((host, index) => host.trim() ? <li key={index}><Code>{host.trim()}</Code></li> : null)}</ul>
      </> }
    ]} onSubmit={async () => {
      const settings = { kind, callbackPath, publicClient };

      if (batch) return (await apiPost<{ results: DomainOutcome[] }>("/realm/clients/batch", { hostnames: hosts, ...settings, confirm: confirmation.phrase })).results;
      const client = await apiPost<NewDomainClient>("/realm/clients", { hostname: hosts.trim().toLowerCase(), ...settings });

      return [{ hostname: client.hostname, client }];
    }} result={outcomes => <>
      <Prose>Configure each application’s exact callback and store its one-time secret before enabling its client.</Prose>
      {outcomes.map(row => <div key={row.hostname} className="nathan-stack">
        <strong>{row.hostname}</strong>
        {row.client ? <>
          <CopyField label="Client ID" value={row.client.client_id ?? row.client.clientId ?? ""} />
          <CopyField label="Callback URL" value={row.client.callback_uri} />
          {row.client.client_secret || row.client.clientSecret
            ? <CopyField label="Client secret (shown once)" value={row.client.client_secret ?? row.client.clientSecret!} /> : null}
        </> : <Prose>{row.error ?? "Registration failed."}</Prose>}
      </div>)}
    </>} />;
}
