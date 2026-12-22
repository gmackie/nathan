import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { AreaField, Code, CopyField, Loaded, Notice, Prose, RefreshButton, ResourceList, Section, TextField, Wizard, useAction, useFields, useLoad } from "../../kit.tsx";

interface AdminClient { id: string; name: string; disabled: boolean; firstParty: boolean; redirectUris: string[] }

interface AdminClientList {
  resource: string;
  adminEndpoint?: string;
  builtIn: { clientId: string; present: boolean; deploymentEnabled: boolean };
  clients: AdminClient[];
  available: boolean;
}

interface CreatedClient { clientId: string; resource: string; adminEndpoint?: string; redirectUris: string[]; scopes: string[] }

export function AdminClients() {
  const data = useLoad(() => apiGet<AdminClientList>("/clients/admin-mcp"));
  const action = useAction();
  const [adding, setAdding] = useState(false);

  const update = (client: AdminClient) => {
    const disabled = !client.disabled;

    return action.run(() => apiPost("/clients/status", { clientId: client.id, disabled }), {
      confirm: { title: disabled ? "Disable client" : "Enable client", destructive: disabled,
        question: disabled ? `Disable ${client.name || client.id} for Nathan’s MCP server?` : `Allow ${client.name || client.id} to sign in to Nathan’s MCP server? Every sign-in requires consent.` },
      message: disabled ? "MCP client disabled" : "MCP client enabled", after: () => { void data.reload(); }
    });
  };

  return <Section title="Nathan’s MCP clients" description="Registered public clients use exact redirect URLs, PKCE and consent on each sign-in.">
    <Loaded state={data}>{registry => <>
      {!registry.available ? <Notice title="MCP client registration is unavailable for this deployment" tone="alert">The administrator MCP server is unavailable on this issuer.</Notice> : null}
      {!registry.builtIn.present && registry.builtIn.deploymentEnabled ? <Prose>The built-in client <Code>{registry.builtIn.clientId}</Code> appears after its first sign-in.</Prose> : null}
      <ResourceList label="Nathan MCP clients" rows={registry.clients} rowKey={r => r.id} rowLabel={r => r.name || r.id}
        filter={(r, q) => [r.name, r.id, ...r.redirectUris].some(value => value.toLowerCase().includes(q))}
        columns={[
          { key: "name", label: "Client", render: r => <><strong>{r.name || r.id}</strong><br /><Code>{r.id}</Code>{r.firstParty ? <><br /><Badge variant="info">Built-in</Badge></> : null}</> },
          { key: "disabled", label: "Status", render: r => r.firstParty && !registry.builtIn.deploymentEnabled ? <Badge variant="neutral">Disabled by deployment</Badge>
            : <Badge variant={r.disabled ? "neutral" : "success"}>{r.disabled ? "Disabled" : "Enabled"}</Badge> },
          { key: "redirectUris", label: "Redirect URLs", render: r => <ul className="nathan-studio-list">{r.redirectUris.map(uri => <li key={uri}><Code>{uri}</Code></li>)}</ul> }
        ]}
        rowMenu={r => [{ label: r.disabled ? "Enable client" : "Disable client", destructive: !r.disabled,
          disabled: !registry.available || (r.firstParty && r.disabled && !registry.builtIn.deploymentEnabled) || action.outcome.kind === "busy", onSelect: () => void update(r) }]}
        actions={<><Button variant="primary" disabled={!registry.available} onClick={() => setAdding(true)}>Register MCP client</Button>
          <RefreshButton onClick={() => void data.reload()} /></>}
        empty={{ title: "No registered clients", description: "Register a public client to connect it to Nathan’s MCP server." }} />
    </>}</Loaded>
    {action.view}
    {adding ? <RegisterAdminClient onClose={created => {
      setAdding(false);

      if (created) void data.reload();
    }} /> : null}
  </Section>;
}

function RegisterAdminClient({ onClose }: { onClose: (created: boolean) => void }) {
  const fields = useFields({ name: "", redirects: "" });
  const name = fields.values.name.trim();
  const redirectUris = fields.values.redirects.split(/\r?\n/).map(line => line.trim()).filter(Boolean);

  return <Wizard open title="Register Nathan MCP client" submitLabel="Register client" resultTitle="MCP client registered" doneLabel="View client list" onClose={onClose}
    steps={[
      { id: "client", title: "Client details", valid: Boolean(name) && name.length <= 100 && redirectUris.length >= 1 && redirectUris.length <= 5,
        render: () => <><TextField label="Name" {...fields.text("name")} />
          <AreaField label="Redirect URLs" {...fields.text("redirects")} rows={3} placeholder="http://127.0.0.1:33418/callback"
            description="Enter one to five exact callback URLs, one per line. Use HTTPS or HTTP on loopback." /></> },
      { id: "review", title: "Review", render: () => <>
        <Prose>Register <strong>{name}</strong> for Nathan’s MCP server.</Prose>
        <ul className="nathan-studio-list">{redirectUris.map((uri, index) => <li key={index}><Code>{uri}</Code></li>)}</ul>
        <Notice title="Client starts disabled">Enable it from the client list when its redirect URLs have been reviewed.</Notice>
      </> }
    ]}
    onSubmit={() => apiPost<CreatedClient>("/clients/admin-mcp", { name, redirectUris })}
    result={client => <>
      <CopyField label="OAuth client ID" value={client.clientId} />
      <CopyField label="Admin MCP endpoint" value={client.adminEndpoint ?? client.resource} />
      <CopyField label="Read access scope" value="nathan:read" />
      <details><summary>Allowed OAuth scopes</summary><Prose><Code>{client.scopes.join(" ")}</Code></Prose></details>
      <Notice title="Client is disabled">Enable it from the client list before connecting.</Notice>
    </>} />;
}
