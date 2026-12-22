import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { isReservedScope } from "../../../../../shared/mcp-scopes.mjs";
import { validateAudience } from "../../../../../shared/token-claims.mjs";
import { apiGet, apiPost } from "../../api.ts";
import { ApplicationPicker, CheckField, Code, CopyField, Loaded, Notice, Prose, Row, ScopePicker, TextField, Wizard, toast, useFields, useLoad,
  type PickedApplication, type PickedScope } from "../../kit.tsx";
import { gateSnippet, mcpServerHref, type McpRegistration } from "./model.ts";

export function GateSetup({ registration, tokenIssuer }: { registration: McpRegistration; tokenIssuer: string }) {
  const issuerOrigin = new URL(tokenIssuer).origin;
  const site = registration.identifier === issuerOrigin + "/mcp";

  const snippet = site ? `import { withNathan } from "@nathan/worker";
import app from "./app.mjs";
import { handleSiteMcp } from "./mcp.mjs";

export default withNathan(app, {
  siteMcp: {
    applicationId: ${JSON.stringify(registration.app)},
    scopes: ${JSON.stringify(registration.scopes.map(scope => scope.scope))},
    fetch: handleSiteMcp
  }
});` : gateSnippet(registration);

  const config = JSON.stringify(site ? { vars: { NATHAN_ISSUER: issuerOrigin, NATHAN_MCP_SITE_ENABLED: "true" } } :
    { vars: { NATHAN_ISSUER: tokenIssuer }, services: [{ binding: "NATHAN", service: "nathan-auth", entrypoint: "NathanVerifier", props: { applicationId: registration.app } }] }, null, 2);

  return <div className="nathan-stack">
    <CopyField label="NATHAN_ISSUER" value={site ? issuerOrigin : tokenIssuer} />
    {site
      ? <Prose>Mount the MCP handler in <Code>withNathan</Code>. The fourth argument supplies the verified principal and the member tools available to this connection.</Prose>
      : <Prose>Copy <Code>src/sdk/mcp.mjs</Code> to <Code>nathan/sdk/</Code> and <Code>src/shared/security.mjs</Code> to <Code>nathan/shared/</Code>, then install <Code>jose</Code>.
        Call the wrapper from <Code>fetch</Code> with your app’s MCP handler. If it returns <Code>undefined</Code>, continue routing the request in your Worker.</Prose>}
    <pre className="nathan-studio-json" aria-label="Worker gate snippet"><code>{snippet}</code></pre>
    <Row><Button variant="secondary" type="button" onClick={() => void copy(snippet, "Worker snippet")}>Copy Worker snippet</Button></Row>
    <details><summary>{site ? "Wrangler variables" : "Wrangler service binding"}</summary>
      {site ? null : <Prose>For Workers on the same Cloudflare account, set <Code>service</Code> to the Worker running Nathan. The binding uses a private grant check.</Prose>}
      <pre className="nathan-studio-json" aria-label="Wrangler configuration"><code>{config}</code></pre>
      <Row><Button variant="secondary" type="button" onClick={() => void copy(config, "Wrangler configuration")}>Copy Wrangler configuration</Button></Row>
    </details>
  </div>;
}

async function copy(text: string, label: string) {
  try { await navigator.clipboard.writeText(text); toast.success(label + " copied"); }
  catch { toast.error("Could not copy. Select the code to copy it manually."); }
}

export function AddServer({ issuerOrigin, onClose }: { issuerOrigin: string; onClose: () => void }) {
  const [application, setApplication] = useState<PickedApplication | null>(null);
  const [selected, setSelected] = useState<PickedScope[]>([]);
  const [startDisabled, setStartDisabled] = useState(false);
  const fields = useFields({ endpoint: "", name: "" });
  const identifier = fields.values.endpoint.trim();
  const name = fields.values.name.trim();
  const app = application?.id;
  const permissions = useLoad(() => apiGet<{ app: { id: string }; permissions: { key: string; description: string }[] }>("/rbac", { app }), [app], Boolean(app));
  // Only the server knows whether this installation has enabled mounted-site MCP.
  let validEndpoint = identifier === issuerOrigin + "/mcp";

  if (!validEndpoint) {
    try { validateAudience(identifier, issuerOrigin); validEndpoint = true; } catch { /* Explain the format next to the field. */ }
  }

  const close = (created: boolean) => {
    if (created) location.hash = mcpServerHref(identifier);
    onClose();
  };

  return <Wizard open title="Add MCP server" submitLabel="Register server" resultTitle="MCP server registered" doneLabel="Open server" onClose={close}
    steps={[
      { id: "application", title: "Choose an application", valid: Boolean(application), render: () => (
        <ApplicationPicker label="Application" value={application} required onChange={app => {
          setApplication(app);
          setSelected([]);
          fields.setValues({ endpoint: app ? "https://" + app.hostname + "/mcp" : "", name: app?.id ?? "" });
        }} description="This application’s permissions are the scopes the MCP server can grant." />
      ) },
      { id: "endpoint", title: "Server details", valid: validEndpoint && name.length > 0 && name.length <= 100, render: () => <>
        <TextField label="Name shown on consent" {...fields.text("name")} />
        <TextField label="MCP endpoint" type="url" {...fields.text("endpoint")} placeholder="https://app.example.com/mcp"
          description="Enter the exact HTTPS URL as clients will use it, including the path. Leave off query parameters and fragments." />
        <CheckField label="Start disabled" checked={startDisabled} onChange={setStartDisabled} />
        <Prose>A disabled server cannot receive tokens. You can enable it later from the server menu.</Prose>
      </> },
      { id: "scopes", title: "Advertise existing scopes", render: () => <>
        <Prose>Application permissions become MCP scopes. Choose which scopes to advertise in Worker metadata. You can add scopes in Studio after registration.</Prose>
        <Loaded state={permissions}>{data => data.app.id === app ? <ScopePicker server={identifier} label="Scopes to advertise" value={selected} onChange={setSelected}
          options={data.permissions.filter(permission => !isReservedScope(permission.key)).map(r => ({ scope: r.key, label: r.key, description: r.description, sensitive: false }))} /> : null}</Loaded>
      </> },
      { id: "review", title: "Review", render: () => <>
        <CopyField label="MCP endpoint" value={identifier} />
        <Prose>Token issuance will start <strong>{startDisabled ? "disabled" : "enabled"}</strong>.</Prose>
        <Prose>Clients will see <strong>{name}</strong> when they connect to <strong>{application?.id}</strong>.</Prose>
        <Notice title="Tool rules start off">Keep the app’s scope checks in place. Add its tools and required scopes in Studio before turning on tool rules.</Notice>
      </> }
    ]}
    onSubmit={async () => {
      const op = startDisabled ? "resource.registerDisabled" : "resource.register";
      const result = await apiPost<McpRegistration & { enabled: boolean }>("/mcp", { op, identifier, app, name, expectNew: true });
      toast.success(result.enabled === false ? "MCP server registered with token issuance disabled" : "MCP server registered");

      return { ...result, scopes: selected };
    }}
    result={registration => <>
      <CopyField label="MCP endpoint" value={registration.identifier} />
      <GateSetup registration={registration} tokenIssuer={issuerOrigin + "/api/auth"} />
    </>} />;
}
