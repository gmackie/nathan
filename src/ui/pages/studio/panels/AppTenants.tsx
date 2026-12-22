import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import { CheckField, DataTable, Form, Loaded, Prose, Row, Section, SelectField, Subsection,
  TextField, useAction, useFields, useLoad } from "../kit.tsx";

const CREATE = { any_user: "Any approved app user", admins: "Instance administrators with passkeys" } as const;
const ROLES = { owner: "Owner", admin: "Admin", member: "Member", guest: "Guest" } as const;
const PRINCIPALS = { user: "User subject", group: "Group ID" } as const;

type Settings = {
  profile: { tenantCreation: keyof typeof CREATE; accountInvitations: number } | null;
  tenants: { key: string; name: string; disabled: number }[];
  clients: { id: string; name: string; kind: string; disabled: number }[];
};

export function AppTenants({ app }: { app: string }) {
  const overview = useLoad(() => apiGet<Settings>("/app-tenants", { app }), [app]);

  return <Section title="Tenants">
    <Loaded state={overview}>{data => <TenantSettings app={app} data={data} reload={overview.reload} />}</Loaded>
  </Section>;
}

/** Fields one tenant administration request sends besides op, app and confirm. */
type TenantFields = Record<string, string | boolean>;

function TenantSettings({ app, data, reload }: { app: string; data: Settings; reload: () => Promise<Settings | undefined> }) {
  const action = useAction();

  // SAFETY: "user" and "member" are keys of PRINCIPALS and ROLES; the casts only widen the field types.
  const f = useFields({
    tenantCreation: data.profile?.tenantCreation ?? "admins", accountInvitations: data.profile?.accountInvitations === 1,
    clientId: "", backchannelLogoutUri: "", machineName: "", write: true,
    key: "", name: "", principalId: "", principalType: "user" as keyof typeof PRINCIPALS, role: "member" as keyof typeof ROLES
  });

  const busy = action.outcome.kind === "busy";

  const submit = (op: string, fields: TenantFields, title: string, question: string, phrase: string, destructive = false) => {
    if (busy) return;

    return action.run(confirm => apiPost("/app-tenants", { op, app, ...fields, confirm }),
      { confirm: { title, question, phrase, destructive, typed: destructive }, after: async () => { await reload(); } });
  };

  const key = f.values.key.trim();

  const tenantChange = (op: string, fields: TenantFields, title: string, question: string, destructive = false, tenant = key) =>
    submit(op, { key: tenant, ...fields }, title, question, "CONFIRM " + op + " " + app + "/" + tenant, destructive);

  const memberChange = (revoke: boolean) => tenantChange(revoke ? "tenant_grant.revoke" : "tenant_grant.create", {
    role: f.values.role, principalType: f.values.principalType, principalId: f.values.principalId.trim()
  }, revoke ? "Revoke workspace role" : "Grant workspace role",
  revoke ? "Revoke this Studio-managed workspace grant? Removing an owner can leave the workspace without an owner." :
    "Grant this workspace role to the selected principal?", revoke);

  return <>
    <Form onSubmit={() => submit("kanbanger.configure", {
      tenantCreation: f.values.tenantCreation, accountInvitations: f.values.accountInvitations
    }, "Configure Kanbanger", f.values.accountInvitations ?
      "Workspace managers may invite people to this Nathan installation." : "Apply this app's tenant creation and invitation policy.",
    "CONFIRM KANBANGER " + app)}>
      <SelectField label="Who can create workspaces" value={f.values.tenantCreation} options={CREATE} onChange={value => f.set("tenantCreation", value)} />
      <CheckField label="Allow workspace managers to invite new Nathan accounts" {...f.check("accountInvitations")} />
      <Row><Button type="submit" variant="primary" disabled={busy}>{data.profile ? "Save tenant policy" : "Enable Kanbanger profile"}</Button></Row>
    </Form>
    {data.profile && <>
      <Subsection title="Workspace registry">
        <DataTable label="Workspaces" rows={data.tenants} empty="No workspaces registered." rowKey={row => row.key}
          columns={[
            { key: "key", label: "Key" }, { key: "name", label: "Name" },
            { key: "disabled", label: "Status", render: row => row.disabled ? "Disabled" : "Enabled" },
            { key: "action", label: "", render: row => <Button size="sm" variant="secondary" disabled={busy}
              onClick={() => tenantChange("tenant.disable", { disabled: !row.disabled }, row.disabled ? "Enable workspace" : "Disable workspace",
                row.disabled ? "Restore access from current grants?" : "Remove workspace access and cancel its pending invitations?",
                !row.disabled, row.key)}>{row.disabled ? "Enable" : "Disable"}</Button> }
          ]} />
        <Form onSubmit={() => tenantChange("tenant.upsert", { name: f.values.name.trim() }, "Save workspace", "Register or update this workspace?")}>
          <TextField label="Immutable workspace key" {...f.text("key")} />
          <TextField label="Workspace name" {...f.text("name")} />
          <Row><Button type="submit" variant="primary" disabled={busy}>Save workspace</Button></Row>
        </Form>
        <Form onSubmit={() => memberChange(false)}>
          <SelectField label="Workspace role" options={ROLES} value={f.values.role} onChange={value => f.set("role", value)} />
          <SelectField label="Principal type" options={PRINCIPALS} value={f.values.principalType} onChange={value => f.set("principalType", value)} />
          <TextField label={PRINCIPALS[f.values.principalType]} {...f.text("principalId")} />
          <Prose>Applies to workspace key {key || "entered above"}.</Prose>
          <Row>
            <Button type="submit" variant="primary" disabled={busy}>Grant workspace role</Button>
            <Button type="button" variant="secondary-destructive" disabled={busy} onClick={() => memberChange(true)}>Revoke workspace role</Button>
          </Row>
        </Form>
      </Subsection>
      <Subsection title="Bound clients">
        <DataTable label="Clients" rows={data.clients} empty="No clients bound." rowKey={row => row.id}
          columns={[{ key: "name", label: "Name" }, { key: "id", label: "Client ID" }, { key: "kind", label: "Kind" },
            { key: "disabled", label: "Status", render: row => row.disabled ? "Disabled" : "Enabled" }]} />
        <Form onSubmit={() => submit("client.app", { clientId: f.values.clientId.trim(),
          ...(f.values.backchannelLogoutUri.trim() && { backchannelLogoutUri: f.values.backchannelLogoutUri.trim() })
        }, "Bind OIDC client", "This gives the client Kanbanger claims and ends its existing grants.",
        "CONFIRM BIND CLIENT " + f.values.clientId.trim() + " TO " + app)}>
          <TextField label="Confidential OIDC client ID" {...f.text("clientId")} />
          <TextField label="Back-channel logout URI (optional)" {...f.text("backchannelLogoutUri")} />
          <Row><Button type="submit" variant="primary" disabled={busy}>Bind OIDC client</Button></Row>
        </Form>
        <Form onSubmit={() => submit("machine.create", { name: f.values.machineName.trim(), write: f.values.write },
          "Register machine client", f.values.write ? "This client can read entitlements and act for workspace members in this application." :
            "This client can read this application's entitlements.", "CONFIRM MACHINE CLIENT " + f.values.machineName.trim())}>
          <TextField label="Machine client name" {...f.text("machineName")} />
          <CheckField label="Allow workspace and invitation writes" {...f.check("write")} />
          <Row><Button type="submit" variant="primary" disabled={busy}>Register machine client</Button></Row>
        </Form>
      </Subsection>
    </>}
    {action.view}
  </>;
}
