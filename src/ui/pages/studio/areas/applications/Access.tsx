import { isRecord } from "../../../../../shared/security.mjs";
import type { JsonObject } from "../../../../../shared/json";
import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { AppTenants } from "../../panels/AppTenants.tsx";
import { apiGet, apiPost } from "../../api.ts";
import { rbac as confirmations, type Confirmation } from "../../confirmations.ts";
import {
  AreaField, CheckField, Code, CopyField, DataTable, Facts, Form, GroupPicker, Loaded, PersonPicker, Prose, ResourceList,
  RolePicker, Row, Section, SelectField, TextField, useAction, useLoad, when, type PickedGroup, type PickedPerson, type PickedRole
} from "../../kit.tsx";

const MODES = { approved: "Approved users and groups only", any_signed_in: "Any signed-in user" } as const;
const PRINCIPALS = { user: "Person", group: "Group" } as const;

type AccessMode = keyof typeof MODES;

interface Permission { key: string; description: string; source: string }

interface Role extends Permission { permissions: string[]; scope?: "tenant" | "app" }

interface Grant { id: string; role: string; principalType: "user" | "group"; principalId: string; label: string | null; createdAt: number }

interface AccessView { app: { accessMode: AccessMode; enabled: boolean }; permissions: Permission[]; roles: Role[]; grants: Grant[] }

type Apply = (body: JsonObject, confirm?: Confirmation) => Promise<void>;

export function ApplicationAccess({ id, onChange }: { id: string; onChange?: () => void }) {
  const state = useLoad(() => apiGet<AccessView>("/rbac", { app: id }), [id]);
  const action = useAction();

  const apply: Apply = (body, confirm) => action.run(phrase => apiPost("/rbac", { app: id, ...body, ...(confirm?.phrase && { confirm: phrase }) }),
    { confirm, after: () => { void state.reload(); onChange?.(); } });

  return <Loaded state={state}>{data => <>
    <ModeSettings key={data.app.accessMode} id={id} current={data.app.accessMode} apply={apply} />
    <Grants id={id} data={data} apply={apply} />
    <RolesAndPermissions id={id} data={data} apply={apply} />
    <AppTenants app={id} />
    <RoleManifest id={id} data={data} after={() => { void state.reload(); onChange?.(); }} />
    {action.view}
  </>}</Loaded>;
}

function ModeSettings({ id, current, apply }: { id: string; current: AccessMode; apply: Apply }) {
  const [mode, setMode] = useState(current);

  return <Section title="Who can sign in">
    <Form onSubmit={() => void apply({ op: "access_mode", accessMode: mode }, mode === "any_signed_in" ? confirmations.anySignedIn(id) : undefined)}>
      <SelectField label="Access mode" value={mode} onChange={setMode} options={MODES} />
      <Row><Button variant="primary" type="submit" disabled={mode === current}>Save access mode</Button></Row>
    </Form>
  </Section>;
}

function Grants({ id, data, apply }: { id: string; data: AccessView; apply: Apply }) {
  const [showGrant, setShowGrant] = useState(false);
  const [kind, setKind] = useState<keyof typeof PRINCIPALS>("user");
  const [person, setPerson] = useState<PickedPerson | null>(null);
  const [group, setGroup] = useState<PickedGroup | null>(null);
  const [role, setRole] = useState<PickedRole | null>(null);
  const who = kind === "user" ? person?.email : group?.id;

  const grant = () => {
    if (role && who) void apply({ op: "grant.create", role: role.key, principalType: kind,
      ...(kind === "user" ? { email: who } : { group: who }) }, confirmations.grant(id, role.key, who));
  };

  return <Section title="Who has access">
    {data.app.accessMode === "any_signed_in" ? <Prose>Any signed-in user can sign in after this policy is enabled. Grants assign extra roles.</Prose> : null}
    <ResourceList label="Role grants" rows={data.grants} rowKey={r => r.id} rowLabel={r => r.label ?? r.principalId}
      filter={(r, q) => `${r.label ?? r.principalId} ${r.role}`.toLowerCase().includes(q)}
      actions={<Button variant="primary" disabled={!data.roles.length} onClick={() => setShowGrant(!showGrant)}>{showGrant ? "Hide grant form" : "Give access"}</Button>}
      columns={[{ key: "label", label: "Who", render: r => r.label ?? r.principalId }, { key: "role", label: "Role" },
        { key: "principalType", label: "Through", render: r => r.principalType === "user" ? "Direct" : "Group" },
        { key: "createdAt", label: "Granted", render: r => when(r.createdAt) }]}
      rowMenu={r => [{ label: "Revoke role grant", destructive: true,
        onSelect: () => void apply({ op: "grant.revoke", id: r.id }, confirmations.revoke(id, r.id)) }]}
      empty={{ title: "No role grants", description: data.roles.length ? "Grant a role to an existing person or group." : "Create a role before granting access." }} />
    {showGrant ? <Form onSubmit={grant}>
      <RolePicker app={id} label="Role" value={role} onChange={setRole} required />
      <SelectField label="Grant to" value={kind} onChange={setKind} options={PRINCIPALS} />
      {kind === "user" ? <PersonPicker label="Person" value={person} onChange={setPerson} required />
        : <GroupPicker label="Group" value={group} onChange={setGroup} required />}
      <Row><Button variant="primary" type="submit" disabled={!role || !who}>Grant role</Button></Row>
    </Form> : null}
  </Section>;
}

function RolesAndPermissions({ id, data, apply }: { id: string; data: AccessView; apply: Apply }) {
  const [permission, editPermission] = useState<Permission | "new" | null>(null);
  const [role, editRole] = useState<Role | "new" | null>(null);
  const [matrix, showMatrix] = useState(false);

  return <>
    <Section title="Roles">
      <ResourceList label="Roles" rows={data.roles} rowKey={r => r.key} filter={(r, q) => `${r.key} ${r.description}`.toLowerCase().includes(q)}
        columns={[{ key: "key", label: "Role" }, { key: "description", label: "Description" },
          { key: "permissions", label: "Permissions", render: r => r.permissions.length }, { key: "source", label: "Source" }]}
        actions={<Row><Button variant="secondary" onClick={() => editRole("new")}>Add role</Button>
          <Button variant="secondary" disabled={!data.roles.length || !data.permissions.length} onClick={() => showMatrix(!matrix)}>{matrix ? "Hide permission grid" : "Show permission grid"}</Button></Row>}
        rowMenu={r => [{ label: "Edit role", onSelect: () => editRole(r) }, { label: "Delete role", destructive: true,
          onSelect: () => void apply({ op: "role.delete", key: r.key }, confirmations.roleDelete(id, r.key)) }]}
        empty={{ title: "No roles yet" }} />
      {role ? <RoleForm key={role === "new" ? "new-role" : role.key} role={role} permissions={data.permissions} close={() => editRole(null)} apply={apply} /> : null}
      {matrix ? <DataTable label="Role and permission grid" empty="No permissions" rows={data.permissions} rowKey={r => r.key}
        columns={[{ key: "key", label: "Permission" }, ...data.roles.map(role => ({ key: "role:" + role.key, label: role.key, render: (permission: Permission) => role.permissions.includes(permission.key) ? "Granted" : "—" }))]} /> : null}
    </Section>
    <Section title="Permissions">
      <ResourceList label="Permissions" rows={data.permissions} rowKey={p => p.key} filter={(p, q) => `${p.key} ${p.description}`.toLowerCase().includes(q)}
        columns={[{ key: "key", label: "Permission" }, { key: "description", label: "Description" }, { key: "source", label: "Source" }]}
        actions={<Button variant="secondary" onClick={() => editPermission("new")}>Add permission</Button>}
        rowMenu={p => [{ label: "Edit permission", onSelect: () => editPermission(p) }, { label: "Delete permission", destructive: true,
          onSelect: () => void apply({ op: "permission.delete", key: p.key }, confirmations.permissionDelete()) }]}
        empty={{ title: "No permissions declared" }} />
      {permission ? <PermissionForm key={permission === "new" ? "new-permission" : permission.key} permission={permission} close={() => editPermission(null)} apply={apply} /> : null}
    </Section>
  </>;
}

function RoleForm({ role, permissions, close, apply }: { role: Role | "new"; permissions: Permission[]; close: () => void; apply: Apply }) {
  const [key, setKey] = useState(role === "new" ? "" : role.key);
  const [description, setDescription] = useState(role === "new" ? "" : role.description);
  const [selected, setSelected] = useState(role === "new" ? [] : role.permissions);

  return <Form onSubmit={() => { void apply({ op: "role.upsert", key: key.trim(), description, permissions: selected }); }}>
    {role === "new" ? <TextField label="Role key" value={key} onChange={setKey} /> : <CopyField label="Role key" value={key} />}
    <TextField label="Role description" value={description} onChange={setDescription} />
    {permissions.map(p => <CheckField key={p.key} label={p.key} checked={selected.includes(p.key)} onChange={enabled =>
      setSelected(current => enabled ? [...current, p.key] : current.filter(key => key !== p.key))} />)}
    <Row><Button type="submit" variant="primary" disabled={!key.trim()}>Save role</Button><Button type="button" variant="secondary" onClick={close}>Close</Button></Row>
  </Form>;
}

function PermissionForm({ permission, close, apply }: { permission: Permission | "new"; close: () => void; apply: Apply }) {
  const [key, setKey] = useState(permission === "new" ? "" : permission.key);
  const [description, setDescription] = useState(permission === "new" ? "" : permission.description);

  return <Form onSubmit={() => { void apply({ op: "permission.upsert", key: key.trim(), description }); }}>
    {permission === "new" ? <TextField label="Permission key" value={key} onChange={setKey} placeholder="invoices:read" /> : <CopyField label="Permission key" value={key} />}
    <TextField label="Permission description" value={description} onChange={setDescription} />
    <Row><Button type="submit" variant="primary" disabled={!key.trim()}>Save permission</Button><Button type="button" variant="secondary" onClick={close}>Close</Button></Row>
  </Form>;
}

function RoleManifest({ id, data, after }: { id: string; data: AccessView; after: () => void }) {
  const [manifest, setManifest] = useState("");
  const [prune, setPrune] = useState(false);
  const action = useAction();

  const exportText = JSON.stringify({ accessMode: data.app.accessMode,
    permissions: Object.fromEntries(data.permissions.map(p => [p.key, p.description])),
    roles: Object.fromEntries(data.roles.map(r => [r.key, { description: r.description, permissions: r.permissions, ...(r.scope && { scope: r.scope }) }])) }, null, 2);

  const sync = (dryRun: boolean) => {
    let parsed: { accessMode?: unknown; claim?: unknown };

    try {
      parsed = JSON.parse(manifest);

      if (!isRecord(parsed)) throw Error();
    } catch {
      void action.run(async () => { throw Error("Enter a JSON object for the RBAC manifest."); });

      return;
    }

    const c = confirmations.sync(id, prune, parsed.accessMode === "any_signed_in");
    void action.run(() => apiPost("/rbac", { op: "sync", app: id, manifest: parsed, prune, dryRun, ...(!dryRun && { confirm: c.phrase, confirmPrune: c.confirmPrune,
      ...(Boolean(parsed.claim) && { confirmClaim: "CONFIRM KANBANGER " + id }) }) }),
      dryRun ? { message: "Changes previewed", details: value => <Facts label="Planned changes" value={value} /> }
        : { confirm: { ...c, phrase: undefined,
          question: parsed.claim ? c.question + " This also applies the Kanbanger workspace and invitation policy in the manifest." : c.question }, message: "Roles applied", after });
  };

  return <Section title="Roles as code">
    <details className="nathan-stack"><summary>View as code</summary>
      <CopyField label="Current RBAC manifest" value={exportText} />
      <Prose>Paste the <Code>rbac</Code> object from your <Code>nathan.config.json</Code> to apply permissions and roles.</Prose>
      <AreaField label="RBAC manifest (JSON)" value={manifest} onChange={setManifest} rows={7} />
      <CheckField label="Prune undeclared code-managed roles and permissions" checked={prune} onChange={setPrune} />
      <Row><Button variant="secondary" disabled={!manifest.trim()} onClick={() => sync(true)}>Preview changes</Button>
        <Button variant="primary" disabled={!manifest.trim()} onClick={() => sync(false)}>Apply manifest</Button></Row>
      {action.view}
    </details>
  </Section>;
}

export function DirectoryClient() {
  const action = useAction();
  const [name, setName] = useState("");

  return <Section title="Gatekeeper directory access">
    <Prose>Register a machine client that can read roles, groups and grants with <Code>nathan:directory.read</Code>.</Prose>
    <Form onSubmit={() => {
      const value = name.trim();

      if (value) void action.run(confirm => apiPost("/directory/clients", { name: value, confirm }),
        { confirm: confirmations.directoryClient(value), message: "Directory client registered" });
    }}>
      <TextField label="Client name" value={name} onChange={setName} />
      <Row><Button type="submit" variant="primary" disabled={!name.trim()}>Register directory client</Button></Row>
    </Form>
    {action.view}
  </Section>;
}
