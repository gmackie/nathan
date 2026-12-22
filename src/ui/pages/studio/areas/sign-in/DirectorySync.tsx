import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import * as confirmations from "../../confirmations.ts";
import {
  CheckField, Code, CopyField, Form, GroupPicker, Loaded, Panel, Prose, RecordPage, RefreshButton, ResourceList,
  Row, RowMenu, Section, SelectField, Subsection, TextField, Wizard, useAction, useFields, useLoad, when, type PickedGroup
} from "../../kit.tsx";
import { signInCrumbs, signInHref } from "./links.ts";

// Distinct from every valid SCIM connection ID.
export const DIRECTORY_SOURCES = "@sources";

interface Connection {
  id: string;
  domain: string;
  baseUrl: string;
  enabled: boolean;
  linking: boolean;
  jit: boolean;
  lastSyncAt: number | string | null;
  lastErrorAt: number | string | null;
}

interface Mapping { group: string; groupName: string; refType: string; ref: string }

interface Review { id: string; action: string; email: string; userName?: string; state: string; reason: string; createdAt: number }

interface DirectoryUser { scimId: string; email: string; userName: string; userId: string | null; active: boolean; deleted: boolean }

interface ScimError { resourceType: string; resourceId: string; message: string; createdAt: number }

interface ScimView {
  connection: Connection & { domainVerified: boolean };
  mappings: Mapping[];
  reviews: Review[];
  users: DirectoryUser[];
  errors: ScimError[];
  reviewCounts: Record<string, number>;
  reviewPage: { offset: number; limit: number; total: number };
}

const loadConnections = () => apiGet<{ connections: Connection[] }>("/scim/connections");
const status = (enabled: boolean) => ({ label: enabled ? "Enabled" : "Disabled", variant: enabled ? "success" as const : "neutral" as const });

export async function findDirectories() {
  return (await loadConnections()).connections.map(c => ({ id: c.id, title: c.id, detail: c.domain, href: signInHref("scim", c.id) }));
}

export function DirectorySync() {
  const list = useLoad(loadConnections);
  const [adding, setAdding] = useState(false);

  return <Panel title="Directory sync">
    <ResourceList label="SCIM directory connections" rows={list.data?.connections} error={list.error}
      rowKey={c => c.id} rowHref={c => signInHref("scim", c.id)}
      filter={(c, query) => `${c.id} ${c.domain}`.toLowerCase().includes(query)} actions={<Row>
        <Button variant="primary" onClick={() => setAdding(true)}>Add directory</Button>
        <LinkButton variant="secondary" href={signInHref("scim", DIRECTORY_SOURCES)}>Directory sources</LinkButton>
        <RefreshButton onClick={() => void list.reload()} />
      </Row>} columns={[
        { key: "id", label: "Connection" }, { key: "domain", label: "Email domain" },
        { key: "enabled", label: "Status", render: c => <Badge variant={status(c.enabled).variant}>{status(c.enabled).label}</Badge> },
        { key: "linking", label: "Lifecycle", render: c => c.linking ? "Linked" : "Directory only" },
        { key: "lastSyncAt", label: "Last sync", render: c => when(c.lastSyncAt) }
      ]} empty={{ title: "No SCIM connections", description: "Connect a directory to synchronize its users and groups." }} />
    {adding ? <AddDirectory done={id => {
      setAdding(false);

      if (id) location.hash = signInHref("scim", id);
    }} /> : null}
  </Panel>;
}

interface CreatedDirectory { id: string; baseUrl: string; bearerToken: string }

function AddDirectory({ done }: { done: (id?: string) => void }) {
  const f = useFields({ id: "", domain: "", organizationId: "" });
  const { id, domain, organizationId } = f.values;
  const [created, setCreated] = useState<string>();

  return <Wizard open title="Add SCIM directory" submitLabel="Create disabled connection" resultTitle="Directory created (disabled)"
    doneLabel="Open directory" onClose={saved => done(saved ? created : undefined)} steps={[
      { id: "identity", title: "Directory details", valid: /^[a-z][a-z0-9-]{1,62}$/.test(id.trim()) && Boolean(domain.trim()),
        description: <Prose>{confirmations.scim.create().question}</Prose>, render: () => <>
          <TextField label="Connection ID" placeholder="acme-workforce" {...f.text("id")} />
          <TextField label="Directory email domain" placeholder="acme.example" {...f.text("domain")} />
          <TextField label="Organization ID (optional)" {...f.text("organizationId")} />
        </> }
    ]} onSubmit={async () => {
      const result = await apiPost<CreatedDirectory>("/scim/connections", { id: id.trim(), domain: domain.trim(),
        ...(organizationId.trim() && { organizationId: organizationId.trim() }) });

      setCreated(result.id);

      return result;
    }} result={result => <>
      <Prose>Configure the endpoint and token in your directory provider. Store this token securely before continuing.</Prose>
      <CopyField label="SCIM endpoint" value={result.baseUrl} />
      <CopyField label="Bearer token (shown once)" value={result.bearerToken} />
    </>} />;
}

const REVIEW_FILTERS = {
  "": "All, open first", pending: "Pending", approved: "Approved, awaiting application", applied: "Applied", dismissed: "Dismissed", superseded: "Superseded"
} as const;

export function DirectoryRecord({ id, tab }: { id: string; tab: string | null }) {
  const [filter, setFilter] = useState<keyof typeof REVIEW_FILTERS>("");
  const [offset, setOffset] = useState(0);
  const view = useLoad(() => apiGet<ScimView>("/scim/connection", { id, reviewState: filter, reviewOffset: offset }), [id, filter, offset]);
  const action = useAction();
  const after = () => { void view.reload(); };

  const change = (what: "enable" | "disable" | "rotate") => action.run(confirm => what === "rotate"
    ? apiPost("/scim/rotate", { id, confirm })
    : apiPost("/scim/status", { id, enabled: what === "enable", confirm }), {
      confirm: confirmations.scim.manage(id, what), message: what === "rotate" ? "Bearer token rotated" : what === "enable" ? "Connection enabled" : "Connection disabled",
      secret: what === "rotate", after
    });

  const data = view.data;
  const connection = data?.connection;

  return <RecordPage route={{ area: "sign-in", page: "scim", id }} tab={tab} breadcrumbs={signInCrumbs("scim", "Directory sync")}
    title={id} description={connection?.domain} status={connection ? status(connection.enabled) : undefined}
    actions={connection ? <RowMenu label={`Actions for ${id}`} actions={[
      { label: connection.enabled ? "Disable connection" : "Enable connection", destructive: connection.enabled,
        onSelect: () => void change(connection.enabled ? "disable" : "enable") },
      { label: "Rotate bearer token", destructive: true, onSelect: () => void change("rotate") }
    ]} /> : undefined}
    tabs={data ? [
      { id: "settings", label: "Settings", render: () => <Settings connection={data.connection} after={after} /> },
      { id: "group-mappings", label: "Group mappings", render: () => <GroupMappings id={id} mappings={data.mappings} after={after} /> },
      { id: "reviews", label: "Reviews", render: () => <Reviews id={id} view={data} filter={filter} onFilter={filter => { setOffset(0); setFilter(filter); }}
        onPage={setOffset} after={after} /> },
      { id: "users", label: "Users", render: () => <DirectoryUsers id={id} users={data.users} errors={data.errors} after={after} /> },
      { id: "outbox", label: "Outbox", render: () => <Outbox id={id} /> },
      { id: "activity", label: "Activity", render: () => <RecordActivity id={id} kind="connection" /> }
    ] : undefined}>
    {action.view}
    <Loaded state={view}>{() => null}</Loaded>
  </RecordPage>;
}

function Settings({ connection, after }: { connection: ScimView["connection"]; after: () => void }) {
  const action = useAction();
  const { id } = connection;
  const f = useFields({ linking: connection.linking, jit: connection.jit });
  const { linking, jit } = f.values;

  return <Section title="Lifecycle settings">
    <CopyField label="SCIM endpoint" value={connection.baseUrl} />
    <Prose>{connection.domainVerified ? "Verified" : "Unverified"} domain · Last sync {when(connection.lastSyncAt)} · Last error {when(connection.lastErrorAt)}</Prose>
    <Prose>Directory-only connections stage directory records without changing accounts. Linking requires a verified domain and verified user email.
      Deactivating a linked user ends their sessions and tokens. Administrator changes require review.</Prose>
    <Form onSubmit={() => void action.run(confirm => apiPost("/scim/settings", { id, linking, jit, confirm }),
      { confirm: confirmations.scim.settings(id, linking, jit), message: "Lifecycle settings saved", after })}>
      <CheckField label="Link directory users to Nathan accounts" checked={linking}
        onChange={enabled => f.setValues(settings => ({ linking: enabled, jit: enabled && settings.jit }))} />
      {linking ? <CheckField label="Create accounts just in time for directory users without one" {...f.check("jit")} /> : null}
      <Row><Button type="submit" variant="primary" disabled={linking === connection.linking && jit === connection.jit}>Save lifecycle settings</Button></Row>
    </Form>
    {action.view}
  </Section>;
}

function GroupMappings({ id, mappings, after }: { id: string; mappings: Mapping[]; after: () => void }) {
  const action = useAction();
  const [picked, setPicked] = useState<PickedGroup | null>(null);
  const f = useFields<{ refType: "externalId" | "id"; ref: string }>({ refType: "externalId", ref: "" });
  const canMap = picked !== null && picked.members === 0 && Boolean(f.values.ref.trim());

  const map = () => {
    if (!picked || !canMap) return;
    const group = picked.id;
    const ref = f.values.ref.trim();
    void action.run(confirm => apiPost("/scim/mappings", { op: "map", connection: id, refType: f.values.refType, ref, group, confirm }),
      { confirm: confirmations.scim.map(id, ref, group), message: "Group mapped", after: () => { f.set("ref", ""); setPicked(null); after(); } });
  };

  return <Section title="Group mappings">
    <ResourceList label="Group mappings" rows={mappings} rowKey={row => row.group} filter={(row, q) => `${row.groupName} ${row.group} ${row.ref}`.toLowerCase().includes(q)}
      rowMenu={row => [{ label: "Remove mapping and its memberships", destructive: true,
        onSelect: () => void action.run(confirm => apiPost("/scim/mappings", { op: "unmap", connection: id, group: row.group, confirm }),
          { confirm: confirmations.scim.unmap(row.group), message: "Mapping removed", after }) }]}
      columns={[{ key: "groupName", label: "Nathan group" }, { key: "refType", label: "Reference type" }, { key: "ref", label: "SCIM group reference" }]}
      empty={{ title: "No group mappings" }} />
    <Subsection title="Map a group">
      <Prose>Choose an empty Nathan group. The directory maintains its membership after mapping.</Prose>
      <Form onSubmit={map}>
        <GroupPicker label="Nathan group" value={picked} onChange={setPicked} required />
        <SelectField label="SCIM reference type" value={f.values.refType} onChange={x => f.set("refType", x)}
          options={{ externalId: "Directory external ID", id: "Nathan SCIM ID" }} />
        <TextField label="SCIM group reference" {...f.text("ref")} />
        <Row><Button type="submit" variant="primary" disabled={!canMap}>Map group</Button></Row>
      </Form>
    </Subsection>
    {action.view}
  </Section>;
}

function Reviews({ id, view, filter, onFilter, onPage, after }: { id: string; view: ScimView; filter: keyof typeof REVIEW_FILTERS;
  onFilter: (filter: keyof typeof REVIEW_FILTERS) => void; onPage: (offset: number) => void; after: () => void }) {
  const action = useAction();

  return <Section title="Administrator reviews">
    <SelectField label="Show reviews" value={filter} onChange={onFilter} options={REVIEW_FILTERS} />
    <p className="nathan-text" role="status">{Object.entries(view.reviewCounts).map(([state, count]) => `${count} ${state}`).join(" · ") || "No reviews"}</p>
    <ResourceList label="Administrator reviews" rows={view.reviews} rowKey={r => r.id} paging={{ ...view.reviewPage, onPage }}
      rowMenu={r => r.state === "pending" && r.email ? [
        { label: "Approve", destructive: r.action !== "link", onSelect: () => void action.run(confirm => apiPost("/scim/users", { op: "approve", connection: id, review: r.id, confirm }),
          { confirm: confirmations.scim.approve(r), message: "Review approved", after }) },
        { label: "Dismiss", onSelect: () => void action.run(confirm => apiPost("/scim/users", { op: "dismiss", connection: id, review: r.id, confirm }),
          { confirm: confirmations.scim.dismiss(r), message: "Review dismissed", after }) }
      ] : []} columns={[
        { key: "email", label: "Administrator" }, { key: "userName", label: "Directory user" }, { key: "action", label: "Change" },
        { key: "reason", label: "Reason" }, { key: "state", label: "Status" }, { key: "createdAt", label: "Opened", render: r => when(r.createdAt) }
      ]} empty={{ title: "No reviews in this view" }} />
    {action.view}
  </Section>;
}

function DirectoryUsers({ id, users, errors, after }: { id: string; users: DirectoryUser[]; errors: ScimError[]; after: () => void }) {
  const action = useAction();

  return <Section title="Directory users">
    <ResourceList label="Directory users" rows={users} rowKey={r => r.scimId} filter={(r, query) => `${r.userName} ${r.email ?? ""}`.toLowerCase().includes(query)}
      rowMenu={r => r.userId && r.email ? [
        { label: "Keep active", onSelect: () => void action.run(confirm => apiPost("/scim/users", { op: "keep-active", connection: id, scimId: r.scimId, confirm }),
          { confirm: confirmations.scim.keepActive(r), message: "User kept active", after }) },
        { label: "Unlink", destructive: true, onSelect: () => void action.run(confirm => apiPost("/scim/users", { op: "unlink", connection: id, scimId: r.scimId, confirm }),
          { confirm: confirmations.scim.unlink(r), message: "Directory user unlinked", after }) }
      ] : []} columns={[
        { key: "userName", label: "User" }, { key: "email", label: "Email" }, { key: "scimId", label: "SCIM ID" },
        { key: "active", label: "Directory state", render: r => r.deleted ? "Deleted" : r.active ? "Active" : "Inactive" },
        { key: "userId", label: "Linked", render: r => r.userId ? "Yes" : "No" }
      ]} empty={{ title: "No directory users" }} />
    {action.view}
    {errors.length ? <Subsection title="Recent errors"><ResourceList label="Recent directory errors" rows={errors}
      rowKey={(error) => [error.resourceId, error.createdAt, error.message].join(":")} empty={{ title: "No directory errors" }} columns={[
        { key: "resourceType", label: "Resource type" }, { key: "resourceId", label: "Resource ID" }, { key: "message", label: "Error" },
        { key: "createdAt", label: "Time", render: r => when(r.createdAt) }
      ]} /></Subsection> : null}
  </Section>;
}

interface QueuedChange { kind: string; resourceId: string; seq: number; attempts: number; lastError: string | null; queuedAt: string;
  resource?: { userName?: string; displayName?: string } }

function Outbox({ id }: { id: string }) {
  const queue = useLoad(() => apiGet<{ pending: number; head: QueuedChange[] }>("/scim/outbox", { id }));
  const action = useAction();
  const head = queue.data?.head[0];

  return <Section title="Reconciliation outbox">
    <Prose>Changes are applied in order. Skip a failed change only if you will handle it manually.</Prose>
    {queue.data ? <Prose>{queue.data.pending} queued changes</Prose> : null}
    <ResourceList label="Queued changes" rows={queue.data?.head} error={queue.error} rowKey={r => String(r.seq)}
      actions={<RefreshButton onClick={() => void queue.reload()} label="Refresh outbox" />}
      rowMenu={r => r === head && r.attempts > 0 ? [{ label: "Skip the failing head entry", destructive: true,
        onSelect: () => void action.run(confirm => apiPost("/scim/outbox", { op: "skip", connection: id, kind: r.kind, id: r.resourceId, seq: r.seq, confirm }),
          { confirm: confirmations.scim.skip(r), message: "Outbox entry skipped", after: () => { void queue.reload(); } }) }] : []}
      columns={[
        { key: "resourceId", label: "Resource", render: r => r.resource?.userName ?? r.resource?.displayName ?? <Code>{r.resourceId}</Code> },
        { key: "kind", label: "Type" }, { key: "attempts", label: "Attempts" }, { key: "lastError", label: "Last error" },
        { key: "queuedAt", label: "Queued", render: r => when(r.queuedAt) }
      ]} empty={{ title: "The outbox is empty" }} />
    {action.view}
  </Section>;
}
