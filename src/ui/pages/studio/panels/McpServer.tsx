/** Nathan's own MCP runtime inventory. Remote OAuth registrations remain in Mcp.tsx. */
import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import { AdminClients } from "../areas/mcp/AdminClients.tsx";
import { mcp } from "../confirmations/mcp.ts";
import { Code, CopyField, DataTable, Facts, JsonView, Loaded, Panel, Prose, RefreshButton, Row, Section, TextField, useAction, useLoad, when } from "../kit.tsx";

export const MCP_TABS = { tools: "Tools", clients: "Clients", tasks: "Tasks", events: "Events", resources: "Resources", prompts: "Prompts", capabilities: "Capabilities" } as const;
type Tab = keyof typeof MCP_TABS;
export const mcpWorkspaceTab = (value: string | null): Tab => value && Object.hasOwn(MCP_TABS, value) ? value as Tab : "tools";
export function taskReviewHref(task: { groupId?: unknown; requestId?: unknown }): string | null {
  if (typeof task.groupId !== "string" || !/^[a-z][a-z0-9_-]{0,79}$/.test(task.groupId)) return null;
  const hash = "#/groups/" + encodeURIComponent(task.groupId);
  if (typeof task.requestId !== "string" || !/^nhc_[a-f0-9]{64}$/.test(task.requestId)) return hash;
  return "?" + new URLSearchParams({ approval: task.requestId, approvalGroup: task.groupId }) + hash;
}
export function taskFacts(task: any) {
  const observation = task.observation ?? task.result?.structuredContent ?? {};
  return {
    protocol: String(task.status ?? "unknown"),
    approval: String(task.approvalState ?? observation.state ?? "Not observed"),
    receipt: observation.receipt ? "Native authorization accepted; evaluation queued" : "Not observed",
    target: "Not independently verified"
  };
}
type Inventory = {
  serverInfo: { name: string; version: string; title?: string }; endpoint: string; adminEndpoint?: string; protocolVersions: string[];
  available: boolean; access: { writesAvailable: boolean; writeEnabled: boolean }; transport: Record<string, unknown>;
  tools: any[]; resources: any[]; resourceTemplates: any[]; prompts: any[]; extensions: any[]; capabilities: Record<string, unknown>;
  toolSwitches?: { deployment: { writes: boolean; tasks: boolean; events: boolean } };
};

export function McpServer({ tabId = null }: { tabId?: string | null }) {
  const tab = mcpWorkspaceTab(tabId);
  const server = useLoad(() => apiGet<Inventory>("/mcp/server"));
  return <Panel title="MCP workspace" description="Inspect Nathan's current tools, observation tasks, events, resources, and client capabilities.">
    <Row>{(Object.entries(MCP_TABS) as [Tab, string][]).map(([key, label]) =>
      <LinkButton key={key} href={"#/mcp-server/" + key} variant={tab === key ? "primary" : "secondary"} size="sm" aria-current={tab === key ? "page" : undefined}>{label}</LinkButton>)}</Row>
    <Loaded state={server}>{data => <>
      <Row><Badge variant={data.available ? "success" : "neutral"}>{data.available ? "Server available" : "Server unavailable"}</Badge>
        <RefreshButton onClick={() => void server.reload()} label="Refresh server inventory" /></Row>
      <CopyField label="Admin MCP endpoint" value={data.adminEndpoint ?? data.endpoint} />
      {data.adminEndpoint && data.endpoint !== data.adminEndpoint ? <CopyField label="Existing MCP endpoint" value={data.endpoint} /> : null}
      {tab === "tools" ? <Tools tools={data.tools} deployment={data.toolSwitches?.deployment} onRefresh={() => void server.reload()} /> : null}
      {tab === "clients" ? <AdminClients /> : null}
      {tab === "tasks" ? <Tasks /> : null}
      {tab === "events" ? <Events /> : null}
      {tab === "resources" ? <Resources resources={data.resources} templates={data.resourceTemplates} /> : null}
      {tab === "prompts" ? <Prompts prompts={data.prompts} /> : null}
      {tab === "capabilities" ? <Capabilities data={data} /> : null}
    </>}</Loaded>
    <Prose><a href="#/mcp">Remote MCP authorization</a> manages the other servers that use Nathan for sign-in and consent.</Prose>
  </Panel>;
}

function Tools({ tools, deployment, onRefresh }: { tools: any[]; deployment?: NonNullable<Inventory["toolSwitches"]>["deployment"]; onRefresh: () => void }) {
  const [query, setQuery] = useState("");
  const [selected, setSelected] = useState<string | null>(null);
  const action = useAction();
  const rows = tools.filter(t => [t.name, t.title, t.description].join(" ").toLowerCase().includes(query.toLowerCase()));
  const detail = tools.find(t => t.name === selected);

  const updateSwitch = (tool: { name: string; switchedOff?: boolean }) => {
    const off = !tool.switchedOff;

    return action.run(confirm => apiPost<{ deploymentAllows: boolean }>("/mcp/server/tools", { op: off ? "tool.off" : "tool.restore", name: tool.name, confirm }),
      { confirm: mcp.adminToolSwitch(tool.name, off), message: result => off ? "Tool switched off" : result.deploymentAllows ? "Deployment setting restored" : "Tool remains disabled by the deployment", after: onRefresh });
  };
  return <>
    <Section title="Tool catalog" description="Availability reflects the current server configuration and administrator. Each MCP client is also checked against its OAuth scopes and live session.">
      {deployment ? <><Facts label="Deployment settings" value={deployment} />
        <Prose>Use deployment settings to change writes, tasks and events. Studio can switch a tool off or return it to those settings.</Prose></> : null}
      <TextField label="Search tools" value={query} onChange={setQuery} placeholder="People, groups, approval, client…" />
      <p className="nathan-studio-muted">{rows.length} of {tools.length} tools</p>
      <DataTable label="Nathan MCP tools" rows={rows} rowKey={r => r.name} empty="No tools match your search." columns={[
        { key: "name", label: "Tool", render: r => <><strong>{r.title || r.name}</strong><br /><Code>{r.name}</Code></> },
        { key: "effect", label: "Effect", render: r => <Badge variant={r.annotations?.readOnlyHint ? "neutral" : "warning"}>{r.name === "nathan_approval_watch" ? "Observation task" : r.annotations?.readOnlyHint ? "Read" : "Changes state"}</Badge> },
        { key: "available", label: "Availability", render: r => r.switchedOff ? "Switched off in Studio" : r.available ? "Available" : r.unavailableReason || "Unavailable" },
        { key: "details", label: "", render: r => <Row>
          <Button variant="secondary" size="sm" onClick={() => setSelected(r.name)} aria-label={"Inspect " + r.name}>Inspect</Button>
          {deployment ? <Button variant="ghost" size="sm" disabled={action.outcome.kind === "busy"} onClick={() => void updateSwitch(r)} aria-label={(r.switchedOff ? "Restore " : "Switch off ") + r.name}>
            {r.switchedOff ? "Restore" : "Switch off"}</Button> : null}
        </Row> }
      ]} />
      {action.view}
    </Section>
    {detail ? <Section title={detail.title || detail.name} description={detail.description}>
      <Prose>{detail.name === "nathan_approval_watch" ? "This tool creates monitoring work. It cannot decide or apply the underlying approval." : detail.annotations?.readOnlyHint ? "This tool reads authorized data." : "This tool changes native state and requires its advertised authorization and exact confirmation."}</Prose>
      <details open><summary>Input schema</summary><JsonView value={detail.inputSchema} label="Tool input schema" /></details>
      <details><summary>Structured output schema</summary><JsonView value={detail.outputSchema ?? { description: "See the tool's text result." }} label="Tool output schema" /></details>
      <details><summary>Annotations and client metadata</summary><JsonView value={{ annotations: detail.annotations, _meta: detail._meta }} /></details>
      <Button variant="ghost" size="sm" onClick={() => setSelected(null)}>Close details</Button>
    </Section> : null}
  </>;
}
function Tasks() {
  const [offset, setOffset] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const tasks = useLoad(() => apiGet<any>("/mcp/server/tasks", { offset, limit: 24 }), [offset]);
  const detail = tasks.data?.tasks?.find((t: any) => t.taskId === selected);
  return <Section title="Observation tasks" description="Your tasks across your MCP clients. This page shows saved observations; the owning client refreshes a task with tasks/get.">
    <Loaded state={tasks}>{data => <>
      <Row><Badge variant={data.enabled ? "success" : "neutral"}>{data.enabled ? "Tasks enabled" : "Tasks disabled"}</Badge><RefreshButton onClick={() => void tasks.reload()} label="Refresh tasks" /></Row>
      {!data.enabled ? <Prose>Durable task creation is disabled for this instance. An operator can enable it after the task migration and staging checks are complete.</Prose> : null}
      <DataTable label="Your observation tasks" empty="No retained observation tasks on this page." rows={data.tasks} rowKey={r => r.taskId} columns={[
        { key: "taskId", label: "Task", render: r => <><Code>{r.taskId}</Code><br /><span className="nathan-studio-muted">{r.clientId}</span></> },
        { key: "groupId", label: "Group" },
        { key: "status", label: "Task state", render: r => <Badge variant="neutral">{taskFacts(r).protocol}</Badge> },
        { key: "approval", label: "Approval state", render: r => taskFacts(r).approval },
        { key: "lastUpdatedAt", label: "Last observation", render: r => when(r.observedAt ?? r.lastUpdatedAt) },
        { key: "details", label: "", render: r => <Button variant="secondary" size="sm" onClick={() => setSelected(r.taskId)}>Inspect</Button> }
      ]} />
      <Row><Button variant="secondary" size="sm" disabled={tasks.loading || offset === 0} onClick={() => { setSelected(null); setOffset(Math.max(0, offset - 24)); }}>Previous</Button>
        <Button variant="secondary" size="sm" disabled={tasks.loading || !data.hasMore} onClick={() => { setSelected(null); setOffset(offset + 24); }}>Next</Button></Row>
      {detail ? <TaskDetail task={detail} /> : null}
    </>}</Loaded>
    <Prose>Task completion means monitoring finished. Cancelling monitoring does not cancel an approval or reverse native work.</Prose>
  </Section>;
}
export function TaskDetail({ task }: { task: any }) {
  const facts = taskFacts(task), href = taskReviewHref(task);
  return <div className="nathan-stack">
    <h3 className="nathan-studio-subtitle">Task evidence</h3>
    <DataTable label="Independent task and outcome states" empty="No evidence." rows={[
      { id: "task", fact: "MCP task", state: facts.protocol }, { id: "approval", fact: "Approval record", state: facts.approval },
      { id: "receipt", fact: "Nathan receipt", state: facts.receipt }, { id: "target", fact: "Membership / effective access", state: facts.target }
    ]} columns={[{ key: "fact", label: "Fact" }, { key: "state", label: "Observed state" }]} />
    <p>{task.statusMessage}</p><p className="nathan-studio-muted">Retention: {Math.round(Number(task.ttlMs || 0) / 60000)} minutes from creation. Expired handles are unavailable.</p>
    {href ? <Row><LinkButton href={href} variant="secondary">Open human review</LinkButton></Row> : null}
    <details><summary>Saved task result</summary><Facts value={task} label="Saved task result" /></details>
  </div>;
}
function Events() {
  const [offset, setOffset] = useState(0);
  const [clientId, setClientId] = useState("");
  const [clientInput, setClientInput] = useState("");
  const events = useLoad(() => apiGet<any>("/mcp/server/events", { offset, limit: 24, clientId: clientId || undefined }), [offset, clientId]);
  return <Section title="Event streams" description="Inspect event schemas and retained task changes for your administrator account. The MCP event feed uses separate cursors scoped to each authorized client.">
    <Loaded state={events}>{data => <>
      <Row><Badge variant={data.enabled ? "success" : "neutral"}>{data.enabled ? "Events enabled" : "Events disabled"}</Badge>
        <RefreshButton onClick={() => void events.reload()} label="Refresh event snapshot" /><span className="nathan-studio-muted">Snapshot {when(data.observedAt)}</span></Row>
      <DataTable label="Event type catalog" rows={data.catalog} rowKey={r => r.name} empty="No event types available." columns={[
        { key: "name", label: "Event type", render: r => <Code>{r.name}</Code> },
        { key: "description", label: "Meaning" }, { key: "delivery", label: "Delivery", render: r => (r.delivery || []).join(", ") },
        { key: "schema", label: "Schema", render: r => <details><summary>Inspect</summary><JsonView value={{ inputSchema: r.inputSchema, payloadSchema: r.payloadSchema }} /></details> }
      ]} />
      <form className="nathan-stack" onSubmit={e => { e.preventDefault(); setOffset(0); setClientId(clientInput.trim()); }}>
        <TextField label="Filter your task events by OAuth client ID" value={clientInput} onChange={setClientInput} placeholder="All your clients" />
        <Row><Button type="submit" variant="secondary" size="sm">Apply client filter</Button></Row>
      </form>
      <h3 className="nathan-studio-subtitle">Recent task changes</h3>
      <DataTable label="Recent task event occurrences" rows={data.events} rowKey={r => r.eventId} empty="No retained task events match this page." columns={[
        { key: "timestamp", label: "Time", render: r => when(r.timestamp) },
        { key: "name", label: "Type", render: r => <Code>{r.name}</Code> }, { key: "clientId", label: "Client" },
        { key: "state", label: "Task / approval", render: r => `${r.data?.status ?? "—"} / ${r.data?.approvalState ?? "Not observed"}` },
        { key: "payload", label: "Payload", render: r => <details><summary>Inspect occurrence</summary><Facts value={r} label="Event occurrence" /></details> }
      ]} />
      <Row><Button variant="secondary" size="sm" disabled={events.loading || offset === 0} onClick={() => setOffset(Math.max(0, offset - 24))}>Previous</Button>
        <Button variant="secondary" size="sm" disabled={events.loading || !data.hasMore} onClick={() => setOffset(offset + 24)}>Next</Button></Row>
      <Prose>{data.note || "This is a bounded snapshot of retained history. Refresh authoritative records when an event feed reports a gap."}</Prose>
      <p className="nathan-studio-muted">Polling clients start at the current position with a null cursor. A truncated response requires a fresh authoritative read. Event delivery does not authorize a change.</p>
    </>}</Loaded>
  </Section>;
}
function Resources({ resources, templates }: { resources: any[]; templates: any[] }) {
  return <Section title="Resources and templates" description="Authorized reads, the embedded People review App, and digest-bound workflow instructions. Resource contents retain the caller's access checks.">
    <DataTable label="MCP resources" rows={resources} rowKey={r => r.uri} empty="No resources available." columns={[
      { key: "uri", label: "URI", render: r => <Code>{r.uri}</Code> }, { key: "description", label: "Contents" }, { key: "mimeType", label: "Media type" }
    ]} />
    <DataTable label="MCP resource templates" rows={templates} rowKey={r => r.uriTemplate} empty="No resource templates available." columns={[
      { key: "uriTemplate", label: "Template", render: r => <Code>{r.uriTemplate}</Code> }, { key: "title", label: "Purpose" }, { key: "mimeType", label: "Media type" }
    ]} />
  </Section>;
}
function Prompts({ prompts }: { prompts: any[] }) {
  return <Section title="Guided workflows" description="Prompts help a client explain current governance or prepare a browser review. Loading a prompt grants no authority.">
    <DataTable label="MCP prompts" rows={prompts} rowKey={r => r.name} empty="No prompts available." columns={[
      { key: "name", label: "Prompt", render: r => <><strong>{r.title}</strong><br /><Code>{r.name}</Code></> },
      { key: "description", label: "Purpose" }, { key: "arguments", label: "Arguments", render: r => <Facts value={r.arguments} label="Prompt arguments" empty="None" /> }
    ]} />
  </Section>;
}
const EXTENSION_LABELS: Record<string, string> = {
  "io.modelcontextprotocol/ui": "MCP Apps · stable", "io.modelcontextprotocol/skills": "Skills · beta",
  "io.modelcontextprotocol/tasks": "Tasks · beta", "io.modelcontextprotocol/events": "Events · beta"
};
function Capabilities({ data }: { data: Inventory }) {
  return <>
    <Section title="Protocol and compatibility">
      <p><strong>{data.serverInfo.title || data.serverInfo.name}</strong> · {data.serverInfo.version}</p>
      <p>Protocol versions: {data.protocolVersions.join(", ")}</p>
      <DataTable label="Native MCP extensions" rows={data.extensions} rowKey={r => r.id} empty="No extensions available." columns={[
        { key: "id", label: "Extension", render: r => <><strong>{EXTENSION_LABELS[r.id] || r.id}</strong><br /><Code>{r.id}</Code></> },
        { key: "enabled", label: "Instance state", render: r => <Badge variant={r.enabled ? "success" : "neutral"}>{r.enabled ? "Enabled" : "Disabled"}</Badge> },
        { key: "client", label: "Client requirement", render: r => r.requiresClientCapability ? "Client support and negotiation" : "Discover server support" },
        { key: "settings", label: "Settings", render: r => <details><summary>Inspect</summary><Facts value={r} label="Extension settings" /></details> }
      ]} />
      <Prose>Current clients use per-request discovery and metadata. Legacy 2025 clients retain tools, resources, prompts and structured/text results. Durable Tasks, typed Events, and Skills methods use the current protocol.</Prose>
      {data.available ? <p><a href="/mcp/server-card" target="_blank" rel="noreferrer">Server Card</a> supplies public connection metadata. The authenticated runtime catalog determines available operations.</p>
        : <p>Public Server Card discovery is unavailable while this administrator MCP surface is disabled.</p>}
      <details><summary>Advertised capabilities and transport</summary><JsonView value={{ capabilities: data.capabilities, transport: data.transport }} /></details>
    </Section>
    <Section title="Extension boundaries">
      <DataTable label="Other extension and transport support" empty="No boundaries." rows={[
        { id: "auth", feature: "Client credentials / enterprise managed authorization", status: "Not enabled for this human administrator server" },
        { id: "delivery", feature: "Event push, webhook and subscription streams", status: "Polling delivery only" },
        { id: "inputs", feature: "Elicitation and mid-task client input", status: "No outstanding input requests in observation tasks" },
        { id: "experimental", feature: "Interceptors, variants, extra annotations, uploads and filesystems", status: "Not advertised; require an implemented, version-pinned use case" },
        { id: "deprecated", feature: "Sampling, roots and logging", status: "Deprecated in the current protocol; not advertised" }
      ]} columns={[{ key: "feature", label: "Feature" }, { key: "status", label: "Current behavior" }]} />
      <Prose>Human approval stays in Nathan's authenticated browser workflow. An App, task, OAuth scope, or elicitation response cannot supply that approval.</Prose>
    </Section>
  </>;
}
