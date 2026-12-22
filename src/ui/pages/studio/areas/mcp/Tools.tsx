import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { isToolName } from "../../../../../shared/mcp-tools.mjs";
import { apiPost } from "../../api.ts";
import { mcp } from "../../confirmations/mcp.ts";
import { AreaField, CheckField, Code, Notice, Prose, ResourceList, Row, ScopePicker, Section, SelectField, TextField,
  useAction, useFields, when, type PickedScope, type RecordStatus } from "../../kit.tsx";
import { CatalogDialog } from "./CatalogDialog.tsx";
import { ToolImport } from "./ToolImport.tsx";
import { editedFields, selectedScopes, type McpDetail, type McpEffect, type McpTool } from "./model.ts";

export const TOOL_STATES: Record<McpTool["state"], RecordStatus> = {
  ok: { label: "On", variant: "success" },
  off: { label: "Off", variant: "neutral" },
  unmapped: { label: "Needs a scope", variant: "warning" },
  missing_scope: { label: "Scope missing", variant: "warning" },
  unavailable: { label: "Unavailable", variant: "warning" }
};

const EFFECTS: Record<McpEffect, string> = { read: "Read", write: "Write", destructive: "Destructive" };

type Editor = { tool?: McpTool; suggestion?: string };

export function GateState({ detail }: { detail: McpDetail }) {
  const { enforcement } = detail;
  const title = enforcement.enabled ? "Tool rules are on · gate unverified" : "Tool rules are off";

  const observed = enforcement.gate === "recent" ? "A recent gate check-in was reported."
    : enforcement.gate === "stale" ? "The last reported gate check-in is stale." : "No gate check-in has been reported yet.";

  return <Notice title={title} tone={enforcement.enabled ? "alert" : "default"}>
    {observed} {enforcement.enabled ? "Verify that the app routes every MCP request through the Nathan SDK gate." : "The app’s own scope checks control tool access."}
  </Notice>;
}

export function Tools({ detail, onChange }: { detail: McpDetail; onChange: () => void }) {
  const [editor, setEditor] = useState<Editor | null>(null);
  const [importing, setImporting] = useState(false);
  const action = useAction();
  const busy = action.outcome.kind === "busy";
  const { identifier } = detail.server;
  const { tools, served, enforcement, catalog } = detail;
  const atLimit = detail.limits.tools <= tools.length;

  const switchTool = (tool: McpTool) => {
    const enabled = !tool.enabled;

    return action.run(() => apiPost("/mcp/servers/tools", { op: "tool.update", identifier, name: tool.name, enabled }),
      { confirm: mcp.toolSwitch(tool.name, enabled, enforcement.enabled), message: enabled ? "Tool switched on" : "Tool switched off", after: onChange });
  };

  const remove = (tool: McpTool) => action.run(confirm => apiPost("/mcp/servers/tools", { op: "tool.delete", identifier, name: tool.name, confirm }),
    { confirm: mcp.toolDelete(identifier, tool.name, enforcement.enabled), message: "Tool deleted", after: onChange });

  const toggleRules = () => {
    const enabled = !enforcement.enabled;
    const denied = served.notInCatalog;
    const blocked = catalog.off + catalog.unmapped + catalog.missingScope + catalog.unavailable;

    const impact = [blocked ? `${blocked} catalogued tools would be blocked.` : tools.length ? "Every catalogued tool is on and mapped to existing scopes." : "The catalog is empty. The gate would deny every tool.",
      denied.length ? `${denied.length} reported tool names would be denied: ${denied.slice(0, 8).join(", ")}${denied.length > 8 ? ", …" : ""}.`
        : "No uncatalogued tool names have been reported yet.",
      "Verify that the app uses the gate before relying on these rules."].join("\n");

    void action.run(confirm => apiPost("/mcp/servers/tools", { op: "enforcement.set", identifier, enabled, confirm }),
      { confirm: mcp.enforcement(identifier, enabled, impact), message: enabled ? "Tool rules turned on" : "Tool rules turned off", after: onChange });
  };

  return <>
    <Section title="Tool rules">
      <GateState detail={detail} />
      <Row><Button variant="secondary" disabled={busy} onClick={toggleRules}>{enforcement.enabled ? "Turn off tool rules" : "Turn on tool rules"}</Button>
        {enforcement.gateSeenAt ? <span className="nathan-studio-muted">Last check-in {when(enforcement.gateSeenAt)}</span> : null}</Row>
    </Section>
    <Section title="Tools">
      <ResourceList label="Tools" rows={tools} rowKey={t => t.name}
        filter={(t, q) => [t.name, t.title, t.description, ...t.scopes].some(s => s.toLowerCase().includes(q))}
        columns={[
          { key: "name", label: "Tool", render: t => t.title && t.title !== t.name ? <><strong>{t.title}</strong><br /><Code>{t.name}</Code></> : <Code>{t.name}</Code> },
          { key: "effect", label: "Effect", render: t => EFFECTS[t.effect] },
          { key: "scopes", label: "Required scopes", render: t => t.scopes.length ? <Code>{t.scopes.join(", ")}</Code> : "—" },
          { key: "state", label: "State", render: t => <><Badge variant={TOOL_STATES[t.state].variant}>{TOOL_STATES[t.state].label}</Badge>
            {t.missingScopes.length ? <p className="nathan-studio-muted">Missing {t.missingScopes.join(", ")}</p> : null}</> }
        ]}
        onRowClick={tool => setEditor({ tool })}
        rowMenu={tool => [{ label: "Edit tool and scopes", onSelect: () => setEditor({ tool }) },
          { label: tool.enabled ? "Switch off" : "Switch on", disabled: busy, onSelect: () => void switchTool(tool) },
          { label: "Delete tool", destructive: true, disabled: busy, onSelect: () => void remove(tool) }]}
        actions={<>
          <Button variant="primary" disabled={atLimit} onClick={() => setEditor({})}>Add tool</Button>
          <Button variant="secondary" onClick={() => setImporting(true)}>Import from manifest</Button>
        </>}
        empty={{ title: "No tools", description: "Add the tools served by this application and choose the scopes each one requires." }} />
      {atLimit ? <Prose>The catalog holds up to {detail.limits.tools} tools.</Prose> : null}
    </Section>
    {served.notInCatalog.length ? <Section title="Suggested tools" description="These names were reported to Nathan. Check them against the app before adding a tool.">
      <ResourceList label="Suggested tools" rows={served.notInCatalog.map(name => ({ name }))} rowKey={r => r.name}
        columns={[{ key: "name", label: "Reported name", render: r => <Code>{r.name}</Code> },
          { key: "add", label: "", render: r => <Button variant="secondary" size="sm" disabled={atLimit} onClick={() => setEditor({ suggestion: r.name })}>Add</Button> }]}
        empty={{ title: "No suggestions" }} />
      <Row><Button variant="ghost" size="sm" disabled={busy} onClick={() => void action.run(() => apiPost("/mcp/servers/tools", { op: "served.clear", identifier }),
        { message: "Reported names cleared", after: onChange })}>Clear reported names</Button></Row>
    </Section> : null}
    {action.view}
    {editor ? <ToolEditor detail={detail} tool={editor.tool} suggestion={editor.suggestion} onChange={onChange} onClose={() => setEditor(null)} /> : null}
    {importing ? <ToolImport identifier={identifier} onClose={() => setImporting(false)} onChange={onChange} /> : null}
  </>;
}

function ToolEditor({ detail, tool, suggestion, onClose, onChange }: {
  detail: McpDetail; tool?: McpTool; suggestion?: string; onClose: () => void; onChange: () => void;
}) {
  const { identifier } = detail.server;

  const fields = useFields({ name: tool?.name ?? suggestion ?? "", title: tool?.title ?? "", description: tool?.description ?? "",
    effect: tool?.effect ?? "read", enabled: tool?.enabled ?? true });

  const [scopes, setScopes] = useState<PickedScope[]>(() => selectedScopes(tool?.scopes ?? [], detail.scopes));
  const action = useAction();
  const name = fields.values.name.trim();
  const title = fields.values.title.trim();
  const description = fields.values.description.trim();
  const { effect, enabled } = fields.values;

  const valid = (tool || isToolName(name) && !detail.tools.some(t => t.name === name)) && title.length <= detail.limits.toolTitle
    && description.length <= detail.limits.toolDescription && scopes.length <= detail.limits.toolScopes;

  const fieldsToSave = { title, description, effect, enabled, scopes: scopes.map(s => s.scope) };

  const changed = tool ? editedFields({ title: tool.title, description: tool.description, effect: tool.effect, enabled: tool.enabled, scopes: tool.scopes }, fieldsToSave)
    : fieldsToSave;

  const save = () => action.run(() => apiPost("/mcp/servers/tools", { op: tool ? "tool.update" : "tool.create", identifier,
    name, ...changed }),
    { message: tool ? "Tool updated" : "Tool created", after: () => { onChange(); onClose(); } });

  return <CatalogDialog title={tool ? "Edit tool" : "Add tool"} description={tool ? tool.name : "Use the exact tool name your application serves."}
    busy={action.outcome.kind === "busy"} valid={Boolean(valid) && Object.keys(changed).length > 0} onClose={onClose} onSubmit={() => void save()}>
    {!tool ? <TextField label="Tool name" placeholder="notes_list" {...fields.text("name")} description="Letters, digits, dot, dash and underscore." /> : null}
    <TextField label="Title" {...fields.text("title")} />
    <AreaField label="Description" rows={2} {...fields.text("description")} />
    <SelectField label="Effect" options={EFFECTS} value={effect} onChange={value => fields.set("effect", value)} />
    <ScopePicker server={identifier} options={detail.scopes} label="Required scopes" value={scopes} onChange={setScopes}
      description={`The client needs every selected scope. Select up to ${detail.limits.toolScopes}.`} />
    {!scopes.length ? <Prose>Tools without a scope are denied while tool rules are on.</Prose> : null}
    <CheckField label="Tool is on" {...fields.check("enabled")} />
    {action.view}
  </CatalogDialog>;
}
