import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { isPermissionKey } from "../../../../../shared/policy.mjs";
import { isReservedScope } from "../../../../../shared/mcp-scopes.mjs";
import { apiGet, apiPost } from "../../api.ts";
import { mcp } from "../../confirmations/mcp.ts";
import { AreaField, CheckField, Code, Facts, Prose, ResourceList, Row, ScopePicker, Section, TextField,
  useAction, useFields, type PickedScope } from "../../kit.tsx";
import { CatalogDialog } from "./CatalogDialog.tsx";
import { ConsentPreview, type ConsentDraft } from "./ConsentPreview.tsx";
import { editedFields, selectedScopes, type McpDetail, type McpScope } from "./model.ts";

const validScope = (value: string) => isPermissionKey(value) && !isReservedScope(value);

const scopeMetadata = ({ scope, label, description, group, requires, sensitive, adminOnly }: McpScope) =>
  ({ label: label === scope ? "" : label, description, group, requires, sensitive, adminOnly });

interface Alias { name: string; scopes: string[] }

type Editor = { kind: "scope"; scope?: McpScope } | { kind: "alias"; alias?: Alias } | { kind: "full" };

export function Scopes({ detail, onChange }: { detail: McpDetail; onChange: () => void }) {
  const { server, scopes, full, aliases } = detail;
  const [editor, setEditor] = useState<Editor | null>(null);
  const action = useAction();
  const busy = action.outcome.kind === "busy";
  const closeEditor = () => setEditor(null);

  const remove = async (scope: McpScope) => {
    const overview = await apiGet<{ roles: { key: string; permissions: string[] }[] }>("/rbac", { app: server.app }).catch(() => null);
    const roles = overview?.roles.filter(role => role.permissions.includes(scope.scope)).map(role => role.key);
    const count = (items: string[]) => items.length ? `${items.length} (${items.slice(0, 8).join(", ")}${items.length > 8 ? ", …" : ""})` : "0";

    const impact = [roles ? "Application roles using this scope: " + count(roles) : "Affected application roles could not be listed.",
      "Tools on this server using this scope: " + count(scope.tools) + ". Tools on other servers for this application may also be affected."].join("\n");

    type DeletedScope = { roles: string[]; toolsBlocked: { server: string; tool: string }[] };

    await action.run(confirm => apiPost<DeletedScope>("/mcp/servers/scopes", { op: "scope.delete", identifier: server.identifier, scope: scope.scope, confirm }),
      { confirm: mcp.scopeDelete(server.identifier, scope.scope, impact), message: "Scope deleted", after: onChange,
        details: result => <Facts label="Scope deletion impact" value={{ roles: result.roles, toolsAffected: result.toolsBlocked.map(tool => tool.tool + " on " + tool.server) }}
          empty="No roles or tools were using this scope." /> });
  };

  const removeAlias = (alias: Alias) => action.run(confirm => apiPost("/mcp/servers/scopes", { op: "alias.remove", identifier: server.identifier, alias: alias.name, confirm }),
    { confirm: mcp.aliasRemove(server.identifier, alias.name), message: "Alias deleted", after: onChange });

  return <>
    <Section title="Scopes" description="Scopes are this application’s permissions. Assign them to roles from Applications.">
      <ResourceList label="Scopes" rows={scopes} rowKey={s => s.scope}
        filter={(s, q) => [s.scope, s.label, s.group, s.description].some(text => text.toLowerCase().includes(q))}
        columns={[
          { key: "scope", label: "Scope", render: s => <><strong>{s.label}</strong>{s.label !== s.scope ? <><br /><Code>{s.scope}</Code></> : null}</> },
          { key: "group", label: "Consent group" },
          { key: "restrictions", label: "Restrictions", render: s => s.adminOnly ? <Badge variant="warning">Administrator only</Badge>
            : s.sensitive ? <Badge variant="warning">Sensitive</Badge> : "—" },
          { key: "requires", label: "Also grants", render: s => s.requires.length ? <Code>{s.requires.join(", ")}</Code> : "—" },
          { key: "tools", label: "Used by tools", render: s => s.tools.length ? <Code>{s.tools.join(", ")}</Code> : "—" }
        ]}
        onRowClick={scope => setEditor({ kind: "scope", scope })}
        rowMenu={scope => [{ label: "Edit scope", onSelect: () => setEditor({ kind: "scope", scope }) },
          { label: "Delete scope", destructive: true, disabled: busy, onSelect: () => void remove(scope) }]}
        actions={<Button variant="primary" onClick={() => setEditor({ kind: "scope" })}>Add scope</Button>}
        empty={{ title: "No scopes", description: "Create a permission before mapping it to a tool." }} />
      <ConsentPreview key={server.updatedAt} identifier={server.identifier} available={scopes} />
    </Section>
    <Section title="Aliases" description="An alias lets clients request several non-sensitive scopes by one name.">
      <ResourceList label="Scope aliases" rows={Object.entries(aliases).map(([name, scopes]): Alias => ({ name, scopes }))} rowKey={alias => alias.name}
        columns={[{ key: "name", label: "Alias", render: alias => <Code>{alias.name}</Code> }, { key: "scopes", label: "Scopes" }]}
        onRowClick={alias => setEditor({ kind: "alias", alias })}
        rowMenu={alias => [{ label: "Edit alias", onSelect: () => setEditor({ kind: "alias", alias }) },
          { label: "Delete alias", destructive: true, disabled: busy, onSelect: () => void removeAlias(alias) }]}
        actions={<Button variant="secondary" onClick={() => setEditor({ kind: "alias" })}>Add alias</Button>} empty={{ title: "No aliases" }} />
    </Section>
    <Section title="Full access marker" description="When a person selects Full access, the connection gets all their current and future non-sensitive scopes for this server.">
      <Row><Prose>{full ? <Code>{full}</Code> : "No marker configured"}</Prose>
        <Button variant="secondary" onClick={() => setEditor({ kind: "full" })}>{full ? "Edit marker" : "Set marker"}</Button></Row>
    </Section>
    {action.view}
    {editor?.kind === "scope" ? <ScopeEditor detail={detail} current={editor.scope} onClose={closeEditor} onChange={onChange} /> : null}
    {editor?.kind === "alias" ? <AliasEditor detail={detail} current={editor.alias} onClose={closeEditor} onChange={onChange} /> : null}
    {editor?.kind === "full" ? <FullAccessEditor detail={detail} onClose={closeEditor} onChange={onChange} /> : null}
  </>;
}

interface EditorProps { detail: McpDetail; onClose: () => void; onChange: () => void }

function ScopeEditor({ current, detail, onClose, onChange }: EditorProps & { current?: McpScope }) {
  const { identifier } = detail.server;

  const fields = useFields({ scope: current?.scope ?? "", label: current?.label === current?.scope ? "" : current?.label ?? "",
    description: current?.description ?? "", group: current?.group ?? "", sensitive: current?.sensitive ?? false, adminOnly: current?.adminOnly ?? false });

  const [requires, setRequires] = useState<PickedScope[]>(() => selectedScopes(current?.requires ?? [], detail.scopes));
  const action = useAction();
  const scope = fields.values.scope.trim();
  const label = fields.values.label.trim();
  const description = fields.values.description.trim();
  const group = fields.values.group.trim() || "general";
  const adminOnly = fields.values.adminOnly;
  const alwaysSensitive = detail.limits.sensitiveScopes?.includes(scope) ?? false;
  const sensitive = alwaysSensitive || fields.values.sensitive || adminOnly;
  const metadata = { label, description, group, sensitive, adminOnly, requires: requires.map(r => r.scope) };

  const valid = (current || validScope(scope) && !detail.scopes.some(s => s.scope === scope)) && label.length <= 80 && description.length <= 300
    && /^[a-z][a-z0-9_-]{0,39}$/.test(group) && requires.length <= 20;

  const changed = current ? editedFields(scopeMetadata(current), metadata) : metadata;

  const save = () => {
    const relaxed = (current?.sensitive && !sensitive) || (current?.adminOnly && !adminOnly);
    void action.run(confirm => apiPost("/mcp/servers/scopes", { op: current ? "scope.update" : "scope.create", identifier, scope, ...changed,
      ...(relaxed && { confirm }) }), { confirm: relaxed ? mcp.scopeRelax(identifier, scope) : undefined,
      message: current ? "Scope updated" : "Scope created", after: () => { onChange(); onClose(); } });
  };

  const draft: ConsentDraft = { scopes: { ...Object.fromEntries(detail.scopes.filter(s => s.hasMetadata).map(s => [s.scope, scopeMetadata(s)])),
    [scope]: metadata }, ...(!current && { permissions: { [scope]: "" } }) };

  return <CatalogDialog title={current ? "Edit scope" : "Add scope"} description={current ? scope : "Create an application permission and its consent text."}
    busy={action.outcome.kind === "busy"} valid={Boolean(valid) && Object.keys(changed).length > 0} onClose={onClose} onSubmit={save}>
    {!current ? <TextField label="Scope key" placeholder="notes:read" {...fields.text("scope")} description="Use lowercase letters, with colons between segments." /> : null}
    <TextField label="Consent label" {...fields.text("label")} description="Up to 80 characters. Defaults to the scope key." />
    <AreaField label="Consent description" rows={2} {...fields.text("description")} description="One sentence of up to 300 characters." />
    <TextField label="Consent group" placeholder="general" {...fields.text("group")} />
    <ScopePicker server={identifier} label="Also grant these scopes when held" options={detail.scopes.filter(s => !s.sensitive && s.scope !== scope)} value={requires} onChange={setRequires} />
    <CheckField label="Administrators only" {...fields.check("adminOnly")} />
    {alwaysSensitive ? <Prose>This scope must be selected individually.</Prose>
      : adminOnly ? <Prose>Administrator-only scopes must be selected individually.</Prose>
      : <CheckField label="Sensitive · require individual consent" {...fields.check("sensitive")} />}
    {valid ? <ConsentPreview identifier={identifier} draft={draft}
      available={[...detail.scopes.filter(s => s.scope !== scope), { scope, ...metadata }]} /> : null}
    {action.view}
  </CatalogDialog>;
}

function AliasEditor({ current, detail, onClose, onChange }: EditorProps & { current?: Alias }) {
  const [name, setName] = useState(current?.name ?? "");
  const [selected, setSelected] = useState<PickedScope[]>(() => selectedScopes(current?.scopes ?? [], detail.scopes));
  const action = useAction();
  const identifier = detail.server.identifier;
  const alias = name.trim();
  const valid = Boolean(current) || validScope(alias) && !Object.hasOwn(detail.aliases, alias) && alias !== detail.full && !detail.scopes.some(s => s.scope === alias);

  return <CatalogDialog title={current ? "Edit alias" : "Add alias"} description={current?.name ?? "Group the scopes a client can request together."}
    busy={action.outcome.kind === "busy"} valid={valid && selected.length > 0} onClose={onClose}
    onSubmit={() => void action.run(() => apiPost("/mcp/servers/scopes", { op: "alias.set", identifier, alias, scopes: selected.map(s => s.scope) }),
      { message: current ? "Alias updated" : "Alias created", after: () => { onChange(); onClose(); } })}>
    {!current ? <TextField label="Alias name" placeholder="notes:basic" value={name} onChange={setName} /> : null}
    <ScopePicker server={identifier} label="Scopes in this alias" options={detail.scopes.filter(s => !s.sensitive)} value={selected} onChange={setSelected} />
    {action.view}
  </CatalogDialog>;
}

function FullAccessEditor({ detail, onClose, onChange }: EditorProps) {
  const [value, setValue] = useState(detail.full ?? "");
  const action = useAction();
  const identifier = detail.server.identifier;
  const full = value.trim() || null;
  const valid = full !== detail.full && (full === null || validScope(full) && !Object.hasOwn(detail.aliases, full) && !detail.scopes.some(s => s.scope === full));

  return <CatalogDialog title="Full access marker" description="Choose a new scope name. Clear the field to remove the existing marker."
    busy={action.outcome.kind === "busy"} valid={valid} onClose={onClose}
    onSubmit={() => void action.run(confirm => apiPost("/mcp/servers/scopes", { op: "full.set", identifier, full, ...(detail.full && { confirm }) }),
      { confirm: detail.full ? mcp.fullChange(identifier) : undefined, message: "Full access marker updated", after: () => { onChange(); onClose(); } })}>
    <TextField label="Marker" placeholder="notes:full" value={value} onChange={setValue} />
    {action.view}
  </CatalogDialog>;
}
