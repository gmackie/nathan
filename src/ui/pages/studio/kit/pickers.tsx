/**
 * Pickers: choose a record that already exists instead of typing its ID. Each one searches a
 * Studio API read that exists today, so it shows only what the administrator may see and adds no
 * route.
 *
 *   const [app, setApp] = useState<PickedApplication | null>(null);
 *   <ApplicationPicker label="Application" value={app} onChange={setApp} />        GET /apps
 *   <PersonPicker label="Person" value={person} onChange={setPerson} />             GET /directory/people?q=
 *   <GroupPicker label="Group" value={group} onChange={setGroup} />                 GET /groups?search=
 *   <RolePicker label="Role" app={app?.id} value={role} onChange={setRole} />       GET /rbac?app=
 *   <ScopePicker label="Scopes" server={serverId} value={scopes} onChange={setScopes} />   GET /mcp (several scopes)
 *
 * `value` is the chosen record (or null), not a bare ID, so the field can show its name; send
 * `value.id` (`value.key` for a role) to the API. Every picker takes `description`, `placeholder`,
 * `required` and `disabled`. A picker whose parent is not chosen yet (RolePicker without `app`,
 * ScopePicker without `server`) is disabled and says what to choose first.
 *
 * Keyboard: type to search, the arrow keys move, Enter chooses, Escape closes. A read that fails
 * is shown under the field with the usual way to recover.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Combobox } from "@cloudflare/kumo/components/combobox";
import { apiGet } from "../api.ts";
import { ErrorBanner } from "./base.tsx";

interface FieldProps {
  label: string;
  description?: ReactNode;
  placeholder?: string;
  required?: boolean;
  disabled?: boolean;
}

export interface PickerProps<T> extends FieldProps {
  value: T | null;
  onChange: (value: T | null) => void;
}

interface Source<T> {
  /** The rows for a query. A source that ignores the query is filtered here instead. */
  load: (query: string) => Promise<T[]>;
  /** True when `load` searches on the server; false loads once and filters in the browser. */
  remote: boolean;
  /** Reloads when it changes (the parent record of a dependent picker). */
  scope?: string;
  key: (item: T) => string;
  name: (item: T) => string;
  detail?: (item: T) => string | null | undefined;
  /** Extra text the in-browser filter matches. */
  words?: (item: T) => string;
  empty: string;
}

function useItems<T>(source: Source<T>, enabled: boolean) {
  const [query, setQuery] = useState("");
  const [items, setItems] = useState<T[]>([]);
  const [error, setError] = useState<Error | null>(null);
  const [loading, setLoading] = useState(false);
  const latest = useRef(source);
  latest.current = source;
  const wanted = source.remote ? query.trim() : "";
  useEffect(() => {
    if (!enabled) { setItems([]); setError(null); return; }
    let current = true;
    setLoading(true);
    const timer = setTimeout(() => {
      latest.current.load(wanted)
        .then(rows => { if (current) { setItems(rows); setError(null); } })
        .catch(e => { if (current) { setItems([]); setError(e instanceof Error ? e : new Error("Could not load the list.")); } })
        .finally(() => { if (current) setLoading(false); });
    }, wanted ? 200 : 0);
    return () => { current = false; clearTimeout(timer); };
  }, [wanted, enabled, source.scope]);
  return { items, error, loading, setQuery };
}

const matches = <T,>(source: Source<T>) => (item: T, query: string): boolean => {
  const q = query.trim().toLowerCase();
  return !q || [source.name(item), source.detail?.(item) ?? "", source.words?.(item) ?? "", source.key(item)].join(" ").toLowerCase().includes(q);
};

function PickerItem<T>({ item, source }: { item: T; source: Source<T> }) {
  const detail = source.detail?.(item);
  return <Combobox.Item value={item}>
    <span className="nathan-studio-picker-item"><span>{source.name(item)}</span>{detail ? <small className="nathan-studio-muted">{detail}</small> : null}</span>
  </Combobox.Item>;
}

function Picker<T>({ source, value, onChange, label, description, placeholder, required, disabled, blocked }:
  PickerProps<T> & { source: Source<T>; blocked?: string }) {
  const off = Boolean(disabled || blocked);
  const { items, error, loading, setQuery } = useItems(source, !off);
  return (
    <div className="nathan-stack-tight nathan-studio-picker">
      <Combobox<T> label={label} required={required} description={blocked ?? description} disabled={off} items={items} value={value}
        onValueChange={v => onChange((v as T | null) ?? null)} onInputValueChange={v => setQuery(v)}
        filter={source.remote ? null : matches(source)} itemToStringLabel={source.name} itemToStringValue={source.key}
        isItemEqualToValue={(a, b) => source.key(a) === source.key(b)}>
        <Combobox.TriggerInput placeholder={placeholder ?? "Search"} clearLabel={"Clear " + label} showOptionsLabel={"Show " + label + " options"} />
        <Combobox.Content>
          <Combobox.Empty>{loading ? "Searching…" : error ? "The list could not be loaded." : source.empty}</Combobox.Empty>
          <Combobox.List>{(item: T) => <PickerItem key={source.key(item)} item={item} source={source} />}</Combobox.List>
        </Combobox.Content>
      </Combobox>
      {error ? <div role="alert"><ErrorBanner error={error} /></div> : null}
    </div>
  );
}

// ---- Applications -------------------------------------------------------------------------------

export interface PickedApplication { id: string; hostname: string; enabled: boolean }

const applications: Source<PickedApplication> = {
  remote: false,
  load: async () => (await apiGet<{ applications: any[] }>("/apps")).applications
    .map(a => ({ id: String(a.id), hostname: String(a.hostname ?? ""), enabled: a.enabled === true || a.enabled === 1 })),
  key: a => a.id, name: a => a.id, detail: a => a.hostname + (a.enabled ? "" : " · disabled"), empty: "No applications match."
};

export function ApplicationPicker(props: PickerProps<PickedApplication>) {
  return <Picker {...props} source={applications} placeholder={props.placeholder ?? "Search applications"} />;
}

// ---- People -------------------------------------------------------------------------------------

export interface PickedPerson { id: string; name: string; email: string }

const people: Source<PickedPerson> = {
  remote: true,
  load: async q => (await apiGet<{ people: any[] }>("/directory/people", { q: q || undefined, limit: 8 })).people
    .map(p => ({ id: String(p.id), name: String(p.name || p.email), email: String(p.email) })),
  key: p => p.id, name: p => p.name, detail: p => p.name === p.email ? null : p.email, empty: "No people match."
};

export function PersonPicker(props: PickerProps<PickedPerson>) {
  return <Picker {...props} source={people} placeholder={props.placeholder ?? "Search by name or email"} />;
}

// ---- Groups -------------------------------------------------------------------------------------

export interface PickedGroup { id: string; name: string; members: number }

const groups: Source<PickedGroup> = {
  remote: true,
  load: async q => (await apiGet<{ groups: any[] }>("/groups", { search: q.slice(0, 100) || undefined })).groups.slice(0, 20)
    .map(g => ({ id: String(g.id), name: String(g.name || g.id), members: Number(g.members ?? 0) })),
  key: g => g.id, name: g => g.name, detail: g => g.id + " · " + g.members + (g.members === 1 ? " member" : " members"), empty: "No groups match."
};

export function GroupPicker(props: PickerProps<PickedGroup>) {
  return <Picker {...props} source={groups} placeholder={props.placeholder ?? "Search groups"} />;
}

// ---- Roles of one application -------------------------------------------------------------------

export interface PickedRole { key: string; description: string; permissions: string[] }

const roles = (app: string): Source<PickedRole> => ({
  remote: false, scope: app,
  load: async () => (await apiGet<{ roles: any[] }>("/rbac", { app })).roles
    .map(r => ({ key: String(r.key), description: String(r.description ?? ""), permissions: Array.isArray(r.permissions) ? r.permissions.map(String) : [] })),
  key: r => r.key, name: r => r.key, detail: r => r.description || (r.permissions.length ? r.permissions.join(", ") : null),
  words: r => r.permissions.join(" "), empty: "This application has no roles yet."
});

/** `app` is the application ID; without it the picker waits. */
export function RolePicker({ app, ...props }: PickerProps<PickedRole> & { app: string | null | undefined }) {
  return <Picker {...props} source={roles(app ?? "")} blocked={app ? undefined : "Choose an application first."}
    placeholder={props.placeholder ?? "Search roles"} />;
}

// ---- Scopes of one MCP server -------------------------------------------------------------------

export interface PickedScope { scope: string; label: string; description: string; sensitive: boolean }

const scopes = (server: string): Source<PickedScope> => ({
  remote: false, scope: server,
  load: async () => {
    const resource = (await apiGet<{ resources: any[] }>("/mcp")).resources.find(r => r.identifier === server);
    return (resource?.scopes ?? []).map((s: any) => ({ scope: String(s.scope), label: String(s.label ?? s.scope),
      description: String(s.description ?? ""), sensitive: Boolean(s.sensitive) }));
  },
  key: s => s.scope, name: s => s.scope, detail: s => [s.label !== s.scope ? s.label : "", s.sensitive ? "sensitive" : ""].filter(Boolean).join(" · ") || null,
  words: s => s.description, empty: "This server has no scopes yet."
});

/**
 * Several scopes of one MCP server. `server` is the server's ID (its https endpoint); `value` is
 * the list of chosen scopes.
 */
export function ScopePicker({ server, options, value, onChange, label, description, placeholder, required, disabled }: FieldProps & {
  server: string | null | undefined; options?: readonly PickedScope[]; value: readonly PickedScope[]; onChange: (value: PickedScope[]) => void
}) {
  const source = scopes(server ?? "");
  const blocked = server || options ? undefined : "Choose an MCP server first.";
  const off = Boolean(disabled || blocked);
  const { items, error, loading } = useItems(source, !off && options === undefined);
  return (
    <div className="nathan-stack-tight nathan-studio-picker">
      <Combobox<PickedScope, true> multiple label={label} required={required} description={blocked ?? description} disabled={off} items={options ?? items}
        value={[...value]} onValueChange={v => onChange((v as PickedScope[] | null) ?? [])} filter={matches(source)}
        itemToStringLabel={source.name} itemToStringValue={source.key} isItemEqualToValue={(a, b) => a.scope === b.scope}>
        <Combobox.TriggerMultipleWithInput<PickedScope> aria-label={label} placeholder={placeholder ?? "Search scopes"}
          renderItem={s => <Combobox.Chip key={s.scope} removeLabel={"Remove " + s.scope}>{s.scope}</Combobox.Chip>} />
        <Combobox.Content>
          <Combobox.Empty>{loading ? "Loading…" : error ? "The list could not be loaded." : source.empty}</Combobox.Empty>
          <Combobox.List>{(item: PickedScope) => <PickerItem key={item.scope} item={item} source={source} />}</Combobox.List>
        </Combobox.Content>
      </Combobox>
      {error ? <div role="alert"><ErrorBanner error={error} /></div> : null}
    </div>
  );
}
