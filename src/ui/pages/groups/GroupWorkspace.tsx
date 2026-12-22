/**
 * NATH-65: group management, shared by Identity Studio (administrators, Groups panel) and the owners'
 * page (/groups). The API client is injected: Studio's goes to /studio/api/v1/groups*, the owners'
 * to /groups/api/*. The server authorizes everything; this UI only hides what `can` says the viewer
 * cannot do. Stock Kumo through the Studio kit (DESIGN.md), React text only.
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import * as confirmations from "../studio/confirmations.ts";
import {
  AreaField, CheckField, Code, DataTable, Form, Loaded, Notice, Prose, Row, Section, SelectField, Subsection, TextField,
  useAction, useFields, useLoad, when
} from "../studio/kit.tsx";
import { CONDITION_KINDS, MATCH_OPS, RULE_ATTRIBUTES, condition, emptyModel, fromRule, toRule,
  type Condition, type ConditionKind, type RuleModel } from "./rule-model.ts";
import { GroupApprovalPanel, type GroupApprovalClient } from "./GroupApprovalPanel.tsx";
import { approvalIdFromSearch } from "./routes.ts";

export interface GroupClient {
  /** True in Identity Studio. */
  admin: boolean;
  list(query?: Record<string, string>): Promise<any>;
  detail(id: string, page?: { offset?: number; search?: string }): Promise<any>;
  preview(body: { group?: string; rule: unknown }): Promise<any>;
  apply(body: Record<string, unknown>): Promise<any>;
  /** Studio only: the level ladder, lowest first. */
  levels?(): Promise<string[]>;
  /** The same durable Open Approval record, through this surface's authorized Nathan API. */
  approval?: GroupApprovalClient;
}

// ---- Badges and small pieces --------------------------------------------------------------------

const KIND: Record<string, { label: string; variant: "secondary" | "info" | "primary" }> = {
  static: { label: "Static", variant: "secondary" }, rule: { label: "Rule", variant: "info" }, generated: { label: "Generated", variant: "primary" }
};
export function KindBadge({ kind, source }: { kind: string; source?: string }) {
  if (source === "scim") return <Badge variant="secondary">SCIM</Badge>;
  const k = KIND[kind] ?? KIND.static;
  return <Badge variant={k.variant}>{k.label}</Badge>;
}
const ATTESTATION: Record<string, { label: string; variant: "success" | "warning" | "error" | "secondary" }> = {
  ok: { label: "Attested", variant: "success" }, due: { label: "Attestation due", variant: "warning" },
  overdue: { label: "Attestation overdue", variant: "error" }, no_owner: { label: "No owner", variant: "secondary" }
};
export function StateBadges({ g }: { g: any }) {
  const a = ATTESTATION[g.attestation?.status ?? "ok"];
  return (
    <span className="nathan-groups-badges">
      {g.state === "frozen" ? <Badge variant="error">{g.frozenReason === "attestation" ? "Frozen: attestation" : "Frozen: held change"}</Badge> : null}
      {g.source !== "scim" && a && g.attestation?.status !== "ok" ? <Badge variant={a.variant}>{a.label}</Badge> : null}
      {g.orphaned ? <Badge variant="warning">Value gone</Badge> : null}
    </span>
  );
}
const REASON: Record<string, { label: string; variant: "info" | "primary" | "secondary" | "warning" }> = {
  rule: { label: "Rule", variant: "info" }, override: { label: "Included", variant: "primary" }, manual: { label: "Added by hand", variant: "secondary" },
  scim: { label: "Directory", variant: "secondary" }, legacy: { label: "Legacy", variant: "warning" }
};
const ROLE: Record<string, string> = { primary: "Primary owner", secondary: "Secondary owner", admin: "Administrator" };
const plural = (n: number, one: string, many = one + "s") => n + " " + (n === 1 ? one : many);

/** A short message for a group write's result (members added or removed, or a held change). */
function outcomeText(result: any, fallback: string): string {
  const e = result?.evaluation;
  if (!e) return fallback;
  if (e.frozen || (e.held && !e.added && !e.removed)) return fallback + ". The change is held: the group froze for its primary owner to review";
  const parts = [e.added ? plural(e.added, "member") + " added" : "", e.removed ? plural(e.removed, "member") + " removed" : ""].filter(Boolean);
  return fallback + (parts.length ? ": " + parts.join(", ") : "") + (e.more ? ". The rest follows within a minute" : "");
}

// ---- Workspace ----------------------------------------------------------------------------------

type Filter = "all" | "frozen" | "attestation" | "owner" | "orphaned";

type GroupActivity = {
  selected: boolean;
  select: (selected: boolean) => void;
  render: (id: string) => ReactNode;
};

/** The group list with its attention summary, and one group's detail when selected. */
export function GroupWorkspace({ client, below, initialSelected = null, onSelect, activity }: {
  client: GroupClient; below?: (open: (id: string) => void, reload: () => void) => ReactNode; initialSelected?: string | null;
  onSelect?: (id: string | null) => void; activity?: GroupActivity;
}) {
  const [selected, setSelected] = useState<string | null>(initialSelected);
  useEffect(() => { setSelected(initialSelected); }, [initialSelected]);
  const list = useLoad(() => client.list(), []);
  const open = (id: string) => { setSelected(id); onSelect?.(id); window.scrollTo?.(0, 0); };

  if (selected) return <GroupDetail key={selected} client={client} id={selected} activity={activity}
    onBack={() => { setSelected(null); onSelect?.(null); void list.reload(); }} />;
  return (
    <>
      <Loaded state={list}>{(d: any) => <GroupList client={client} data={d} open={open} />}</Loaded>
      {below?.(open, () => void list.reload())}
    </>
  );
}

export function GroupList({ client, data, open }: { client: GroupClient; data: any; open: (id: string) => void }) {
  const [filter, setFilter] = useState<Filter>("all");
  const [search, setSearch] = useState("");
  const [kind, setKind] = useState<"any" | "static" | "rule" | "generated">("any");
  const [view, setView] = useState<"cards" | "list">("cards");
  const [page, setPage] = useState(0);
  const s = data.summary;
  const tiles: { id: Filter; label: string; count: number; hint: string }[] = [
    { id: "all", label: "All groups", count: s.total, hint: client.admin ? "Every group" : "Groups you own" },
    { id: "frozen", label: "Frozen", count: s.frozen, hint: "Held changes and missed attestations" },
    { id: "attestation", label: "Attestation due", count: s.attestationDue, hint: "Due every 90 days; frozen at 120" },
    ...(client.admin ? [{ id: "owner" as Filter, label: "Without an owner", count: s.withoutOwner, hint: "Need an administrator" }] : []),
    { id: "orphaned", label: "Value gone", count: s.orphaned, hint: "Generated groups whose value disappeared" }
  ];
  const q = search.trim().toLowerCase();
  const rows = (data.groups as any[]).filter(g =>
    (filter === "all" || (filter === "frozen" && g.state === "frozen") ||
      (filter === "attestation" && (g.attestation.status === "due" || g.attestation.status === "overdue")) ||
      (filter === "owner" && g.attestation.status === "no_owner" && g.source !== "scim") || (filter === "orphaned" && g.orphaned)) &&
    (kind === "any" || g.kind === kind) &&
    (!q || g.id.includes(q) || String(g.name).toLowerCase().includes(q) || String(g.primaryOwner ?? "").toLowerCase().includes(q)));
  const pageSize = 24;
  const currentPage = Math.min(page, Math.max(0, Math.ceil(rows.length / pageSize) - 1));
  const pageRows = rows.slice(currentPage * pageSize, (currentPage + 1) * pageSize);
  const empty = data.groups.length ? "No group matches these filters." : client.admin
    ? "No groups yet. Create one below, or set up a generator." : "You don't own any groups yet. An administrator makes you an owner.";
  return (
    <Section title={client.admin ? "Groups" : "Your groups"}>
      <div className="nathan-groups-summary" role="group" aria-label="Filter groups">
        {tiles.map(t => (
          <button key={t.id} type="button" className="nathan-groups-tile" aria-pressed={filter === t.id} onClick={() => { setFilter(t.id); setPage(0); }}>
            <span className="nathan-groups-tile-count">{t.count}</span>
            <span className="nathan-groups-tile-label">{t.label}</span>
            <span className="nathan-studio-muted nathan-groups-tile-hint">{t.hint}</span>
          </button>
        ))}
      </div>
      <div className="nathan-groups-filters">
        <TextField label="Search" placeholder="Name, id or owner" value={search} onChange={value => { setSearch(value); setPage(0); }} type="search" />
        <SelectField id="groups-kind" label="Kind" value={kind} onChange={value => { setKind(value); setPage(0); }}
          options={{ any: "Any kind", rule: "Rule groups", generated: "Generated groups", static: "Static groups" }} />
      </div>
      <div className="nathan-workspace-collection-bar"><span className="nathan-studio-muted">{rows.length} matching groups</span>
        <Row><Button variant={view === "cards" ? "secondary" : "ghost"} size="sm" aria-pressed={view === "cards"} onClick={() => setView("cards")}>Cards</Button>
          <Button variant={view === "list" ? "secondary" : "ghost"} size="sm" aria-pressed={view === "list"} onClick={() => setView("list")}>List</Button></Row>
      </div>
      {view === "cards" ? pageRows.length ? <div className="nathan-workspace-group-grid">
        {pageRows.map(g => <LayerCard key={g.id} className="nathan-workspace-group-card"><LayerCard.Primary className="nathan-workspace-group-card-body">
          <div className="nathan-workspace-collection-bar"><KindBadge kind={g.kind} source={g.source} /><StateBadges g={g} /></div>
          <div><h3 className="nathan-studio-section-title"><button className="nathan-workspace-record-link" onClick={() => open(g.id)}>{g.name}</button></h3>
            <p className="nathan-studio-muted nathan-studio-code">{g.id}</p></div>
          <div className="nathan-workspace-group-counts"><span><strong>{g.members}</strong> members</span><span><strong>{g.grants}</strong> grants</span></div>
          <div className="nathan-workspace-group-owner"><small>{client.admin ? "Primary owner" : "Your role"}</small>
            <span>{client.admin ? (g.primaryOwner || "No owner assigned") : (ROLE[g.myRole] ?? "—")}</span></div>
          <Button variant="secondary" size="sm" onClick={() => open(g.id)}>Open group</Button>
        </LayerCard.Primary></LayerCard>)}
      </div> : <Prose>{empty}</Prose> : <DataTable label="Groups" empty={empty}
        rows={pageRows} columns={[
          { key: "name", label: "Group", render: g => (
            <span className="nathan-groups-name">
              <Button variant="ghost" size="sm" onClick={() => open(g.id)}>{g.name}</Button>
              <span className="nathan-studio-muted nathan-studio-code">{g.id}</span>
            </span>) },
          { key: "kind", label: "Kind", render: g => <KindBadge kind={g.kind} source={g.source} /> },
          { key: "state", label: "Status", render: g => <StateBadges g={g} /> },
          { key: "members", label: "Members" },
          { key: "grants", label: "Grants" },
          client.admin ? { key: "primaryOwner", label: "Primary owner" } : { key: "myRole", label: "Your role", render: g => ROLE[g.myRole] ?? "—" },
          { key: "open", label: "", render: g => <Button size="sm" variant="secondary" onClick={() => open(g.id)}>Open</Button> }
        ]} />}
      {rows.length ? <div className="nathan-workspace-collection-bar" aria-label="Group pages">
        <span className="nathan-studio-muted">{currentPage * pageSize + 1}–{Math.min((currentPage + 1) * pageSize, rows.length)} of {rows.length}</span>
        <Row><Button size="sm" variant="secondary" disabled={currentPage === 0} onClick={() => setPage(currentPage - 1)}>Previous</Button>
          <Button size="sm" variant="secondary" disabled={(currentPage + 1) * pageSize >= rows.length} onClick={() => setPage(currentPage + 1)}>Next</Button></Row>
      </div> : null}
    </Section>
  );
}

// ---- Detail -------------------------------------------------------------------------------------

type Tab = "rule" | "members" | "overrides" | "owners" | "approvals" | "attestation" | "settings";

function GroupDetail({ client, id, onBack, activity }: { client: GroupClient; id: string; onBack: () => void; activity?: GroupActivity }) {
  const [page, setPage] = useState({ offset: 0, search: "" });
  const detail = useLoad(() => client.detail(id, page), [id, page.offset, page.search]);
  const [localTab, setLocalTab] = useState<Tab>(() => typeof window !== "undefined" && approvalIdFromSearch(window.location.search, id) ? "approvals" : "rule");
  const tab = activity?.selected ? "activity" : localTab;

  const setTab = (value: Tab | "activity") => {
    if (value === "activity") {
      activity?.select(true);

      return;
    }

    setLocalTab(value);

    if (activity?.selected) activity.select(false);
  };
  const action = useAction();
  const reload = () => void detail.reload();
  /** Runs one group operation with an optional confirmation, then reloads. */
  const act: Act = (body, message, confirm, after) => {
    let text = message;
    return action.run(async phrase => {
      const result = await client.apply(confirm?.phrase ? { ...body, confirm: phrase } : body);
      text = outcomeText(result, message);
      return undefined;
    }, { confirm, message: () => text, after: after ?? reload });
  };

  return (
    <>
      <Row><Button variant="secondary" size="sm" onClick={onBack}>All groups</Button></Row>
      <Loaded state={detail}>{(d: any) => {
        const g = d.group;

        const tabs: { value: Tab | "activity"; label: string }[] = [
          { value: "rule", label: g.kind === "static" ? "Membership" : "Rule" },
          { value: "members", label: "Members (" + d.members.total + ")" },
          ...(d.can.overrides ? [{ value: "overrides" as Tab, label: "Overrides (" + d.overrides.length + ")" }] : []),
          { value: "owners", label: "Owners (" + d.owners.length + ")" },
          ...(d.openApproval?.required ? [{ value: "approvals" as Tab, label: "Open Approval" }] : []),
          { value: "attestation", label: "Attestation" },
          { value: "settings", label: "Settings and access" }
        ];

        if (activity) tabs.push({ value: "activity", label: "Activity" });
        return (
          <div className="nathan-stack">
            <header className="nathan-groups-header">
              <h2 className="nathan-title">{g.name}</h2>
              <span className="nathan-groups-badges">
                <KindBadge kind={g.kind} source={g.source} />
                <StateBadges g={{ ...g, attestation: d.attestation }} />
                <Badge variant="secondary">{ROLE[d.myRole] ?? d.myRole}</Badge>
              </span>
              <p className="nathan-text nathan-studio-muted"><Code>{g.id}</Code>{g.description ? " · " + g.description : ""}
                {g.generator ? " · generated by " + g.generator.name : ""}{g.evaluatedAt ? " · evaluated " + when(g.evaluatedAt) : ""}</p>
            </header>
            {g.state === "frozen" ? <FrozenNotice d={d} act={act} onApproval={() => setTab("approvals")} /> : null}
            {g.state !== "frozen" && (d.attestation.status === "due" || d.attestation.status === "overdue") ? (
              <Notice tone="alert" title={d.attestation.status === "due" ? "Attestation is due" : "Attestation is overdue"}
                action={d.can.attest ? <Button size="sm" variant="secondary" onClick={() => setTab("attestation")}>Attest now</Button> : undefined}>
                The primary owner confirms this group's members every 90 days. Without it the group freezes on {when(d.attestation.freezesAt)}.
              </Notice>) : null}
            {g.orphaned ? <Notice title="This group's value is gone">
              No one has this generator value any more, so the group is empty. It is kept because it may carry grants; an administrator decides whether to delete it.
            </Notice> : null}
            {action.view}
            <Tabs tabs={tabs} value={tab} onValueChange={v => {
              const next = tabs.find(item => item.value === v);

              if (next) setTab(next.value);
            }} />
            {tab === "rule" ? <RuleTab client={client} d={d} act={act} /> : null}
            {tab === "members" ? <MembersTab d={d} act={act} page={page} setPage={setPage} /> : null}
            {tab === "overrides" ? <OverridesTab d={d} act={act} /> : null}
            {tab === "owners" ? <OwnersTab d={d} act={act} /> : null}
            {tab === "approvals" && d.openApproval?.required ? <GroupApprovalPanel
              key={id + ":" + (d.held?.fingerprint ?? "none")} client={client.approval} groupId={id}
              groupName={g.name} fingerprint={d.held?.fingerprint} admin={client.admin} onChanged={reload} /> : null}
            {tab === "attestation" ? <AttestationTab d={d} act={act} /> : null}
            {tab === "settings" ? <SettingsTab client={client} d={d} act={act} onDeleted={onBack} /> : null}
            {tab === "activity" ? activity?.render(id) : null}
          </div>
        );
      }}</Loaded>
    </>
  );
}

type Act = (body: Record<string, unknown>, message: string, confirm?: confirmations.Confirmation, after?: () => void) => Promise<void>;

function FrozenNotice({ d, act, onApproval }: { d: any; act: Act; onApproval?: () => void }) {
  const g = d.group, held = d.held;
  if (g.frozenReason === "attestation") return (
    <Notice tone="alert" title="Frozen: the quarterly attestation was missed"
      action={d.can.attest ? <Button size="sm" variant="primary" onClick={() => act({ op: "attest", group: g.id },
        "Attested and unfrozen", confirmations.groups.attest(g.id, d.members.total))}>Attest to unfreeze</Button> : undefined}>
      Membership changes are held until the primary owner attests. People who are blocked still leave at once.
    </Notice>
  );
  return (
    <Section title="Held change">
      <Notice tone="alert" title={held ? "A change of " + plural(held.adds + held.removes, "person", "people") + " is waiting" : "This group is frozen"}>
        {held ? "The rule would add " + plural(held.adds, "person", "people") + " and remove " + plural(held.removes, "person", "people") +
          " from a group of " + held.members + ". That is more than a quarter of its members, so Nathan froze the group instead of applying it." : ""}
        {" "}If the change is wrong, fix the source (the directory, an attribute, or the rule) and the freeze lifts by itself.
      </Notice>
      {held ? (
        <div className="nathan-groups-diff">
          <Subsection title={"Would be added (" + held.adds + ")"}>
            {held.sampleAdds.length ? <ul className="nathan-studio-list">{held.sampleAdds.map((e: string) => <li key={e}>{e}</li>)}</ul> : <Prose>Nobody.</Prose>}
            {held.adds > held.sampleAdds.length ? <Prose>…and {held.adds - held.sampleAdds.length} more.</Prose> : null}
          </Subsection>
          <Subsection title={"Would be removed (" + held.removes + ")"}>
            {held.sampleRemoves.length ? <ul className="nathan-studio-list">{held.sampleRemoves.map((e: string) => <li key={e}>{e}</li>)}</ul> : <Prose>Nobody.</Prose>}
            {held.removes > held.sampleRemoves.length ? <Prose>…and {held.removes - held.sampleRemoves.length} more.</Prose> : null}
          </Subsection>
        </div>
      ) : null}
      {d.openApproval?.required ? <Notice title="Open Approval review required" action={
        onApproval ? <Button variant="primary" size="sm" onClick={onApproval}>Review approval</Button> : undefined}>
        The primary owner reviews this exact membership change in Open Approval. An approved request can then be applied here.
      </Notice> : d.can.unfreeze ? (
        <Row><Button variant="primary" onClick={() => act({ op: "unfreeze", group: g.id, fingerprint: held?.fingerprint }, "Approved and unfrozen",
          confirmations.groups.unfreeze(g.id, held?.adds ?? 0, held?.removes ?? 0))}>Approve and unfreeze</Button></Row>
      ) : <Prose>Only the primary owner or an administrator can approve it.</Prose>}
    </Section>
  );
}

// ---- Rule ---------------------------------------------------------------------------------------

export type RuleDraft = { mode: "builder" | "json"; model: RuleModel; json: string };
export const draftFrom = (rule: unknown, refs?: Record<string, string>): RuleDraft => {
  const model = rule ? fromRule(rule, refs) : emptyModel();
  return { mode: model ? "builder" : "json", model: model ?? emptyModel(), json: rule ? JSON.stringify(rule, null, 2) : "" };
};
export function draftRule(draft: RuleDraft): unknown {
  if (draft.mode === "builder") return toRule(draft.model);
  try { return JSON.parse(draft.json); } catch { throw Error("The rule is not valid JSON"); }
}

function RuleTab({ client, d, act }: { client: GroupClient; d: any; act: Act }) {
  const g = d.group;
  const editable = g.source !== "scim" && g.kind !== "generated" && (g.kind === "rule" ? d.myRole !== null : client.admin);
  const [draft, setDraft] = useState<RuleDraft>(() => draftFrom(g.rule, g.ruleRefs));
  const [preview, setPreview] = useState<{ rule: string; data?: any; error?: Error } | null>(null);
  let current: unknown = null, problem: string | null = null;
  try { current = draftRule(draft); } catch (e) { problem = e instanceof Error ? e.message : "Invalid rule"; }
  const key = current ? JSON.stringify(current) : "";
  const fresh = preview && preview.rule === key && preview.data;
  const runPreview = async () => {
    if (!current) return;
    setPreview({ rule: key });
    try { setPreview({ rule: key, data: await client.preview({ group: g.id, rule: current }) }); }
    catch (e) { setPreview({ rule: key, error: e instanceof Error ? e : Error("Preview failed") }); }
  };
  return (
    <Section title={g.kind === "static" ? "Membership" : "Membership rule"}>
      {g.source === "scim" ? <Prose>Members come from a SCIM directory group. Change them in the directory.</Prose> : null}
      {g.kind === "static" && g.source !== "scim" ? <Prose>Members are added and removed by hand under Members.{client.admin ? " To let a rule decide instead, write one below." : ""}</Prose> : null}
      {g.ruleText ? (
        <div className="nathan-stack">
          <Prose>Members are people who <strong>{g.ruleText}</strong>, plus anyone included and minus anyone excluded under Overrides. Blocked accounts are never members.</Prose>
          <Prose><span className="nathan-studio-muted">Rule version {g.ruleVersion}. Directory changes apply within about a minute.</span></Prose>
        </div>
      ) : null}
      {g.kind === "generated" ? <Prose>This rule comes from the generator <strong>{g.generator?.name ?? "?"}</strong>; an administrator changes the generator.</Prose> : null}
      {editable ? (
        <div className="nathan-stack">
          <Subsection title={g.rule ? "Change the rule" : "Write a rule"}>
            <RuleEditor draft={draft} onChange={d2 => { setDraft(d2); }} levels={client.levels} />
          </Subsection>
          {problem && draft.mode === "builder" ? <Prose><span className="nathan-studio-muted">{problem}</span></Prose> : null}
          <Row>
            <Button variant="secondary" disabled={!current} onClick={() => void runPreview()}>Preview</Button>
            <Button variant="primary" disabled={!fresh || key === JSON.stringify(g.rule)}
              onClick={() => act({ op: "rule.set", group: g.id, rule: current }, "Rule saved", g.kind === "static" ? confirmations.groups.convert(g.id) : undefined)}>
              Save rule
            </Button>
          </Row>
          {!fresh && current ? <Prose><span className="nathan-studio-muted">Preview the rule before saving it.</span></Prose> : null}
          {preview ? <PreviewView preview={preview} /> : null}
        </div>
      ) : null}
    </Section>
  );
}

function PreviewView({ preview }: { preview: { data?: any; error?: Error } }) {
  if (preview.error) return <Notice tone="alert" title={preview.error.message} />;
  const p = preview.data;
  if (!p) return <Prose><span className="nathan-studio-muted">Working…</span></Prose>;
  return (
    <div className="nathan-stack" role="status">
      {p.wouldFreeze ? <Notice tone="alert" title="Saving this freezes the group">
        It changes more than a quarter of the members (and at least 5 people), so Nathan will hold the change for the primary owner to approve.
      </Notice> : null}
      <Prose>Matches <strong>{plural(p.matches, "person", "people")}</strong>: {p.ruleText}. Today the group has {p.current}; this adds {p.adds} and removes {p.removes}.</Prose>
      <div className="nathan-groups-diff">
        <Subsection title={"Joins (" + p.adds + ")"}>{p.sampleAdds.length ? <ul className="nathan-studio-list">{p.sampleAdds.map((e: string) => <li key={e}>{e}</li>)}</ul> : <Prose>Nobody.</Prose>}</Subsection>
        <Subsection title={"Leaves (" + p.removes + ")"}>{p.sampleRemoves.length ? <ul className="nathan-studio-list">{p.sampleRemoves.map((e: string) => <li key={e}>{e}</li>)}</ul> : <Prose>Nobody.</Prose>}</Subsection>
      </div>
    </div>
  );
}

/** The rule builder, with a JSON editor for rules the builder cannot show. */
export function RuleEditor({ draft, onChange, levels }: { draft: RuleDraft; onChange: (d: RuleDraft) => void; levels?: () => Promise<string[]> }) {
  const ladder = useLoad(() => levels ? levels() : Promise.resolve([] as string[]), [], Boolean(levels));
  const set = (model: RuleModel) => onChange({ ...draft, model });
  const toJson = () => { let json = draft.json; try { json = JSON.stringify(toRule(draft.model), null, 2); } catch { /* keep the last JSON */ } onChange({ ...draft, mode: "json", json }); };
  const toBuilder = () => {
    let parsed: unknown = null;
    try { parsed = JSON.parse(draft.json); } catch { /* stays in JSON */ }
    const model = parsed ? fromRule(parsed) : null;
    if (model) onChange({ ...draft, mode: "builder", model });
  };
  if (draft.mode === "json") return (
    <div className="nathan-stack">
      <AreaField label="Rule (JSON)" rows={10} value={draft.json} onChange={json => onChange({ ...draft, json })}
        description={<>Parts: <Code>all</Code>, <Code>any</Code>, <Code>not</Code>, <Code>match</Code>, <Code>level</Code>, <Code>reportsTo</Code> (<Code>email</Code> or <Code>user</Code>, <Code>depth</Code>), <Code>isManager</Code>.</>} />
      <Row><Button size="sm" variant="secondary" onClick={toBuilder}>Back to the builder</Button></Row>
    </div>
  );
  return (
    <div className="nathan-stack nathan-groups-builder">
      <ConditionList combinator={draft.model.combinator} conditions={draft.model.conditions} levels={ladder.data ?? []} nested={false}
        onChange={(combinator, conditions) => set({ combinator, conditions })} />
      <Row><Button size="sm" variant="ghost" onClick={toJson}>Edit as JSON</Button></Row>
    </div>
  );
}

function ConditionList({ combinator, conditions, onChange, levels, nested }: {
  combinator: "all" | "any"; conditions: Condition[]; levels: string[]; nested: boolean;
  onChange: (combinator: "all" | "any", conditions: Condition[]) => void
}) {
  const update = (i: number, c: Condition) => onChange(combinator, conditions.map((x, j) => j === i ? c : x));
  const remove = (i: number) => onChange(combinator, conditions.filter((_, j) => j !== i));
  const kinds = nested ? Object.fromEntries(Object.entries(CONDITION_KINDS).filter(([k]) => k !== "group")) as Record<ConditionKind, string> : CONDITION_KINDS;
  return (
    <div className={nested ? "nathan-groups-nested" : "nathan-stack"}>
      <SelectField label={nested ? "This group matches people who meet" : "Members are people who meet"} value={combinator}
        onChange={v => onChange(v, conditions)} options={{ all: "all of these conditions", any: "any of these conditions" }} />
      {conditions.map((c, i) => (
        <div key={c.key} className="nathan-groups-condition">
          <div className="nathan-groups-condition-fields">
            <SelectField label="Condition" value={c.kind} onChange={kind => update(i, { ...condition(kind), key: c.key, negate: c.negate })} options={kinds} />
            <ConditionFields c={c} levels={levels} onChange={next => update(i, next)} />
          </div>
          {c.kind === "group" ? (
            <ConditionList combinator={c.combinator} conditions={c.children} levels={levels} nested
              onChange={(comb, children) => update(i, { ...c, combinator: comb, children })} />
          ) : null}
          <Row>
            <CheckField label="Not (exclude people who meet this)" checked={c.negate} onChange={negate => update(i, { ...c, negate })} />
            {conditions.length > 1 ? <Button size="sm" variant="secondary-destructive" onClick={() => remove(i)}>Remove condition</Button> : null}
          </Row>
        </div>
      ))}
      {conditions.length < 32 ? <Row><Button size="sm" variant="secondary" onClick={() => onChange(combinator, [...conditions, condition("match")])}>Add condition</Button></Row> : null}
    </div>
  );
}

function ConditionFields({ c, onChange, levels }: { c: Condition; onChange: (c: Condition) => void; levels: string[] }) {
  if (c.kind === "match") return (
    <>
      <SelectField label="Attribute" value={c.attribute} onChange={attribute => onChange({ ...c, attribute })} options={RULE_ATTRIBUTES} />
      <SelectField label="Test" value={c.op} onChange={op => onChange({ ...c, op })} options={MATCH_OPS} />
      {c.op !== "exists" ? <TextField label={c.op === "in" ? "Values (comma-separated)" : "Value"} value={c.value} onChange={value => onChange({ ...c, value })}
        placeholder={c.attribute === "costCenter" ? "4100" : c.attribute === "department" ? "Engineering" : ""} /> : null}
    </>
  );
  if (c.kind === "level") {
    const options = Object.fromEntries([["", "No bound"], ...levels.map(l => [l, l])]) as Record<string, string>;
    return levels.length ? (
      <>
        <SelectField label="At least" value={c.gte} onChange={gte => onChange({ ...c, gte })} options={options} />
        <SelectField label="At most" value={c.lte} onChange={lte => onChange({ ...c, lte })} options={options} />
      </>
    ) : (
      <>
        <TextField label="At least (level)" placeholder="IC5" value={c.gte} onChange={gte => onChange({ ...c, gte })} />
        <TextField label="At most (level)" placeholder="IC7" value={c.lte} onChange={lte => onChange({ ...c, lte })} />
      </>
    );
  }
  if (c.kind === "reportsTo") return (
    <>
      <TextField label="Manager's email" type="email" placeholder="manager@example.com" value={c.email} onChange={email => onChange({ ...c, email, userId: "" })} />
      <SelectField label="Who" value={c.depth} onChange={depth => onChange({ ...c, depth })}
        options={{ direct: "Direct reports", all: "Whole organization (every level below)" }} />
    </>
  );
  if (c.kind === "isManager") return (
    <SelectField label="Is" value={c.manager} onChange={manager => onChange({ ...c, manager })}
      options={{ true: "a manager (has direct reports, or the directory says so)", false: "an individual contributor" }} />
  );
  return null;
}

// ---- Members, overrides, owners, attestation, settings ------------------------------------------

function MembersTab({ d, act, page, setPage }: { d: any; act: Act; page: { offset: number; search: string }; setPage: (p: { offset: number; search: string }) => void }) {
  const g = d.group, m = d.members;
  const [search, setSearch] = useState(page.search);
  const [email, setEmail] = useState("");
  return (
    <Section title="Members">
      <Form onSubmit={() => setPage({ offset: 0, search: search.trim() })}>
        <div className="nathan-groups-filters">
          <TextField label="Find a member" type="search" placeholder="Email or name" value={search} onChange={setSearch} />
          <Row><Button type="submit" variant="secondary">Search</Button></Row>
        </div>
      </Form>
      <DataTable label="Members" empty={page.search ? "No member matches." : "No members yet."} rows={m.items} columns={[
        { key: "email", label: "Member", render: r => <span className="nathan-groups-name"><span>{r.name || r.email}</span>{r.name ? <span className="nathan-studio-muted">{r.email}</span> : null}</span> },
        { key: "reason", label: "Why", render: r => { const x = REASON[r.reason] ?? REASON.manual; return <Badge variant={x.variant}>{x.label}</Badge>; } },
        { key: "title", label: "Title" }, { key: "department", label: "Department" }, { key: "costCenter", label: "Cost center" }, { key: "level", label: "Level" },
        { key: "since", label: "Since", render: r => when(r.since) },
        ...(d.can.editMembers ? [{ key: "actions", label: "", render: (r: any) => r.reason === "manual" || r.reason === "legacy"
          ? <Button size="sm" variant="secondary-destructive" onClick={() => act({ op: "member.remove", group: g.id, email: r.email }, "Removed " + r.email,
            { title: "Remove member", destructive: true, confirmLabel: "Remove", question: "Remove " + r.email + " from " + g.id + "? They lose any access they have only through this group." })}>Remove</Button>
          : null }] : [])
      ]} />
      <Row>
        <span className="nathan-studio-muted">{m.total ? (m.offset + 1) + "–" + Math.min(m.offset + m.items.length, m.total) + " of " + m.total : ""}</span>
        <Button size="sm" variant="secondary" disabled={m.offset === 0} onClick={() => setPage({ ...page, offset: Math.max(0, m.offset - 100) })}>Previous</Button>
        <Button size="sm" variant="secondary" disabled={m.offset + m.items.length >= m.total || m.items.length < 100}
          onClick={() => setPage({ ...page, offset: m.offset + 100 })}>Next</Button>
      </Row>
      {d.can.editMembers ? (
        <Subsection title="Add a member">
          <Form onSubmit={() => { const e = email.trim(); if (e) void act({ op: "member.add", group: g.id, email: e }, "Added " + e).then(() => setEmail("")); }}>
            <TextField label="Email" type="email" placeholder="person@example.com" value={email} onChange={setEmail}
              description="Owners can't add themselves; another owner or an administrator does." />
            <Row><Button type="submit" variant="primary">Add member</Button></Row>
          </Form>
        </Subsection>
      ) : null}
    </Section>
  );
}

function OverridesTab({ d, act }: { d: any; act: Act }) {
  const g = d.group;
  const f = useFields({ email: "", effect: "include" as "include" | "exclude", duration: "permanent" as "permanent" | "temporary", until: "", reason: "" });
  const today = new Date().toISOString().slice(0, 10);
  const save = () => {
    const body: Record<string, unknown> = { op: "override.set", group: g.id, email: f.values.email.trim(), effect: f.values.effect, reason: f.values.reason.trim() };
    if (f.values.duration === "temporary") body.expiresAt = f.values.until ? f.values.until + "T23:59:59Z" : "";
    void act(body, (f.values.effect === "include" ? "Included " : "Excluded ") + f.values.email.trim()).then(() => f.setValues(v => ({ ...v, email: "", reason: "" })));
  };
  return (
    <Section title="Overrides" description={<Prose>An override includes or excludes one person whatever the rule says, until a date or for good.
      Use it for exceptions: a contractor who needs the group, or someone on leave. Owners can't include themselves.</Prose>}>
      <DataTable label="Overrides" empty="No overrides: membership follows the rule." rows={d.overrides} columns={[
        { key: "email", label: "Person" },
        { key: "effect", label: "Override", render: r => <Badge variant={r.effect === "include" ? "primary" : "warning"}>{r.effect === "include" ? "Included" : "Excluded"}</Badge> },
        { key: "expiresAt", label: "Until", render: r => r.expired ? <Badge variant="secondary">Expired</Badge> : r.expiresAt ? when(r.expiresAt) : "Permanent" },
        { key: "reason", label: "Reason" },
        { key: "createdAt", label: "Set", render: r => when(r.createdAt) },
        { key: "actions", label: "", render: r => <Button size="sm" variant="secondary" onClick={() =>
          act({ op: "override.remove", group: g.id, email: r.email }, "Override removed for " + r.email)}>Remove</Button> }
      ]} />
      <Subsection title="Add an override">
        <Form onSubmit={save}>
          <div className="nathan-groups-condition-fields">
            <TextField label="Email" type="email" placeholder="person@example.com" {...f.text("email")} />
            <SelectField id="ov-effect" label="Override" value={f.values.effect} onChange={v => f.set("effect", v)}
              options={{ include: "Include (add whatever the rule says)", exclude: "Exclude (remove whatever the rule says)" }} />
            <SelectField id="ov-duration" label="For" value={f.values.duration} onChange={v => f.set("duration", v)}
              options={{ permanent: "Until removed", temporary: "Until a date" }} />
            {f.values.duration === "temporary" ? <TextField label="Until (end of day, UTC)" type="date" {...f.text("until")} placeholder={today} /> : null}
          </div>
          <TextField label="Reason (optional)" placeholder="Contractor on Project X" {...f.text("reason")} />
          <Row><Button type="submit" variant="primary" disabled={!f.values.email.trim() || (f.values.duration === "temporary" && !f.values.until)}>Save override</Button></Row>
        </Form>
      </Subsection>
    </Section>
  );
}

function OwnersTab({ d, act }: { d: any; act: Act }) {
  const g = d.group;
  const [secondary, setSecondary] = useState("");
  const [primary, setPrimary] = useState("");
  return (
    <Section title="Owners" description={<Prose>The <strong>primary owner</strong> manages owners, approves frozen changes, attests every quarter and can delete
      the group. <strong>Secondary owners</strong> manage members, overrides and the rule.</Prose>}>
      <DataTable label="Owners" empty="No owners. An administrator should assign a primary owner." rows={d.owners} columns={[
        { key: "email", label: "Owner", render: r => <span className="nathan-groups-name"><span>{r.name || r.email}</span>{r.name ? <span className="nathan-studio-muted">{r.email}</span> : null}</span> },
        { key: "role", label: "Role", render: r => <span className="nathan-groups-badges"><Badge variant={r.role === "primary" ? "primary" : "secondary"}>{ROLE[r.role]}</Badge>
          {r.blocked ? <Badge variant="error">Blocked</Badge> : null}</span> },
        { key: "since", label: "Since", render: r => when(r.since) },
        ...(d.can.manageOwners ? [{ key: "actions", label: "", render: (r: any) => r.role === "primary" && d.myRole !== "admin" ? null
          : <Button size="sm" variant="secondary-destructive" onClick={() => act({ op: "owner.set", group: g.id, email: r.email, role: "none" },
            "Removed owner " + r.email, confirmations.groups.removeOwner(g.id, r.email))}>Remove</Button> }] : [])
      ]} />
      {d.can.manageOwners ? (
        <div className="nathan-groups-diff">
          <Subsection title="Add a secondary owner">
            <Form onSubmit={() => { const e = secondary.trim(); if (e) void act({ op: "owner.set", group: g.id, email: e, role: "secondary" }, "Added " + e + " as a secondary owner").then(() => setSecondary("")); }}>
              <TextField label="Email" type="email" placeholder="person@example.com" value={secondary} onChange={setSecondary} />
              <Row><Button type="submit" variant="secondary">Add owner</Button></Row>
            </Form>
          </Subsection>
          <Subsection title="Transfer primary ownership">
            <Form onSubmit={() => { const e = primary.trim(); if (e) void act({ op: "owner.set", group: g.id, email: e, role: "primary" }, e + " is now the primary owner",
              confirmations.groups.transfer(g.id, e)).then(() => setPrimary("")); }}>
              <TextField label="New primary owner's email" type="email" placeholder="person@example.com" value={primary} onChange={setPrimary} />
              <Row><Button type="submit" variant="secondary">Transfer</Button></Row>
            </Form>
          </Subsection>
        </div>
      ) : <Prose>Only the primary owner or an administrator changes owners.</Prose>}
    </Section>
  );
}

function AttestationTab({ d, act }: { d: any; act: Act }) {
  const g = d.group, a = d.attestation;
  const [note, setNote] = useState("");
  const status = ATTESTATION[a.status] ?? ATTESTATION.ok;
  return (
    <Section title="Quarterly attestation" description={<Prose>Every 90 days the primary owner confirms the members, owners and grants are still right.
      After 120 days without it the group freezes until they do.</Prose>}>
      <Prose><Badge variant={status.variant}>{status.label}</Badge>{" "}
        {a.status === "no_owner" ? "This group has no primary owner to attest it." : <>Last attested {a.lastAttestedAt ? when(a.lastAttestedAt) : "never"}.
          Due {when(a.dueAt)}; freezes {when(a.freezesAt)} without it.</>}</Prose>
      <DataTable label="Attestation history" empty="No attestations yet." rows={a.history} rowKey={(r, i) => String(r.at) + i} columns={[
        { key: "at", label: "When", render: r => when(r.at) }, { key: "attestedBy", label: "By" }, { key: "members", label: "Members" }, { key: "note", label: "Note" }
      ]} />
      {d.can.attest ? (
        <Form onSubmit={() => void act({ op: "attest", group: g.id, note: note.trim() }, "Attested", confirmations.groups.attest(g.id, d.members.total)).then(() => setNote(""))}>
          <TextField label="Note (optional)" placeholder="Checked against the HR roster" value={note} onChange={setNote} />
          <Row><Button type="submit" variant="primary">Attest membership</Button></Row>
        </Form>
      ) : <Prose>Only the primary owner (or an administrator) attests.</Prose>}
    </Section>
  );
}

function SettingsTab({ client, d, act, onDeleted }: { client: GroupClient; d: any; act: Act; onDeleted: () => void }) {
  const g = d.group;
  const f = useFields({ name: g.name as string, description: (g.description ?? "") as string });
  const canEdit = d.can.manageOwners;
  return (
    <>
      <Section title="Access this group gives" description={<Prose>Groups grant nothing by themselves. Administrators grant application roles to a group
        under Roles and access{client.admin ? "" : " in Identity Studio"}; everyone in the group then has them.</Prose>}>
        <DataTable label="Grants" empty="No grants: membership gives no application access." rows={d.grants} rowKey={r => r.app + "/" + r.role}
          columns={[{ key: "app", label: "Application" }, { key: "role", label: "Role" }]} />
        {client.admin ? <Row><Button size="sm" variant="secondary" onClick={() => { location.hash = "#/roles"; }}>Open Roles and access</Button></Row> : null}
      </Section>
      {canEdit ? (
        <Section title="Name and description">
          <Form onSubmit={() => void act({ op: "group.update", group: g.id, ...(g.kind === "generated" ? {} : { name: f.values.name.trim() }), description: f.values.description.trim() }, "Saved")}>
            {g.kind === "generated" ? <Prose>A generated group's name comes from its generator.</Prose> : <TextField label="Name" {...f.text("name")} />}
            <TextField label="Description" {...f.text("description")} />
            <Row><Button type="submit" variant="primary">Save</Button></Row>
          </Form>
        </Section>
      ) : null}
      {d.can.delete ? (
        <Section title="Delete group">
          <Prose>Deleting removes its memberships, owners, overrides and grants. It can't be undone.</Prose>
          <Row><Button variant="secondary-destructive" onClick={() => void act({ op: "group.delete", group: g.id }, "Deleted " + g.id,
            confirmations.groups.delete(g.id, d.grants.length), onDeleted)}>Delete group</Button></Row>
        </Section>
      ) : null}
    </>
  );
}

/** Admin-only: create a static or rule group. */
export function CreateGroup({ client, onCreated }: { client: GroupClient; onCreated: (id: string) => void }) {
  const f = useFields({ id: "", name: "", description: "", kind: "rule" as "rule" | "static", owner: "" });
  const [draft, setDraft] = useState<RuleDraft>(() => draftFrom(null));
  const action = useAction();
  const derivedId = useMemo(() => f.values.name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-+|-+$/g, "").replace(/^[^a-z]+/, "").slice(0, 60), [f.values.name]);
  const id = f.values.id.trim() || derivedId;
  const create = () => action.run(async () => {
    const body: Record<string, unknown> = { op: "group.create", id, name: f.values.name.trim(), description: f.values.description.trim(), kind: f.values.kind };
    if (f.values.owner.trim()) body.owner = f.values.owner.trim();
    if (f.values.kind === "rule") body.rule = draftRule(draft);
    return client.apply(body);
  }, { message: r => outcomeText(r, "Created " + id), after: () => onCreated(id) });
  return (
    <Section title="Create a group" description={<Prose>A <strong>rule group</strong> keeps its members in step with the directory (manager, cost center,
      level and so on). A <strong>static group</strong> is managed by hand. Give it a primary owner to share the work: they manage members and attest every quarter.</Prose>}>
      <Form onSubmit={() => void create()}>
        <div className="nathan-groups-condition-fields">
          <TextField label="Name" placeholder="Platform engineering" {...f.text("name")} />
          <TextField label="ID" placeholder={derivedId || "platform-engineering"} {...f.text("id")} description="Lowercase letters, digits, - or _. Used in grants and tokens." />
          <SelectField id="new-kind" label="Kind" value={f.values.kind} onChange={v => f.set("kind", v)} options={{ rule: "Rule group", static: "Static group" }} />
          <TextField label="Primary owner's email (optional)" type="email" placeholder="lead@example.com" {...f.text("owner")} />
        </div>
        <TextField label="Description (optional)" {...f.text("description")} />
        {f.values.kind === "rule" ? <Subsection title="Rule"><RuleEditor draft={draft} onChange={setDraft} levels={client.levels} /></Subsection> : null}
        <Row><Button type="submit" variant="primary" disabled={!f.values.name.trim() || !id}>Create group</Button></Row>
      </Form>
      {action.view}
    </Section>
  );
}

