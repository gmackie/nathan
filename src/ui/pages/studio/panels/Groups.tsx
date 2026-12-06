/**
 * NATH-65 Studio: groups. The shared group workspace (src/ui/pages/groups/GroupWorkspace.tsx) over
 * /studio/api/v1/groups*, plus what only administrators do: create groups and manage generators.
 * Every call is authorized, stepped up and audited by the Studio API.
 */
import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import * as confirmations from "../confirmations.ts";
import { CheckField, Code, DataTable, Form, Loaded, Panel, Prose, Row, Section, SelectField, Subsection, TextField, useAction, useFields, useLoad, when } from "../kit.tsx";
import { CreateGroup, GroupWorkspace, RuleEditor, draftFrom, draftRule, type GroupClient, type RuleDraft } from "../../groups/GroupWorkspace.tsx";

export const studioGroupClient: GroupClient = {
  admin: true,
  list: query => apiGet("/groups", query),
  detail: (id, page) => apiGet("/groups/detail", { id, offset: page?.offset ? String(page.offset) : undefined, search: page?.search || undefined }),
  preview: body => apiPost("/groups/preview", body),
  apply: body => apiPost("/groups", body),
  levels: async () => ((await apiGet("/directory/settings")) as { levels?: string[] }).levels ?? []
};

export function Groups() {
  const [version, setVersion] = useState(0);
  const [created, setCreated] = useState<string | null>(null);
  return (
    <Panel title="Groups" description={<Prose>
      Groups collect people for access. <strong>Rule groups</strong> follow the directory (manager, cost center, level, manager or individual
      contributor), <strong>generators</strong> make one group per value or per manager, and <strong>static groups</strong> are managed by hand.
      Owners run their groups day to day at <Code>/groups</Code>. A change to more than a quarter of a group's members (and at least 5 people) is held
      for its primary owner, and every group is attested each quarter. Groups grant nothing until you grant them roles under Roles and access.</Prose>}>
      <GroupWorkspace key={version} client={studioGroupClient} initialSelected={created} below={() => (
        <>
          <CreateGroup client={studioGroupClient} onCreated={id => { setCreated(id); setVersion(v => v + 1); }} />
          <Generators onChange={() => { setCreated(null); setVersion(v => v + 1); }} />
        </>
      )} />
    </Panel>
  );
}

const ATTRIBUTES = { costCenter: "Cost center", department: "Department", division: "Division", organization: "Organization",
  title: "Title", employeeType: "Employee type", level: "Level" } as const;
type GeneratorAttribute = keyof typeof ATTRIBUTES;

function Generators({ onChange }: { onChange: () => void }) {
  const list = useLoad(() => apiGet("/groups/generators"));
  const action = useAction();
  const f = useFields({ id: "", name: "", kind: "attribute" as "attribute" | "manager", attribute: "costCenter" as GeneratorAttribute,
    scope: "direct" as "direct" | "all", owner: "", enabled: true, filtered: false });
  const [filter, setFilter] = useState<RuleDraft>(() => draftFrom(null));
  const [preview, setPreview] = useState<any>(null);
  const shape = () => ({ kind: f.values.kind, ...(f.values.kind === "attribute" ? { attribute: f.values.attribute } : { scope: f.values.scope }),
    ...(f.values.filtered ? { filter: draftRule(filter) } : {}) });
  const edit = (g: any) => {
    f.setValues({ id: g.id, name: g.name, kind: g.kind, attribute: (g.attribute ?? "costCenter") as GeneratorAttribute, scope: g.scope ?? "direct",
      owner: g.owner ?? "", enabled: g.enabled, filtered: Boolean(g.filter) });
    setFilter(draftFrom(g.filter));
    setPreview(null);
  };
  const runPreview = () => action.run(async () => { setPreview(await apiPost("/groups/generators/preview", shape())); return undefined; }, { message: "Preview ready (nothing changed)" });
  const save = () => action.run(() => apiPost("/groups", { op: "generator.upsert", id: f.values.id.trim(), name: f.values.name.trim(), ...shape(),
    ...(f.values.owner.trim() ? { owner: f.values.owner.trim() } : {}), enabled: f.values.enabled }),
  { message: (r: any) => "Saved generator " + r.generator + ": " + r.groups + (r.groups === 1 ? " group" : " groups"), after: () => { void list.reload(); onChange(); } });
  return (
    <Section title="Generators" description={<Prose>A generator makes and maintains one group per <strong>attribute value</strong> (for example one per cost
      center) or per <strong>manager</strong> ("Reports of Alice", direct reports or the whole organization). An optional filter narrows who joins, for example
      only full-time employees. The generator's owner becomes each group's primary owner and, for manager groups, the manager a secondary owner.
      A value that disappears leaves its group in place, empty, for you to review.</Prose>}>
      <Loaded state={list}>{(d: any) => (
        <DataTable label="Generators" empty="No generators yet." rows={d.generators} columns={[
          { key: "name", label: "Generator", render: g => <span className="nathan-groups-name"><span>{g.name}</span><span className="nathan-studio-muted nathan-studio-code">{g.id}</span></span> },
          { key: "kind", label: "Makes a group per", render: g => g.kind === "attribute" ? (ATTRIBUTES[g.attribute as GeneratorAttribute] ?? g.attribute)
            : g.scope === "all" ? "Manager (whole organization)" : "Manager (direct reports)" },
          { key: "filterText", label: "Filter", render: g => g.filterText ?? "Everyone" },
          { key: "groups", label: "Groups", render: g => <span className="nathan-groups-badges">{g.groups}{g.orphaned ? <Badge variant="warning">{g.orphaned} value gone</Badge> : null}</span> },
          { key: "owner", label: "Owner" },
          { key: "enabled", label: "State", render: g => <Badge variant={g.enabled ? "success" : "secondary"}>{g.enabled ? "On" : "Paused"}</Badge> },
          { key: "updatedAt", label: "Updated", render: g => when(g.updatedAt) },
          { key: "actions", label: "", render: g => <Row>
            <Button size="sm" variant="secondary" onClick={() => edit(g)}>Edit</Button>
            <Button size="sm" variant="secondary-destructive" onClick={() => action.run(phrase => apiPost("/groups", { op: "generator.delete", id: g.id, confirm: phrase }),
              { confirm: confirmations.groups.deleteGenerator(g.id, g.groups), message: "Deleted generator " + g.id, after: () => { void list.reload(); onChange(); } })}>Delete</Button>
          </Row> }
        ]} />
      )}</Loaded>
      <Subsection title={f.values.id && list.data && (list.data as any).generators.some((g: any) => g.id === f.values.id) ? "Edit generator " + f.values.id : "New generator"}>
        <Form onSubmit={() => void save()}>
          <div className="nathan-groups-condition-fields">
            <TextField label="Name" placeholder="Cost center" {...f.text("name")} description="Groups are named “Name: value”." />
            <TextField label="ID" placeholder="cost-center" {...f.text("id")} description="2 to 31 lowercase letters, digits or -." />
            <SelectField id="gen-kind" label="One group per" value={f.values.kind} onChange={v => { f.set("kind", v); setPreview(null); }}
              options={{ attribute: "Attribute value", manager: "Manager" }} />
            {f.values.kind === "attribute"
              ? <SelectField id="gen-attr" label="Attribute" value={f.values.attribute} onChange={v => { f.set("attribute", v); setPreview(null); }} options={ATTRIBUTES} />
              : <SelectField id="gen-scope" label="Members" value={f.values.scope} onChange={v => { f.set("scope", v); setPreview(null); }}
                options={{ direct: "Direct reports", all: "Whole organization" }} />}
            <TextField label="Owner's email (optional)" type="email" placeholder="hr-ops@example.com" {...f.text("owner")} />
          </div>
          <CheckField label="Only people who meet a filter" {...f.check("filtered")} />
          {f.values.filtered ? <RuleEditor draft={filter} onChange={d => { setFilter(d); setPreview(null); }} levels={async () => ((await apiGet("/directory/settings")) as any).levels ?? []} /> : null}
          <CheckField label="On (makes and updates groups)" {...f.check("enabled")} />
          <Row>
            <Button variant="secondary" onClick={() => void runPreview()}>Preview</Button>
            <Button type="submit" variant="primary" disabled={!f.values.name.trim() || !f.values.id.trim()}>Save generator</Button>
          </Row>
        </Form>
        {preview ? (
          <div className="nathan-stack" role="status">
            <Prose>This generator makes <strong>{preview.groups} {preview.groups === 1 ? "group" : "groups"}</strong>.</Prose>
            <DataTable label="Example groups" empty="No values yet." rows={preview.counts} rowKey={r => r.value}
              columns={[{ key: "value", label: "Group for" }, { key: "members", label: "Members" }]} />
            {preview.sample.length > preview.counts.length ? <Prose><span className="nathan-studio-muted">Also: {preview.sample.slice(preview.counts.length).join(", ")}</span></Prose> : null}
          </div>
        ) : null}
        {action.view}
      </Subsection>
    </Section>
  );
}
