import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Table } from "@cloudflare/kumo/components/table";
import { MagnifyingGlass } from "@phosphor-icons/react/dist/ssr/MagnifyingGlass";
import { SquaresFour } from "@phosphor-icons/react/dist/ssr/SquaresFour";
import { List } from "@phosphor-icons/react/dist/ssr/List";
import type { PeopleListResult, PeoplePerson } from "../../../../shared/people-directory.ts";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import { apiGet } from "../api.ts";
import { Loaded, Panel, RefreshButton, SelectField, useLoad } from "../kit.tsx";
import { PersonDetail } from "./PersonDetail.tsx";
import { DirectoryPagination, PeopleEmpty, PersonCard, PersonIdentity, PersonState, personHref } from "./shared.tsx";

const PAGE_SIZE = 24;
const STATES = { "": "All account states", active: "Active", blocked: "Blocked", deprovisioned: "Deprovisioned" } as const;
type DirectoryQuery = { q: string; department: string; employeeType: string; state: keyof typeof STATES; offset: number };

const EMPTY_QUERY: DirectoryQuery = { q: "", department: "", employeeType: "", state: "", offset: 0 };

export function PeopleDirectory({ selectedId = null, tab = null }: { selectedId?: string | null; tab?: string | null }) {
  const [query, setQuery] = useState<DirectoryQuery>(() => {
    const q = typeof location === "undefined" ? "" : new URLSearchParams(location.search).get("q")?.trim().slice(0, 254) ?? "";

    return { ...EMPTY_QUERY, q };
  });

  const [search, setSearch] = useState(query.q);
  const [layout, setLayout] = useState<"grid" | "list">("grid");

  const view = useLoad(() => apiGet<PeopleListResult>("/directory/people", {
    q: query.q || undefined, department: query.department || undefined, employeeType: query.employeeType || undefined,
    state: query.state || undefined, offset: query.offset, limit: PAGE_SIZE
  }), [query.q, query.department, query.employeeType, query.state, query.offset], selectedId === null);

  if (selectedId) return <PersonDetail key={selectedId} id={selectedId} tab={tab} />;
  const filter = <K extends keyof DirectoryQuery>(key: K, value: DirectoryQuery[K]) => setQuery(q => ({ ...q, [key]: value, offset: 0 }));

  const clearLegacySearch = () => {
    const url = new URL(location.href);

    if (!url.searchParams.has("q")) return;
    url.searchParams.delete("q");
    history.replaceState(history.state, "", url);
  };

  const clear = () => { setSearch(""); setQuery(EMPTY_QUERY); clearLegacySearch(); };
  const filtered = Boolean(query.q || query.department || query.employeeType || query.state);
  const facets = view.data;
  const departments = Object.fromEntries([["", "All departments"], ...(facets?.departments ?? []).map(d => [d, d])]);
  const employeeTypes = Object.fromEntries([["", "All employee types"], ...(facets?.employeeTypes ?? []).map(t => [t, t])]);
  if (query.department) departments[query.department] = query.department;
  if (query.employeeType) employeeTypes[query.employeeType] = query.employeeType;

  return <div className="nathan-people-workspace">
    <Panel title="People" description="Find people, explore reporting relationships, and see the groups that connect your organization.">
      <div className="nathan-people-split">
        <section className="nathan-people-browser" aria-label="People directory">
          <LayerCard className="nathan-people-filter-card">
            <LayerCard.Primary className="nathan-people-workspace-filters">
              <form className="nathan-people-search" onSubmit={e => { e.preventDefault(); filter("q", search.trim()); clearLegacySearch(); }}>
                <Input label="Search people" type="search" value={search} maxLength={254}
                  placeholder="Name, email, title, or department" onChange={e => setSearch(e.target.value)} />
                <Button type="submit" variant="primary" icon={<MagnifyingGlass size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>Search</Button>
              </form>
              <div className="nathan-people-filter-row">
                <SelectField label="Department" value={query.department} options={departments} onChange={v => filter("department", v)} />
                <SelectField label="Employee type" value={query.employeeType} options={employeeTypes} onChange={v => filter("employeeType", v)} />
                <SelectField label="Account state" value={query.state} options={STATES} onChange={v => filter("state", v)} />
              </div>
              {facets?.departmentsMore || facets?.employeeTypesMore
                ? <p className="nathan-studio-muted">Filter menus show the first 200 values. Search can find people beyond those menus.</p> : null}
            </LayerCard.Primary>
          </LayerCard>
          <div className="nathan-people-results-toolbar">
            <div className="nathan-people-results-summary" aria-live="polite">
              <strong>{facets ? `${facets.total.toLocaleString()} ${facets.total === 1 ? "person" : "people"}` : "Directory"}</strong>
              {query.q ? <span className="nathan-studio-muted">Matching “{query.q}”</span> : null}
              {filtered ? <Button variant="ghost" size="sm" onClick={clear}>Clear filters</Button> : null}
            </div>
            <div className="nathan-actions">
              <div className="nathan-people-view-toggle" role="group" aria-label="Directory view">
                <Button variant={layout === "grid" ? "secondary" : "ghost"} size="sm" aria-pressed={layout === "grid"} onClick={() => setLayout("grid")}
                  icon={<SquaresFour size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>Grid</Button>
                <Button variant={layout === "list" ? "secondary" : "ghost"} size="sm" aria-pressed={layout === "list"} onClick={() => setLayout("list")}
                  icon={<List size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>List</Button>
              </div>
              <RefreshButton onClick={() => void view.reload()} label="Refresh" />
            </div>
          </div>
          <div className="nathan-people-results" aria-busy={view.loading}>
            {view.loading && facets ? <p className="nathan-studio-muted" role="status">Updating people…</p> : null}
            <Loaded state={view}>{d => <>
              {!d.people.length ? <PeopleEmpty title={d.total > 0 ? "No people on this page" : filtered ? "No people match these filters" : "Your directory is empty"}>
                {d.total > 0 ? "The directory has changed. Return to the first page to see the current results."
                  : filtered ? "Try another name or clear your filters to see everyone." : "People appear here when accounts are created or provisioned through a directory connection."}
              </PeopleEmpty> : layout === "grid" ? <div className="nathan-people-workspace-grid">
                {d.people.map(person => <PersonCard key={person.id} person={person} />)}
              </div> : <PeopleTable people={d.people} />}
              <DirectoryPagination offset={d.offset} limit={d.limit} total={d.total} hasMore={d.hasMore} busy={view.loading}
                onPage={offset => setQuery(q => ({ ...q, offset }))} />
            </>}</Loaded>
          </div>
        </section>
      </div>
    </Panel>
  </div>;
}

export function PeopleTable({ people, selectedId }: { people: PeoplePerson[]; selectedId?: string | null }) {
  return <div className="nathan-studio-table nathan-people-table" role="region" aria-label="People list" tabIndex={0}>
    <Table>
      <Table.Header><Table.Row>
        <Table.Head>Person</Table.Head><Table.Head>Title</Table.Head><Table.Head>Department</Table.Head><Table.Head>Account state</Table.Head>
      </Table.Row></Table.Header>
      <Table.Body>{people.map(person => <Table.Row key={person.id} className={selectedId === person.id ? "nathan-people-row-selected" : undefined}>
        <Table.Cell><a className="nathan-person-table-link" href={personHref(person.id)} aria-current={selectedId === person.id ? "page" : undefined}>
          <PersonIdentity person={person} /></a></Table.Cell>
        <Table.Cell>{person.title || <span className="nathan-studio-muted">Not set</span>}</Table.Cell>
        <Table.Cell>{person.department || <span className="nathan-studio-muted">Not set</span>}</Table.Cell>
        <Table.Cell><PersonState state={person.state} /></Table.Cell>
      </Table.Row>)}</Table.Body>
    </Table>
  </div>;
}
