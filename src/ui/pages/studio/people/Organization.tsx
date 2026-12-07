import { useState } from "react";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { ArrowUp } from "@phosphor-icons/react/dist/ssr/ArrowUp";
import { MagnifyingGlass } from "@phosphor-icons/react/dist/ssr/MagnifyingGlass";
import type { PeopleListResult, PeopleOrgResult } from "../../../../shared/people-directory.ts";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import { apiGet } from "../api.ts";
import { Loaded, Panel, RefreshButton, useLoad } from "../kit.tsx";
import { DirectoryPagination, PeopleEmpty, PersonCard, PersonIdentity, PersonInitials, PersonState, ReportCount, organizationHref, personHref, personName } from "./shared.tsx";

const PAGE_SIZE = 24;

export function Organization({ focusId = null }: { focusId?: string | null }) {
  return <div className="nathan-people-workspace">
    <Panel title="Organization" description="Explore your directory through managers and direct reports. Open any person to follow their reporting branch.">
      <OrganizationSearch />
      <OrganizationBranch key={focusId ?? "roots"} focusId={focusId} />
    </Panel>
  </div>;
}

function OrganizationSearch() {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const clear = () => { setQuery(""); setSearch(""); };
  return <LayerCard>
    <LayerCard.Primary className="nathan-org-search">
      <form className="nathan-people-search" onSubmit={e => { e.preventDefault(); setQuery(search.trim()); }}>
        <Input label="Find a person in the organization" type="search" maxLength={200} value={search}
          placeholder="Search by name, email, or department" onChange={e => setSearch(e.target.value)} />
        <Button type="submit" variant="secondary" icon={<MagnifyingGlass size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>Find person</Button>
      </form>
      {query ? <OrganizationSearchResults key={query} query={query} onSelect={clear} onClear={clear} /> : null}
    </LayerCard.Primary>
  </LayerCard>;
}

function OrganizationSearchResults({ query, onSelect, onClear }: { query: string; onSelect: () => void; onClear: () => void }) {
  const results = useLoad(() => apiGet<PeopleListResult>("/directory/people", { q: query, limit: 8 }), [query]);
  return <div className="nathan-org-search-results" aria-busy={results.loading}>
    <Loaded state={results}>{d => <>
      {d.people.length ? <ul className="nathan-person-relations">{d.people.map(person => <li key={person.id}>
        <a className="nathan-person-relation" href={organizationHref(person.id)} onClick={onSelect}>
          <PersonIdentity person={person} detail={person.title || person.email} />
        </a>
      </li>)}</ul> : <PeopleEmpty title="No matching people">Try another name, email, or department.</PeopleEmpty>}
      {d.hasMore ? <p className="nathan-studio-muted">Showing the first eight matches. Refine your search to find someone else.</p> : null}
    </>}</Loaded>
    <Button variant="ghost" size="sm" onClick={onClear}>Clear search</Button>
  </div>;
}

function OrganizationBranch({ focusId }: { focusId: string | null }) {
  const [offset, setOffset] = useState(0);
  const view = useLoad(() => apiGet<PeopleOrgResult>("/directory/org", { id: focusId || undefined, offset, limit: PAGE_SIZE }), [focusId, offset]);
  return <div className="nathan-org-branch" aria-busy={view.loading}>
    <nav className="nathan-org-toolbar" aria-label="Organization navigation">
      <LinkButton href="#/org" variant="secondary" size="sm">Reporting roots</LinkButton>
      <RefreshButton onClick={() => void view.reload()} label="Refresh organization" />
    </nav>
    {view.loading && view.data ? <p className="nathan-studio-muted" role="status">Updating reporting relationships…</p> : null}
    <Loaded state={view}>{data => <>
      <OrganizationView data={data} />
      <DirectoryPagination offset={data.offset} limit={data.limit} total={data.total} hasMore={data.hasMore} busy={view.loading} onPage={setOffset} />
    </>}</Loaded>
  </div>;
}

export function OrganizationView({ data }: { data: PeopleOrgResult }) {
  const { focus, manager, people, roots, total } = data;
  return <>
    {!roots && focus ? <div className="nathan-org-focus-path">
      {manager ? <div className="nathan-org-manager">
        <span className="nathan-person-section-label">Reports to</span>
        <a className="nathan-person-relation" href={organizationHref(manager.id)}><PersonIdentity person={manager} detail={manager.title || manager.email} /></a>
        <LinkButton href={organizationHref(manager.id)} variant="ghost" size="sm" icon={<ArrowUp size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>Go to manager</LinkButton>
      </div> : <p className="nathan-studio-muted">No manager recorded for this person.</p>}
      <LayerCard className="nathan-org-focus-card">
        <LayerCard.Primary className="nathan-org-focus-person">
          <PersonInitials person={focus} large />
          <div><h2>{personName(focus)}</h2><p>{focus.title || "Title not set"}</p>
            {focus.department ? <p className="nathan-studio-muted">{focus.department}</p> : null}</div>
          <PersonState state={focus.state} />
        </LayerCard.Primary>
        <LayerCard.Secondary className="nathan-person-card-footer">
          <ReportCount count={focus.directReports} /><LinkButton href={personHref(focus.id)} variant="secondary" size="sm">View profile</LinkButton>
        </LayerCard.Secondary>
      </LayerCard>
    </div> : null}
    <section className="nathan-org-people" aria-labelledby="org-branch-title">
      <header className="nathan-org-section-header"><h2 id="org-branch-title">{roots ? "Reporting roots" : "Direct reports"}
        <span className="nathan-studio-muted"> {total.toLocaleString()}</span></h2>
        {roots ? <p className="nathan-studio-muted">People with no manager recorded. Open a card to explore their reporting branch.</p> : null}
      </header>
      {people.length ? <div className="nathan-people-workspace-grid nathan-org-grid">{people.map(person => <PersonCard key={person.id} person={person} organization />)}</div>
        : <PeopleEmpty title={total > 0 ? "No people on this page" : roots ? "No reporting roots found" : "No direct reports"}>
          {total > 0 ? "The directory has changed. Return to the first page to see the current results."
            : roots ? "Find a person above to open their reporting branch." : "The directory has no direct reports recorded for this person."}
        </PeopleEmpty>}
    </section>
  </>;
}
