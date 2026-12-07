import { useState, type ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { ArrowLeft } from "@phosphor-icons/react/dist/ssr/ArrowLeft";
import { TreeStructure } from "@phosphor-icons/react/dist/ssr/TreeStructure";
import type { PeoplePersonResult } from "../../../../shared/people-directory.ts";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import { apiGet } from "../api.ts";
import { Loaded, RefreshButton, Section, useLoad } from "../kit.tsx";
import { DirectoryAttributes } from "../panels/People.tsx";
import { PeopleEmpty, PersonIdentity, PersonInitials, PersonState, groupHref, organizationHref, personHref, personName } from "./shared.tsx";

export function PersonDetail({ id }: { id: string }) {
  const view = useLoad(() => apiGet<PeoplePersonResult>("/directory/person", { id }), [id]);
  const [editingAttributes, setEditingAttributes] = useState(false);
  return <div className="nathan-person-detail-stack">
    <nav className="nathan-person-detail-toolbar" aria-label="Profile navigation">
      <LinkButton href="#/people" variant="ghost" size="sm" icon={<ArrowLeft size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>All people</LinkButton>
      <RefreshButton onClick={() => void view.reload()} label="Refresh profile" />
    </nav>
    <Loaded state={view}>{data => <>
      <PersonProfile data={data} onManageAttributes={editingAttributes ? undefined : () => setEditingAttributes(true)}
        attributeControls={editingAttributes ? <DirectoryAttributes userId={id} onClose={() => { setEditingAttributes(false); void view.reload(); }} /> : undefined} />
    </>}</Loaded>
  </div>;
}

/** Current directory facts. Administrative changes stay in the existing attributes controls. */
export function PersonProfile({ data, onManageAttributes, attributeControls }: {
  data: PeoplePersonResult; onManageAttributes?: () => void; attributeControls?: ReactNode
}) {
  const { person, groups, reports } = data;
  const attributes = [
    ["Title", person.title], ["Department", person.department], ["Division", person.division],
    ["Organization", person.organization], ["Employee type", person.employeeType], ["Level", person.level],
    ["Cost center", person.costCenter], ["Employee number", data.directory.profile?.employeeNumber]
  ];
  const sources = Array.from(new Set(data.directory.values.map(value => value.source)));
  return <>
    <LayerCard className="nathan-person-profile-card">
      <LayerCard.Primary className="nathan-person-profile-heading">
        <PersonInitials person={person} large />
        <div className="nathan-person-profile-heading-copy">
          <h2>{personName(person)}</h2>
          {person.title ? <p>{person.title}</p> : null}
          <p className="nathan-studio-muted">{person.email}</p>
        </div>
        <div className="nathan-person-profile-badges">
          <PersonState state={person.state} />
          <Badge variant={person.emailVerified ? "neutral" : "warning"}>{person.emailVerified ? "Email verified" : "Email not verified"}</Badge>
          {person.owner ? <Badge variant="info">Owner</Badge> : person.administrator ? <Badge variant="info">Administrator</Badge> : null}
        </div>
      </LayerCard.Primary>
      <LayerCard.Secondary className="nathan-person-profile-actions">
        <LinkButton href={organizationHref(person.id)} variant="secondary" size="sm"
          icon={<TreeStructure size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>View in organization</LinkButton>
        <LinkButton href={"/studio/users?" + new URLSearchParams({ q: person.email })} variant="ghost" size="sm">Manage account</LinkButton>
      </LayerCard.Secondary>
    </LayerCard>

    <Section title="Work profile">
      <dl className="nathan-person-attributes">{attributes.map(([label, value]) => <div key={label}>
        <dt>{label}</dt><dd>{value || <span className="nathan-studio-muted">Not set</span>}</dd>
      </div>)}</dl>
      <div className="nathan-person-source-note">
        <p className="nathan-studio-muted">{sources.length ? "Directory sources: " + sources.join(", ") + "." : "No directory attributes have been supplied."}</p>
        {onManageAttributes ? <Button variant="secondary" size="sm" onClick={onManageAttributes}>Manage directory attributes</Button> : null}
      </div>
    </Section>
    {attributeControls}

    <Section title="Reporting relationships">
      <div className="nathan-person-reporting">
        <div><h3 className="nathan-person-section-label">Manager</h3>
          {person.manager ? <a className="nathan-person-relation" href={personHref(person.manager.id)}>
            <PersonIdentity person={person.manager} />
          </a> : <p className="nathan-studio-muted">No manager recorded.</p>}
        </div>
        <div><h3 className="nathan-person-section-label">Direct reports <span className="nathan-studio-muted">({person.directReports.toLocaleString()})</span></h3>
          {reports.length ? <ul className="nathan-person-relations">{reports.map(report => <li key={report.id}>
            <a className="nathan-person-relation" href={personHref(report.id)}><PersonIdentity person={report} detail={report.title || report.email} /></a>
          </li>)}</ul> : <p className="nathan-studio-muted">No direct reports.</p>}
          {data.reportsMore ? <a className="nathan-studio-link" href={organizationHref(person.id)}>View all {person.directReports.toLocaleString()} direct reports</a> : null}
        </div>
      </div>
    </Section>

    <Section title="Groups">
      {groups.length ? <ul className="nathan-person-groups">{groups.map(group => <li key={group.id}>
        <a className="nathan-person-group-link" href={groupHref(group.id)}><strong>{group.name}</strong>
          <small>{group.kind} · {group.source}</small></a>
        <div className="nathan-person-group-badges">
          {group.member ? <Badge variant="neutral">Member</Badge> : null}
          {group.ownerRole ? <Badge variant="info">{group.ownerRole === "primary" ? "Primary owner" : "Secondary owner"}</Badge> : null}
        </div>
      </li>)}</ul> : <PeopleEmpty title="No group relationships">This person is not a member or owner of a group.</PeopleEmpty>}
      {data.groupsMore ? <p className="nathan-studio-muted">Showing the first 100 group relationships. <a className="nathan-studio-link" href="#/groups">Explore groups</a> for more.</p> : null}
    </Section>
    <details className="nathan-person-record"><summary>Directory record</summary>
      <dl className="nathan-person-attributes"><div><dt>User ID</dt><dd><code>{person.id}</code></dd></div>
        <div><dt>Manager status</dt><dd>{person.isManager ? "Manager" : "Individual contributor"}</dd></div></dl>
    </details>
  </>;
}
