import { useState, type ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { TreeStructure } from "@phosphor-icons/react/dist/ssr/TreeStructure";
import type { PeoplePersonResult } from "../../../../shared/people-directory.ts";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import { apiGet } from "../api.ts";
import { RecordActivity } from "../areas/activity/RecordActivity.tsx";
import { Loaded, RecordPage, RefreshButton, Section, useLoad, type RecordStatus } from "../kit.tsx";
import { DirectoryAttributes } from "../panels/People.tsx";
import { routeHref } from "../routing.ts";
import { PersonAccount } from "./PersonAccount.tsx";
import { PeopleEmpty, PersonIdentity, groupHref, organizationHref, personHref, personName, personStatus } from "./shared.tsx";

export function PersonDetail({ id, tab }: { id: string; tab?: string | null }) {
  const view = useLoad(() => apiGet<PeoplePersonResult>("/directory/person", { id }), [id]);

  return <PersonRecord id={id} tab={tab} view={view} reload={() => void view.reload()} />;
}

export function PersonRecord({ id, tab, view, reload }: {
  id: string;
  tab?: string | null;
  view: { data?: PeoplePersonResult; error?: Error; loading: boolean };
  reload: () => void;
}) {
  const person = view.data?.person;
  const status: RecordStatus[] = person ? [personStatus(person.state)] : [];

  if (person?.owner) status.push({ label: "Owner", variant: "info" });
  else if (person?.administrator) status.push({ label: "Administrator", variant: "info" });

  if (person && !person.emailVerified) status.push({ label: "Email verification pending", variant: "warning" });

  return <RecordPage route={{ area: "people", page: "directory", id }} tab={tab}
    breadcrumbs={[{ label: "Directory", href: routeHref({ area: "people", page: "directory" }) }]}
    title={person ? personName(person) : "Person"}
    description={person ? [person.title, person.email].filter(Boolean).join(" · ") : undefined}
    status={status}
    actions={<>
      {person ? <LinkButton href={organizationHref(id)} variant="secondary" size="sm"
        icon={<TreeStructure size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>View in organization</LinkButton> : null}
      <RefreshButton label="Refresh profile" onClick={reload} />
    </>}
    tabs={[
      { id: "profile", label: "Profile", render: () => <Loaded state={view}>{data => <ProfileTab data={data} reload={reload} />}</Loaded> },
      { id: "account", label: "Account", render: () => <PersonAccount id={id} onStateChange={reload} /> },
      { id: "activity", label: "Activity", render: () => <RecordActivity id={id} kind="user" /> }
    ]} />;
}

function ProfileTab({ data, reload }: { data: PeoplePersonResult; reload: () => void }) {
  const [editingAttributes, setEditingAttributes] = useState(false);

  return <PersonProfile data={data} onManageAttributes={editingAttributes ? undefined : () => setEditingAttributes(true)}
    attributeControls={editingAttributes ? <DirectoryAttributes userId={data.person.id}
      onClose={() => { setEditingAttributes(false); reload(); }} /> : undefined} />;
}

/** Current directory facts. Administrative changes stay in the existing attributes controls. */
function PersonProfile({ data, onManageAttributes, attributeControls }: {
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
