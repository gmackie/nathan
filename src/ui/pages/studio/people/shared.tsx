import type { ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { ArrowLeft } from "@phosphor-icons/react/dist/ssr/ArrowLeft";
import { ArrowRight } from "@phosphor-icons/react/dist/ssr/ArrowRight";
import { TreeStructure } from "@phosphor-icons/react/dist/ssr/TreeStructure";
import type { PeoplePerson } from "../../../../shared/people-directory.ts";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import type { RecordStatus } from "../kit.tsx";

export const personHref = (id: string) => "#/people/" + encodeURIComponent(id);
export const organizationHref = (id: string) => "#/org/" + encodeURIComponent(id);
export const groupHref = (id: string) => "#/groups/" + encodeURIComponent(id);

export function personName(person: Pick<PeoplePerson, "name" | "email">): string {
  return person.name?.trim() || person.email;
}

export function initials(name: string): string {
  const words = name.trim().split(/\s+/).filter(Boolean);
  if (!words.length) return "?";
  return (Array.from(words[0])[0] + (words.length > 1 ? Array.from(words[words.length - 1])[0] : "")).toLocaleUpperCase();
}

export function PersonInitials({ person, large = false }: { person: Pick<PeoplePerson, "name" | "email">; large?: boolean }) {
  return <span className={"nathan-person-initials" + (large ? " nathan-person-initials-large" : "")} aria-hidden="true">
    {initials(personName(person))}
  </span>;
}

export function PersonIdentity({ person, detail }: { person: Pick<PeoplePerson, "name" | "email">; detail?: ReactNode }) {
  return <span className="nathan-person-identity">
    <PersonInitials person={person} />
    <span className="nathan-person-identity-copy"><strong>{personName(person)}</strong><small>{detail ?? person.email}</small></span>
  </span>;
}

export function personStatus(state: PeoplePerson["state"]): RecordStatus {
  if (state === "active") return { label: "Active", variant: "success" };

  if (state === "blocked") return { label: "Blocked", variant: "error" };

  return { label: "Deprovisioned", variant: "neutral" };
}

export function PersonState({ state }: { state: PeoplePerson["state"] }) {
  const status = personStatus(state);

  return <Badge variant={status.variant}>{status.label}</Badge>;
}

export function ReportCount({ count }: { count: number }) {
  return <span className="nathan-person-report-count">
    <TreeStructure size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />
    {count.toLocaleString()} direct {count === 1 ? "report" : "reports"}
  </span>;
}

export function PersonCard({ person, selected = false, organization = false }: {
  person: PeoplePerson; selected?: boolean; organization?: boolean
}) {
  return <LayerCard className={"nathan-person-card" + (selected ? " nathan-person-card-selected" : "")}>
    <LayerCard.Primary className="nathan-person-card-body">
      <a className="nathan-person-card-link" href={organization ? organizationHref(person.id) : personHref(person.id)}
        aria-current={selected ? "page" : undefined}>
        <PersonIdentity person={person} />
        <span className="nathan-person-card-role">{person.title || "Title not set"}</span>
        <span className="nathan-studio-muted">{person.department || "Department not set"}</span>
      </a>
      <div className="nathan-person-card-meta">
        <PersonState state={person.state} />
        {person.employeeType ? <span className="nathan-studio-muted">{person.employeeType}</span> : null}
      </div>
    </LayerCard.Primary>
    <LayerCard.Secondary className="nathan-person-card-footer">
      {organization ? <><ReportCount count={person.directReports} /><a className="nathan-studio-link" href={personHref(person.id)}>View profile</a></>
        : <><span className="nathan-studio-muted">{person.isManager ? "Manager" : "Individual contributor"}</span>
          <a className="nathan-studio-link" href={organizationHref(person.id)}>View in org</a></>}
    </LayerCard.Secondary>
  </LayerCard>;
}

export function DirectoryPagination({ offset, limit, total, hasMore, busy, onPage }: {
  offset: number; limit: number; total: number; hasMore: boolean; busy?: boolean; onPage: (offset: number) => void
}) {
  return <nav className="nathan-people-pagination" aria-label="Result pages">
    <span className="nathan-studio-muted" aria-live="polite">
      {total === 0 ? "0 results" : offset >= total ? `No results on this page · ${total.toLocaleString()} total`
        : `${(offset + 1).toLocaleString()}–${Math.min(offset + limit, total).toLocaleString()} of ${total.toLocaleString()}`}
    </span>
    <div className="nathan-actions">
      {offset >= total && offset > 0 ? <Button variant="ghost" size="sm" disabled={busy} onClick={() => onPage(0)}>First page</Button> : null}
      <Button variant="secondary" size="sm" disabled={busy || offset === 0} onClick={() => onPage(Math.max(0, offset - limit))}
        icon={<ArrowLeft size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>Previous</Button>
      <Button variant="secondary" size="sm" disabled={busy || !hasMore} onClick={() => onPage(offset + limit)}
        icon={<ArrowRight size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>Next</Button>
    </div>
  </nav>;
}

export function PeopleEmpty({ title, children }: { title: string; children?: ReactNode }) {
  return <div className="nathan-people-empty"><h3>{title}</h3>{children ? <p className="nathan-studio-muted">{children}</p> : null}</div>;
}
