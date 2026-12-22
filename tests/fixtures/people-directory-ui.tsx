import { renderToStaticMarkup } from "react-dom/server";
import type { PeoplePerson, PeoplePersonResult, PeopleOrgResult } from "../../src/shared/people-directory.ts";
import { PersonDetail, PersonRecord } from "../../src/ui/pages/studio/people/PersonDetail.tsx";
import { OrganizationView } from "../../src/ui/pages/studio/people/Organization.tsx";
import { PeopleTable } from "../../src/ui/pages/studio/people/PeopleDirectory.tsx";
import { DirectoryPagination, PersonCard } from "../../src/ui/pages/studio/people/shared.tsx";
import { activityArea } from "../../src/ui/pages/studio/areas/activity.tsx";
import { moveInlineStylesToClasses } from "../../src/ui/csp-styles.ts";

export { personHref, organizationHref, groupHref } from "../../src/ui/pages/studio/people/shared.tsx";

export { rewriteTags } from "../../src/ui/csp-styles.ts";

export const renderProfile = (data: PeoplePersonResult) =>
  renderToStaticMarkup(<PersonRecord id={data.person.id} view={{ data, loading: false }} reload={() => {}} />);

export const renderPersonDetail = (id: string, tab?: string) => renderToStaticMarkup(<PersonDetail {...{ id, tab }} />);

export const renderAudit = () => moveInlineStylesToClasses(renderToStaticMarkup(activityArea.pages[0].render({
  email: "operator@example.test", issuerOrigin: "https://id.example.test", fleet: false, fleetChild: false,
  classCheck: false, notice: null, refreshNotice() {}, openPalette() {}
}))).html;
export const renderOrganization = (data: PeopleOrgResult) => renderToStaticMarkup(<OrganizationView data={data} />);
export const renderCard = (person: PeoplePerson) => renderToStaticMarkup(<PersonCard person={person} />);
export const renderPeopleTable = (people: PeoplePerson[], selectedId?: string) => renderToStaticMarkup(<PeopleTable people={people} selectedId={selectedId} />);
export const renderPagination = (data: { offset: number; limit: number; total: number; hasMore: boolean }) =>
  renderToStaticMarkup(<DirectoryPagination {...data} onPage={() => {}} />);
