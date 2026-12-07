import { renderToStaticMarkup } from "react-dom/server";
import type { PeoplePerson, PeoplePersonResult, PeopleOrgResult } from "../../src/shared/people-directory.ts";
import { PersonProfile } from "../../src/ui/pages/studio/people/PersonDetail.tsx";
import { OrganizationView } from "../../src/ui/pages/studio/people/Organization.tsx";
import { PeopleTable } from "../../src/ui/pages/studio/people/PeopleDirectory.tsx";
import { DirectoryPagination, PersonCard } from "../../src/ui/pages/studio/people/shared.tsx";

export { personHref, organizationHref, groupHref } from "../../src/ui/pages/studio/people/shared.tsx";
export { rewriteTags } from "../../src/ui/csp-styles.ts";
export const renderProfile = (data: PeoplePersonResult) => renderToStaticMarkup(<PersonProfile data={data} />);
export const renderOrganization = (data: PeopleOrgResult) => renderToStaticMarkup(<OrganizationView data={data} />);
export const renderCard = (person: PeoplePerson) => renderToStaticMarkup(<PersonCard person={person} />);
export const renderPeopleTable = (people: PeoplePerson[], selectedId?: string) => renderToStaticMarkup(<PeopleTable people={people} selectedId={selectedId} />);
export const renderPagination = (data: { offset: number; limit: number; total: number; hasMore: boolean }) =>
  renderToStaticMarkup(<DirectoryPagination {...data} onPage={() => {}} />);
