/**
 * People: the directory, the organization, groups and invitations.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./people/); the shell, the sidebar, the command palette and the old links all
 * follow from this file.
 */
import { Envelope } from "@phosphor-icons/react/dist/ssr/Envelope";
import { TreeStructure } from "@phosphor-icons/react/dist/ssr/TreeStructure";
import { User } from "@phosphor-icons/react/dist/ssr/User";
import { UsersThree } from "@phosphor-icons/react/dist/ssr/UsersThree";
import { apiGet } from "../api.ts";
import { Groups } from "../panels/Groups.tsx";
import { Admission } from "../panels/People.tsx";
import { Organization } from "../people/Organization.tsx";
import { PeopleDirectory } from "../people/PeopleDirectory.tsx";
import { routeHref } from "../routing.ts";
import { areaIcon } from "./icon.tsx";
import type { FoundRecord, StudioArea } from "./types.ts";

const findPeople = async (q: string): Promise<FoundRecord[]> =>
  (await apiGet<{ people: { id: string; name: string; email: string; title: string | null }[] }>("/directory/people", { q, limit: 6 })).people
    .map(p => ({ id: p.id, title: p.name || p.email, detail: [p.email, p.title ?? ""].join(" "), href: routeHref({ area: "people", page: "directory", id: p.id }) }));

const findGroups = async (q: string): Promise<FoundRecord[]> =>
  (await apiGet<{ groups: { id: string; name: string }[] }>("/groups", { search: q.slice(0, 100) })).groups.slice(0, 6)
    .map(g => ({ id: g.id, title: g.name, detail: g.id, href: routeHref({ area: "people", page: "groups", id: g.id }) }));

export const peopleArea: StudioArea = {
  id: "people", label: "People", icon: areaIcon(UsersThree),
  pages: [
    { id: "directory", label: "Directory", icon: areaIcon(User), keywords: "people directory users accounts profiles",
      render: () => <PeopleDirectory />, record: ctx => <PeopleDirectory selectedId={ctx.id} tab={ctx.tab} />,
      find: { label: "People", remote: true, load: findPeople } },
    { id: "organization", label: "Organization", icon: areaIcon(TreeStructure), keywords: "org chart managers reports",
      render: () => <Organization />, record: ctx => <Organization focusId={ctx.id} /> },
    { id: "groups", label: "Groups", icon: areaIcon(UsersThree), keywords: "teams rules generators owners attestation",
      render: () => <Groups />, record: ctx => <Groups selectedId={ctx.id} tab={ctx.tab} />, find: { label: "Groups", remote: true, load: findGroups } },
    { id: "invitations", label: "Invitations", icon: areaIcon(Envelope), keywords: "admission and invitations invite self-service",
      render: ctx => <Admission onNoticeChange={ctx.refreshNotice} /> }
  ],
  // `#/people/<user id>` and `#/users/<user id>` are old person links; `#/groups/<id>` is what the
  // group review links (src/ui/pages/groups/routes.ts) and the MCP tools hand out.
  legacy: [
    { hash: "people", page: "directory", slot: "id" },
    { hash: "users", page: "directory", slot: "id" },
    { hash: "org", page: "organization", slot: "id" },
    { hash: "groups", page: "groups", slot: "id" },
    { hash: "admission", page: "invitations" }
  ]
};
