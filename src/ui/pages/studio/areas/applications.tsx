/** Applications, OAuth client registrations, API tokens and SAML service providers. */
import { AppWindow } from "@phosphor-icons/react/dist/ssr/AppWindow";
import { Globe } from "@phosphor-icons/react/dist/ssr/Globe";
import { Key } from "@phosphor-icons/react/dist/ssr/Key";
import { ShieldCheck } from "@phosphor-icons/react/dist/ssr/ShieldCheck";
import { Ticket } from "@phosphor-icons/react/dist/ssr/Ticket";
import { apiGet } from "../api.ts";
import { Tokens } from "../panels/Tokens.tsx";
import { ApplicationIndex, AppRecord } from "./applications/Applications.tsx";
import { ClientRecord } from "./applications/ClientRecord.tsx";
import { ClientIndex } from "./applications/Clients.tsx";
import { ALL_APPLICATIONS, applicationHref, clientHref, displayName, type ApplicationPage, type ClientPage } from "./applications/model.ts";
import { SamlIndex, SamlRecord } from "./applications/SamlApplications.tsx";
import { areaIcon } from "./icon.tsx";
import type { StudioArea } from "./types.ts";

const findApplications = async (query: string) => (await apiGet<ApplicationPage>("/applications", { q: query.slice(0, 200), limit: 8 })).applications
  .map(row => ({ id: row.id, title: displayName(row), detail: `${row.id} ${row.hostname}`, href: applicationHref(row.id) }));

const findClients = async (query: string) => (await apiGet<ClientPage>("/clients", { q: query.slice(0, 200), limit: 8 })).clients
  .map(row => ({ id: row.id, title: displayName(row), detail: row.id, href: clientHref(row.id) }));

export const applicationsArea: StudioArea = {
  id: "applications", label: "Applications", short: "Apps", icon: areaIcon(AppWindow),
  pages: [
    { id: "protected", label: "Applications", icon: areaIcon(Globe), keywords: "protected apps gateway hostname domain-wide sso realm", render: () => <ApplicationIndex single />,
      record: ctx => ctx.id === ALL_APPLICATIONS ? <ApplicationIndex /> : <AppRecord key={ctx.id} id={ctx.id} tab={ctx.tab} issuerOrigin={ctx.issuerOrigin} />,
      find: { label: "Applications", load: findApplications, remote: true } },
    { id: "clients", label: "OIDC clients", icon: areaIcon(AppWindow), keywords: "unlinked clients register client redirect uri secret",
      render: ctx => <ClientIndex issuerOrigin={ctx.issuerOrigin} />, record: ctx => <ClientRecord key={ctx.id} id={ctx.id} tab={ctx.tab} />,
      find: { label: "OIDC clients", load: findClients, remote: true } },
    { id: "access", label: "Roles and access", icon: areaIcon(ShieldCheck), keywords: "rbac permissions grants", render: () => <ApplicationIndex access /> },
    { id: "tokens", label: "Access tokens", icon: areaIcon(Ticket), keywords: "api audiences machine agent clients", render: () => <Tokens /> },
    { id: "saml", label: "SAML applications", icon: areaIcon(Key), keywords: "saml idp service providers signing keys", render: () => <SamlIndex />,
      record: ctx => <SamlRecord key={ctx.id} id={ctx.id} tab={ctx.tab} /> }
  ],
  legacy: [
    { hash: "applications", page: "protected" },
    { hash: "roles", page: "access" },
    { hash: "tokens", page: "tokens" },
    { hash: "saml-idp", page: "saml" }
  ]
};
