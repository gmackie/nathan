/**
 * Applications: OIDC clients, roles and access, protected applications and the domain realm,
 * access tokens and SAML applications. Today's panels, one page each; the plan turns them into the
 * tabs of one page per application.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./applications/).
 */
import { AppWindow } from "@phosphor-icons/react/dist/ssr/AppWindow";
import { Globe } from "@phosphor-icons/react/dist/ssr/Globe";
import { Key } from "@phosphor-icons/react/dist/ssr/Key";
import { ShieldCheck } from "@phosphor-icons/react/dist/ssr/ShieldCheck";
import { Ticket } from "@phosphor-icons/react/dist/ssr/Ticket";
import { Applications } from "../panels/Applications.tsx";
import { Domains } from "../panels/Domains.tsx";
import { Roles } from "../panels/Roles.tsx";
import { SamlIdp } from "../panels/Sso.tsx";
import { Tokens } from "../panels/Tokens.tsx";
import { areaIcon } from "./icon.tsx";
import type { StudioArea } from "./types.ts";

export const applicationsArea: StudioArea = {
  id: "applications", label: "Applications", short: "Apps", icon: areaIcon(AppWindow),
  pages: [
    { id: "clients", label: "OIDC clients", icon: areaIcon(AppWindow), keywords: "applications register client redirect uri secret", render: () => <Applications /> },
    { id: "access", label: "Roles and access", icon: areaIcon(ShieldCheck), keywords: "rbac permissions grants", render: () => <Roles /> },
    { id: "protected", label: "Protected apps and domains", icon: areaIcon(Globe), keywords: "gateway hostname domain-wide sso realm", render: () => <Domains /> },
    { id: "tokens", label: "Access tokens", icon: areaIcon(Ticket), keywords: "api audiences machine agent clients", render: () => <Tokens /> },
    { id: "saml", label: "SAML applications", icon: areaIcon(Key), keywords: "saml idp service providers signing keys", render: () => <SamlIdp /> }
  ],
  legacy: [
    { hash: "applications", page: "clients" },
    { hash: "roles", page: "access" },
    { hash: "domains", page: "protected" },
    { hash: "tokens", page: "tokens" },
    { hash: "saml-idp", page: "saml" }
  ]
};
