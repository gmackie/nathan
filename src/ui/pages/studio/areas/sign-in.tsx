/**
 * Sign-in: how people prove who they are and where accounts come from. Social providers,
 * enterprise OIDC and SAML connections, SCIM directories and the directory sources overview.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./sign-in/).
 */
import { ArrowsClockwise } from "@phosphor-icons/react/dist/ssr/ArrowsClockwise";
import { Buildings } from "@phosphor-icons/react/dist/ssr/Buildings";
import { IdentificationCard } from "@phosphor-icons/react/dist/ssr/IdentificationCard";
import { Plug } from "@phosphor-icons/react/dist/ssr/Plug";
import { SignIn } from "@phosphor-icons/react/dist/ssr/SignIn";
import { DirectorySources } from "../panels/DirectorySources.tsx";
import { Providers } from "../panels/Providers.tsx";
import { Scim } from "../panels/Scim.tsx";
import { EnterpriseOidc, SamlConnections } from "../panels/Sso.tsx";
import { areaIcon } from "./icon.tsx";
import type { StudioArea } from "./types.ts";

export const signInArea: StudioArea = {
  id: "sign-in", label: "Sign-in", icon: areaIcon(SignIn),
  pages: [
    { id: "methods", label: "Social providers", icon: areaIcon(SignIn), keywords: "sign-in methods google github apple discord twitch x nathan upstream", render: () => <Providers /> },
    { id: "oidc", label: "Enterprise SSO (OIDC)", icon: areaIcon(Buildings), keywords: "enterprise connections oidc domain verification", render: () => <EnterpriseOidc /> },
    { id: "saml", label: "Enterprise SAML", icon: areaIcon(IdentificationCard), keywords: "enterprise connections saml certificates provisioning",
      render: ctx => <SamlConnections origin={ctx.issuerOrigin} /> },
    { id: "scim", label: "SCIM directories", icon: areaIcon(ArrowsClockwise), keywords: "directory sync provisioning group mappings reviews outbox", render: () => <Scim /> },
    { id: "sources", label: "Directory sources", icon: areaIcon(Plug), keywords: "attribute authority source priority", render: () => <DirectorySources /> }
  ],
  legacy: [
    { hash: "providers", page: "methods" },
    { hash: "sso", page: "oidc" },
    { hash: "saml", page: "saml" },
    { hash: "scim", page: "scim" },
    { hash: "sources", page: "sources" }
  ]
};
