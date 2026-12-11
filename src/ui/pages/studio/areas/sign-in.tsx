/**
 * Sign-in methods, enterprise connections, directory sync and verified domains.
 */
import { ArrowsClockwise } from "@phosphor-icons/react/dist/ssr/ArrowsClockwise";
import { Buildings } from "@phosphor-icons/react/dist/ssr/Buildings";
import { Globe } from "@phosphor-icons/react/dist/ssr/Globe";
import { SignIn } from "@phosphor-icons/react/dist/ssr/SignIn";
import { DirectorySources } from "../panels/DirectorySources.tsx";
import { areaIcon } from "./icon.tsx";
import { DIRECTORY_SOURCES, DirectoryRecord, DirectorySync, findDirectories } from "./sign-in/DirectorySync.tsx";
import { SignInDomains } from "./sign-in/Domains.tsx";
import { Enterprise, EnterpriseRecord, findConnections } from "./sign-in/Enterprise.tsx";
import { Methods, ProviderRecord, findProviders } from "./sign-in/Methods.tsx";
import type { StudioArea } from "./types.ts";

export const signInArea: StudioArea = {
  id: "sign-in", label: "Sign-in", icon: areaIcon(SignIn),
  pages: [
    { id: "methods", label: "Methods", icon: areaIcon(SignIn), keywords: "social providers google github apple discord twitch x nathan email passkey mfa",
      render: () => <Methods />, record: ctx => <ProviderRecord key={ctx.id} id={ctx.id} tab={ctx.tab} />,
      find: { label: "Social providers", load: findProviders } },
    { id: "oidc", label: "Enterprise connections", icon: areaIcon(Buildings), keywords: "enterprise sso oidc saml domain verification certificates provisioning",
      render: ctx => <Enterprise origin={ctx.issuerOrigin} />, record: ctx => <EnterpriseRecord key={ctx.id} id={ctx.id} tab={ctx.tab} origin={ctx.issuerOrigin} />,
      find: { label: "Enterprise connections", load: findConnections } },
    { id: "scim", label: "Directory sync", icon: areaIcon(ArrowsClockwise), keywords: "scim directories directory sources authority provisioning group mappings reviews outbox",
      render: () => <DirectorySync />, record: ctx => ctx.id === DIRECTORY_SOURCES ? <DirectorySources /> : <DirectoryRecord key={ctx.id} id={ctx.id} tab={ctx.tab} />,
      find: { label: "SCIM directories", load: findDirectories } },
    { id: "domains", label: "Domains", icon: areaIcon(Globe), keywords: "verified realm domain-wide sso hostname clients",
      render: () => <SignInDomains /> }
  ],
  legacy: [
    { hash: "providers", page: "methods" },
    { hash: "sso", page: "oidc" },
    { hash: "saml", page: "oidc" },
    { hash: "scim", page: "scim" },
    { hash: "sources", page: "scim", id: DIRECTORY_SOURCES },
    { hash: "domains", page: "domains" }
  ]
};
