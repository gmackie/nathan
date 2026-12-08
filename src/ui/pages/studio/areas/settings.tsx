/**
 * Settings: administrators, the instance, the security policy, directory settings, the employee
 * directory and the fleet pages.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./settings/).
 */
import { AddressBook } from "@phosphor-icons/react/dist/ssr/AddressBook";
import { Buildings } from "@phosphor-icons/react/dist/ssr/Buildings";
import { Gear } from "@phosphor-icons/react/dist/ssr/Gear";
import { IdentificationCard } from "@phosphor-icons/react/dist/ssr/IdentificationCard";
import { Info } from "@phosphor-icons/react/dist/ssr/Info";
import { LockKey } from "@phosphor-icons/react/dist/ssr/LockKey";
import { ShieldStar } from "@phosphor-icons/react/dist/ssr/ShieldStar";
import { ChildConsent } from "../panels/ChildConsent.tsx";
import { Fleet } from "../panels/Fleet.tsx";
import { Overview, SecurityPolicyPage } from "../panels/Overview.tsx";
import { DirectorySettings } from "../panels/People.tsx";
import { PeopleDirectory as EmployeeDirectorySettings } from "../panels/PeopleDirectory.tsx";
import { areaIcon } from "./icon.tsx";
import { Administrators } from "./settings/Administrators.tsx";
import type { StudioArea } from "./types.ts";

export const settingsArea: StudioArea = {
  id: "settings", label: "Settings", icon: areaIcon(Gear),
  pages: [
    { id: "administrators", label: "Administrators", icon: areaIcon(ShieldStar), keywords: "admins recovery grant revoke",
      render: ctx => <Administrators classCheck={ctx.classCheck} /> },
    { id: "instance", label: "Instance", icon: areaIcon(Info), keywords: "overview status capabilities plugins issuer admin setup",
      render: ctx => <Overview email={ctx.email} origin={ctx.issuerOrigin} /> },
    { id: "security-policy", label: "Security policy", icon: areaIcon(LockKey), keywords: "authentication mfa passkey totp", render: () => <SecurityPolicyPage /> },
    { id: "directory", label: "Directory", icon: areaIcon(IdentificationCard), keywords: "directory settings level ladder", render: () => <DirectorySettings /> },
    { id: "employee-directory", label: "Employee directory", icon: areaIcon(AddressBook), keywords: "people directory settings members visibility",
      render: () => <EmployeeDirectorySettings /> },
    { id: "fleet", label: "Fleet enrollment", icon: areaIcon(Buildings), keywords: "parent child invitations", visible: ctx => ctx.fleet, render: () => <Fleet /> },
    { id: "parent", label: "Parent connection", icon: areaIcon(Buildings), keywords: "fleet child consent", visible: ctx => ctx.fleetChild, render: () => <ChildConsent /> }
  ],
  legacy: [
    { hash: "admins", page: "administrators" },
    { hash: "overview", page: "instance" },
    { hash: "directory-settings", page: "directory" },
    { hash: "people-directory", page: "employee-directory" },
    { hash: "fleet", page: "fleet" },
    { hash: "parent-link", page: "parent" }
  ]
};
