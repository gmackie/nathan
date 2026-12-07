/**
 * Nathan People workspace, a Kumo React SPA in the existing Studio island.
 *
 * The server renders this component inside renderPage() (src/ui/pages/studio/StudioPage.tsx) with
 * the People directory; the island hydrates it and follows directory, org, group and admin routes.
 * Panels talk only to the typed JSON API at /studio/api/v1 (./api.ts), which enforces admin,
 * step-up, same-origin and audit for every call. The props carry no secrets: the public issuer origin and email of
 * the signed-in administrator.
 */
import { useEffect, useState, type ComponentType, type ReactElement } from "react";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Sidebar, useSidebar } from "@cloudflare/kumo/components/sidebar";
import { AppWindow } from "@phosphor-icons/react/dist/ssr/AppWindow";
import { ArrowsClockwise } from "@phosphor-icons/react/dist/ssr/ArrowsClockwise";
import { Buildings } from "@phosphor-icons/react/dist/ssr/Buildings";
import { ClipboardText } from "@phosphor-icons/react/dist/ssr/ClipboardText";
import { Envelope } from "@phosphor-icons/react/dist/ssr/Envelope";
import { Globe } from "@phosphor-icons/react/dist/ssr/Globe";
import { House } from "@phosphor-icons/react/dist/ssr/House";
import { IdentificationCard } from "@phosphor-icons/react/dist/ssr/IdentificationCard";
import { Info } from "@phosphor-icons/react/dist/ssr/Info";
import { Key } from "@phosphor-icons/react/dist/ssr/Key";
import { MagnifyingGlass } from "@phosphor-icons/react/dist/ssr/MagnifyingGlass";
import { Plug } from "@phosphor-icons/react/dist/ssr/Plug";
import { TreeStructure } from "@phosphor-icons/react/dist/ssr/TreeStructure";
import { ShieldCheck } from "@phosphor-icons/react/dist/ssr/ShieldCheck";
import { ShieldStar } from "@phosphor-icons/react/dist/ssr/ShieldStar";
import { SignIn } from "@phosphor-icons/react/dist/ssr/SignIn";
import { Ticket } from "@phosphor-icons/react/dist/ssr/Ticket";
import { User } from "@phosphor-icons/react/dist/ssr/User";
import { UsersThree } from "@phosphor-icons/react/dist/ssr/UsersThree";
import { AddressBook } from "@phosphor-icons/react/dist/ssr/AddressBook";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../icon-defaults.ts";
import { apiGet } from "./api.ts";
import { ConfirmProvider } from "./kit.tsx";
import { Admins } from "./panels/Admins.tsx";
import { Applications } from "./panels/Applications.tsx";
import { ChildConsent } from "./panels/ChildConsent.tsx";
import { Fleet } from "./panels/Fleet.tsx";
import { Domains } from "./panels/Domains.tsx";
import { Mcp } from "./panels/Mcp.tsx";
import { McpServer } from "./panels/McpServer.tsx";
import { Overview } from "./panels/Overview.tsx";
import { Admission, Audit, DirectorySettings } from "./panels/People.tsx";
import { Groups } from "./panels/Groups.tsx";
import { DirectorySources } from "./panels/DirectorySources.tsx";
import { PeopleDirectory } from "./people/PeopleDirectory.tsx";
import { PeopleDirectory as PeopleDirectorySettings } from "./panels/PeopleDirectory.tsx";
import { Organization } from "./people/Organization.tsx";
import { WorkspaceSearch } from "./WorkspaceSearch.tsx";
import { workspaceRoute, type WorkspaceRoute } from "./routing.ts";
import { Providers } from "./panels/Providers.tsx";
import { Roles } from "./panels/Roles.tsx";
import { Scim } from "./panels/Scim.tsx";
import { EnterpriseOidc, SamlConnections, SamlIdp } from "./panels/Sso.tsx";
import { Tokens } from "./panels/Tokens.tsx";

export interface StudioAppProps {
  /** The signed-in administrator (display only). */
  email: string;
  issuerOrigin: string;
  fleet?: boolean;
  fleetChild?: boolean;
  classCheck?: boolean;
}

type IconType = ComponentType<{ className?: string }>;
const ic = (Icon: typeof House): IconType => ({ className }) => <Icon size={ICON_SIZE} weight={ICON_WEIGHT} className={className} {...iconA11y()} />;

interface PanelDef { id: string; label: string; icon: IconType; render: (p: StudioAppProps & { refreshNotice: () => void; recordId: string | null }) => ReactElement }

export const STUDIO_NAV: { group: string; panels: PanelDef[] }[] = [
  { group: "People", panels: [
    { id: "people", label: "People directory", icon: ic(User), render: p => <PeopleDirectory selectedId={p.recordId} /> },
    { id: "org", label: "Organization", icon: ic(TreeStructure), render: p => <Organization focusId={p.recordId} /> },
    { id: "groups", label: "Groups", icon: ic(UsersThree), render: p => <Groups selectedId={p.recordId} /> },
    { id: "sources", label: "Directory sources", icon: ic(Plug), render: () => <DirectorySources /> },
    { id: "admission", label: "Admission and invitations", icon: ic(Envelope), render: p => <Admission onNoticeChange={p.refreshNotice} /> }
  ] },
  { group: "Instance", panels: [
    { id: "overview", label: "Overview", icon: ic(House), render: p => <Overview email={p.email} origin={p.issuerOrigin} /> },
    { id: "parent-link", label: "Parent connection", icon: ic(Buildings), render: () => <ChildConsent /> },
    { id: "fleet", label: "Fleet enrollment", icon: ic(Buildings), render: () => <Fleet /> },
    { id: "admins", label: "Administrators", icon: ic(ShieldStar), render: p => <Admins classCheck={p.classCheck} /> },
    { id: "directory-settings", label: "Directory settings", icon: ic(IdentificationCard), render: () => <DirectorySettings /> },
    { id: "people-directory", label: "Employee directory settings", icon: ic(AddressBook), render: () => <PeopleDirectorySettings /> },
    { id: "audit", label: "Audit log", icon: ic(ClipboardText), render: () => <Audit /> }
  ] },
  { group: "Applications", panels: [
    { id: "applications", label: "Applications", icon: ic(AppWindow), render: () => <Applications /> },
    { id: "roles", label: "Roles and access", icon: ic(ShieldCheck), render: () => <Roles /> },
    { id: "domains", label: "Protected apps and domains", icon: ic(Globe), render: () => <Domains /> },
    { id: "tokens", label: "Access tokens", icon: ic(Ticket), render: () => <Tokens /> },
    { id: "mcp-server", label: "MCP workspace", icon: ic(Plug), render: p => <McpServer tabId={p.recordId} /> },
    { id: "mcp", label: "Remote MCP servers", icon: ic(Plug), render: () => <Mcp /> }
  ] },
  { group: "Connections", panels: [
    { id: "providers", label: "Social providers", icon: ic(SignIn), render: () => <Providers /> },
    { id: "sso", label: "Enterprise SSO (OIDC)", icon: ic(Buildings), render: () => <EnterpriseOidc /> },
    { id: "saml", label: "Enterprise SAML", icon: ic(IdentificationCard), render: p => <SamlConnections origin={p.issuerOrigin} /> },
    { id: "saml-idp", label: "SAML applications", icon: ic(Key), render: () => <SamlIdp /> },
    { id: "scim", label: "SCIM directories", icon: ic(ArrowsClockwise), render: () => <Scim /> }
  ] }
];

const PANELS = new Map(STUDIO_NAV.flatMap(g => g.panels).map(p => [p.id, p]));
const PANEL_IDS = new Set(PANELS.keys());
const DEFAULT_PANEL = "people";

/** Old #/users links still open People; record routes preserve their opaque ID. */
export function panelFromHash(hash: string): string | null {
  return workspaceRoute(hash, PANEL_IDS)?.panel ?? null;
}

export function StudioApp(props: StudioAppProps) {
  return <ConfirmProvider><Sidebar.Provider defaultOpen collapsible="offcanvas" mobileBreakpoint={1024}>
    <WorkspaceLayout {...props} />
  </Sidebar.Provider></ConfirmProvider>;
}

function WorkspaceLayout({ email, issuerOrigin, fleet = false, fleetChild = false, classCheck }: StudioAppProps) {
  const [route, setRoute] = useState<WorkspaceRoute>({ panel: DEFAULT_PANEL, id: null });
  const [searching, setSearching] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const { setOpenMobile } = useSidebar();
  useEffect(() => {
    const follow = () => {
      const next = !location.hash ? { panel: DEFAULT_PANEL, id: null } : workspaceRoute(location.hash, PANEL_IDS);
      if (next) { setRoute(next); window.scrollTo(0, 0); }
    };
    follow();
    addEventListener("hashchange", follow);
    return () => removeEventListener("hashchange", follow);
  }, []);
  useEffect(() => { setOpenMobile(false); }, [route.panel, route.id, setOpenMobile]);
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setSearching(v => !v); }
    };
    addEventListener("keydown", shortcut);
    return () => removeEventListener("keydown", shortcut);
  }, []);
  // NATH-16: the one-time admission upgrade notice; quietly absent when it cannot be read.
  const refreshNotice = () => {
    apiGet("/admission").then((v: any) => setNotice(typeof v?.upgradeNotice === "string" ? v.upgradeNotice : null)).catch(() => setNotice(null));
  };
  useEffect(refreshNotice, []);
  const visible = (p: PanelDef) => (p.id !== "fleet" || fleet) && (p.id !== "parent-link" || fleetChild);
  const selected = PANELS.get(route.panel);
  const current = selected && visible(selected) ? selected : PANELS.get(DEFAULT_PANEL)!;
  return (
    <>
        <a className="nathan-workspace-skip" href="#studio-main">Skip to content</a>
        <Sidebar aria-label="Nathan People and identity">
          <Sidebar.Header>
            <a href="#/people" className="nathan-workspace-brand"><UsersThree size={28} weight={ICON_WEIGHT} {...iconA11y()} />
              <span><strong>Nathan</strong><small>People &amp; identity</small></span></a>
          </Sidebar.Header>
          <Sidebar.Content>
            {STUDIO_NAV.map(g => (
              <Sidebar.Group key={g.group}>
                <Sidebar.GroupLabel>{g.group}</Sidebar.GroupLabel>
                <Sidebar.Menu>
                  {g.panels.filter(visible).map(p => (
                    <Sidebar.MenuItem key={p.id}>
                      <Sidebar.MenuButton href={"#/" + p.id} icon={p.icon} active={p.id === current.id}
                        aria-current={p.id === current.id ? "page" : undefined}>{p.label}</Sidebar.MenuButton>
                    </Sidebar.MenuItem>
                  ))}
                </Sidebar.Menu>
              </Sidebar.Group>
            ))}
          </Sidebar.Content>
          <Sidebar.Footer>
            <span className="nathan-workspace-account"><strong>Administrator workspace</strong><small>{email}</small></span>
            <LinkButton href="/studio/users" variant="secondary" size="sm">Account administration</LinkButton>
            <LinkButton href={issuerOrigin + "/groups"} variant="ghost" size="sm">Groups I own</LinkButton>
            <LinkButton href={issuerOrigin + "/people"} variant="ghost" size="sm">Employee directory</LinkButton>
            <LinkButton href="/security" variant="ghost" size="sm">My security</LinkButton>
            <LinkButton href="/sign-in" variant="ghost" size="sm">Switch identity</LinkButton>
          </Sidebar.Footer>
        </Sidebar>
        <main className="nathan-studio-main nathan-workspace-main" id="studio-main" tabIndex={-1}>
          <div className="nathan-studio-topbar">
            <Sidebar.Trigger />
            <span className="nathan-workspace-breadcrumb">Nathan <span aria-hidden="true">/</span> <strong>{current.label}</strong></span>
            <Button className="nathan-workspace-search-button" variant="secondary" size="sm" onClick={() => setSearching(true)}
              icon={<MagnifyingGlass size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>
              <span>Find people and groups</span><kbd>⌘ K / Ctrl K</kbd>
            </Button>
          </div>
          {notice ? (
            <Banner variant="alert" icon={<Info size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />} title="Account admission changed"
              description={notice} action={<LinkButton href="#/admission" variant="secondary" size="sm">Choose the admission mode</LinkButton>} />
          ) : null}
          {current.render({ email, issuerOrigin, classCheck, refreshNotice, recordId: route.id })}
        </main>
        <nav className="nathan-workspace-mobile-nav" aria-label="People quick navigation">
          {STUDIO_NAV[0].panels.slice(0, 4).map(p => <a key={p.id} href={"#/" + p.id} aria-current={p.id === current.id ? "page" : undefined}>
            <p.icon /><span>{p.id === "people" ? "People" : p.id === "sources" ? "Sources" : p.label}</span></a>)}
        </nav>
        {searching ? <WorkspaceSearch onClose={() => setSearching(false)} /> : null}
    </>
  );
}
