/**
 * Identity Studio, a Kumo React SPA in the Studio island.
 *
 * The server renders this component inside renderPage() (src/ui/pages/studio/StudioPage.tsx) on
 * Home; the island hydrates it and follows `#/area/page/id/tab` routes (./routing.ts). The sidebar
 * has seven areas. What each area contains is declared in ./areas/<area>.tsx and nowhere else:
 * this shell only draws the navigation, resolves the route and renders the page it names.
 *
 * Pages talk only to the typed JSON API at /studio/api/v1 (./api.ts), which enforces admin,
 * step-up, same-origin and audit for every call. The props carry no secrets: the public issuer
 * origin and email of the signed-in administrator.
 */
import { Fragment, useCallback, useEffect, useState } from "react";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { DropdownMenu } from "@cloudflare/kumo/components/dropdown";
import { Sidebar, useSidebar } from "@cloudflare/kumo/components/sidebar";
import { CaretUpDown } from "@phosphor-icons/react/dist/ssr/CaretUpDown";
import { Info } from "@phosphor-icons/react/dist/ssr/Info";
import { List } from "@phosphor-icons/react/dist/ssr/List";
import { MagnifyingGlass } from "@phosphor-icons/react/dist/ssr/MagnifyingGlass";
import { UsersThree } from "@phosphor-icons/react/dist/ssr/UsersThree";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../icon-defaults.ts";
import { apiGet } from "./api.ts";
import { STUDIO_AREAS, visiblePages, type AreaIcon, type StudioArea, type StudioContext } from "./areas/index.ts";
import { CommandPalette } from "./CommandPalette.tsx";
import { ConfirmProvider, StepUpProvider, ToastHost } from "./kit.tsx";
import { resolveRoute, routeHref, type StudioRoute } from "./routing.ts";

export interface StudioAppProps {
  /** The signed-in administrator (display only). */
  email: string;
  issuerOrigin: string;
  fleet?: boolean;
  fleetChild?: boolean;
  classCheck?: boolean;
}

export { STUDIO_AREAS };

const HOME: StudioRoute = { area: STUDIO_AREAS[0].id, page: STUDIO_AREAS[0].pages[0].id, id: null, tab: null };

/** The route for a location hash; null for anything that is not a Studio route (the page stays put). */
export function studioRoute(hash: string): StudioRoute | null {
  return resolveRoute(hash, STUDIO_AREAS);
}

/** The address a route is shown under. An area with one page is just `#/area`. */
export function canonicalHash(route: StudioRoute): string {
  const area = STUDIO_AREAS.find(a => a.id === route.area);

  return area && area.pages.length === 1 && route.id === null ? routeHref({ area: route.area }) : routeHref(route);
}

/**
 * The account menu at the foot of the sidebar. The member pages (/groups, /people) live on the
 * public issuer, which is another origin when Studio runs on a management host.
 */
export function accountLinks(issuerOrigin: string): { label: string; href: string }[] {
  return [
    { label: "Account administration", href: routeHref({ area: "people", page: "directory" }) },
    { label: "Groups I own", href: issuerOrigin + "/groups" },
    { label: "Employee directory", href: issuerOrigin + "/people" },
    { label: "My security", href: "/security" },
    { label: "Switch identity", href: "/sign-in" }
  ];
}

interface NavEntry { key: string; label: string; href: string; icon?: AreaIcon; active: boolean }

/** The second level of the sidebar: an area's pages and their pinned records. */
function areaEntries(area: StudioArea, flags: Pick<StudioContext, "fleet" | "fleetChild">, route: StudioRoute): NavEntry[] {
  const entries: NavEntry[] = [];
  const here = route.area === area.id;

  for (const page of visiblePages(area, flags)) {
    const pinned = page.pinned ?? [];
    const onPinned = here && route.page === page.id && pinned.some(pin => pin.id === route.id);
    entries.push({ key: page.id, label: page.label, href: routeHref({ area: area.id, page: page.id }), icon: page.icon,
      active: here && route.page === page.id && !onPinned });

    for (const pin of pinned) entries.push({ key: page.id + "/" + pin.id, label: pin.label, icon: pin.icon,
      href: routeHref({ area: area.id, page: page.id, id: pin.id }), active: here && route.page === page.id && route.id === pin.id });
  }

  return entries;
}

export function StudioApp(props: StudioAppProps) {
  return (
    <ToastHost><ConfirmProvider><StepUpProvider>
      <Sidebar.Provider defaultOpen collapsible="offcanvas" mobileBreakpoint={1024}>
        <Shell {...props} />
      </Sidebar.Provider>
    </StepUpProvider></ConfirmProvider></ToastHost>
  );
}

function Shell({ email, issuerOrigin, fleet = false, fleetChild = false, classCheck = false }: StudioAppProps) {
  const [route, setRoute] = useState<StudioRoute>(HOME);
  const [searching, setSearching] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const { setOpenMobile } = useSidebar();
  const flags = { fleet, fleetChild };

  useEffect(() => {
    const follow = () => {
      // No hash is Home. A hash that is not a route (an in-page anchor, an unknown page) changes nothing.
      const next = location.hash && location.hash !== "#" ? studioRoute(location.hash) : HOME;

      if (!next) return;
      setRoute(next);
      window.scrollTo(0, 0);

      // An old link (#/groups/team, #/mcp-server/tools) is shown under its new address.
      if (location.hash && location.hash !== canonicalHash(next))
        history.replaceState(null, "", location.pathname + location.search + canonicalHash(next));
    };
    follow();
    addEventListener("hashchange", follow);
    return () => removeEventListener("hashchange", follow);
  }, []);
  useEffect(() => { setOpenMobile(false); }, [route.area, route.page, route.id, setOpenMobile]);
  useEffect(() => {
    const shortcut = (event: KeyboardEvent) => {
      if ((event.metaKey || event.ctrlKey) && event.key.toLowerCase() === "k") { event.preventDefault(); setSearching(v => !v); }
    };

    addEventListener("keydown", shortcut);

    return () => removeEventListener("keydown", shortcut);
  }, []);

  // NATH-16: the one-time admission upgrade notice; quietly absent when it cannot be read.
  const refreshNotice = useCallback(() => {
    apiGet("/admission").then((v: any) => setNotice(typeof v?.upgradeNotice === "string" ? v.upgradeNotice : null)).catch(() => setNotice(null));
  }, []);

  useEffect(refreshNotice, [refreshNotice]);
  const openPalette = useCallback(() => setSearching(true), []);

  // A page this instance does not show (a fleet page on an ordinary instance) falls back to Home.
  const wanted = STUDIO_AREAS.find(a => a.id === route.area);
  const wantedPage = wanted && visiblePages(wanted, flags).find(p => p.id === route.page);
  const shown = wanted && wantedPage ? route : HOME;
  const area = wanted && wantedPage ? wanted : STUDIO_AREAS[0];
  const page = wantedPage ?? area.pages[0];
  const entries = areaEntries(area, flags, shown);
  const here = entries.find(e => e.active);
  // The address follows what is shown: a page this instance does not have is not left in the address bar.
  const hidden = shown !== route;
  useEffect(() => {
    if (hidden) history.replaceState(null, "", location.pathname + location.search + canonicalHash(HOME));
  }, [hidden]);
  const context: StudioContext = { email, issuerOrigin, fleet, fleetChild, classCheck, notice, refreshNotice, openPalette };
  const onHome = area.id === HOME.area;

  return (
    <>
      {/* Moves focus without replacing the route in the address (the link still works before the island loads). */}
      <a className="nathan-workspace-skip" href="#studio-main" onClick={event => { event.preventDefault(); document.getElementById("studio-main")?.focus(); }}>Skip to content</a>
      <Sidebar aria-label="Identity Studio">
        <Sidebar.Header>
          <a href={routeHref({ area: HOME.area })} className="nathan-workspace-brand"><UsersThree size={28} weight={ICON_WEIGHT} {...iconA11y()} />
            <span><strong>Nathan</strong><small>People &amp; identity</small></span></a>
        </Sidebar.Header>
        <Sidebar.Content>
          <Sidebar.Group>
            <Sidebar.Menu>
              {STUDIO_AREAS.map(a => {
                const current = a.id === area.id;
                const children = current ? entries : [];

                return (
                  <Sidebar.MenuItem key={a.id}>
                    <Sidebar.MenuButton href={routeHref({ area: a.id })} icon={a.icon} active={current}
                      aria-current={current ? (children.length > 1 ? "location" : "page") : undefined}>{a.label}</Sidebar.MenuButton>
                    {children.length > 1 ? (
                      <Sidebar.MenuSub>
                        {children.map(entry => (
                          <Sidebar.MenuSubItem key={entry.key}>
                            <Sidebar.MenuSubButton href={entry.href} active={entry.active} aria-current={entry.active ? "page" : undefined}>{entry.label}</Sidebar.MenuSubButton>
                          </Sidebar.MenuSubItem>
                        ))}
                      </Sidebar.MenuSub>
                    ) : null}
                  </Sidebar.MenuItem>
                );
              })}
            </Sidebar.Menu>
          </Sidebar.Group>
        </Sidebar.Content>
        <Sidebar.Footer>
          <DropdownMenu>
            <DropdownMenu.Trigger render={<button type="button" className="nathan-workspace-account" aria-label={"Account menu, signed in as " + email} />}>
              <span><strong>Administrator</strong><small>{email}</small></span>
              <CaretUpDown size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />
            </DropdownMenu.Trigger>
            <DropdownMenu.Content side="top" align="start">
              {accountLinks(issuerOrigin).map(link => <DropdownMenu.LinkItem key={link.href} href={link.href}>{link.label}</DropdownMenu.LinkItem>)}
            </DropdownMenu.Content>
          </DropdownMenu>
        </Sidebar.Footer>
      </Sidebar>
      <main className="nathan-studio-main nathan-workspace-main" id="studio-main" tabIndex={-1}>
        <div className="nathan-studio-topbar">
          <Sidebar.Trigger />
          <span className="nathan-workspace-breadcrumb">
            {entries.length > 1 && here ? <><a href={routeHref({ area: area.id })}>{area.label}</a> <span aria-hidden="true">/</span> <strong>{here.label}</strong></>
              : <strong>{area.label}</strong>}
          </span>
          <Button className="nathan-workspace-search-button" variant="secondary" size="sm" onClick={openPalette}
            icon={<MagnifyingGlass size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>
            <span>Search or jump to…</span><kbd>⌘ K / Ctrl K</kbd>
          </Button>
        </div>
        {entries.length > 1 ? (
          <nav className="nathan-studio-subnav" aria-label={area.label + " pages"}>
            {entries.map(entry => <a key={entry.key} href={entry.href} aria-current={entry.active ? "page" : undefined}>{entry.label}</a>)}
          </nav>
        ) : null}
        {notice && !onHome ? (
          <Banner variant="alert" icon={<Info size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />} title="Account admission changed"
            description={notice} action={<LinkButton href={routeHref({ area: "people", page: "invitations" })} variant="secondary" size="sm">Choose the admission mode</LinkButton>} />
        ) : null}
        <Fragment key={area.id + "/" + page.id}>
          {shown.id !== null && page.record ? page.record({ ...context, id: shown.id, tab: shown.tab }) : page.render(context)}
        </Fragment>
      </main>
      <nav className="nathan-workspace-mobile-nav" aria-label="Areas">
        {STUDIO_AREAS.slice(0, 4).map(a => <a key={a.id} href={routeHref({ area: a.id })} aria-current={a.id === area.id ? "page" : undefined}>
          <a.icon /><span>{a.short ?? a.label}</span></a>)}
        <MoreAreas active={!STUDIO_AREAS.slice(0, 4).some(a => a.id === area.id)} />
      </nav>
      <CommandPalette open={searching} onClose={() => setSearching(false)} areas={STUDIO_AREAS} flags={flags} />
    </>
  );
}

/** The fifth slot of the phone navigation: opens the sidebar, where the other areas and every page are. */
function MoreAreas({ active }: { active: boolean }) {
  const { setOpenMobile } = useSidebar();

  return <button type="button" aria-current={active ? "page" : undefined} onClick={() => setOpenMobile(true)}>
    <List size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} /><span>More</span></button>;
}
