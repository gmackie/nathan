/**
 * The shape of a Studio area. The sidebar has seven areas; each one is a file in this folder that
 * declares its pages and record routes, and nothing outside that file (and the area's own folder)
 * needs to change when the pages inside it are rebuilt.
 *
 * To add a page to an area, add an entry to its `pages`:
 *
 *   { id: "servers", label: "Servers", render: () => <ServerList /> }
 *
 * It then has the route `#/<area>/servers`, an entry in the sidebar under the area, and an entry
 * in the command palette. To give it one page per record, add `record`:
 *
 *   { id: "servers", label: "Servers", render: () => <ServerList />,
 *     record: ctx => <ServerPage id={ctx.id} tab={ctx.tab} /> }
 *
 * `#/<area>/servers/<id>` and `#/<area>/servers/<id>/<tab>` now render `record`, with `ctx.id`
 * already decoded. Build links with `routeHref` (../routing.ts) so the ID is encoded once.
 *
 * To make the page's records findable from the command palette, add `find`:
 *
 *   find: { label: "MCP servers", load: async () => (await apiGet("/mcp")).resources.map(r => ({
 *     id: r.identifier, title: r.name, detail: r.identifier, href: routeHref({ area: "mcp", page: "servers", id: r.identifier }) })) }
 */
import type { ComponentType, ReactElement } from "react";
import type { LegacyRoute } from "../routing.ts";

export type AreaIcon = ComponentType<{ className?: string }>;

/** What the shell knows and passes to every page. Display data only, never secrets. */
export interface StudioContext {
  /** The signed-in administrator. */
  email: string;
  /** The public issuer origin (Studio itself may be on a separate management host). */
  issuerOrigin: string;
  /** This instance is a fleet parent. */
  fleet: boolean;
  /** This instance is a fleet child. */
  fleetChild: boolean;
  classCheck: boolean;
  /** The one-time admission upgrade notice (GET /admission), or null. */
  notice: string | null;
  /** Re-reads that notice after a page changed it. */
  refreshNotice: () => void;
  /** Opens the command palette. */
  openPalette: () => void;
}

export interface RecordContext extends StudioContext {
  /** The record ID from the route, decoded. */
  id: string;
  /** The tab from the route, or null for the record's first tab. */
  tab: string | null;
}

/** One record the command palette can open. */
export interface FoundRecord {
  id: string;
  title: string;
  /** Matched with the title; not shown. An email address, a hostname, the ID. */
  detail?: string;
  href: string;
}

/** How the command palette finds a page's records, through a Studio API read that exists. */
export interface RecordFinder {
  /** The group heading in the palette: "People", "MCP servers". */
  label: string;
  /**
   * False or omitted: `load("")` is called once when the palette opens and the palette matches the
   * rows itself (a list of at most a few hundred). True: `load(query)` is called as the
   * administrator types, from two characters, and returns the best few matches.
   */
  remote?: boolean;
  load: (query: string) => Promise<FoundRecord[]>;
}

export interface AreaPage {
  /** Second route segment: lowercase letters, digits and "-". Unique in the area. */
  id: string;
  /** Sidebar and command palette label. */
  label: string;
  icon?: AreaIcon;
  /** Extra words the command palette matches, for example an old panel name. */
  keywords?: string;
  render: (ctx: StudioContext) => ReactElement;
  /** Renders `#/area/page/<id>[/<tab>]`. Without it the page has no record routes. */
  record?: (ctx: RecordContext) => ReactElement;
  /** Lets the command palette find this page's records. */
  find?: RecordFinder;
  /** Records worth a sidebar and palette entry of their own (Nathan's own MCP server). */
  pinned?: readonly { id: string; label: string; icon?: AreaIcon; keywords?: string }[];
  /** Hides the page (sidebar, palette and route) unless it returns true. */
  visible?: (ctx: Pick<StudioContext, "fleet" | "fleetChild">) => boolean;
}

export interface StudioArea {
  /** First route segment. */
  id: string;
  /** Sidebar label. */
  label: string;
  /** A shorter label for the phone navigation bar ("Apps"). */
  short?: string;
  icon: AreaIcon;
  /** In order; the first is where `#/<area>` lands. */
  pages: readonly AreaPage[];
  /** The old top-level hashes this area took over, so existing links keep working. */
  legacy?: readonly LegacyRoute[];
}
