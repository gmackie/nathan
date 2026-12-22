/**
 * Studio hash routes: `#/area/page/id/tab`.
 *
 *   #/people                         the area's first page
 *   #/people/groups                  a page
 *   #/people/groups/core-team        a record on a page that declares a record route
 *   #/mcp/servers/https%3A%2F%2Fnotes.example.com%2Fmcp/scopes     a record tab
 *
 * Record IDs are opaque and can be URLs (an MCP server's ID is its https endpoint). They are
 * encoded once when a link is built (routeHref) and decoded once when it is read (resolveRoute);
 * nothing else encodes or decodes them.
 *
 * Every hash Studio used before the seven areas keeps working. Each area declares its old
 * top-level hashes (`legacy`), and resolveRoute maps `#/users`, `#/groups/<id>`,
 * `#/mcp-server/<tab>` and the rest onto the new route. The group review links built in
 * src/ui/pages/groups/routes.ts (`/studio?approval=…#/groups/<id>`) are one of them.
 *
 * Pure (no React, no DOM) so node --test can import it.
 */

export interface StudioRoute {
  area: string;
  page: string;
  /** The record ID, decoded; null on a page without a selected record. */
  id: string | null;
  /** The record tab; null for the record's first tab. */
  tab: string | null;
}

/** An old top-level hash (`#/<hash>` or `#/<hash>/<x>`) and where it lives now. */
export interface LegacyRoute {
  /** The old first segment, for example "groups" or "mcp-server". */
  hash: string;
  /** The page in this area that replaced it. */
  page: string;
  /** A fixed record the old panel has become (Nathan's own MCP server). */
  id?: string;
  /** What the old second segment meant: a record ID, or a tab of the fixed record. Omit when the old hash took none. */
  slot?: "id" | "tab";
}

/** What routing needs to know about an area (src/ui/pages/studio/areas/types.ts has the full shape). */
export interface RouteArea {
  id: string;
  pages: readonly { id: string; record?: unknown }[];
  legacy?: readonly LegacyRoute[];
}

const SLUG = /^[a-z][a-z0-9-]{0,39}$/;

/** MCP resource identifiers are at most 512 characters (validateAudience). */
const MAX_ID = 512;

/** One opaque record ID from one hash segment, or null when it cannot be one. */
function decodeId(segment: string): string | null {
  let id: string;

  try { id = decodeURIComponent(segment); } catch { return null; }

  if (!id || id.length > MAX_ID || id === "." || id === ".." || /[\u0000-\u001f\u007f]/.test(id)) return null;

  return id;
}

/** The hash for a route. The record ID is encoded here and nowhere else. */
export function routeHref(route: { area: string; page?: string | null; id?: string | null; tab?: string | null }): string {
  let hash = "#/" + route.area;

  if (!route.page) return hash;
  hash += "/" + route.page;

  if (route.id === null || route.id === undefined || route.id === "") return hash;
  hash += "/" + encodeURIComponent(route.id);

  return route.tab ? hash + "/" + route.tab : hash;
}

/**
 * The route for a location hash, or null when the hash is not a Studio route (an in-page anchor,
 * an unknown page, a malformed ID). A null keeps the current page.
 */
export function resolveRoute(hash: string, areas: readonly RouteArea[]): StudioRoute | null {
  const match = /^#\/([^?#]*)$/.exec(hash);

  if (!match) return null;
  const segments = match[1].split("/");

  if (segments[segments.length - 1] === "") segments.pop();

  if (!segments.length) return areas[0] ? { area: areas[0].id, page: areas[0].pages[0].id, id: null, tab: null } : null;

  if (segments.length > 4 || segments.some(s => s === "")) return null;
  const [first, second, third, fourth] = segments;

  if (!SLUG.test(first)) return null;

  const area = areas.find(a => a.id === first);

  if (area) {
    if (second === undefined) return { area: area.id, page: area.pages[0].id, id: null, tab: null };
    const page = area.pages.find(p => p.id === second);

    if (page) {
      if (third === undefined) return { area: area.id, page: page.id, id: null, tab: null };

      if (!page.record) return null;
      const id = decodeId(third);

      if (id === null || (fourth !== undefined && !SLUG.test(fourth))) return null;

      return { area: area.id, page: page.id, id, tab: fourth ?? null };
    }
    // Not a page of the area: `#/people/<user id>` is an old record link, handled below.
  }

  for (const owner of areas) {
    const legacy = owner.legacy?.find(l => l.hash === first);

    if (!legacy) continue;

    if (segments.length > 2) return null;
    const base = { area: owner.id, page: legacy.page, id: legacy.id ?? null, tab: null };

    if (second === undefined) return base;

    if (legacy.slot === "id") {
      const id = decodeId(second);

      return id === null ? null : { ...base, id };
    }

    if (legacy.slot === "tab") return SLUG.test(second) ? { ...base, tab: second } : null;

    return null;
  }

  return null;
}

/** Fails loudly when two areas claim one hash, or an alias points at a page that does not exist. */
export function assertRoutes(areas: readonly RouteArea[]): void {
  const seen = new Set<string>();

  for (const area of areas) {
    if (!SLUG.test(area.id) || seen.has(area.id)) throw Error("Invalid or duplicate Studio area: " + area.id);
    seen.add(area.id);

    if (!area.pages.length) throw Error("Studio area " + area.id + " has no pages");
    const pages = new Set<string>();

    for (const page of area.pages) {
      if (!SLUG.test(page.id) || pages.has(page.id)) throw Error("Invalid or duplicate page " + area.id + "/" + page.id);
      pages.add(page.id);
    }
  }

  const legacy = new Set<string>();

  for (const area of areas) for (const alias of area.legacy ?? []) {
    const page = area.pages.find(p => p.id === alias.page);

    if (!page) throw Error("Legacy hash " + alias.hash + " points at a missing page " + area.id + "/" + alias.page);

    if ((alias.slot || alias.id) && !page.record) throw Error("Legacy hash " + alias.hash + " needs a record route on " + area.id + "/" + alias.page);

    if (alias.slot === "tab" && !alias.id) throw Error("Legacy hash " + alias.hash + " has a tab but no record");

    // An old hash may share its name with its own area (#/people, #/mcp); any other clash is ambiguous.
    if (legacy.has(alias.hash) || (seen.has(alias.hash) && alias.hash !== area.id)) throw Error("Ambiguous legacy hash " + alias.hash);
    legacy.add(alias.hash);
  }
}
