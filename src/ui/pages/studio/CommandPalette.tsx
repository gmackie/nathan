/**
 * The command palette (⌘K / Ctrl K): jump to any page, or find a person, a group, an application,
 * an OIDC client or an MCP server and open it.
 *
 * Pages come from the area files, so a page added to an area is reachable here by name with no
 * change to this file. Records come from the same authorized reads the pages use (no new route):
 * people and groups are searched on the server as you type; applications, clients and MCP servers
 * are short lists, read once when the palette opens and matched in the browser. Results live only
 * while the palette is open; nothing is stored.
 *
 * Keyboard: type, the arrow keys move, Enter opens, Escape closes. Each result is a real link.
 */
import { useEffect, useMemo, useState } from "react";
import { CommandPalette as Palette } from "@cloudflare/kumo/components/command-palette";
import { apiGet } from "./api.ts";
import { visiblePages, type AreaIcon, type StudioArea, type StudioContext } from "./areas/index.ts";
import { routeHref } from "./routing.ts";

export interface PaletteItem { id: string; title: string; trail: string[]; href: string; words: string; icon?: AreaIcon }
interface PaletteGroup { id: string; label: string; items: PaletteItem[] }

/** Every page and pinned record this instance shows, as palette destinations. */
export function pageItems(areas: readonly StudioArea[], flags: Pick<StudioContext, "fleet" | "fleetChild">): PaletteItem[] {
  const items: PaletteItem[] = [];
  for (const area of areas) for (const page of visiblePages(area, flags)) {
    const single = area.pages.length === 1 && page.label === area.label;
    items.push({ id: "page:" + area.id + "/" + page.id, title: page.label, trail: single ? [] : [area.label],
      href: routeHref({ area: area.id, page: page.id }), words: [area.label, page.label, page.keywords ?? ""].join(" ").toLowerCase(), icon: page.icon ?? area.icon });
    for (const pin of page.pinned ?? [])
      items.push({ id: "page:" + area.id + "/" + page.id + "/" + pin.id, title: pin.label, trail: [area.label],
        href: routeHref({ area: area.id, page: page.id, id: pin.id }), words: [area.label, pin.label, pin.keywords ?? ""].join(" ").toLowerCase(), icon: pin.icon ?? area.icon });
  }
  return items;
}

/** Every word of the query appears in the item. */
export function matchesQuery(words: string, query: string): boolean {
  const terms = query.toLowerCase().split(/\s+/).filter(Boolean);
  return terms.every(term => words.includes(term));
}

const record = (kind: string, id: string, title: string, trail: string, href: string, extra = ""): PaletteItem =>
  ({ id: kind + ":" + id, title, trail: [trail], href, words: [title, id, extra].join(" ").toLowerCase() });

/** Applications, OIDC clients and MCP servers: short lists, read once per opening. A list that cannot be read is left out. */
async function loadCatalog(): Promise<PaletteGroup[]> {
  const read = async <T,>(path: string): Promise<T | null> => { try { return await apiGet<T>(path); } catch { return null; } };
  const [apps, clients, mcp] = await Promise.all([
    read<{ applications: any[] }>("/apps"), read<{ clients: any[] }>("/clients"), read<{ resources: any[] }>("/mcp")]);
  return [
    { id: "applications", label: "Applications", items: (apps?.applications ?? []).map(a =>
      record("application", String(a.id), String(a.id), "Applications", routeHref({ area: "applications", page: "protected" }), String(a.hostname ?? ""))) },
    { id: "clients", label: "OIDC clients", items: (clients?.clients ?? []).map(c =>
      record("client", String(c.id), String(c.name || c.id), "OIDC clients", routeHref({ area: "applications", page: "clients" }), (c.redirectUris ?? []).join(" "))) },
    { id: "mcp", label: "MCP servers", items: (mcp?.resources ?? []).map(r =>
      record("mcp", String(r.identifier), String(r.name || r.identifier), "MCP servers", routeHref({ area: "mcp", page: "servers" }), String(r.app ?? ""))) }
  ];
}

async function searchDirectory(q: string): Promise<PaletteGroup[]> {
  const [people, groups] = await Promise.all([
    apiGet<{ people: { id: string; name: string; email: string; title: string | null }[] }>("/directory/people", { q, limit: 6 }),
    apiGet<{ groups: { id: string; name: string; members: number }[] }>("/groups", { search: q.slice(0, 100) })
  ]);
  return [
    { id: "people", label: "People", items: people.people.map(p =>
      record("person", p.id, p.name || p.email, "People", routeHref({ area: "people", page: "directory", id: p.id }), [p.email, p.title ?? ""].join(" "))) },
    { id: "groups", label: "Groups", items: groups.groups.slice(0, 6).map(g =>
      record("group", g.id, g.name, "Groups", routeHref({ area: "people", page: "groups", id: g.id }), g.members + " members")) }
  ];
}

export function CommandPalette({ open, onClose, areas, flags }: {
  open: boolean; onClose: () => void; areas: readonly StudioArea[]; flags: Pick<StudioContext, "fleet" | "fleetChild">
}) {
  const [query, setQuery] = useState("");
  const [catalog, setCatalog] = useState<PaletteGroup[]>([]);
  const [found, setFound] = useState<PaletteGroup[]>([]);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState(false);
  const pages = useMemo(() => pageItems(areas, flags), [areas, flags.fleet, flags.fleetChild]);

  useEffect(() => {
    if (!open) { setQuery(""); setCatalog([]); setFound([]); setFailed(false); return; }
    let current = true;
    void loadCatalog().then(groups => { if (current) setCatalog(groups); });
    return () => { current = false; };
  }, [open]);

  const q = query.trim();
  useEffect(() => {
    setFound([]);
    setFailed(false);
    if (!open || q.length < 2) { setBusy(false); return; }
    let current = true;
    setBusy(true);
    const timer = setTimeout(() => {
      searchDirectory(q).then(groups => { if (current) setFound(groups); })
        .catch(() => { if (current) setFailed(true); })
        .finally(() => { if (current) setBusy(false); });
    }, 200);
    return () => { current = false; clearTimeout(timer); };
  }, [q, open]);

  const groups = useMemo(() => {
    const match = (items: PaletteItem[], limit: number) => (q ? items.filter(i => matchesQuery(i.words, q)) : items).slice(0, limit);
    const out: PaletteGroup[] = [{ id: "pages", label: q ? "Pages" : "Go to", items: match(pages, q ? 8 : 40) }];
    if (q) {
      out.push(...found);
      for (const group of catalog) out.push({ ...group, items: match(group.items, 6) });
    }
    return out.filter(g => g.items.length);
  }, [pages, catalog, found, q]);

  const go = (item: PaletteItem, newTab = false) => {
    if (newTab) window.open(item.href, "_blank", "noopener");
    else { location.hash = item.href; onClose(); }
  };

  return (
    <Palette.Root<PaletteGroup, PaletteItem> open={open} onOpenChange={next => { if (!next) onClose(); }} items={groups} value={query} onValueChange={setQuery}
      itemToStringValue={group => group.label} filter={() => true} getSelectableItems={all => all.flatMap(g => g.items)}
      onSelect={(item, { newTab }) => go(item, newTab)}>
      <Palette.Input placeholder="Search pages, people, groups, applications and MCP servers" aria-label="Search Studio"
        autoComplete="off" autoCorrect="off" autoCapitalize="none" spellCheck={false} maxLength={100} />
      <Palette.List>
        <Palette.Results>
          {(group: PaletteGroup) => (
            <Palette.Group key={group.id} items={group.items}>
              <Palette.GroupLabel>{group.label}</Palette.GroupLabel>
              <Palette.Items>
                {(item: PaletteItem) => <Palette.ResultItem key={item.id} value={item} title={item.title} breadcrumbs={item.trail}
                  icon={item.icon ? <item.icon /> : undefined} onClick={event => go(item, event.metaKey || event.ctrlKey)} />}
              </Palette.Items>
            </Palette.Group>
          )}
        </Palette.Results>
        {busy ? <Palette.Loading /> : null}
        <Palette.Empty>{busy ? "Searching…" : "Nothing matches. Try a name, an email address or a page."}</Palette.Empty>
      </Palette.List>
      <Palette.Footer>
        <span>{failed ? "People and groups could not be searched. Pages and applications still work."
          : q.length === 1 ? "Type one more letter to search people and groups." : "↑ ↓ to move · Enter to open · Esc to close"}</span>
      </Palette.Footer>
    </Palette.Root>
  );
}
