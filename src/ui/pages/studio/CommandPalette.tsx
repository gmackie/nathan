/**
 * The command palette (⌘K / Ctrl K): jump to any page, or find a person, a group, an application,
 * an OIDC client or an MCP server and open it.
 *
 * Nothing here knows about a particular area. Pages come from the area files, so a page added to
 * an area is reachable by name. Records come from the `find` each page declares, which uses the
 * same authorized reads the pages use (no new route): people and groups are searched on the
 * server as you type; applications, clients and MCP servers are short lists, read once when the
 * palette opens and matched here. Results live only while the palette is open; nothing is stored.
 *
 * Keyboard: type, the arrow keys move, Enter opens, Escape closes. Each result is a real link.
 */
import { useEffect, useMemo, useState } from "react";
import { CommandPalette as Palette } from "@cloudflare/kumo/components/command-palette";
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

interface Finder { key: string; label: string; remote: boolean; load: (query: string) => Promise<PaletteItem[]> }

/** The record finders the areas declare (`find` on a page), in sidebar order. */
export function recordFinders(areas: readonly StudioArea[], flags: Pick<StudioContext, "fleet" | "fleetChild">): Finder[] {
  const finders: Finder[] = [];

  for (const area of areas) for (const page of visiblePages(area, flags)) {
    const find = page.find;

    if (!find) continue;
    const key = area.id + "/" + page.id;
    finders.push({ key, label: find.label, remote: Boolean(find.remote), load: async query => (await find.load(query)).map(r => ({
      id: key + ":" + r.id, title: r.title, trail: [find.label], href: r.href, words: [r.title, r.detail ?? "", r.id].join(" ").toLowerCase() })) });
  }

  return finders;
}

/** Runs finders together. One that fails is left out and reported, so the rest still answer. */
async function run(finders: readonly Finder[], query: string): Promise<{ groups: PaletteGroup[]; failed: string[] }> {
  const failed: string[] = [];

  const groups = await Promise.all(finders.map(async finder => {
    try { return { id: finder.key, label: finder.label, items: await finder.load(query) }; }
    catch {
      failed.push(finder.label);

      return { id: finder.key, label: finder.label, items: [] };
    }
  }));

  return { groups, failed };
}

export function CommandPalette({ open, onClose, areas, flags }: {
  open: boolean; onClose: () => void; areas: readonly StudioArea[]; flags: Pick<StudioContext, "fleet" | "fleetChild">
}) {
  const [query, setQuery] = useState("");
  const [catalog, setCatalog] = useState<PaletteGroup[]>([]);
  const [found, setFound] = useState<PaletteGroup[]>([]);
  const [busy, setBusy] = useState(false);
  const [failed, setFailed] = useState<{ lists: string[]; searches: string[] }>({ lists: [], searches: [] });
  const pages = useMemo(() => pageItems(areas, flags), [areas, flags.fleet, flags.fleetChild]);
  const finders = useMemo(() => recordFinders(areas, flags), [areas, flags.fleet, flags.fleetChild]);

  // Short lists: read once per opening.
  useEffect(() => {
    if (!open) {
      setQuery(""); setCatalog([]); setFound([]); setFailed({ lists: [], searches: [] });

      return;
    }

    let current = true;
    void run(finders.filter(f => !f.remote), "").then(result => {
      if (current) { setCatalog(result.groups); setFailed(f => ({ ...f, lists: result.failed })); }
    });

    return () => { current = false; };
  }, [open, finders]);

  // Server searches: as the administrator types, from two characters.
  const q = query.trim();
  useEffect(() => {
    setFound([]);
    setFailed(f => f.searches.length ? { ...f, searches: [] } : f);

    if (!open || q.length < 2) {
      setBusy(false);

      return;
    }

    let current = true;
    setBusy(true);

    const timer = setTimeout(() => {
      void run(finders.filter(f => f.remote), q).then(result => {
        if (!current) return;
        setFound(result.groups);
        setFailed(f => ({ ...f, searches: result.failed }));
        setBusy(false);
      });
    }, 200);

    return () => { current = false; clearTimeout(timer); };
  }, [q, open, finders]);
  const unavailable = [...failed.searches, ...failed.lists];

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
        <span>{unavailable.length ? unavailable.join(", ") + " could not be searched. Everything else still works."
          : q.length === 1 ? "Type one more letter to search people and groups." : "↑ ↓ to move · Enter to open · Esc to close"}</span>
      </Palette.Footer>
    </Palette.Root>
  );
}
