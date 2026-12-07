import { useEffect, useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { Input } from "@cloudflare/kumo/components/input";
import { apiGet } from "./api.ts";
import { ErrorBanner, Row } from "./kit.tsx";

type SearchResult = { id: string; name: string; detail: string; kind: "people" | "groups" };

/** The same authorized reads as the workspace. Results only live while the dialog is open. */
export function WorkspaceSearch({ onClose }: { onClose: () => void }) {
  const [query, setQuery] = useState("");
  const [results, setResults] = useState<SearchResult[]>([]);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    let current = true;
    setResults([]);
    setError(null);
    const q = query.trim();
    if (!q) { setBusy(false); return; }
    setBusy(true);
    const timer = setTimeout(() => {
      Promise.all([
        apiGet<{ people: { id: string; name: string; email: string; title: string | null }[] }>("/directory/people", { q, limit: 6 }),
        apiGet<{ groups: { id: string; name: string; members: number }[] }>("/groups", { search: q.slice(0, 100) })
      ]).then(([people, groups]) => {
        if (!current) return;
        setResults([
          ...people.people.map(p => ({ id: p.id, name: p.name || p.email, detail: [p.title, p.email].filter(Boolean).join(" · "), kind: "people" as const })),
          ...groups.groups.slice(0, 6).map(g => ({ id: g.id, name: g.name, detail: g.members + " members", kind: "groups" as const }))
        ]);
      }).catch(e => { if (current) setError(e instanceof Error ? e : new Error("Search could not be loaded.")); })
        .finally(() => { if (current) setBusy(false); });
    }, 200);
    return () => { current = false; clearTimeout(timer); };
  }, [query]);
  return <Dialog.Root open onOpenChange={open => { if (!open) onClose(); }}>
    <Dialog size="lg" className="nathan-studio-dialog">
      <div className="nathan-stack">
        <Dialog.Title className="nathan-studio-section-title">Find people and groups</Dialog.Title>
        <Dialog.Description className="nathan-studio-prose">Search your directory and group workspaces.</Dialog.Description>
        <Input autoFocus label="Search people and groups" type="search" value={query} maxLength={100}
          placeholder="A name, email, department, or group" onChange={e => setQuery(e.target.value)} />
        {error ? <ErrorBanner error={error} /> : null}
        {busy ? <p className="nathan-text" role="status">Searching…</p> : query.trim() && !error && !results.length
          ? <p className="nathan-text" role="status">No matching people or groups.</p> : null}
        {results.length ? <div className="nathan-workspace-search-results" aria-label="Search results">
          {results.map(r => <a key={r.kind + r.id} href={"#/" + r.kind + "/" + encodeURIComponent(r.id)} onClick={onClose}
            className="nathan-workspace-search-result">
            <span className="nathan-workspace-search-kind">{r.kind === "people" ? "Person" : "Group"}</span>
            <span><strong>{r.name}</strong><small>{r.detail}</small></span>
          </a>)}
          <p className="nathan-studio-muted">Up to six matches per type. Open the directory or groups to refine your search.</p>
        </div> : null}
        {!query.trim() ? <div className="nathan-workspace-search-results">
          {[["people", "People directory"], ["org", "Organization"], ["groups", "Groups"], ["sources", "Directory sources"]].map(([id, label]) =>
            <a key={id} href={"#/" + id} className="nathan-workspace-search-result" onClick={onClose}>{label}</a>)}
        </div> : null}
        <Row><Button variant="secondary" onClick={onClose}>Close</Button></Row>
      </div>
    </Dialog>
  </Dialog.Root>;
}
