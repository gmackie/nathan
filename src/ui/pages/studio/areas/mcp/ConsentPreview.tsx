import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { apiPost } from "../../api.ts";
import { CheckField, Code, ErrorBanner, Notice, PersonPicker, Prose, Row, ScopePicker, SelectField, type PickedPerson, type PickedScope } from "../../kit.tsx";

interface PreviewScope { scope: string; label: string; description: string; group: string; requires: string[]; sensitive: boolean; adminOnly: boolean }

interface Preview {
  wouldShow: boolean;
  view: { clientName: string; redirectOrigin: string; resourceName: string; resource: string; issuer?: string;
    full: string | null; entries: PreviewScope[]; offered: string[]; checked: string[]; unavailable: string[] };
}

export interface ConsentDraft { name?: string; scopes?: Record<string, Omit<PreviewScope, "scope">>; permissions?: Record<string, string> }

export function ConsentPreview({ identifier, draft, available }: { identifier: string; draft?: ConsentDraft; available: readonly PickedScope[] }) {
  const [viewer, setViewer] = useState<"member" | "administrator" | "person">("member");
  const [person, setPerson] = useState<PickedPerson | null>(null);
  const [selected, setSelected] = useState<PickedScope[]>([]);
  const [result, setResult] = useState<{ version: string; preview?: Preview; error?: Error } | null>(null);
  const [busy, setBusy] = useState(false);
  const email = viewer === "person" ? person?.email : undefined;
  const scope = selected.map(item => item.scope).join(" ") || undefined;
  const input = { identifier, draft, viewer: viewer === "person" ? undefined : viewer, scope, email };
  const version = JSON.stringify(input);
  const disabled = viewer === "person" && !email;

  const run = async () => {
    if (busy || disabled) return;
    setBusy(true);
    setResult(null);

    try {
      setResult({ version, preview: await apiPost<Preview>("/mcp/servers/consent-preview", input) });
    } catch (reason) { setResult({ version, error: reason instanceof Error ? reason : new Error("Could not preview consent") }); }
    finally { setBusy(false); }
  };

  const shown = result?.version === version ? result : null;

  return <details>
    <summary>{draft ? "Preview this scope’s consent" : "Preview consent"}</summary>
    <div className="nathan-stack">
      <SelectField label="View as" value={viewer} onChange={setViewer}
        options={{ member: "Example member", administrator: "Example administrator", person: "Specific person" }} />
      {viewer === "person" ? <PersonPicker label="Person" value={person} onChange={setPerson} /> : null}
      <ScopePicker server={identifier} options={available} value={selected} onChange={setSelected} label="Requested scopes (optional)"
        description="Leave the selection empty to request every scope." />
      <Row><Button type="button" variant="secondary" disabled={busy || disabled} onClick={() => void run()}>{busy ? "Loading preview…" : "Show consent preview"}</Button></Row>
      {shown?.error ? <ErrorBanner error={shown.error} /> : null}
      {shown?.preview ? <ConsentChoices preview={shown.preview} /> : null}
    </div>
  </details>;
}

function ConsentChoices({ preview }: { preview: Preview }) {
  if (!preview.wouldShow) return <Notice title="Consent would be denied">This viewer has no permissions to grant on this server.</Notice>;
  const view = preview.view;
  const checked = new Set(view.checked);
  const offered = new Set(view.offered);
  const groups = new Map<string, PreviewScope[]>();

  for (const entry of view.entries) if (offered.has(entry.scope)) {
    const group = groups.get(entry.group) ?? [];
    group.push(entry);
    groups.set(entry.group, group);
  }

  return <div className="nathan-stack">
    <Prose><strong>{view.clientName}</strong> wants to use <strong>{view.resourceName}</strong> at <Code>{view.resource}</Code>.
      After consent, the browser returns to <Code>{view.redirectOrigin}</Code>.</Prose>
    <fieldset className="nathan-stack-tight" disabled>
      <legend>Permissions shown on consent</legend>
      {view.full && view.entries.some(s => !s.sensitive && offered.has(s.scope))
        ? <CheckField label={<>Full access <Code>{view.full}</Code></>} checked={checked.has(view.full)} onChange={() => {}} /> : null}
      {Array.from(groups, ([group, entries]) => <fieldset className="nathan-stack-tight" key={group}>
        <legend>{group}</legend>
        {entries.map(entry => <div className="nathan-stack-tight" key={entry.scope}>
          <CheckField label={<>{entry.label !== entry.scope ? entry.label + " " : null}<Code>{entry.scope}</Code>{entry.sensitive ? " · Sensitive" : ""}{entry.adminOnly ? " · Administrator only" : ""}</>}
            checked={checked.has(entry.scope)} onChange={() => {}} />
          {entry.description ? <p className="nathan-studio-muted">{entry.description}</p> : null}
          {entry.requires.some(r => offered.has(r)) ? <p className="nathan-studio-muted">Also grants {entry.requires.filter(r => offered.has(r)).join(", ")}</p> : null}
        </div>)}
      </fieldset>)}
    </fieldset>
    {view.unavailable.length ? <Prose>Requested but unavailable: <Code>{view.unavailable.join(", ")}</Code></Prose> : null}
  </div>;
}
