import { useId, useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import type { auditFacets, exportAudit } from "../../../../../auth/audit-log.ts";
import { apiGet, apiPost } from "../../api.ts";
import { Form, Panel, Prose, Row, Section, TextField, useAction, useFields, useLoad } from "../../kit.tsx";
import { AuditEvents } from "./AuditEvents.tsx";

const EMPTY_FILTERS = { actor: "", action: "", target: "", outcome: "", from: "", to: "" };

type Filters = typeof EMPTY_FILTERS;

type Facets = Awaited<ReturnType<typeof auditFacets>>;

type ExportFormat = "csv" | "json";

type Export = Awaited<ReturnType<typeof exportAudit>>;

export function AuditLog() {
  const fields = useFields(EMPTY_FILTERS);
  const [filters, setFilters] = useState<Filters>(EMPTY_FILTERS);
  const facets = useLoad(() => apiGet<Facets>("/audit/facets"));
  const id = useId();

  const submit = () => {
    const { actor, action, target, outcome, from, to } = fields.values;
    setFilters({ actor: actor.trim(), action: action.trim(), target, outcome: outcome.trim(),
      from: from && from + "Z", to: to && to + "Z" });
  };

  const reset = () => { fields.setValues(EMPTY_FILTERS); setFilters(EMPTY_FILTERS); };
  const key = JSON.stringify(filters);

  return <Panel title="Audit log">
    <Section title="Filters">
      <Form onSubmit={submit}>
        <Row>
          <Input label="Actor" placeholder="User or service ID" maxLength={256} list={id + "-actors"}
            value={fields.values.actor} onChange={event => fields.set("actor", event.target.value)} />
          <datalist id={id + "-actors"}>
            {facets.data?.actors.map(actor => <option key={actor.actor} value={actor.actor} label={actor.email ?? undefined} />)}
          </datalist>
          <Input label="Action" maxLength={128} list={id + "-actions"} value={fields.values.action}
            onChange={event => fields.set("action", event.target.value)} />
          <datalist id={id + "-actions"}>{facets.data?.actions.map(action => <option key={action} value={action} />)}</datalist>
          <Input label="Target prefix" maxLength={400} value={fields.values.target}
            onChange={event => fields.set("target", event.target.value)} />
          <Input label="Outcome" maxLength={64} list={id + "-outcomes"} value={fields.values.outcome}
            onChange={event => fields.set("outcome", event.target.value)} />
          <datalist id={id + "-outcomes"}>{facets.data?.outcomes.map(outcome => <option key={outcome} value={outcome} />)}</datalist>
        </Row>
        <Row>
          <TextField label="From (UTC)" type="datetime-local" step={1} {...fields.text("from")} />
          <TextField label="To (UTC)" type="datetime-local" step={1} {...fields.text("to")} />
        </Row>
        <Row>
          <Button type="submit" variant="primary">Apply filters</Button>
          <Button type="button" variant="ghost" onClick={reset}>Clear filters</Button>
        </Row>
      </Form>
    </Section>
    <AuditEvents key={key} path="/audit/search" query={filters} />
    <AuditDownloads key={key} filters={filters} />
  </Panel>;
}

function AuditDownloads({ filters }: { filters: Filters }) {
  const action = useAction();
  const [continuation, setContinuation] = useState<{ format: ExportFormat; cursor: string } | null>(null);
  const busy = action.outcome.kind === "busy";

  const download = (format: ExportFormat, cursor?: string) => action.run(async () => {
    const result = await apiPost<Export>("/audit/export", { ...filters, format, cursor });
    // Save the server's audited export as a file. Its contents never enter the page or React state.
    const type = format === "csv" ? "text/csv; charset=utf-8" : "application/json";
    const url = URL.createObjectURL(new Blob([result.content], { type }));
    const link = document.createElement("a");
    link.href = url;
    link.download = result.filename;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    setContinuation(result.nextCursor ? { format, cursor: result.nextCursor } : null);

    return result.count;
  }, { message: count => `Downloaded ${count} ${count === 1 ? "event" : "events"}` });

  return <Section title="Export" description={<Prose>Download events for the applied filters. Each export is recorded in the audit log.</Prose>}>
    <Row>
      <Button variant="secondary" disabled={busy} onClick={() => void download("csv")}>Export CSV</Button>
      <Button variant="secondary" disabled={busy} onClick={() => void download("json")}>Export JSON</Button>
      {continuation ? <Button variant="secondary" disabled={busy} onClick={() => void download(continuation.format, continuation.cursor)}>
        Export next {continuation.format.toUpperCase()} page
      </Button> : null}
    </Row>
    {action.view}
  </Section>;
}
