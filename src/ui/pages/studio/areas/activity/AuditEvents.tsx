import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import type { AuditEvent } from "../../../../../auth/audit-log.ts";
import { apiGet } from "../../api.ts";
import { Code, DataTable, Loaded, Row, Section, factLabel, useLoad, when } from "../../kit.tsx";

type EventRow = AuditEvent & { actorEmail: string | null };

type EventPage = { events: EventRow[]; nextCursor: string | null };

const outcomeVariant = (outcome: string) => /^(succeeded|applied)(_|$)/.test(outcome) ? "success"
  : /^(failed|refused|denied|rejected)(_|$)/.test(outcome) ? "error" : "neutral";

/** Each cursor carries the first page's snapshot; refresh starts a fresh search. */
export function AuditEvents({ path, query, record = false }: {
  path: "/audit/search" | "/audit/record";
  query: Record<string, string | undefined>;
  record?: boolean;
}) {
  const [cursors, setCursors] = useState<(string | null)[]>([null]);
  const cursor = cursors[cursors.length - 1];
  const view = useLoad(async () => ({ cursor, page: await apiGet<EventPage>(path, { ...query, cursor }) }), [cursor]);
  const page = view.data?.cursor === cursor ? view.data.page : undefined;
  const loading = view.loading || (!view.error && !page);

  const empty = record ? "No activity has been recorded for this record."
    : Object.values(query).some(Boolean) ? "No events match these filters." : "No audit events yet.";

  const refresh = () => { if (cursor) setCursors([null]); else void view.reload(); };

  return <Section title={record ? "Activity" : "Events"}>
    <div className="nathan-stack" aria-busy={loading}>
      <Loaded state={{ data: page, error: view.error, loading }}>{data => (
        <DataTable label={record ? "Record activity" : "Audit events"} rows={data.events}
          empty={empty}
          columns={[
            { key: "created_at", label: "Time", render: (row: EventRow) => when(row.created_at) },
            { key: "actor", label: "Actor", render: (row: EventRow) => row.actorEmail ? <div className="nathan-stack-tight">
              {row.actorEmail}<span className="nathan-studio-muted"><Code>{row.actor}</Code></span>
            </div> : row.actor },
            { key: "action", label: "Action", render: (row: EventRow) => <Code>{row.action}</Code> },
            { key: "target", label: "Target" },
            { key: "outcome", label: "Outcome", render: (row: EventRow) => <Badge variant={outcomeVariant(row.outcome)}>{factLabel(row.outcome)}</Badge> }
          ]} />
      )}</Loaded>
      <nav aria-label="Audit pages">
        <Row>
          <Button variant="secondary" size="sm" disabled={loading || cursors.length === 1}
            onClick={() => setCursors(previous => previous.slice(0, -1))}>Previous page</Button>
          <Button variant="secondary" size="sm" disabled={loading || !page?.nextCursor} onClick={() => {
            if (page?.nextCursor) setCursors(previous => [...previous, page.nextCursor]);
          }}>Next page</Button>
          <Button variant="ghost" size="sm" disabled={loading} onClick={refresh}>Refresh latest</Button>
          {page ? <span className="nathan-studio-muted" role="status">Page {cursors.length}</span> : null}
        </Row>
      </nav>
    </div>
  </Section>;
}
