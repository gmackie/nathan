/** The durable Open Approval record, projected through Nathan's authenticated group surface. */
import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import type { ApprovalRequest, GroupApprovalCommand, GroupApprovalState } from "../../../shared/open-approval.ts";
import type { Confirmation } from "../studio/confirmations.ts";
import { AreaField, Code, DataTable, Loaded, Notice, Prose, Row, Section, Subsection, TextField, useAction, useLoad } from "../studio/kit.tsx";
import { approvalIdFromSearch, approvalRecordLink } from "./routes.ts";

export interface GroupApprovalClient {
  get(groupId: string, requestId?: string): Promise<GroupApprovalState>;
  command(body: GroupApprovalCommand): Promise<GroupApprovalState>;
}

const STATUS: Record<ApprovalRequest["state"], { label: string; variant: "info" | "warning" | "error" | "success" | "secondary" }> = {
  pending: { label: "Awaiting primary owner", variant: "warning" },
  approved: { label: "Approved · ready to apply", variant: "info" },
  rejected: { label: "Rejected", variant: "error" },
  cancelled: { label: "Cancelled", variant: "secondary" },
  expired: { label: "Expired", variant: "secondary" },
  executing: { label: "Execution in progress", variant: "warning" },
  applied: { label: "Accepted by Nathan", variant: "success" },
  uncertain: { label: "Outcome needs reconciliation", variant: "warning" },
  stale: { label: "Change needs a new review", variant: "error" }
};

const HISTORY: Record<ApprovalRequest["history"][number]["type"], string> = {
  created: "Review requested", approved: "Approved", rejected: "Rejected", cancelled: "Cancelled", expired: "Request expired",
  execution_claimed: "Execution reserved", applied: "Nathan accepted the change", uncertain: "Outcome needs reconciliation", stale: "Reviewed change no longer current"
};
const at = (seconds: number) => new Date(seconds * 1000).toLocaleString();
type People = NonNullable<GroupApprovalState["people"]>;
const personName = (id: string, people: People) => people[id]?.name || people[id]?.email || id;

/** Confirmation is about this record's pinned change; the API rechecks its revision and authority. */
export function approvalConfirmation(action: GroupApprovalCommand["action"], groupName: string, request?: ApprovalRequest | null): Confirmation {
  const count = (n: number) => `${n} ${n === 1 ? "person" : "people"}`;
  const change = request ? `add ${count(request.snapshot.adds.length)} and remove ${count(request.snapshot.removes.length)}` : "review its exact held membership change";
  if (action === "submit") return { title: "Request an independent review", confirmLabel: "Request approval",
    question: `Send the current held change for ${groupName} to Open Approval? Its primary owner must review it. Membership stays frozen until the approved change is applied.` };
  if (action === "approve") return { title: "Approve this membership change", confirmLabel: "Record approval",
    question: `Approve request revision ${request?.revision} for ${groupName} to ${change}? This records your decision; applying the change is a separate action.` };
  if (action === "reject") return { title: "Reject this request", confirmLabel: "Reject request", destructive: true,
    question: `Reject this review for ${groupName}? Nathan will keep the membership change held.` };
  if (action === "cancel") return { title: "Cancel this request", confirmLabel: "Cancel request", destructive: true,
    question: `Cancel this review for ${groupName}? The cancellation is recorded in its history. It does not change group membership.` };
  return { title: request?.state === "uncertain" || request?.state === "executing" ? "Reconcile this execution" : "Apply the approved change",
    confirmLabel: request?.state === "uncertain" || request?.state === "executing" ? "Reconcile execution" : "Apply approved change",
    question: `Ask Nathan to apply the approved change for ${groupName} to ${change}? Nathan checks the recorded outcome first, then the current membership and owner before accepting a new execution.` };
}

export function GroupApprovalPanel({ client, groupId, groupName, fingerprint, admin = false, onChanged }: {
  client?: GroupApprovalClient; groupId: string; groupName: string; fingerprint?: string; admin?: boolean; onChanged: () => void;
}) {
  const [requestId, setRequestId] = useState<string | undefined>(() => typeof window === "undefined" ? undefined : approvalIdFromSearch(window.location.search, groupId) ?? undefined);
  const state = useLoad(() => client!.get(groupId, requestId), [groupId, requestId, fingerprint], Boolean(client));
  const action = useAction();
  const [reason, setReason] = useState("");
  if (!client) return <Notice tone="alert" title="Approval connection unavailable">This workspace cannot load the required Open Approval record. Refresh the page or ask an administrator to check the connection.</Notice>;
  const act = (name: GroupApprovalCommand["action"], data: GroupApprovalState) => {
    const request = data.request;
    void action.run(() => client.command({ group: groupId, action: name,
      ...(name === "submit" ? { fingerprint } : { requestId: request?.id, revision: request?.revision }),
      ...(name !== "submit" && reason.trim() ? { reason: reason.trim() } : {}) }), {
      confirm: approvalConfirmation(name, groupName, request),
      message: result => result.request?.state === "applied" ? "Nathan accepted the reviewed change. Membership evaluation may continue."
        : result.receipt ? "Nathan accepted the reviewed change. Open Approval still needs its execution receipt."
        : result.request?.state === "uncertain" ? "The outcome needs reconciliation. Refresh this record before retrying."
        : name === "submit" ? "Approval requested" : name === "approve" ? "Approval recorded; membership has not been changed by this decision"
        : name === "reject" ? "Request rejected" : name === "cancel" ? "Request cancelled" : "Execution status updated",
      after: result => { state.setData(result); setReason(""); if (requestId && result.request?.id !== requestId) setRequestId(result.request?.id); onChanged(); }
    });
  };
  const busy = action.outcome.kind === "busy" || state.loading;
  return <Section title="Open Approval">
    <Row><Button variant="secondary" size="sm" disabled={busy} onClick={() => void state.reload()}>Refresh approval</Button>
      {requestId ? <Button variant="ghost" size="sm" disabled={busy} onClick={() => setRequestId(undefined)}>Show latest request</Button> : null}</Row>
    <Loaded state={state}>{data => <>
      <GroupApprovalRecord data={data} admin={admin} />
      {data.available && (data.can.approve || data.can.reject || data.can.cancel) ? <AreaField label={data.can.reject ? "Review note (required for rejection)" : "Review note"} rows={3}
        value={reason} onChange={value => setReason(value.slice(0, 500))} description={"Recorded with your decision or cancellation. " + reason.length + "/500 characters."} /> : null}
      <Row>
        {data.available && data.can.submit ? <Button variant="primary" disabled={busy} onClick={() => act("submit", data)}>Request approval</Button> : null}
        {data.available && data.can.approve ? <Button variant="primary" disabled={busy} onClick={() => act("approve", data)}>Approve reviewed change</Button> : null}
        {data.available && data.can.reject ? <Button variant="secondary-destructive" disabled={busy || !reason.trim()} onClick={() => act("reject", data)}>Reject request</Button> : null}
        {data.available && data.can.execute ? <Button variant="primary" disabled={busy} onClick={() => act("execute", data)}>
          {data.receipt ? "Sync execution receipt" : data.request?.state === "executing" || data.request?.state === "uncertain" ? "Reconcile execution" : "Apply approved change"}</Button> : null}
        {data.available && data.can.cancel ? <Button variant="secondary-destructive" disabled={busy} onClick={() => act("cancel", data)}>Cancel request</Button> : null}
      </Row>
    </>}</Loaded>
    {action.view}
  </Section>;
}

/** Read-only projection shared by the live panel and render/security tests. */
export function GroupApprovalRecord({ data, admin = false }: { data: GroupApprovalState; admin?: boolean }) {
  const request = data.request, people = data.people ?? {};
  return <div className="nathan-stack">
    {data.message ? <Notice tone={data.available ? undefined : "alert"} title={data.available ? "Review requirements" : "Approval is unavailable"}>{data.message}</Notice> : null}
    {!request ? <Prose>The held membership change needs an independent primary-owner review. Requesting approval leaves the group frozen.</Prose> : <>
      <Row><Badge variant={STATUS[request.state].variant}>{STATUS[request.state].label}</Badge>
        <span className="nathan-studio-muted">Revision {request.revision}</span>
        <a className="nathan-workspace-record-link" href={approvalRecordLink(admin, request.groupId, request.id)}>Link to this request</a></Row>
      <Prose>Requested by <strong>{personName(request.requesterId, people)}</strong> on {at(request.createdAt)}.
        {" "}Primary owner: <strong>{personName(request.snapshot.primaryOwnerId, people)}</strong>. Review expires {at(request.expiresAt)}.</Prose>
      {request.state === "approved" ? <Notice title="Approved; ready for Nathan">The decision is recorded. Apply the approved change to ask Nathan to update the group.</Notice> : null}
      {request.state === "applied" ? <Notice title="Nathan accepted the reviewed change">The execution receipt is recorded. Membership evaluation may still be running; check the Members tab for current membership. This record does not establish effective application access.</Notice> : null}
      {data.receipt && request.state !== "applied" ? <Notice title="Nathan has already accepted this change">Its receipt is saved. Sync the execution receipt to update Open Approval; the membership change will not be applied a second time.</Notice> : null}
      {!data.receipt && (request.state === "executing" || request.state === "uncertain") ? <Notice tone="alert" title="Reconcile the existing execution">The outcome has not been confirmed in this record. Reconciliation checks Nathan's stored receipt before attempting another execution.</Notice> : null}
      {request.state === "stale" ? <Notice tone="alert" title="The reviewed state changed">Refresh the group and request a new review of its current held change. This decision cannot authorize a different membership set or owner.</Notice> : null}
      <div className="nathan-groups-diff">
        <ApprovalMembers title="Add" ids={request.snapshot.adds} people={people} />
        <ApprovalMembers title="Remove" ids={request.snapshot.removes} people={people} />
      </div>
      {request.decision ? <Subsection title="Recorded decision"><Prose>
        <strong>{personName(request.decision.actorId, people)}</strong> {request.decision.decision === "approve" ? "approved" : "rejected"} this change on {at(request.decision.at)} following a recent passkey verification.
        {request.decision.reason ? " “" + request.decision.reason + "”" : ""}
      </Prose></Subsection> : null}
      <Subsection title="Approval history"><ol className="nathan-studio-list">{request.history.map(event => <li key={event.id}>
        <strong>{HISTORY[event.type]}</strong> · {at(event.at)}{event.actorId ? " · " + personName(event.actorId, people) : ""}
        {event.reason ? <p className="nathan-studio-prose">{event.reason}</p> : null}
      </li>)}</ol></Subsection>
      <details><summary>Request details</summary><div className="nathan-stack">
        <Prose>Request <Code>{request.id}</Code></Prose>
        <Prose>Reviewed rule version <Code>{request.snapshot.ruleVersion}</Code> · {request.snapshot.memberCount} members at submission</Prose>
        <Prose>Change digest <Code>{request.actionDigest}</Code></Prose>
        {request.result?.receiptId ? <Prose>Nathan receipt <Code>{request.result.receiptId}</Code></Prose> : null}
        {request.result?.reason ? <Prose>{request.result.reason}</Prose> : null}
      </div></details>
    </>}
  </div>;
}

function ApprovalMembers({ title, ids, people }: { title: string; ids: string[]; people: People }) {
  const [search, setSearch] = useState("");
  const [page, setPage] = useState(0);
  const query = search.trim().toLowerCase();
  const matching = ids.filter(id => !query || [id, people[id]?.name, people[id]?.email].some(value => value?.toLowerCase().includes(query)));
  const current = Math.min(page, Math.max(0, Math.ceil(matching.length / 25) - 1));
  const rows = matching.slice(current * 25, current * 25 + 25).map(id => ({ id, name: personName(id, people), email: people[id]?.email }));
  return <Subsection title={title + " (" + ids.length + ")"}>
    {ids.length > 25 ? <TextField label={"Search people to " + title.toLowerCase()} type="search" value={search} onChange={value => { setSearch(value); setPage(0); }} /> : null}
    <DataTable label={title + " members"} rows={rows} empty={ids.length ? "No matching people." : "Nobody."} columns={[
      { key: "name", label: "Person", render: row => <span>{row.name}{row.email ? <small className="nathan-studio-muted"> · {row.email}</small> : null}</span> },
      { key: "id", label: "Nathan ID", render: row => <Code>{row.id}</Code> }
    ]} />
    {matching.length > 25 ? <Row><span className="nathan-studio-muted">{current * 25 + 1}–{Math.min(current * 25 + 25, matching.length)} of {matching.length}</span>
      <Button variant="secondary" size="sm" disabled={current === 0} onClick={() => setPage(current - 1)}>Previous</Button>
      <Button variant="secondary" size="sm" disabled={(current + 1) * 25 >= matching.length} onClick={() => setPage(current + 1)}>Next</Button></Row> : null}
  </Subsection>;
}
