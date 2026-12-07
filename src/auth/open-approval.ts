/**
 * Nathan is the authenticated ingress and mutation authority. Open Approval owns durable requests,
 * decisions and history. The private binding never receives a cookie or administrator credential.
 */
import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { liveAdminSession } from "./email-sign-in-policy";
import { readBoundedText } from "./bounded-body.mjs";
import { groupApprovalConfiguration, type OpenApprovalConfiguration } from "./open-approval-config";
import { approvalReplySchema, approvalSnapshotSchema, groupApprovalInput, groupApprovalQuery } from "./open-approval-schema";
import { executeHeldUnfreeze, type GroupActor } from "./groups/service";
import { changeFingerprint, membersHash, type GroupRow } from "./groups/engine";
import { groupActorAssertion, guardedGroupStatements, ACTIVE_GROUP_ACCOUNT, type GroupAssertion } from "./groups/commit-guard";
import { auditStatement } from "../shared/rbac-store.mjs";
import { approvalActionDigest, approvalRequestId, approvalSha256, OPEN_APPROVAL_MAX_BODY_BYTES, OPEN_APPROVAL_MAX_SNAPSHOT_BYTES,
  type ApprovalActorProof, type ApprovalPermit, type ApprovalRequest, type ApprovalSnapshot, type GroupApprovalState } from "../shared/open-approval";

export type ApprovalBrowserActor = GroupActor & { sessionId: string };
export class ApprovalRefusal extends Error {
  constructor(message: string, readonly status = 409, readonly code: "operation_rejected" | "step_up_required" | "not_found" | "not_admin" | "validation_failed" | "unavailable" = "operation_rejected") { super(message); }
}
type StoredRequest = { request_id: string; submission_id: string; group_id: string; action_digest: string; snapshot_json: string;
  requester_id: string; expires_at: number; remote_json: string | null; created_at: number; closed_at: number | null; closed_reason: string | null };
type Receipt = { permit_id: string; request_id: string; group_id: string; action_digest: string; result_json: string; created_at: number };
type Held = { snapshot: ApprovalSnapshot; evalSeq: number; approvalSeq: number; addsJson: string; removesJson: string };
const noActions = () => ({ submit: false, approve: false, reject: false, cancel: false, execute: false });
const now = () => Math.floor(Date.now() / 1000);
const terminal = new Set(["rejected", "cancelled", "expired", "applied", "stale"]);

async function assertAccess(env: AuthEnv, actor: ApprovalBrowserActor, groupId: string) {
  const assertion = groupActorAssertion(env, actor, groupId, false);
  const allowed = await env.DB.prepare(`SELECT 1 AS ok WHERE EXISTS(SELECT 1 FROM nathan_groups WHERE id=?) AND (${assertion.sql})`)
    .bind(groupId, ...assertion.params).first();
  if (!allowed) throw new ApprovalRefusal("Unknown group", 404, "not_found");
  if (!await liveAdminSession(env.DB, actor.userId, actor.sessionId)) throw new ApprovalRefusal("Sign in with your current account to continue", 403, "not_admin");
}

/** Only server-observed evidence enters the private protocol; a passkey assertion does not imply UV. */
async function actorProof(env: AuthEnv, actor: ApprovalBrowserActor, issuer: string): Promise<ApprovalActorProof> {
  if (!await liveAdminSession(env.DB, actor.userId, actor.sessionId)) throw new ApprovalRefusal("Sign in again to continue", 403, "not_admin");
  const row = await env.DB.prepare(`SELECT a.verified_at FROM nathan_admin_assurance a JOIN "user" u ON u.id=a.user_id
    WHERE a.session_id=? AND a.user_id=? AND a.method='passkey' AND a.verified_at BETWEEN unixepoch()-900 AND unixepoch()
    AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT} AND EXISTS(SELECT 1 FROM passkey p WHERE p.userId=u.id)`)
    .bind(actor.sessionId, actor.userId).first<{ verified_at: number }>();
  if (!row) throw new ApprovalRefusal("Verify your passkey again to use Open Approval. Verification lasts 15 minutes.", 403, "step_up_required");
  return { subject: issuer + "#" + actor.userId, userId: actor.userId, sessionId: actor.sessionId, assuredAt: row.verified_at,
    method: "passkey", assuranceProfile: "nathan-recent-passkey-v1", userVerification: "unknown" };
}

function proofAssertion(actor: ApprovalBrowserActor, proof: ApprovalActorProof): GroupAssertion {
  return { sql: `EXISTS(SELECT 1 FROM nathan_admin_assurance a JOIN "session" s ON s.id=a.session_id JOIN "user" u ON u.id=a.user_id
    WHERE a.session_id=? AND a.user_id=? AND s.userId=u.id AND a.method='passkey' AND a.verified_at=?
    AND a.verified_at BETWEEN unixepoch()-900 AND unixepoch() AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT}
    AND EXISTS(SELECT 1 FROM passkey p WHERE p.userId=u.id)
    AND NOT EXISTS(SELECT 1 FROM nathan_email_otp_sessions e WHERE e.session_id=s.id)
    AND CASE WHEN typeof(s.expiresAt) IN ('integer','real') OR (s.expiresAt<>'' AND s.expiresAt NOT GLOB '*[^0-9]*')
      THEN CASE WHEN abs(CAST(s.expiresAt AS REAL))<100000000000 THEN CAST(s.expiresAt AS REAL) ELSE CAST(s.expiresAt AS REAL)/1000 END
      ELSE (julianday(s.expiresAt)-2440587.5)*86400 END > unixepoch())`, params: [actor.sessionId, actor.userId, proof.assuredAt] };
}

async function primaryOwner(env: AuthEnv, groupId: string): Promise<string | null> {
  const row = await env.DB.prepare(`SELECT u.id FROM nathan_group_owners o JOIN "user" u ON u.id=o.user_id
    WHERE o.group_id=? AND o.role='primary' AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT}`).bind(groupId).first<{ id: string }>();
  return row?.id ?? null;
}

/** All snapshot facts are read in one D1 batch; approval_seq fences membership/ownership until commit. */
async function heldSnapshot(env: AuthEnv, groupId: string): Promise<Held> {
  const [groups, pending, members, owners] = await env.DB.batch([
    env.DB.prepare("SELECT * FROM nathan_groups WHERE id=?").bind(groupId),
    env.DB.prepare("SELECT adds_json,removes_json,fingerprint FROM nathan_group_pending WHERE group_id=?").bind(groupId),
    env.DB.prepare("SELECT user_id FROM nathan_group_members WHERE group_id=? ORDER BY user_id").bind(groupId),
    env.DB.prepare(`SELECT u.id FROM nathan_group_owners o JOIN "user" u ON u.id=o.user_id WHERE o.group_id=?
      AND o.role='primary' AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT}`).bind(groupId)
  ]);
  const group = groups.results[0] as GroupRow | undefined;
  const p = pending.results[0] as { adds_json: string; removes_json: string; fingerprint: string } | undefined;
  const owner = owners.results[0] as { id: string } | undefined;
  if (!group || group.state !== "frozen" || group.frozen_reason !== "change" || group.kind === "static" || group.source === "scim" || !p?.fingerprint)
    throw new ApprovalRefusal("This group has no held membership change to review");
  if (!owner) throw new ApprovalRefusal("Assign an active primary owner before requesting approval");
  let adds: unknown, removes: unknown;
  try { adds = JSON.parse(p.adds_json); removes = JSON.parse(p.removes_json); } catch { throw new ApprovalRefusal("The held change is invalid; refresh group evaluation"); }
  const parsed = approvalSnapshotSchema.safeParse({ groupId, groupName: group.name, kind: group.kind, source: group.source,
    ruleVersion: group.rule_version, fingerprint: p.fingerprint, adds, removes, memberCount: members.results.length,
    membersHash: await membersHash((members.results as { user_id: string }[]).map(row => row.user_id)), primaryOwnerId: owner.id });
  if (!parsed.success) throw new ApprovalRefusal("The held change is outside the supported approval contract");
  const snapshot = parsed.data;
  snapshot.adds.sort(); snapshot.removes.sort();
  if (new TextEncoder().encode(JSON.stringify(snapshot)).length > OPEN_APPROVAL_MAX_SNAPSHOT_BYTES)
    throw new ApprovalRefusal("The held change is too large for this approval bridge; no subjects were truncated");
  if (await changeFingerprint(snapshot.ruleVersion, snapshot.adds, snapshot.removes) !== snapshot.fingerprint)
    throw new ApprovalRefusal("The held change needs to be refreshed before review");
  return { snapshot, evalSeq: group.eval_seq, approvalSeq: group.approval_seq, addsJson: p.adds_json, removesJson: p.removes_json };
}

function snapshotAssertion(held: Held): GroupAssertion {
  return { sql: `EXISTS(SELECT 1 FROM nathan_groups g JOIN nathan_group_pending p ON p.group_id=g.id WHERE g.id=?
    AND g.state='frozen' AND g.frozen_reason='change' AND g.eval_seq=? AND g.approval_seq=? AND g.rule_version=?
    AND g.name=? AND g.kind=? AND g.source=? AND p.fingerprint=? AND p.adds_json=? AND p.removes_json=?)`,
    params: [held.snapshot.groupId, held.evalSeq, held.approvalSeq, held.snapshot.ruleVersion, held.snapshot.groupName,
      held.snapshot.kind, held.snapshot.source, held.snapshot.fingerprint, held.addsJson, held.removesJson] };
}

async function storedRequest(env: AuthEnv, groupId: string, requestId?: string): Promise<StoredRequest | null> {
  return requestId
    ? env.DB.prepare("SELECT * FROM nathan_open_approval_requests WHERE group_id=? AND request_id=?").bind(groupId, requestId).first<StoredRequest>()
    : env.DB.prepare("SELECT r.* FROM nathan_open_approval_requests r JOIN nathan_open_approval_groups g ON g.request_id=r.request_id WHERE g.group_id=?")
      .bind(groupId).first<StoredRequest>();
}
const receiptFor = (env: AuthEnv, request: StoredRequest) => env.DB.prepare("SELECT * FROM nathan_open_approval_receipts WHERE request_id=? AND group_id=? AND action_digest=?")
  .bind(request.request_id, request.group_id, request.action_digest).first<Receipt>();

async function validateRemote(config: OpenApprovalConfiguration, stored: StoredRequest, request: ApprovalRequest) {
  if (request.id !== stored.request_id || request.submissionId !== stored.submission_id || request.groupId !== stored.group_id ||
      request.tenantId !== config.tenantId || request.issuer !== config.issuer || request.requesterId !== stored.requester_id ||
      request.actionDigest !== stored.action_digest || request.expiresAt !== stored.expires_at ||
      await approvalActionDigest(config.tenantId, config.issuer, request.snapshot) !== stored.action_digest ||
      await approvalRequestId(config.tenantId, config.issuer, stored.group_id, stored.action_digest, stored.submission_id) !== stored.request_id)
    throw new ApprovalRefusal("Open Approval returned a record for a different request", 503, "unavailable");
  if (request.permit) validatePermit(config, stored, request, request.permit, false);
}

function validatePermit(config: OpenApprovalConfiguration, stored: StoredRequest, request: ApprovalRequest, permit: ApprovalPermit, fresh: boolean) {
  if (permit.requestId !== stored.request_id || permit.actionDigest !== stored.action_digest || permit.groupId !== stored.group_id ||
      permit.tenantId !== config.tenantId || permit.issuer !== config.issuer || permit.audience !== "nathan.group.unfreeze" ||
      request.decision?.decision !== "approve" || permit.approverId !== request.decision.actorId || permit.approvedAt !== request.decision.at ||
      permit.approverId !== request.snapshot.primaryOwnerId || permit.requestRevision > request.revision ||
      permit.expiresAt > request.expiresAt || permit.approvedAt > now() ||
      (fresh && (permit.expiresAt <= now() || permit.expiresAt > now() + 120 || request.expiresAt <= now())))
    throw new ApprovalRefusal("The execution permit is invalid or expired");
}

async function bridge(env: AuthEnv, config: OpenApprovalConfiguration, stored: StoredRequest, command: string, payload: Record<string, unknown> = {}) {
  let response: Response;
  try {
    response = await config.binding.fetch(new Request("https://open-approval.internal/v1/nathan/" + command, {
      method: "POST", redirect: "manual", signal: AbortSignal.timeout(10_000), headers: { "Content-Type": "application/json", Authorization: "Bearer " + config.secret },
      body: JSON.stringify({ version: 1, tenantId: config.tenantId, issuer: config.issuer, groupId: stored.group_id, requestId: stored.request_id, ...payload })
    }));
  } catch { throw new ApprovalRefusal("Open Approval is unavailable. Retry to reconcile this request.", 503, "unavailable"); }
  if (response.status >= 300 && response.status < 400)
    throw new ApprovalRefusal("Open Approval redirects are not permitted", 503, "unavailable");
  // readBoundedText consumes only headers/body, shared by Request and Response.
  const raw = await readBoundedText(response as unknown as Request, OPEN_APPROVAL_MAX_BODY_BYTES);
  let json: unknown;
  try { json = raw === null ? null : JSON.parse(raw); } catch { json = null; }
  const parsed = approvalReplySchema.safeParse(json);
  if (!parsed.success) throw new ApprovalRefusal("Open Approval returned an invalid response", 503, "unavailable");
  if (!parsed.data.ok) throw new ApprovalRefusal("Open Approval rejected this operation: " + parsed.data.error.message,
    response.status === 404 ? 404 : response.status >= 500 ? 503 : 409, response.status >= 500 ? "unavailable" : "operation_rejected");
  if (!response.ok) throw new ApprovalRefusal("Open Approval returned an unsuccessful response", 503, "unavailable");
  const request = parsed.data.data.request;
  await validateRemote(config, stored, request);
  if (parsed.data.data.permit) {
    validatePermit(config, stored, request, parsed.data.data.permit, false);
    if (!request.permit || JSON.stringify(request.permit) !== JSON.stringify(parsed.data.data.permit)) throw new ApprovalRefusal("Open Approval returned inconsistent permits", 503, "unavailable");
  }
  await env.DB.prepare("UPDATE nathan_open_approval_requests SET remote_json=? WHERE request_id=? AND (remote_json IS NULL OR json_extract(remote_json,'$.revision')<=?)")
    .bind(JSON.stringify(request), stored.request_id, request.revision).run();
  stored.remote_json = JSON.stringify(request);
  return request;
}

function cachedRequest(stored: StoredRequest | null): ApprovalRequest | null {
  if (!stored?.remote_json) return null;
  try { const parsed = approvalReplySchema.safeParse({ ok: true, data: { request: JSON.parse(stored.remote_json) } }); return parsed.success && parsed.data.ok ? parsed.data.data.request : null; }
  catch { return null; }
}

/** Labels the people a reviewer sees first. Emails go to the primary owner and administrators only. */
const LABELLED_MEMBERS = 200;
async function labels(env: AuthEnv, actor: ApprovalBrowserActor, request: ApprovalRequest): Promise<Record<string, { name: string; email?: string }>> {
  const withEmail = actor.admin || actor.userId === request.snapshot.primaryOwnerId;
  const ids = [...new Set([request.requesterId, request.snapshot.primaryOwnerId, ...request.snapshot.adds.slice(0, LABELLED_MEMBERS),
    ...request.snapshot.removes.slice(0, LABELLED_MEMBERS), ...request.history.flatMap(event => event.actorId ? [event.actorId] : [])])];
  const people: Record<string, { name: string; email?: string }> = Object.create(null);
  const chunks: string[][] = [];
  for (let offset = 0; offset < ids.length; offset += 90) chunks.push(ids.slice(offset, offset + 90));
  const results = chunks.length ? await env.DB.batch(chunks.map(chunk =>
    env.DB.prepare(`SELECT id,substr(name,1,200) AS name,CASE WHEN length(email)<=254 THEN email ELSE NULL END AS email FROM "user" WHERE id IN (${chunk.map(() => "?").join(",")})`)
      .bind(...chunk))) : [];
  for (const result of results) for (const row of result.results as { id: string; name: string; email: string | null }[])
    people[row.id] = { name: row.name, ...(withEmail && row.email ? { email: row.email } : {}) };
  return people;
}

/** The browser never receives the execution permit or the decider's session reference. */
function browserRequest(request: ApprovalRequest): ApprovalRequest {
  const { permit: _permit, decision, ...rest } = request;
  return { ...rest, ...(decision ? { decision: { ...decision, assurance: { ...decision.assurance, sessionRef: "redacted" } } } : {}) };
}

async function view(env: AuthEnv, actor: ApprovalBrowserActor, groupId: string, stored: StoredRequest | null, request: ApprovalRequest | null,
  available: boolean, message?: string): Promise<GroupApprovalState> {
  const configuration = groupApprovalConfiguration(env, groupId), can = noActions();
  const receipt = stored ? await receiptFor(env, stored) : null;
  let held: Held | null = null;
  if (configuration.config) try { held = await heldSnapshot(env, groupId); } catch (error) { if (!message && error instanceof ApprovalRefusal) message = error.message; }
  const primary = await primaryOwner(env, groupId);
  const currentMatches = Boolean(held && (!request || await approvalActionDigest(configuration.config!.tenantId, configuration.config!.issuer, held.snapshot) === request.actionDigest));
  const independent = Boolean(primary && primary !== (request?.requesterId ?? actor.userId) &&
    !(request?.snapshot.adds ?? held?.snapshot.adds ?? []).includes(primary) && !(request?.snapshot.removes ?? held?.snapshot.removes ?? []).includes(primary));
  if (available && configuration.config) {
    can.submit = Boolean(held && held.snapshot.primaryOwnerId !== actor.userId && !held.snapshot.adds.includes(held.snapshot.primaryOwnerId) &&
      !held.snapshot.removes.includes(held.snapshot.primaryOwnerId) && (!request || terminal.has(request.state)));
    can.approve = Boolean(!stored?.closed_at && request?.state === "pending" && currentMatches && independent && primary === actor.userId && request.expiresAt > now());
    can.reject = can.approve;
    can.cancel = Boolean(request && ["pending", "approved"].includes(request.state) && (actor.userId === request.requesterId || actor.userId === primary));
    can.execute = Boolean(receipt ? request?.state !== "applied" : request?.permit && ["executing", "uncertain"].includes(request.state)
      ? true : !stored?.closed_at && request?.state === "approved" && currentMatches && independent &&
        primary === request.snapshot.primaryOwnerId && request.decision?.actorId === primary);
  }
  if (held && !request && !can.submit && !message) message = held.snapshot.primaryOwnerId === actor.userId
    ? "An administrator or secondary owner must submit this review so the primary owner can decide independently."
    : "The primary owner is part of the held change. Assign an independent primary owner before requesting approval.";
  if (stored?.closed_at && !message) message = "Nathan closed this source request. Its history is available; a new change needs a fresh review.";
  return { enabled: configuration.enabled, required: configuration.required, available, ...(message || configuration.message ? { message: message ?? configuration.message } : {}),
    request: request ? browserRequest(request) : null, can, ...(request ? { people: await labels(env, actor, request) } : {}),
    ...(receipt ? { receipt: { id: receipt.permit_id, acceptedAt: receipt.created_at, membershipVerified: false as const } } : {}) };
}

export async function groupApprovalState(env: AuthEnv, actor: ApprovalBrowserActor, input: unknown): Promise<GroupApprovalState> {
  const parsed = groupApprovalQuery.safeParse(input);
  if (!parsed.success) throw new ApprovalRefusal("Invalid approval query", 400, "validation_failed");
  const { id: groupId, requestId } = parsed.data;
  await assertAccess(env, actor, groupId);
  const configuration = groupApprovalConfiguration(env, groupId);
  const stored = await storedRequest(env, groupId, requestId);
  if (requestId && !stored) throw new ApprovalRefusal("Approval request not found", 404, "not_found");
  let request = cachedRequest(stored), available = Boolean(configuration.config), message = configuration.message;
  if (stored && configuration.config) try { request = await bridge(env, configuration.config, stored, "read"); }
  catch (error) {
    const unconfirmed = !stored.remote_json && error instanceof ApprovalRefusal && error.status === 404;
    available = unconfirmed;
    message = unconfirmed ? "The service confirms this submission is absent. An authorized requester can retry or replace it safely."
      : error instanceof ApprovalRefusal ? error.message : "Open Approval is unavailable";
  }
  return view(env, actor, groupId, stored, request, available, message);
}

async function createRequest(env: AuthEnv, actor: ApprovalBrowserActor, proof: ApprovalActorProof, config: OpenApprovalConfiguration, groupId: string, fingerprint?: string) {
  const held = await heldSnapshot(env, groupId);
  if (fingerprint !== held.snapshot.fingerprint) throw new ApprovalRefusal("The held change has changed; refresh it before submitting");
  if (held.snapshot.primaryOwnerId === actor.userId) throw new ApprovalRefusal("An administrator or secondary owner must submit this review so the primary owner can decide independently");
  if ([...held.snapshot.adds, ...held.snapshot.removes].includes(held.snapshot.primaryOwnerId)) throw new ApprovalRefusal("The primary owner is part of the held change; assign an independent primary owner first");
  const digest = await approvalActionDigest(config.tenantId, config.issuer, held.snapshot);
  const previous = await storedRequest(env, groupId);
  let confirmedAbsent = false;
  if (previous) try {
    const remote = await bridge(env, config, previous, "read");
    if (!terminal.has(remote.state)) {
      if (!previous.closed_at && previous.requester_id === actor.userId && previous.action_digest === digest && remote.state === "pending")
        return { stored: previous, request: remote };
      throw new ApprovalRefusal("This group already has an open approval request. Finish or cancel it first.");
    }
  } catch (error) {
    if (!(error instanceof ApprovalRefusal) || error.status !== 404 || previous.remote_json) throw error;
    confirmedAbsent = true;
  }
  let stored: StoredRequest;
  if (previous && confirmedAbsent && !previous.closed_at && previous.expires_at > now() && previous.requester_id === actor.userId && previous.action_digest === digest) {
    stored = previous;
  } else {
    const submissionId = crypto.randomUUID(), requestId = await approvalRequestId(config.tenantId, config.issuer, groupId, digest, submissionId), expiresAt = now() + 86400;
    stored = { request_id: requestId, submission_id: submissionId, group_id: groupId, action_digest: digest, snapshot_json: JSON.stringify(held.snapshot), requester_id: actor.userId,
      expires_at: expiresAt, remote_json: null, created_at: now(), closed_at: null, closed_reason: null };
    const statements = guardedGroupStatements([snapshotAssertion(held), groupActorAssertion(env, actor, groupId, false), proofAssertion(actor, proof),
      { sql: previous ? "EXISTS(SELECT 1 FROM nathan_open_approval_groups WHERE group_id=? AND request_id=?)" : "NOT EXISTS(SELECT 1 FROM nathan_open_approval_groups WHERE group_id=?)",
        params: previous ? [groupId, previous.request_id] : [groupId] },
      ...(previous && confirmedAbsent ? [{ sql: "EXISTS(SELECT 1 FROM nathan_open_approval_requests WHERE request_id=? AND remote_json IS NULL)", params: [previous.request_id] }] : [])], [
      ...(previous && confirmedAbsent ? [
        { sql: "UPDATE nathan_open_approval_requests SET closed_at=unixepoch(),closed_reason='unconfirmed_replaced' WHERE request_id=?", params: [previous.request_id] },
        auditStatement(actor.userId, "open_approval_close", previous.request_id, "unconfirmed_replaced")
      ] : []),
      { sql: "INSERT INTO nathan_open_approval_requests(request_id,submission_id,group_id,action_digest,snapshot_json,requester_id,expires_at) VALUES (?,?,?,?,?,?,?)",
        params: [requestId, submissionId, groupId, digest, stored.snapshot_json, actor.userId, expiresAt] },
      { sql: "INSERT INTO nathan_open_approval_groups(group_id,request_id) VALUES (?,?) ON CONFLICT(group_id) DO UPDATE SET request_id=excluded.request_id,updated_at=unixepoch()", params: [groupId, requestId] },
      auditStatement(actor.userId, "open_approval_submit", requestId, "prepared")
    ]);
    try { await env.DB.batch(statements.map(statement => env.DB.prepare(statement.sql).bind(...statement.params))); }
    catch { throw new ApprovalRefusal("The held change or request changed while submitting; refresh before retrying"); }
  }
  const request = await bridge(env, config, stored, "create", { submissionId: stored.submission_id, idempotencyKey: stored.request_id,
    actionDigest: stored.action_digest, snapshot: JSON.parse(stored.snapshot_json), actor: proof, expiresAt: stored.expires_at });
  return { stored, request };
}

async function resultRecord(env: AuthEnv, config: OpenApprovalConfiguration, stored: StoredRequest, permit: ApprovalPermit, result: "applied" | "uncertain" | "stale", receipt?: Receipt) {
  return bridge(env, config, stored, "record-result", { idempotencyKey: await approvalSha256(JSON.stringify([permit.id, "result", result])), actionDigest: stored.action_digest, permitId: permit.id,
    result, ...(receipt ? { receiptId: receipt.permit_id } : {}), reason: result === "applied"
      ? "Nathan accepted the held approval. Effective membership has not been independently verified."
      : result === "stale" ? "The held change, current authority, or execution permit no longer matches. No receipt was consumed."
      : "Nathan has no confirmed receipt yet. Retry reconciliation before requesting another execution." });
}

/** Close the source request before reporting stale, so another in-flight executor cannot apply it later. */
async function closeStaleRequest(env: AuthEnv, actor: ApprovalBrowserActor, config: OpenApprovalConfiguration, stored: StoredRequest, permit: ApprovalPermit) {
  const statements = guardedGroupStatements([
    groupActorAssertion(env, actor, stored.group_id, false),
    { sql: "NOT EXISTS(SELECT 1 FROM nathan_open_approval_receipts WHERE request_id=?)", params: [stored.request_id] }
  ], [
    { sql: "UPDATE nathan_open_approval_requests SET closed_at=coalesce(closed_at,unixepoch()),closed_reason=coalesce(closed_reason,'stale') WHERE request_id=? AND action_digest=?",
      params: [stored.request_id, stored.action_digest] },
    auditStatement(actor.userId, "open_approval_close", stored.request_id, "stale")
  ]);
  try { await env.DB.batch(statements.map(statement => env.DB.prepare(statement.sql).bind(...statement.params))); }
  catch {
    const receipt = await receiptFor(env, stored);
    if (receipt) return resultRecord(env, config, stored, permit, "applied", receipt);
    throw new ApprovalRefusal("The execution could not be reconciled. Refresh and retry.", 503, "unavailable");
  }
  stored.closed_at = now(); stored.closed_reason = "stale";
  return resultRecord(env, config, stored, permit, "stale");
}

async function executeRequest(env: AuthEnv, actor: ApprovalBrowserActor, proof: ApprovalActorProof, config: OpenApprovalConfiguration, stored: StoredRequest, request: ApprovalRequest, revision: number) {
  // A committed receipt is authoritative even after the native pending row disappeared or the permit expired.
  let receipt = await receiptFor(env, stored);
  if (receipt) {
    if (!request.permit || request.permit.id !== receipt.permit_id) throw new ApprovalRefusal("The stored receipt does not match the approval permit");
    if (request.state === "applied") return request;
    return resultRecord(env, config, stored, request.permit, "applied", receipt);
  }
  const primary = await primaryOwner(env, stored.group_id);
  const authorizedApprover = request.decision?.decision === "approve" && primary && primary === request.decision.actorId && primary === request.snapshot.primaryOwnerId &&
    primary !== request.requesterId && ![...request.snapshot.adds, ...request.snapshot.removes].includes(primary);
  // Existing uncertain executions always have an authorized reconciliation route. This path may
  // close stale work but cannot create a new effect from an expired permit or changed authority.
  if (request.permit) {
    let matches = false;
    try { const held = await heldSnapshot(env, stored.group_id); matches = await approvalActionDigest(config.tenantId, config.issuer, held.snapshot) === stored.action_digest; }
    catch (error) {
      if (!(error instanceof ApprovalRefusal)) throw new ApprovalRefusal("The current held change could not be read. Retry reconciliation.", 503, "unavailable");
    }
    if (stored.closed_at || !authorizedApprover || !matches || request.permit.expiresAt <= now() || stored.expires_at <= now())
      return closeStaleRequest(env, actor, config, stored, request.permit);
  }
  if (stored.closed_at) throw new ApprovalRefusal("This source request was closed; submit a fresh review");
  if (!authorizedApprover)
    throw new ApprovalRefusal("The independent approving primary owner is no longer authorized");
  if (request.revision !== revision) throw new ApprovalRefusal("The approval request changed; refresh it before applying");
  const key = await approvalSha256(JSON.stringify([stored.request_id, "claim", revision, actor.userId]));
  request = await bridge(env, config, stored, "claim-execution", { idempotencyKey: key, expectedRevision: revision, actionDigest: stored.action_digest, actor: proof, currentPrimaryOwnerId: primary });
  const permit = request.permit;
  if (!permit) throw new ApprovalRefusal("Open Approval did not return an execution permit", 503, "unavailable");
  try {
    validatePermit(config, stored, request, permit, true);
    const held = await heldSnapshot(env, stored.group_id);
    if (await approvalActionDigest(config.tenantId, config.issuer, held.snapshot) !== stored.action_digest) throw new ApprovalRefusal("The held change has changed since approval");
    const accepted = JSON.stringify({ requestId: stored.request_id, permitId: permit.id, actionDigest: stored.action_digest, outcome: "accepted", membershipVerified: false });
    const result = await executeHeldUnfreeze(env, { userId: permit.approverId, admin: false }, {
      group: stored.group_id, fingerprint: request.snapshot.fingerprint, confirm: "CONFIRM UNFREEZE " + stored.group_id
    }, {
      expected: { evalSeq: held.evalSeq, approvalSeq: held.approvalSeq, ruleVersion: held.snapshot.ruleVersion, fingerprint: held.snapshot.fingerprint,
        addsJson: held.addsJson, removesJson: held.removesJson }, deferEvaluation: true,
      assertions: [snapshotAssertion(held), groupActorAssertion(env, actor, stored.group_id, false), proofAssertion(actor, proof),
        { sql: `EXISTS(SELECT 1 FROM nathan_group_owners o JOIN "user" u ON u.id=o.user_id WHERE o.group_id=? AND o.user_id=?
          AND o.role='primary' AND u.emailVerified=1 AND ${ACTIVE_GROUP_ACCOUNT})`, params: [stored.group_id, permit.approverId] },
        { sql: "? > unixepoch() AND ? > unixepoch()", params: [permit.expiresAt, stored.expires_at] },
        { sql: "NOT EXISTS(SELECT 1 FROM nathan_open_approval_receipts WHERE permit_id=? OR request_id=?)", params: [permit.id, stored.request_id] },
        { sql: "EXISTS(SELECT 1 FROM nathan_open_approval_requests WHERE request_id=? AND action_digest=? AND closed_at IS NULL)", params: [stored.request_id, stored.action_digest] }],
      statements: [
        { sql: "INSERT INTO nathan_open_approval_receipts(permit_id,request_id,group_id,action_digest,approver_id,executor_id,result_json) VALUES (?,?,?,?,?,?,?)",
          params: [permit.id, stored.request_id, stored.group_id, stored.action_digest, permit.approverId, actor.userId, accepted] },
        auditStatement(actor.userId, "open_approval_execute", stored.request_id + ":" + permit.id, "accepted")
      ]
    });
    if (!result.changed) throw new ApprovalRefusal("No held approval was accepted; refresh the group");
  } catch (error) {
    receipt = await receiptFor(env, stored);
    if (receipt) return resultRecord(env, config, stored, permit, "applied", receipt);
    const definite = error instanceof ApprovalRefusal;
    if (definite) await closeStaleRequest(env, actor, config, stored, permit).catch(() => {});
    else await resultRecord(env, config, stored, permit, "uncertain").catch(() => {});
    throw new ApprovalRefusal(definite ? error.message : "Nathan did not confirm execution. Retry to reconcile before taking further action.");
  }
  receipt = await receiptFor(env, stored);
  if (!receipt) throw new ApprovalRefusal("Nathan did not confirm a receipt; retry reconciliation", 503, "unavailable");
  return resultRecord(env, config, stored, permit, "applied", receipt);
}

export async function applyGroupApproval(env: AuthEnv, actor: ApprovalBrowserActor, input: unknown): Promise<GroupApprovalState> {
  const parsed = groupApprovalInput.safeParse(input);
  if (!parsed.success) throw new ApprovalRefusal("Invalid approval command", 400, "validation_failed");
  const body = parsed.data;
  await assertAccess(env, actor, body.group);
  const configuration = groupApprovalConfiguration(env, body.group), config = configuration.config;
  if (!config) throw new ApprovalRefusal(configuration.message ?? "Open Approval is not enabled for this group", 503, "unavailable");
  const proof = await actorProof(env, actor, config.issuer);
  let stored: StoredRequest | null = null, request: ApprovalRequest | null = null;
  try {
    if (body.action === "submit") ({ stored, request } = await createRequest(env, actor, proof, config, body.group, body.fingerprint));
    else {
      if (!body.requestId || !body.revision) throw new ApprovalRefusal("Choose the current approval request and revision", 400, "validation_failed");
      stored = await storedRequest(env, body.group, body.requestId);
      if (!stored) throw new ApprovalRefusal("Approval request not found", 404, "not_found");
      request = await bridge(env, config, stored, "read");
      if (body.action === "execute") request = await executeRequest(env, actor, proof, config, stored, request, body.revision);
      else {
        if (request.revision !== body.revision) throw new ApprovalRefusal("The approval request changed; refresh it before deciding");
        const primary = await primaryOwner(env, body.group);
        if (body.action !== "cancel") {
          if (stored.closed_at) throw new ApprovalRefusal("This source request is closed; submit a fresh review");
          const held = await heldSnapshot(env, body.group);
          if (await approvalActionDigest(config.tenantId, config.issuer, held.snapshot) !== stored.action_digest) throw new ApprovalRefusal("The held change has changed since submission");
          if (primary !== actor.userId || primary !== request.snapshot.primaryOwnerId || actor.userId === request.requesterId ||
              [...request.snapshot.adds, ...request.snapshot.removes].includes(actor.userId))
            throw new ApprovalRefusal("Only the independent current primary owner can decide this request", 403, "not_admin");
        } else if (actor.userId !== request.requesterId && actor.userId !== primary)
          throw new ApprovalRefusal("Only the requester or reviewing primary owner can cancel this request", 403, "not_admin");
        const idempotencyKey = await approvalSha256(JSON.stringify([request.id, body.action, body.revision, actor.userId]));
        request = await bridge(env, config, stored, body.action === "cancel" ? "cancel" : "decide", {
          idempotencyKey, expectedRevision: body.revision, actionDigest: stored.action_digest, actor: proof, currentPrimaryOwnerId: primary,
          ...(body.action === "cancel" ? {} : { decision: body.action }), ...(body.reason ? { reason: body.reason } : {})
        });
      }
    }
    await audit(env, actor.userId, "open_approval_" + body.action, stored!.request_id, "succeeded");
    return view(env, actor, body.group, stored, request, true);
  } catch (error) {
    await audit(env, actor.userId, "open_approval_" + body.action, stored?.request_id ?? body.group, "rejected").catch(() => {});
    // A durable receipt remains visible even if remote acknowledgment failed; never run the mutation twice.
    if (stored && await receiptFor(env, stored)) return view(env, actor, body.group, stored, cachedRequest(stored), true,
      "Nathan accepted the held approval. Retry acknowledgment to update Open Approval; effective membership is not independently verified.");
    if (error instanceof ApprovalRefusal) throw error;
    throw new ApprovalRefusal("The approval operation could not be completed; refresh before retrying", 503, "unavailable");
  }
}
