import test from "node:test";
import assert from "node:assert/strict";
import { mkdir } from "node:fs/promises";
import { pathToFileURL } from "node:url";
import { build } from "esbuild";

await mkdir(".nathan/test-ui", { recursive: true });
const outfile = ".nathan/test-ui/open-approval-ui.mjs";
await build({ entryPoints: ["tests/fixtures/open-approval-ui.tsx"], outfile, bundle: true, platform: "node", format: "esm", jsx: "automatic",
  packages: "external", logLevel: "error", logOverride: { "module-level-directive": "silent" } });
const ui = await import(pathToFileURL(outfile).href + "?" + Date.now());
const requestId = "nhc_" + "a".repeat(64);
const request = state => ({ id: requestId, submissionId: "submission-1", tenantId: "test", issuer: "https://login.example.test",
  groupId: "engineering", revision: 3, state, actionDigest: "b".repeat(64), requesterId: "requester", createdAt: 1796600000,
  updatedAt: 1796600030, expiresAt: 1796686400,
  snapshot: { groupId: "engineering", groupName: "Engineering", kind: "rule", source: "studio", ruleVersion: 4,
    fingerprint: "fingerprint", adds: ["new-person"], removes: ["former-person"], memberCount: 12, membersHash: "c".repeat(64), primaryOwnerId: "owner" },
  decision: { decision: "approve", actorId: "owner", at: 1796600030, reason: "Reviewed against the roster",
    assurance: { method: "passkey", profile: "nathan-recent-passkey-v1", userVerification: "unknown", assuredAt: 1796600000, sessionRef: "d".repeat(64) } },
  history: [{ id: 1, type: "created", actorId: "requester", at: 1796600000 }, { id: 2, type: "approved", actorId: "owner", at: 1796600030 }]
});
const view = state => ({ enabled: true, required: true, available: true, request: request(state),
  people: { requester: { name: "Requesting admin" }, owner: { name: "Primary owner" }, "new-person": { name: "New person", email: "new@example.test" } },
  can: { submit: false, approve: false, reject: false, cancel: false, execute: true } });

test("approval and native acceptance remain distinct from verified membership or effective access", () => {
  const approved = ui.renderApproval(view("approved"));
  assert.match(approved, /Approved; ready for Nathan/);
  assert.match(approved, /The decision is recorded/);
  const applied = ui.renderApproval(view("applied"));
  assert.match(applied, /Membership evaluation may still be running/);
  assert.match(applied, /does not establish effective application access/);
  assert.doesNotMatch(applied, /MFA verified|AAL2|user verification confirmed/);
  const uncertain = ui.renderApproval(view("uncertain"));
  assert.match(uncertain, /checks Nathan&#x27;s stored receipt before attempting another execution/);
  const lostAck = view("executing");
  lostAck.receipt = { id: "permit-1", acceptedAt: 1796600031, membershipVerified: false };
  assert.match(ui.renderApproval(lostAck), /Nathan has already accepted this change/);
  assert.doesNotMatch(ui.renderApproval(lostAck), /The outcome has not been confirmed/);
});

test("shared request links pin the authorized surface, group, and durable request", () => {
  const owner = new URL(ui.approvalRecordLink(false, "engineering", requestId), "https://login.example.test");
  assert.equal(owner.pathname, "/groups");
  assert.equal(owner.hash, "#/groups/engineering");
  assert.equal(ui.approvalIdFromSearch(owner.search, "engineering"), requestId);
  assert.equal(ui.approvalIdFromSearch(owner.search, "other-group"), null);
  assert.equal(new URL(ui.approvalRecordLink(true, "engineering", requestId), owner).pathname, "/studio");
  const longestGroup = "g".repeat(80);
  assert.equal(ui.groupIdFromHash(new URL(ui.approvalRecordLink(false, longestGroup, requestId), owner).hash), longestGroup);
  for (const search of ["?approval=bad&approvalGroup=engineering", owner.search + "&approval=x", owner.search + "&approvalGroup=engineering"])
    assert.equal(ui.approvalIdFromSearch(search, "engineering"), null);
});

test("review renders exact IDs and bounded member pages while escaping directory labels and notes", () => {
  const data = view("approved"), hostile = '<img src=x onerror="alert(1)">';
  data.request.snapshot.adds = Array.from({ length: 51 }, (_, i) => "member-" + String(i).padStart(2, "0"));
  data.people["member-00"] = { name: hostile };
  data.request.decision.reason = hostile;
  data.request.history[1].reason = hostile;
  const html = ui.renderApproval(data).replaceAll("<!-- -->", "");
  assert.match(html, /Add \(51\)/);
  assert.match(html, /member-24/);
  assert.doesNotMatch(html, /member-25/);
  assert.match(html, /1–25 of 51/);
  assert.match(html, /&lt;img/);
  const tags = [];
  ui.rewriteTags(html, tag => tags.push(tag));
  assert.ok(!tags.some(tag => tag.name === "img" || tag.attributes.some(a => /^on/i.test(a.name))));
});

test("review confirmations bind the displayed revision and separate decision from execution", () => {
  const approval = ui.approvalConfirmation("approve", "Engineering", request("pending"));
  assert.match(approval.question, /revision 3/);
  assert.match(approval.question, /add 1 person and remove 1 person/);
  assert.match(approval.question, /applying the change is a separate action/);
  assert.equal(ui.approvalConfirmation("reject", "Engineering", request("pending")).destructive, true);
  const reconcile = ui.approvalConfirmation("execute", "Engineering", request("uncertain"));
  assert.equal(reconcile.confirmLabel, "Reconcile execution");
  assert.match(reconcile.question, /checks the recorded outcome first/);
});
