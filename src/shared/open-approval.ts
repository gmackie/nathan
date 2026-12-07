/** Nathan's narrow, private Open Approval bridge. IDs and snapshots are source-owned facts. */
export type ApprovalSnapshot = {
  groupId: string;
  groupName: string;
  kind: "rule" | "generated";
  source: "studio" | "legacy";
  ruleVersion: number;
  fingerprint: string;
  adds: string[];
  removes: string[];
  memberCount: number;
  membersHash: string;
  primaryOwnerId: string;
};

export type ApprovalActorProof = {
  subject: string;
  userId: string;
  sessionId: string;
  assuredAt: number;
  method: "passkey";
  assuranceProfile: "nathan-recent-passkey-v1";
  userVerification: "unknown";
};

export type ApprovalPermit = {
  id: string;
  requestId: string;
  requestRevision: number;
  actionDigest: string;
  approverId: string;
  approvedAt: number;
  expiresAt: number;
  tenantId: string;
  issuer: string;
  groupId: string;
  audience: "nathan.group.unfreeze";
};

export type ApprovalRequestState = "pending" | "approved" | "rejected" | "cancelled" | "expired" |
  "executing" | "applied" | "uncertain" | "stale";
export type ApprovalRequest = {
  id: string;
  submissionId: string;
  tenantId: string;
  issuer: string;
  groupId: string;
  revision: number;
  state: ApprovalRequestState;
  actionDigest: string;
  snapshot: ApprovalSnapshot;
  requesterId: string;
  createdAt: number;
  updatedAt: number;
  expiresAt: number;
  decision?: { decision: "approve" | "reject"; actorId: string; at: number; reason?: string;
    assurance: { method: "passkey"; profile: "nathan-recent-passkey-v1"; userVerification: "unknown"; assuredAt: number; sessionRef: string } };
  permit?: ApprovalPermit;
  result?: { result: "applied" | "uncertain" | "stale" | "rejected"; at: number; receiptId?: string; reason?: string };
  history: { id: number; type: "created" | "approved" | "rejected" | "cancelled" | "expired" | "execution_claimed" | "applied" | "uncertain" | "stale";
    actorId?: string; at: number; reason?: string }[];
};

export type GroupApprovalState = {
  enabled: boolean;
  required: boolean;
  available: boolean;
  message?: string;
  request: ApprovalRequest | null;
  receipt?: { id: string; acceptedAt: number; membershipVerified: false };
  people?: Record<string, { name: string; email?: string }>;
  can: { submit: boolean; approve: boolean; reject: boolean; cancel: boolean; execute: boolean };
};

export type GroupApprovalCommand = {
  group: string;
  action: "submit" | "approve" | "reject" | "cancel" | "execute";
  fingerprint?: string;
  requestId?: string;
  revision?: number;
  reason?: string;
};

export const OPEN_APPROVAL_MAX_SNAPSHOT_BYTES = 524_288;
export const OPEN_APPROVAL_MAX_BODY_BYTES = 1_048_576;

export async function approvalSha256(value: string): Promise<string> {
  return [...new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(value)))].map(byte => byte.toString(16).padStart(2, "0")).join("");
}

export function approvalActionDigest(tenantId: string, issuer: string, snapshot: ApprovalSnapshot): Promise<string> {
  return approvalSha256(JSON.stringify(["nathan-held-change/v1", tenantId, issuer, snapshot.groupId, snapshot.groupName,
    snapshot.kind, snapshot.source, snapshot.ruleVersion, snapshot.fingerprint, [...snapshot.adds].sort(), [...snapshot.removes].sort(),
    snapshot.memberCount, snapshot.membersHash, snapshot.primaryOwnerId]));
}

export function approvalRequestId(tenantId: string, issuer: string, groupId: string, actionDigest: string, submissionId: string): Promise<string> {
  return approvalSha256(JSON.stringify(["nathan-held-request/v1", tenantId, issuer, groupId, actionDigest, submissionId])).then(hash => "nhc_" + hash);
}
