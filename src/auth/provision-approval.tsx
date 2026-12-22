import { z } from "zod";
import { browserOrigin, managementEmail, type AuthEnv } from "./env.ts";
import { approver } from "./client-approval-page.ts";
import { STEP_UP_SECONDS } from "./client-approval.ts";
import { Decision, agentStepUpPage, outcomePage } from "./agents/pages.tsx";
import { optionsFor, verifyDecision, type Evidence, type Signer } from "./agents/decision.ts";
import { b64url, randomToken, sha256Hex } from "./agents/proofs.ts";
import { readBoundedText } from "./bounded-body.mjs";
import { constantTimeEqual } from "../shared/security.mjs";
import { ACTIVE_GROUP_ACCOUNT, groupActorAssertion } from "./groups/commit-guard.ts";
import { AuthLayout } from "../ui/layouts/AuthLayout.tsx";
import { renderPage } from "../ui/render.tsx";

export const PROVISION_PATH = "/approve/provision/";

type Target = { app: string; hostname: string; key: string; sub: string; revision: number; roles: string };

type Pending = Target & { nonce: string; digest: string; quorum: number; expires: number };

type Snapshot = { facts: string; email: string; previous: string; permissions: string; admins: number };

type Failure = { error: "identity_conflict" } | { error: "approval_required"; approvalUrl: string };

// One query is used to prepare the request, display it and guard each vote inside
// the mutation batch. Changing a signer, permission, grant or source revision
// invalidates all previous signatures, including a vote already in the ledger.
const snapshotSql = `WITH operators AS (
  SELECT u.id,u.email,g.grant_generation AS generation,
    (SELECT json_group_array(json_array(credentialID,publicKey)) FROM
      (SELECT credentialID,publicKey FROM passkey WHERE userId=u.id ORDER BY credentialID)) AS keys
  FROM user u LEFT JOIN nathan_admin_grants g ON g.user_id=u.id AND g.enabled=1 AND g.email=lower(u.email)
  WHERE u.emailVerified=1 AND u.role='admin' AND ${ACTIVE_GROUP_ACCOUNT}
    AND (g.user_id IS NOT NULL OR (lower(u.email) IN (SELECT value FROM json_each(?7))
      AND EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.state='complete'
        AND b.admin_user_id=u.id AND b.admin_email=lower(u.email))))
  ORDER BY u.id
), wanted AS (
  SELECT r.key,r.privileged,p.permission_key FROM nathan_rbac_roles r
  LEFT JOIN nathan_rbac_role_permissions p ON p.app_id=r.app_id AND p.role_key=r.key
  WHERE r.app_id=?1 AND r.key IN (SELECT value FROM json_each(?6)) ORDER BY r.key,p.permission_key
), state AS (
  SELECT s.email,s.grant_revision,s.desired_roles AS previous,
    (SELECT json_group_array(json_array(key,privileged,permission_key)) FROM wanted) AS permissions,
    (SELECT json_group_array(json_array(id,role_key,created_by)) FROM
      (SELECT id,role_key,created_by FROM nathan_rbac_grants WHERE app_id=?1 AND principal_type='user'
        AND principal_id=?4 ORDER BY id)) AS grants,
    (SELECT json_group_array(json_array(id,email,generation,keys)) FROM operators) AS operators,
    (SELECT count(*) FROM operators) AS admins
  FROM nathan_app_provision_subjects s JOIN nathan_app_provisions b ON b.user_id=s.user_id
  WHERE s.app_id=?1 AND s.hostname=?2 AND s.external_id_hash=?3 AND s.user_id=?4 AND s.grant_revision<?5
    AND b.erased_revision IS NULL AND lower(s.email) NOT IN (SELECT value FROM json_each(?7))
    AND NOT EXISTS(SELECT 1 FROM nathan_admin_grants g WHERE g.enabled=1 AND g.email=lower(s.email))
    AND EXISTS(SELECT 1 FROM wanted WHERE key='platform_admin' OR privileged=1)
    AND NOT EXISTS(SELECT 1 FROM json_each(?6) w WHERE NOT EXISTS(SELECT 1 FROM wanted WHERE key=w.value))
    AND NOT EXISTS(SELECT 1 FROM nathan_provision_requests r WHERE r.app_id=?1 AND r.user_id=?4 AND r.revision>?5)
)
SELECT email,previous,permissions,admins,
  json_array(?1,?2,?3,?4,?5,?6,email,grant_revision,previous,permissions,grants,operators) AS facts FROM state`;

function parameters(env: AuthEnv, target: Target) {
  const operators = (env.NATHAN_ADMIN_EMAILS ?? "").split(",").map(s => s.trim().toLowerCase()).filter(Boolean);

  return [target.app, target.hostname, target.key, target.sub, target.revision, target.roles, JSON.stringify(operators)];
}

async function mac(env: AuthEnv, purpose: string, ...values: string[]) {
  const encoder = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", encoder.encode(env.BETTER_AUTH_SECRET), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const data = JSON.stringify(["nathan.provision.v1", env.NATHAN_ISSUER, purpose, ...values]);

  return b64url(new Uint8Array(await crypto.subtle.sign("HMAC", key, encoder.encode(data))));
}

const fingerprint = (facts: string, quorum: number) => sha256Hex(JSON.stringify(["nathan.provision.grants.v1", facts, quorum]));

/** Only the trusted binding reaches this function, never an HTTP client. The
 * nonce allows exact retries without storing an approval URL in D1. */
export async function requestProvisionApproval(env: AuthEnv, target: Target): Promise<Failure> {
  const db = env.DB;
  const { app, sub, key, roles, revision } = target;
  const args = parameters(env, target);
  const snapshot = await db.prepare(snapshotSql).bind(...args).first<Snapshot>();

  if (!snapshot) return { error: "identity_conflict" };
  const nonce = randomToken("");
  const token = await mac(env, "token", nonce);
  const quorum = snapshot.admins > 1 ? 2 : 1;
  const digest = await fingerprint(snapshot.facts, quorum);

  const [, , , current] = await db.batch([
    db.prepare("DELETE FROM nathan_provision_requests WHERE expires_at<=unixepoch()"),
    db.prepare("INSERT INTO nathan_provision_requests(app_id,user_id,external_id_hash,revision,roles,token_digest,nonce,request_digest,quorum,expires_at) " +
      "SELECT ?1,?4,?3,?5,?6,?8,?9,?10,?11,unixepoch()+600 FROM (" + snapshotSql + ") WHERE facts=?12 ON CONFLICT DO NOTHING")
      .bind(...args, await sha256Hex(token), nonce, digest, quorum, snapshot.facts),
    db.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'app_grants_request',?,'pending' WHERE changes()=1")
      .bind(crypto.randomUUID(), "app-provision:" + app, digest),
    db.prepare("SELECT nonce,token_digest FROM nathan_provision_requests WHERE app_id=? AND user_id=? AND external_id_hash=? " +
      "AND revision=? AND roles=? AND request_digest=? AND state='pending' AND expires_at>unixepoch()")
      .bind(app, sub, key, revision, roles, digest)
  ]);

  const row = z.object({ nonce: z.string(), token_digest: z.string() }).safeParse(current.results[0]).data;

  if (!row) return { error: "identity_conflict" };
  const link = await mac(env, "token", row.nonce);

  if (await sha256Hex(link) !== row.token_digest) return { error: "identity_conflict" };

  return { error: "approval_required", approvalUrl: browserOrigin(env) + PROVISION_PATH + link };
}

async function commit(env: AuthEnv, who: Signer, token: string, row: Pending, snapshot: Snapshot, proof: Evidence) {
  const db = env.DB;
  const auditId = crypto.randomUUID();
  const actor = groupActorAssertion(env, { userId: who.userId, admin: true }, "");
  const args = parameters(env, row);

  const vote = db.prepare(`INSERT INTO nathan_provision_votes(token_digest,user_id,credential_id,key_digest,challenge,decision)
    SELECT r.token_digest,k.userId,k.credentialID,?8,?9,?10 FROM nathan_provision_requests r
    JOIN passkey k ON k.userId=?11 AND k.credentialID=?12 AND k.publicKey=?13 AND k.counter=?14
    JOIN nathan_admin_assurance v ON v.user_id=k.userId AND v.session_id=?15 AND v.method='passkey' AND v.verified_at=?16
    JOIN session s ON s.id=v.session_id AND s.userId=v.user_id
    WHERE r.token_digest=?17 AND r.request_digest=?18 AND r.state='pending' AND r.expires_at>unixepoch()
      AND r.app_id=?1 AND r.user_id=?4 AND r.external_id_hash=?3 AND r.roles=?6 AND r.revision=?5 AND r.quorum=?19
      AND ?20 BETWEEN max(r.created_at,unixepoch()-180) AND unixepoch()
      AND v.verified_at BETWEEN unixepoch()-?21 AND unixepoch()
      AND CASE WHEN typeof(s.expiresAt)='integer' THEN s.expiresAt ELSE unixepoch(s.expiresAt) END>unixepoch()
      AND EXISTS(SELECT 1 FROM (${snapshotSql}) WHERE facts=?22) AND ${actor.sql}
    ON CONFLICT DO NOTHING`).bind(...args, await sha256Hex(proof.key), proof.challenge, proof.choice, who.userId, proof.credential,
      proof.key, proof.counter, who.sessionId, who.verifiedAt, token, proof.requestDigest, row.quorum, proof.issued, STEP_UP_SECONDS,
      snapshot.facts, ...actor.params);

  const [, audit] = await db.batch([
    vote,
    db.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'app_grants_decision',?," +
      "CASE WHEN ?='deny' THEN 'denied' WHEN (SELECT count(*) FROM nathan_provision_votes WHERE token_digest=? AND decision='approve')>=? " +
      "THEN 'approved' ELSE 'pending' END WHERE changes()=1 RETURNING outcome")
      .bind(auditId, who.userId, row.digest + " credential=" + proof.credential, proof.choice, token, row.quorum),
    db.prepare("UPDATE passkey SET counter=? WHERE userId=? AND credentialID=? AND EXISTS(SELECT 1 FROM nathan_security_audit WHERE id=?)")
      .bind(proof.nextCounter, who.userId, proof.credential, auditId),
    db.prepare("UPDATE nathan_provision_requests SET state=(SELECT outcome FROM nathan_security_audit WHERE id=?1) " +
      "WHERE token_digest=?2 AND EXISTS(SELECT 1 FROM nathan_security_audit WHERE id=?1)").bind(auditId, token)
  ]);

  return z.object({ outcome: z.enum(["approved", "pending", "denied"]) }).safeParse(audit.results[0]).data?.outcome;
}

const unavailable = () => outcomePage("Approval unavailable", "This request expired, changed or was already decided.", false, 410);
const refused = () => outcomePage("Request refused", "Open the link again and confirm with your administrator passkey.", false, 403);

export async function handleProvisionApproval(request: Request, env: AuthEnv, auth: Parameters<typeof approver>[2]): Promise<Response> {
  const url = new URL(request.url);
  const link = url.pathname.slice(PROVISION_PATH.length);
  // Only the authenticated management ingress can set this symbol. It has
  // already validated both dedicated origins and bound the operator cookie.
  const origin = browserOrigin(env);

  if (!env[managementEmail] || !env.NATHAN_APP_ID || !env.NATHAN_APP_ORIGIN || env.NATHAN_ADMIN_ORIGIN !== undefined ||
      origin !== url.origin || env.NATHAN_INSTALL_ACTIVE !== "true" ||
      !/^[A-Za-z0-9_-]{43}$/.test(link)) return new Response(null, { status: 404 });

  if (!["GET", "POST"].includes(request.method)) return new Response(null, { status: 405 });

  if (request.method === "POST" && (request.headers.get("Origin") !== origin || request.headers.get("Sec-Fetch-Site") === "cross-site"
    || request.headers.get("Content-Type")?.split(";")[0].trim() !== "application/x-www-form-urlencoded")) return refused();
  const who = await approver(request, env, auth);

  if (who.kind !== "ok") return who.kind === "step_up" && request.method === "GET"
    ? agentStepUpPage("review a privileged application role", "A provisioning application") : refused();
  const token = await sha256Hex(link);

  const row = await env.DB.prepare(
    "SELECT app_id AS app,user_id AS sub,external_id_hash AS key,revision,roles,nonce,request_digest AS digest,quorum,expires_at AS expires,? AS hostname " +
    "FROM nathan_provision_requests WHERE app_id=? AND token_digest=? AND state='pending' AND expires_at>unixepoch() " +
    "AND NOT EXISTS(SELECT 1 FROM nathan_provision_votes WHERE token_digest=? AND user_id=?)"
  ).bind(new URL(env.NATHAN_APP_ORIGIN).hostname, env.NATHAN_APP_ID, token, token, who.userId).first<Pending>();

  if (!row) return unavailable();
  const snapshot = await env.DB.prepare(snapshotSql).bind(...parameters(env, row)).first<Snapshot>();

  if (!snapshot || await fingerprint(snapshot.facts, row.quorum) !== row.digest) return unavailable();
  const csrf = await mac(env, "csrf", who.sessionId, token, row.digest);

  if (request.method === "GET") {
    const options = await optionsFor(env, who, token, row.digest);
    const roles = z.array(z.string()).parse(JSON.parse(row.roles));
    const prior = z.array(z.string()).parse(JSON.parse(snapshot.previous));
    const permissions = z.array(z.tuple([z.string(), z.number(), z.string().nullable()])).parse(JSON.parse(snapshot.permissions));

    return renderPage(
      <AuthLayout title="Approve privileged access?">
        <p className="nathan-text">{row.app + " (" + row.hostname + ") requests revision " + row.revision + " for " + snapshot.email + " (" + row.sub + ")."}</p>
        <p className="nathan-text">{"Previously requested roles: " + (prior.join(", ") || "none")}</p>
        <p className="nathan-text">{"Replace with: " + roles.join(", ")}</p>
        <ul className="nathan-scope-list">{permissions.map(([role,flag,permission]) =>
          <li key={JSON.stringify([role, permission])}>{role + (flag || role === "platform_admin" ? " (privileged)" : "") + " — " + (permission ?? "no permissions")}</li>)}</ul>
        <p className="nathan-muted">{"Expires " + new Date(row.expires * 1000).toISOString() + ". Request " + row.digest}</p>
        <Decision options={options} csrf={csrf} action={url.pathname} approverEmail={who.email} approveLabel="Approve role change"
          note={row.quorum === 2 ? "Two different administrators must approve." : "One administrator must approve."} />
      </AuthLayout>,
      { title: "Approve privileged access?", islands: ["agent-decision"] }
    );
  }

  const raw = await readBoundedText(request, 16384);
  const input = new URLSearchParams(raw ?? "");

  if (!constantTimeEqual(csrf, input.get("csrf") ?? "")) return refused();
  const proof = await verifyDecision(env, who, token, row.digest, input);

  if (!proof) return refused();
  const result = await commit(env, who, token, row, snapshot, proof);

  if (result === "approved") return outcomePage("Roles updated", "The application role change was applied.", true);

  if (result === "pending") return outcomePage("Vote recorded", "A different administrator must also approve before access changes.", true, 202);

  if (result === "denied") return outcomePage("Request denied", "Access did not change.", true);

  return unavailable();
}
