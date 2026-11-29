import { z } from "zod";
import { INVITATION_DAYS, normalizeEmail } from "../admission-policy.mjs";
import type { AuthEnv } from "../env";
import { audit } from "../admin-service";
import type { StudioRoute } from "./router";
import { rejected } from "./http";

const input = z.strictObject({
  source: z.literal("kanbanger"), database: z.uuid(), issuer: z.url().max(512),
  emails: z.array(z.string().max(254)).min(1).max(100),
  preview: z.string().regex(/^[a-f0-9]{64}$/).optional(),
});

const classify = `SELECT e.value AS email, CASE
  WHEN EXISTS (SELECT 1 FROM "user" u WHERE lower(u.email)=e.value) THEN 'account'
  WHEN EXISTS (SELECT 1 FROM nathan_invitations i WHERE i.email=e.value) THEN 'history'
  ELSE 'eligible' END AS status FROM json_each(?) e ORDER BY e.value`;
const restricted = "NOT EXISTS (SELECT 1 FROM nathan_admission_settings WHERE id='primary' AND mode='self-service')";

async function importBatch(env: AuthEnv, actor: string, body: z.infer<typeof input>) {
  const refuse = async (message: string) => {
    await audit(env, actor, "invitation_import", "kanbanger", "rejected");
    throw rejected(message);
  };
  const issuer = (env.NATHAN_APP_ORIGIN ?? new URL(env.NATHAN_ISSUER).origin) + "/api/auth";
  if (issuer !== body.issuer) return refuse("This export is for a different Nathan issuer.");
  if (!(await env.DB.prepare("SELECT 1 WHERE " + restricted).first())) return refuse("The invitation pilot requires invitation-only admission.");
  const emails = [...new Set(body.emails)].sort();
  if (emails.some(email => normalizeEmail(email) !== email)) return refuse("The export contains an invalid or noncanonical address.");
  const { results } = await env.DB.prepare(classify).bind(JSON.stringify(emails)).all<{email: string; status: string}>();
  const eligible = results.filter(r => r.status === "eligible").map(r => r.email);
  const summary = { eligible: eligible.length, accounts: results.filter(r => r.status === "account").length,
    invitationHistory: results.filter(r => r.status === "history").length };
  const bytes = new TextEncoder().encode(JSON.stringify([actor, issuer, body.database, results.map(r => [r.email, r.status])]));
  const digest = Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)), b => b.toString(16).padStart(2, "0")).join("");
  if (!body.preview) return { ...summary, preview: digest };
  if (body.preview !== digest) return refuse("The invitation plan changed. Preview the file again.");
  const candidates = JSON.stringify(eligible.map(email => ({ email, id: crypto.randomUUID(), auditId: crypto.randomUUID() })));
  // Recheck eligibility inside the write transaction. Even a revoked invitation
  // is a deliberate local decision and must survive import retries.
  const [insert] = await env.DB.batch([
    env.DB.prepare(`INSERT INTO nathan_invitations(id,email,created_by,expires_at)
      SELECT json_extract(e.value,'$.id'),json_extract(e.value,'$.email'),?,unixepoch()+? FROM json_each(?) e
      WHERE ${restricted} AND NOT EXISTS (SELECT 1 FROM "user" u WHERE lower(u.email)=json_extract(e.value,'$.email'))
      AND NOT EXISTS (SELECT 1 FROM nathan_invitations i WHERE i.email=json_extract(e.value,'$.email')) RETURNING id`)
      .bind(actor, INVITATION_DAYS.default * 86400, candidates),
    env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT json_extract(e.value,'$.auditId'),?,'invitation_import',i.id,'succeeded'
      FROM json_each(?) e JOIN nathan_invitations i ON i.id=json_extract(e.value,'$.id')`).bind(actor, candidates),
  ]);
  return { ...summary, created: insert.results.length };
}

export const kanbangerInvitations: StudioRoute = {
  method: "POST", path: "/admission/kanbanger", action: "admission.kanbanger-import", input, maxBytes: 65536,
  run: ({ env, actor }, body) => importBatch(env, actor, body),
  fallback: "Invitation import failed. Preview again before retrying.",
};
