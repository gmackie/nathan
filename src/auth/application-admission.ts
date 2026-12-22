import { isRoleKey } from "../shared/policy.mjs";
import { normalizeEmail } from "./admission-policy.mjs";
import { audit } from "./admin-service";
import type { AuthEnv } from "./env";
import { appAdmissionInput } from "./studio-api/schemas";

export async function applicationAdmissionOverview(env: AuthEnv) {
  const [policies, invitations, privilegedRoles] = await env.DB.batch([
    env.DB.prepare("SELECT app_id AS app,mode,domains,updated_by AS updatedBy,updated_at AS updatedAt FROM nathan_app_admission ORDER BY app_id"),
    env.DB.prepare("SELECT id,app_id AS app,email,expires_at AS expiresAt,user_id AS userId,revoked_at AS revokedAt FROM nathan_app_invitations ORDER BY rowid DESC LIMIT 200"),
    env.DB.prepare("SELECT app_id AS app,key AS role FROM nathan_rbac_roles WHERE privileged=1 OR key='platform_admin' ORDER BY app_id,key")
  ]);

  return { policies: policies.results, invitations: invitations.results, privilegedRoles: privilegedRoles.results };
}

export async function changeApplicationAdmission(env: AuthEnv, body: Parameters<typeof appAdmissionInput.safeParse>[0], actor: string) {
  const result = appAdmissionInput.safeParse(body);

  const reject = async (target: string): Promise<never> => {
    await audit(env, actor, "app_admission_change", target, "rejected");
    throw Error("Invalid application admission operation or confirmation");
  };

  if (!result.success) return reject("invalid");
  const input = result.data;
  const db = env.DB;
  const app = input.app;
  const statements: D1PreparedStatement[] = [];
  const action = "app_admission_" + input.op.slice(4);
  const receipt = { app, id: input.op === "app-invite" ? crypto.randomUUID() : app };

  if (input.op === "app-policy") {
    const domains = input.domains.map(value => value.toLowerCase()).sort();

    if ((input.mode === "approved-domains") !== Boolean(domains.length) || domains.some(d => normalizeEmail("a@" + d) !== "a@" + d) ||
        domains.length !== new Set(domains).size || input.confirm !== ["CONFIRM APP ADMISSION", app, input.mode, ...domains].join(" ")) return reject(app);
    statements.push(db.prepare(
      "INSERT INTO nathan_app_admission(app_id,mode,domains,updated_by) SELECT id,?,?,? FROM nathan_applications WHERE id=? " +
      "ON CONFLICT(app_id) DO UPDATE SET mode=excluded.mode,domains=excluded.domains,updated_by=excluded.updated_by,updated_at=unixepoch()"
    ).bind(input.mode, JSON.stringify(domains), actor, app));
  } else if (input.op === "app-restrict-role") {
    if (!isRoleKey(input.role) || input.confirm !== ["CONFIRM RESTRICT ROLE", app, input.role].join(" ")) return reject(app);
    receipt.id = app + "/" + input.role;
    statements.push(db.prepare("UPDATE nathan_rbac_roles SET privileged=1,updated_at=unixepoch() WHERE app_id=? AND key=?")
      .bind(app, input.role));
  } else if (input.op === "app-invite") {
    const email = normalizeEmail(input.email);

    if (!email || input.confirm !== ["CONFIRM APP INVITE", app, email, input.days].join(" ")) return reject(app);
    statements.push(db.prepare(
      "INSERT INTO nathan_app_invitations(id,app_id,email,created_by,expires_at,user_id) " +
      "SELECT ?1,?2,?3,?4,unixepoch()+?5,(SELECT id FROM nathan_app_candidates WHERE email=?3) " +
      "FROM nathan_app_admission WHERE app_id=?2 AND mode='invite' ON CONFLICT DO NOTHING"
    ).bind(receipt.id, app, email, actor, input.days * 86400));
  } else {
    if (input.confirm !== ["CONFIRM APP REVOKE", app, input.id].join(" ")) return reject(app);
    receipt.id = input.id;
    statements.push(db.prepare("UPDATE nathan_app_invitations SET revoked_at=unixepoch() WHERE id=? AND app_id=? AND revoked_at IS NULL")
      .bind(input.id, app));
  }

  const auditId = crypto.randomUUID();

  const [changed] = await db.batch([
    ...statements,
    db.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,CASE changes() WHEN 1 THEN 'succeeded' ELSE 'rejected' END")
      .bind(auditId, actor, action, receipt.id),
    db.prepare("INSERT INTO nathan_rbac_changes(kind,app_id,actor) SELECT 'admission.changed',?,? " +
      "WHERE EXISTS(SELECT 1 FROM nathan_security_audit WHERE id=? AND outcome='succeeded')").bind(app, actor, auditId)
  ]);

  if (!changed.meta.changes) throw Error("Unknown application or unavailable invitation");

  return receipt;
}
