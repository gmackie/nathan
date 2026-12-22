import { managementEmail, type AuthEnv } from "../env.ts";

export type GroupStatement = { sql: string; params: unknown[] };
export type GroupAssertion = { sql: string; params: unknown[] };

/** Each assertion is evaluated inside the mutation's D1 transaction, and aborts it on failure. */
export function guardedGroupStatements(assertions: GroupAssertion[], statements: GroupStatement[]): GroupStatement[] {
  const ids = assertions.map(() => crypto.randomUUID());
  return [
    ...assertions.map((condition, i) => ({
      sql: "INSERT INTO nathan_group_operation_assertions(id,valid) VALUES (?,CASE WHEN (" + condition.sql + ") THEN 1 ELSE 0 END)",
      params: [ids[i], ...condition.params]
    })),
    ...statements,
    ...ids.map(id => ({ sql: "DELETE FROM nathan_group_operation_assertions WHERE id=?", params: [id] }))
  ];
}

export const ACTIVE_GROUP_ACCOUNT = `ifnull(u.banned,0) NOT IN (1,'1') AND NOT EXISTS
  (SELECT 1 FROM nathan_scim_users d WHERE d.user_id=u.id AND d.link_state='deprovisioned' AND d.override_cause IS NULL)`;

/** Mirrors the local principal grant decision in SQL, so revocation cannot race execution. */
export function groupActorAssertion(env: AuthEnv, actor: { userId: string; admin: boolean }, groupId: string, primary = true): GroupAssertion {
  if (!actor.admin) return {
    sql: `EXISTS(SELECT 1 FROM "user" u JOIN nathan_group_owners o ON o.user_id=u.id
      WHERE u.id=? AND o.group_id=? ${primary ? "AND o.role='primary'" : ""} AND ${ACTIVE_GROUP_ACCOUNT})`,
    params: [actor.userId, groupId]
  };
  const allowlist = (env.NATHAN_ADMIN_EMAILS ?? "").split(",").map(email => email.trim().toLowerCase()).filter(Boolean);
  const required = env.NATHAN_BOOTSTRAP_REQUIRED === "true" ? 1 : 0;
  return {
    sql: `EXISTS(SELECT 1 FROM "user" u WHERE u.id=? AND u.emailVerified=1 AND u.role='admin' AND ${ACTIVE_GROUP_ACCOUNT}
      AND (?='' OR lower(trim(u.email))=?) AND CASE
      WHEN lower(trim(u.email)) IN (SELECT value FROM json_each(?)) AND
        (?=0 OR EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=u.id
          AND b.admin_email=lower(trim(u.email)) AND b.state<>'pending'))
      THEN (?=0 OR EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=u.id
        AND b.admin_email=lower(trim(u.email)) AND b.state='complete'))
      ELSE EXISTS(SELECT 1 FROM nathan_admin_grants g WHERE g.user_id=u.id AND g.email=lower(trim(u.email)) AND g.enabled=1) END)`,
    params: [actor.userId, env[managementEmail] ?? "", env[managementEmail] ?? "", JSON.stringify(allowlist), required, required]
  };
}
