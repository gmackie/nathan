import type { AuthEnv } from "./env";
import { sha256 } from "../gateway/crypto";
import { isSubjectId } from "../shared/policy.mjs";
import { isRecord, isText } from "../shared/security.mjs";
import { normalizeEmail } from "./admission-policy.mjs";

export type OwnerEnv = Pick<AuthEnv, "DB" | "NATHAN_ISSUER" | "NATHAN_ADMIN_EMAILS" |
  "NATHAN_BOOTSTRAP_REQUIRED" | "NATHAN_INSTALL_ACTIVE"> & {
  NATHAN_RUNWAY_OWNER_STAGE?: string;
  NATHAN_RUNWAY_OWNER_ISSUER?: string;
  NATHAN_RUNWAY_OWNER_SUBJECT?: string;
};

export type OwnerBinding = { authority: "openapproval"; stage: "staging" | "production"; issuer: string; subject: string };

export type OwnerRequest = { issuer: string; subject: string; challenge: string };

type OwnerResult = OwnerRequest & { eligible: boolean; revision: string };

function exactStrings(value: OwnerBinding | OwnerRequest, keys: string[]) {
  return isRecord(value) && Object.getPrototypeOf(value) === Object.prototype &&
    Reflect.ownKeys(value).length === keys.length &&
    keys.every(key => isText(Object.getOwnPropertyDescriptor(value, key)?.value));
}

// One statement, including the generation fence. Look for a second row without
// any publication, verification, activity, group or application filter.
const snapshot = `SELECT CAST(r.revision AS TEXT) AS generation, EXISTS (
  SELECT 1 FROM "user" u JOIN nathan_bootstrap_status b ON b.admin_user_id=u.id
  WHERE b.id='primary' AND b.state='complete' AND b.completed_at BETWEEN 1 AND unixepoch()
    AND u.id=? AND u.emailVerified=1 AND u.role='admin' AND coalesce(u.banned,0)=0
    AND b.admin_email=lower(u.email) AND b.admin_email IN (SELECT value FROM json_each(?))
    AND NOT EXISTS (SELECT 1 FROM nathan_scim_users s WHERE s.user_id=u.id AND
      (s.link_state<>'linked' OR s.active<>1 OR s.deleted<>0 OR s.scim_banned<>0))
    -- Unlink clears both user_id and linked_email. The same transaction records
    -- the subject in the short-lived change feed and in the retained audit.
    AND NOT EXISTS (SELECT 1 FROM nathan_rbac_changes c WHERE c.principal_type='user'
      AND c.principal_id=u.id AND c.kind='user.unlinked')
    -- Connection IDs cannot contain a colon. Match the entire subject after
    -- the first separator, even if the connection has since been removed.
    AND NOT EXISTS (SELECT 1 FROM nathan_security_audit a WHERE a.action='scim_user_unlink'
      AND a.outcome='succeeded' AND instr(a.target,':')>0
      AND substr(a.target,instr(a.target,':')+1)=u.id)
    AND NOT EXISTS (SELECT 1 FROM "user" LIMIT 1 OFFSET 1)
) AS eligible
FROM nathan_app_authz_revision r
WHERE r.id=1 AND typeof(r.revision)='integer' AND r.revision>=0
  AND 2=(SELECT count(*) FROM sqlite_schema WHERE type='trigger' AND tbl_name='user'
    AND name IN ('nathan_app_revision_user_insert','nathan_app_revision_user_delete'))`;

export async function checkRunwayOwner(env: OwnerEnv, props: OwnerBinding, input: OwnerRequest | null): Promise<OwnerResult> {
  try {
    const stage = env.NATHAN_RUNWAY_OWNER_STAGE;
    const origin = stage === "staging" ? "https://nathan-stg.gmac.io" : stage === "production" ? "https://id.gmac.io" : null;

    if (!origin || env.NATHAN_ISSUER !== origin || env.NATHAN_INSTALL_ACTIVE !== "true" ||
        env.NATHAN_BOOTSTRAP_REQUIRED !== "true" || env.NATHAN_RUNWAY_OWNER_ISSUER !== origin + "/api/auth" ||
        !exactStrings(props, ["authority", "stage", "issuer", "subject"]) ||
        props.authority !== "openapproval" || props.stage !== stage || props.issuer !== env.NATHAN_RUNWAY_OWNER_ISSUER ||
        props.subject !== env.NATHAN_RUNWAY_OWNER_SUBJECT || !isSubjectId(props.subject) || /\s/.test(props.subject) ||
        !input || !exactStrings(input, ["issuer", "subject", "challenge"]) ||
        input.issuer !== props.issuer || input.subject !== props.subject || !/^[0-9a-f]{64}$/.test(input.challenge))
      throw Error();

    const { issuer, subject, challenge } = input;
    const admins = env.NATHAN_ADMIN_EMAILS.split(",").map(normalizeEmail);

    if (admins.includes(null)) throw Error();

    const result = await env.DB.withSession("first-primary").prepare(snapshot)
      .bind(subject, JSON.stringify(admins)).all<{ generation: string; eligible: number }>();

    const [row] = result.results;
    const primary = result.meta?.served_by_primary;

    if (result.success !== true || (primary !== undefined && primary !== true) || result.results.length !== 1 ||
        !isText(row.generation) || !/^(0|[1-9][0-9]*)$/.test(row.generation) ||
        (row.eligible !== 0 && row.eligible !== 1)) throw Error();

    // Never round a SQLite integer through a JS number. Operation challenges
    // deliberately vary between reads of the same membership generation.
    const revision = await sha256(JSON.stringify(["nathan-runway-owner-v1", stage, issuer, subject, row.generation]));

    return { issuer, subject, challenge, eligible: row.eligible === 1, revision };
  } catch {
    // Never disclose directory state, pins or database diagnostics over RPC.
    throw Error("Runway owner check unavailable");
  }
}
