import { liveAdminSession } from "./email-sign-in-policy";
import {allowsAdminTotp, managementEmail, type AuthEnv} from "./env";
import { audit } from "./admin-service";
import { recentAdminTotp } from "./admin-totp";
import {effectiveAdminPolicy, managementAllowsTotp, type EffectiveAdminPolicy} from "./security-policy";
import { allowRequests } from "./request-limit";
import { ENROLLMENT_CODE_MAX_FAILURES, ENROLLMENT_GRANT_SECONDS, enrollmentCodeDigest } from "../shared/enrollment-code.mjs";

type BootstrapRow={
  cloudflare_user_id:string;admin_email:string;admin_user_id:string|null;
  state:"pending"|"identity_verified"|"authenticators_enrolled"|"complete";
  completed_at:number|null;
};
export type AdminEnrollment={
  configured:boolean;state:string;isInitialAdmin:boolean;
  passkeys:number;totpVerified:boolean;ready:boolean;requiresPasskeyRecovery:boolean;
  requiresFactorRecovery:boolean;pendingLegacyTotp:boolean;
  requirements:{passkey:boolean;totp:boolean;recentPasskey:boolean;stepUp:EffectiveAdminPolicy["stepUp"]};
  /** NATH-51: whether this session needs (code_required) or holds (granted) an operator enrollment code. */
  enrollmentCode:FirstFactorGate;
  warning:string;
};
async function row(env:AuthEnv):Promise<BootstrapRow|null>{
  return env.DB.prepare("SELECT cloudflare_user_id,admin_email,admin_user_id,state,completed_at FROM nathan_bootstrap_status WHERE id='primary' LIMIT 1")
    .first<BootstrapRow>();
}
async function enrollment(env:AuthEnv,userId:string) {
  const methods = await env.DB.prepare(`
    SELECT (SELECT count(*) FROM passkey WHERE userId=u.id) AS passkeys,
      COALESCE(u.twoFactorEnabled,0) AS enabled, count(f.id) AS factors,
      count(CASE WHEN f.verified=1 THEN 1 END) AS verified,
      count(f.id)-count(f.verified) AS legacy
    FROM user u LEFT JOIN twoFactor f ON f.userId=u.id WHERE u.id=? GROUP BY u.id
  `).bind(userId).first<{passkeys:number;enabled:number;factors:number;verified:number;legacy:number}>();
  const { passkeys=0, enabled=0, factors=0, verified=0, legacy=0 } = methods ?? {};
  const requiresFactorRecovery = Boolean(env[managementEmail]) &&
    (factors > 1 || (enabled === 1 && verified !== 1) || (managementAllowsTotp(env) && !enabled && verified > 0));
  return {passkeys, totpVerified:verified > 0 && !requiresFactorRecovery, requiresFactorRecovery,
    pendingLegacyTotp:managementAllowsTotp(env) && !enabled && factors === 1 && legacy === 1};
}
export async function bootstrapStatus(env:AuthEnv,userId:string,sessionId?:string):Promise<AdminEnrollment>{
  const b=await row(env);
  const enrollmentCode=await firstFactorGate(env,userId,sessionId);
  if(!b)return {configured:false,state:"missing",isInitialAdmin:false,
    passkeys:0,totpVerified:false,ready:false,requiresPasskeyRecovery:false,requiresFactorRecovery:false,pendingLegacyTotp:false,
    requirements:{passkey:true,totp:true,recentPasskey:true,stepUp:"passkey"},enrollmentCode,
    warning:"Admin bootstrap has not been initialized; use the Cloudflare-authorized wizard or recovery CLI."};
  const methods=await enrollment(env,userId);
  const policy=await effectiveAdminPolicy(env);
  const business=policy.requireBothAuthenticators;
  const needsKey = business || (managementAllowsTotp(env) && policy.requireRecentPasskey);
  const ready = !methods.requiresFactorRecovery && (methods.passkeys>0 || methods.totpVerified) &&
    (!needsKey || methods.passkeys>0) && (!business || methods.totpVerified);
  return {configured:true,state:b.state,isInitialAdmin:b.admin_user_id===userId,
    ...methods,ready,requiresPasskeyRecovery:allowsAdminTotp(env) && policy.requireRecentPasskey && methods.passkeys===0,
    requirements:{passkey:needsKey,totp:business,recentPasskey:policy.requireRecentPasskey,stepUp:policy.stepUp},enrollmentCode,
    warning:"Authenticator enrollment is a setup prerequisite, not proof that the current federated login satisfied a NIST AAL or step-up challenge."};
}
export async function completeBootstrap(env:AuthEnv,userId:string) {
  if(env.NATHAN_BOOTSTRAP_REQUIRED!=="true")throw Error("Bootstrap completion is not configured for this installation");
  const b=await row(env);
  if(!b||b.admin_user_id!==userId||b.state==="pending")
    throw Error("Only the verified installer-approved initial administrator may complete setup");
  const status=await bootstrapStatus(env,userId);
  if(!status.ready)throw Error("Enroll the authenticator required by your installation before completing initial setup");
  const changed=await env.DB.prepare(
    "UPDATE nathan_bootstrap_status SET state='complete',completed_at=unixepoch(),updated_at=unixepoch() "+
    "WHERE id='primary' AND admin_user_id=? AND state IN ('identity_verified','authenticators_enrolled','complete')"
  ).bind(userId).run();
  if(!changed.meta?.changes)throw Error("Bootstrap state changed; sign in and try again");
  await audit(env,userId,"initial_admin_bootstrap","primary","succeeded");
  return {complete:true,identityVerified:true,authenticatorsEnrolled:true,
    note:"Initial admin setup is complete. These enrollment checks alone do not establish current-session MFA."};
}
async function recentPasskey(env:AuthEnv,userId:string,sessionId?:string) {
  if(!sessionId || sessionId.length>256)return false;
  const stepup=await env.DB.prepare(
    "SELECT session_id FROM nathan_admin_assurance WHERE session_id=? AND user_id=? "+
    "AND method='passkey' AND verified_at BETWEEN unixepoch()-900 AND unixepoch() LIMIT 1"
  ).bind(sessionId,userId).first();
  return Boolean(stepup);
}

function recentTotp(env: AuthEnv, userId: string, sessionId: string) {
  if (!managementAllowsTotp(env)) return recentAdminTotp(env, userId, sessionId);
  return env.DB.prepare(`
    SELECT 1 FROM nathan_management_totp t JOIN twoFactor f ON f.id=t.factor_id
    JOIN session s ON s.id=t.session_id AND s.userId=f.userId JOIN user u ON u.id=f.userId AND u.twoFactorEnabled=1
    WHERE t.session_id=? AND f.userId=? AND f.verified=1 AND t.verified_at BETWEEN unixepoch()-900 AND unixepoch()
  `).bind(sessionId,userId).first().then(Boolean);
}

const adminFactorChanges: ReadonlySet<string> = new Set([
  "/passkey/generate-register-options", "/passkey/verify-registration", "/passkey/delete-passkey",
  "/two-factor/enable", "/two-factor/disable", "/two-factor/get-totp-uri", "/two-factor/generate-backup-codes"
]);
export const MANAGEMENT_FACTOR_PATHS = adminFactorChanges;
/** Enrolling a passkey or an authenticator app. /two-factor/verify-totp completes an app's enrollment. */
export const FIRST_FACTOR_PATHS: ReadonlySet<string> = new Set([
  "/passkey/generate-register-options", "/passkey/verify-registration", "/two-factor/enable", "/two-factor/verify-totp"
]);
const REGISTER_PASSKEY: ReadonlySet<string> = new Set(["/passkey/generate-register-options", "/passkey/verify-registration"]);

export function isUpstreamSession(db: D1Database, sessionId: string | undefined) {
  if (!sessionId || sessionId.length > 256) return Promise.resolve(false);
  return db.prepare("SELECT 1 FROM nathan_upstream_sessions WHERE session_id=? LIMIT 1").bind(sessionId).first().then(Boolean);
}

/** An administrator: the admin role, or the bound bootstrap owner (even before the role is visible). */
async function privileged(env: AuthEnv, userId: string) {
  return Boolean(await env.DB.prepare(
    'SELECT 1 FROM "user" u WHERE u.id=? AND (u.role=\'admin\' OR ' +
    "EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=u.id)) LIMIT 1"
  ).bind(userId).first());
}

/**
 * NATH-51 (review B1): the operator, not the parent, vouches for an administrator's first factor.
 * An administrator with no passkey and no verified authenticator app, whom the parent can reach (an
 * account linked to `nathan`, a parent session) or for whom an operator issued an enrollment code
 * (`child promote`, an administrator grant), enrolls the first factor only from the one session that
 * redeemed a valid code on /security (redeemEnrollmentCode), within ENROLLMENT_GRANT_SECONDS. Any
 * other session, the parent's or a local one, gets "code_required". Administrators the parent can't
 * reach keep the installation's first-factor rules (the Cloudflare-authorized bootstrap owner).
 *   - "none": no code involved; the normal rules apply.
 *   - "granted": this session redeemed the user's code; it may enroll the first factor.
 *   - "code_required": refuse every first-factor enrollment.
 */
export type FirstFactorGate = "none" | "granted" | "code_required";
export async function firstFactorGate(env: AuthEnv, userId: string, sessionId: string | undefined): Promise<FirstFactorGate> {
  if (!await privileged(env, userId)) return "none";
  const existing = await enrollment(env, userId);
  if (existing.passkeys || existing.totpVerified) return "none";
  const state = await env.DB.prepare(
    "SELECT EXISTS(SELECT 1 FROM \"account\" WHERE \"userId\"=? AND \"providerId\"='nathan') AS linked, " +
    "EXISTS(SELECT 1 FROM nathan_enrollment_codes WHERE user_id=?) AS issued, " +
    "(SELECT session_id FROM nathan_enrollment_codes WHERE user_id=? AND used_at>=unixepoch()-? " +
    "AND (issued_by<>'fleet-owner' OR expires_at>unixepoch())) AS grantSession"
  ).bind(userId, userId, userId, ENROLLMENT_GRANT_SECONDS).first<{ linked: number; issued: number; grantSession: string | null }>();
  if (sessionId && state?.grantSession === sessionId) return "granted";
  if (state?.linked || state?.issued || await isUpstreamSession(env.DB, sessionId)) return "code_required";
  return "none";
}

export type EnrollmentCodeResult = { ok: true } | { ok: false; reason: "rate_limited" | "not_required" | "invalid" };
/**
 * /security: consume the user's enrollment code and bind it to this session. Single use, atomic (one
 * conditional UPDATE), fails closed when wrong, expired, already used or void. Every attempt is
 * audited as `admin_enrollment_code` (never the code); five a minute per user, and
 * ENROLLMENT_CODE_MAX_FAILURES wrong codes void the outstanding one.
 */
export async function redeemEnrollmentCode(env: AuthEnv, userId: string, sessionId: string, input: unknown): Promise<EnrollmentCodeResult> {
  const record = (outcome: string) => audit(env, userId, "admin_enrollment_code", userId, outcome);
  if (!await allowRequests(env, "enrollment-code", userId, 5)) {
    await record("refused_rate_limited");
    return { ok: false, reason: "rate_limited" };
  }
  const gate = await firstFactorGate(env, userId, sessionId);
  if (gate !== "code_required") {
    await record(gate === "granted" ? "refused_already_redeemed" : "refused_not_required");
    return { ok: false, reason: "not_required" };
  }
  const digest = await enrollmentCodeDigest(input);
  const redeemed = digest ? await env.DB.prepare(
    "UPDATE nathan_enrollment_codes SET used_at=unixepoch(), session_id=? WHERE user_id=? AND code_digest=? " +
    "AND issued_by<>'fleet-owner' AND used_at IS NULL AND expires_at>unixepoch() AND failed_attempts<? RETURNING user_id"
  ).bind(sessionId, userId, digest, ENROLLMENT_CODE_MAX_FAILURES).first() : null;
  if (!redeemed) {
    await env.DB.prepare("UPDATE nathan_enrollment_codes SET failed_attempts=failed_attempts+1 WHERE user_id=? AND used_at IS NULL")
      .bind(userId).run();
    await record("failed");
    return { ok: false, reason: "invalid" };
  }
  await record("succeeded");
  return { ok: true };
}

/**
 * NATH-51: a session that "Sign in with Nathan" created holds no evidence of its own. The parent
 * asserted a verified address, and implicit email linking attached it to the local user, so a
 * compromised parent can get exactly such a session for any matching account. For an administrator
 * (the admin role, or the bound bootstrap owner) it must never enroll, replace or remove a factor,
 * nor change any other credential or end sessions, until it holds local step-up evidence from an
 * already enrolled factor (Better Auth doesn't challenge TOTP on a redirect sign-in, so a TOTP
 * administrator can step up in the same session). A just-enrolled factor never counts. The one
 * exception is the first factor from a session that redeemed the operator's enrollment code
 * (firstFactorGate "granted"); callers check that before calling this.
 *
 * The pending (unpromoted) bootstrap owner is an ordinary user here, deliberately. On a fleet child
 * the parent is often the owner's only sign-in method. Whatever factor that account holds before
 * promotion, `child promote` deletes it and issues the enrollment code (review B1), so nothing a
 * parent session enrolled before promotion can carry into administrator rights.
 */
export async function upstreamCredentialRefused(env: AuthEnv, userId: string, sessionId: string | undefined) {
  if (!await isUpstreamSession(env.DB, sessionId)) return false;
  if (!await privileged(env, userId)) return false;
  if (!sessionId) return true;
  return !(await recentPasskey(env, userId, sessionId) || await recentTotp(env, userId, sessionId));
}

/**
 * Review N3: an administrator removes the last passkey, or the authenticator app (one per user), only
 * from a session that verified a passkey in the last 15 minutes. A code from the authenticator app
 * (including the parent-session TOTP exception) can't remove the factors it doesn't hold.
 */
export async function factorRemovalRefused(env: AuthEnv, userId: string, sessionId: string | undefined, path: string) {
  if (path !== "/passkey/delete-passkey" && path !== "/two-factor/disable") return false;
  if (!await privileged(env, userId)) return false;
  const existing = await enrollment(env, userId);
  const last = path === "/two-factor/disable" ? existing.totpVerified : existing.passkeys <= 1;
  if (!last) return false;
  return !(existing.passkeys && await recentPasskey(env, userId, sessionId));
}

/** After the first factor, verify an already enrolled factor before revealing or changing
 * credentials. Existing dedicated passkey-only installations keep their enrollment policy. */
export async function mayEnrollManagementFactor(env: AuthEnv, userId: string, sessionId: string, path: string) {
  if (!adminFactorChanges.has(path)) return true;
  const gate = FIRST_FACTOR_PATHS.has(path) ? await firstFactorGate(env, userId, sessionId) : "none";
  if (gate === "code_required") return false;
  if (gate !== "granted" && await upstreamCredentialRefused(env, userId, sessionId)) return false;
  if (await factorRemovalRefused(env, userId, sessionId, path)) return false;
  const existing = await enrollment(env, userId);
  if (existing.requiresFactorRecovery) return false;
  const registerKey = REGISTER_PASSKEY.has(path);
  const dedicatedChoice = managementAllowsTotp(env);
  if (!dedicatedChoice && !allowsAdminTotp(env)) {
    const replacing = registerKey ? existing.passkeys > 0 : path === "/two-factor/enable" && existing.totpVerified;
    return !replacing || await recentPasskey(env, userId, sessionId);
  }
  const policy = await effectiveAdminPolicy(env);
  // The operator's code stands in for the passkey a passkey-only shared issuer otherwise requires first.
  // A dedicated host (management TOTP) admits the administrator through Access before their first key.
  if (policy.requireRecentPasskey && !existing.passkeys && !dedicatedChoice) return gate === "granted" && registerKey;
  if (!existing.passkeys && !existing.totpVerified)
    return path === "/two-factor/enable" || registerKey;
  if (existing.passkeys && await recentPasskey(env, userId, sessionId)) {
    // Also arm the SQL guard for shared installations that tightened before migration 0029.
    if (policy.requireRecentPasskey && path === "/passkey/delete-passkey")
      await env.DB.prepare("UPDATE nathan_security_overrides SET protect_last_passkey=1 WHERE id='primary' AND require_recent_admin_passkey=1 AND protect_last_passkey=0").run();
    return true;
  }
  // A dedicated host admits the administrator through Access before their first key.
  const addingFirstKey = dedicatedChoice && registerKey && !existing.passkeys;
  return (!policy.requireRecentPasskey || addingFirstKey) && existing.totpVerified && await recentTotp(env, userId, sessionId);
}

/**
 * Why an administrator may or may not use privileged UI and MCP right now. `mayAdminister` is this
 * decision as a boolean; the Studio API (src/auth/studio-api/authorize.ts) also reports the reason.
 */
export type AdminAssurance={ok:true}|{ok:false;reason:"session_required"|"enrollment_incomplete"|"step_up_required"};
export async function adminAssurance(env:AuthEnv,userId:string,sessionId?:string, requireRecentVerification = false):Promise<AdminAssurance> {
  if (!await liveAdminSession(env.DB, userId, sessionId)) return {ok:false,reason:"session_required"};
  // NATH-51 review S2: a parent session is only the parent's word. It always needs local step-up,
  // whatever NATHAN_ADMIN_STEPUP_REQUIRED says.
  if (!requireRecentVerification && await isUpstreamSession(env.DB, sessionId)) requireRecentVerification = true;
  const legacy=env.NATHAN_BOOTSTRAP_REQUIRED!=="true";
  // Legacy manual installations skip bootstrap enrollment, but a forced recent verification
  // (fleet and fleet-child actions) never short-circuits on that flag.
  if(legacy&&!requireRecentVerification)return {ok:true};
  if(!legacy){
    const b=await row(env);
    if(!b||b.state!=="complete")return {ok:false,reason:"enrollment_incomplete"};
  }
  const auth=await enrollment(env,userId);
  const policy=await effectiveAdminPolicy(env);
  const enrolled=policy.requireBothAuthenticators
    ?(auth.passkeys>0&&auth.totpVerified):(auth.passkeys>0||auth.totpVerified);
  if(!enrolled || auth.requiresFactorRecovery)return {ok:false,reason:"enrollment_incomplete"};
  if (!requireRecentVerification && !policy.requireRecentVerification) return {ok:true};
  if (auth.passkeys && await recentPasskey(env, userId, sessionId)) return {ok:true};
  if (!policy.requireRecentPasskey && auth.totpVerified && sessionId && await recentTotp(env, userId, sessionId)) return {ok:true};
  return {ok:false,reason:"step_up_required"};
}
/** For any administrator, enrollment is required before privileged UI and MCP. */
export async function mayAdminister(env:AuthEnv,userId:string,sessionId?:string) {
  return (await adminAssurance(env,userId,sessionId)).ok;
}
