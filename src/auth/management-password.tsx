import { Button } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { Link } from "@cloudflare/kumo/components/link";
import { sha256 } from "../gateway/crypto";
import { isAllowedUnsafeRequest } from "../shared/security.mjs";
import { AuthLayout } from "../ui/layouts/AuthLayout";
import { renderPage } from "../ui/render";
import { normalizeEmail } from "./admission-policy.mjs";
import { readBoundedText } from "./bounded-body.mjs";
import { openConfigSecret, sealConfigSecret } from "./config-crypto.mjs";
import { sendAuthEmail } from "./email";
import { managementEmail, type AuthEnv } from "./env";
import type { createAuth } from "./instance";
import { managementAllowsTotp } from "./security-policy";
import { activeManagementUser, epochSeconds, verifiedManagementUser } from "./management-storage";
import { originalOwnerPasswordClaim } from "./owner-verification";

export const managementPasswordPath = "/security/management-password";
type PasswordTarget = { id: string; email: string; generation: number | string };
export type OwnerPasswordSnapshot = { userId: string | null; credentialId: string | null; passwordHash: string | null };
const passwordTargets = `
  SELECT u.id,g.email,g.grant_generation AS generation FROM nathan_admin_grants g JOIN user u ON u.id=g.user_id
  JOIN nathan_bootstrap_status b ON b.id='primary' AND b.state='complete' AND b.admin_user_id<>u.id
  WHERE g.enabled=1 AND g.email=?1 AND lower(u.email)=g.email AND ${activeManagementUser}
  UNION ALL
  SELECT u.id,b.admin_email,'owner:'||b.owner_invitation_id AS generation
  FROM nathan_bootstrap_status b JOIN user u ON u.email=b.admin_email
  WHERE ?2=1 AND b.id='primary' AND b.state='pending' AND b.admin_user_id IS NULL AND b.admin_email=?1
    AND u.role='user' AND ${verifiedManagementUser} AND ${originalOwnerPasswordClaim}
    AND (SELECT count(*) FROM user WHERE lower(email)=?1)=1
    AND COALESCE(u.twoFactorEnabled,0)=0
    AND NOT EXISTS(SELECT 1 FROM twoFactor WHERE userId=u.id)
    AND NOT EXISTS(SELECT 1 FROM passkey WHERE userId=u.id)`;

function ownerRecoveryAllowed(env: AuthEnv) {
  return Number(env.NATHAN_BOOTSTRAP_REQUIRED === "true" && env.NATHAN_INSTALL_ACTIVE !== "false" &&
    Boolean(env.NATHAN_ADMIN_EMAILS?.split(",").map(normalizeEmail).includes(env[managementEmail] ?? "")));
}

/** Capture the credential before Better Auth reads it, even if mailbox verification is still pending. */
export async function ownerPasswordSnapshot(env: AuthEnv) {
  if (!managementAllowsTotp(env) || !ownerRecoveryAllowed(env)) return null;
  return env.DB.prepare(`SELECT u.id AS userId,a.id AS credentialId,a.password AS passwordHash
    FROM nathan_bootstrap_status b LEFT JOIN user u ON u.email=b.admin_email
    LEFT JOIN account a ON a.userId=u.id AND a.accountId=u.id AND a.providerId='credential'
    WHERE b.id='primary' AND b.state='pending' AND b.admin_user_id IS NULL AND b.admin_email=?`)
    .bind(env[managementEmail]).first<OwnerPasswordSnapshot>();
}

export async function ownerPasswordUnchanged(env: AuthEnv, snapshot: OwnerPasswordSnapshot, userId: string) {
  if (snapshot.userId !== userId || !snapshot.credentialId || !snapshot.passwordHash) return false;
  return Boolean(await env.DB.prepare("SELECT 1 FROM account WHERE id=? AND userId=? AND accountId=userId AND providerId='credential' AND password=?")
    .bind(snapshot.credentialId,userId,snapshot.passwordHash).first());
}

/** The Access identity must still hold an administrator grant or the verified original owner invitation. */
export async function passwordTarget(env: AuthEnv) {
  if (!managementAllowsTotp(env) || env.ENABLE_PASSWORD !== "true") return null;
  return env.DB.prepare(`SELECT id,email,generation FROM (${passwordTargets})`)
    .bind(env[managementEmail], ownerRecoveryAllowed(env)).first<PasswordTarget>();
}

async function purpose(env: AuthEnv, target: PasswordTarget) {
  return "management-password:v1:" + await sha256(JSON.stringify([env.NATHAN_ISSUER, env[managementEmail], target.id, target.generation]));
}

async function savePassword(env: AuthEnv, auth: ReturnType<typeof createAuth>, target: PasswordTarget, token: string, password: string) {
  const identifier = "reset-password:" + token;
  const context = await auth.$context;
  const verification = await context.internalAdapter.findVerificationValue(identifier);
  if (verification?.value !== target.id || verification.expiresAt.getTime() <= Date.now()) return false;
  const hash = await context.password.hash(password);
  const db = env.DB, receipt = crypto.randomUUID(), now = new Date().toISOString();
  const committed = "EXISTS(SELECT 1 FROM nathan_security_audit WHERE id=?)";
  const credential = "userId=? AND accountId=? AND providerId='credential'";
  // The receipt is created only while this exact grant or owner claim and the unspent token are live.
  // D1 rolls back the receipt along with the token, sessions, and credential on failure.
  const [saved] = await db.batch([
    db.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
      SELECT ?3,p.id,'management_password_set',p.id,'succeeded' FROM (${passwordTargets}) p
        WHERE p.id=?4 AND p.generation=?5 AND EXISTS(SELECT 1 FROM verification v
          WHERE v.id=?6 AND v.identifier=?7 AND v.value=p.id AND ${epochSeconds("v.expiresAt")}>unixepoch())`)
      .bind(env[managementEmail], ownerRecoveryAllowed(env), receipt, target.id, target.generation, verification.id, identifier),
    db.prepare(`DELETE FROM verification WHERE identifier=? AND value=? AND ${committed}`).bind(identifier, target.id, receipt),
    db.prepare(`DELETE FROM session WHERE userId=? AND ${committed}`).bind(target.id, receipt),
    db.prepare(`DELETE FROM nathan_admin_assurance WHERE user_id=? AND ${committed}`).bind(target.id, receipt),
    db.prepare(`UPDATE account SET password=?,updatedAt=? WHERE ${credential} AND ${committed}`)
      .bind(hash, now, target.id, target.id, receipt),
    db.prepare(`INSERT INTO account(id,accountId,providerId,userId,password,createdAt,updatedAt)
      SELECT ?,?,'credential',?,?,?,? WHERE ${committed} AND NOT EXISTS(SELECT 1 FROM account WHERE ${credential})`)
      .bind(crypto.randomUUID(), target.id, target.id, hash, now, now, receipt, target.id, target.id)
  ]);
  return saved.meta.changes === 1;
}

/** Bind Better Auth's token to this setup identity. The URL fragment stays out of HTTP requests. */
export async function mailManagementPassword(env: AuthEnv, user: {id:string;email:string}, token: string) {
  const target = await passwordTarget(env);
  if (!target || target.id !== user.id || user.email.toLowerCase() !== env[managementEmail]) throw Error("Management password setup unavailable");
  const link = new URL(managementPasswordPath, env.NATHAN_ISSUER);
  link.hash = await sealConfigSecret(await purpose(env,target), token, env.NATHAN_CONFIG_KEY);
  await sendAuthEmail(env,user.email,"Set your Studio password",link.href);
}

function page(email: string, message?: string, status = 200) {
  return renderPage(<AuthLayout title="Set your Studio password">
    {message && <p role="status">{message}</p>}
    <form method="post" action={managementPasswordPath} data-request-link="" className="nathan-form">
      <p>Send a one-time password setup link to {email}.</p>
      <Button name="action" value="request" type="submit" variant="primary">Email me a link</Button>
    </form>
    <form method="post" action={managementPasswordPath} data-save-password="" className="nathan-form" hidden>
      <input type="hidden" name="action" value="save" /><input type="hidden" name="proof" />
      <Input label="New management password" name="password" type="password" minLength={8} maxLength={128} autoComplete="new-password" required />
      <Button type="submit" variant="primary">Save password</Button>
    </form>
    <noscript>Enable JavaScript to open the emailed setup link.</noscript>
    <Link href="/sign-in">Return to sign-in</Link>
  </AuthLayout>,{title:"Set your Studio password",status,islands:["management-password"]});
}

export async function managementPassword(request: Request, env: AuthEnv, auth: ReturnType<typeof createAuth>) {
  const target = await passwordTarget(env);
  if (!target) return new Response("Setup unavailable",{status:404});
  if (request.method === "GET") return page(target.email);
  if (request.method !== "POST") return new Response("Method not allowed",{status:405,headers:{Allow:"GET, POST"}});
  if (!isAllowedUnsafeRequest("POST",request.headers.get("Origin"),env.NATHAN_ISSUER,request.headers.get("Sec-Fetch-Site")))
    return new Response("Cross-origin request denied",{status:403});
  if (request.headers.get("Content-Type")?.split(";")[0] !== "application/x-www-form-urlencoded")
    return new Response("Form required",{status:415});
  const data = await readBoundedText(request,4096);
  if (data === null) return new Response("Request too large",{status:413});
  const form = new URLSearchParams(data);
  const headers = new Headers({Origin:env.NATHAN_ISSUER,"Content-Type":"application/json"});
  const ip = request.headers.get("cf-connecting-ip");
  if (ip) headers.set("cf-connecting-ip",ip);
  const provider = (path:string,body:object) => auth.handler(new Request(new URL("/api/auth/"+path,env.NATHAN_ISSUER),{
    method:"POST", headers, body:JSON.stringify(body)
  }));
  if (form.get("action") === "request") {
    const sent = await provider("request-password-reset",{email:target.email});
    return sent.ok ? page(target.email,"Check your inbox for the setup link.") :
      page(target.email,"The link could not be sent. Try again later.",sent.status);
  }
  const password = form.get("password");
  if (form.get("action") !== "save" || !password || password.length<8 || password.length>128)
    return page(target.email,"Use a password between 8 and 128 characters.",400);
  let token: string;
  try { token = await openConfigSecret(await purpose(env,target),form.get("proof"),env.NATHAN_CONFIG_KEY); }
  catch { return page(target.email,"Request a new setup link for this account.",400); }
  try {
    if (!await savePassword(env,auth,target,token,password))
      return page(target.email,"Request a fresh setup link and try again.",400);
  } catch {
    return page(target.email,"Could not save your password. Try again.",500);
  }
  return Response.redirect(env.NATHAN_ISSUER+"/sign-in",303);
}
