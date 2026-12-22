import { APIError } from "better-auth/api";
import { retireUnverifiedAccess } from "./session-revocation";
import { managementEmail, type AuthEnv } from "./env";
import { admissionUserCreateGuard, admissionUserCreated } from "./admission";
import { scimSessionGuard } from "./scim/session-guard";
import { claimInvitationStatement, tenantAdmissionBacked } from "./admission-policy.mjs";
import { emailTarget, emailSessionAllowed, type EmailFlow } from "./email-sign-in-policy";
import { ownerPasswordUnchanged, type OwnerPasswordSnapshot } from "./management-password";
import { reviewSubject } from "./review-login";
import { NATHAN_UPSTREAM_ID } from "../shared/providers.mjs";
import { isUpstreamSession } from "./bootstrap";

const refuseEmail = () => new APIError("FORBIDDEN", { message: "Email sign-in unavailable" });

/** NATH-51: Better Auth 1.7 completes every redirect sign-in, genericOAuth's included, at the core
 * `/callback/:id` endpoint (GET, or POST for form_post). Only the `nathan` callback creates a session
 * from the parent's word. A Studio test sign-in through the parent is such a session too. */
function createdByUpstream(ctx: any) {
  return ctx?.path === "/callback/:id" && ctx?.params?.id === NATHAN_UPSTREAM_ID;
}

/** Review S3: Better Auth replaces the current session on some endpoints (two-factor enable/disable,
 * TOTP verification) with createSession(user, false, current). The replacement stays a parent
 * session; the old one, still present here, is deleted only afterwards. */
async function replacesUpstream(env: AuthEnv, ctx: any, session: any) {
  const replaced = ctx?.context?.session?.session;
  if (!replaced?.id || replaced.id === session.id || replaced.userId !== session.userId) return false;
  return isUpstreamSession(env.DB, replaced.id);
}

/** Better Auth calls the update hook once the mailbox is proven. Commit its unproven-access
 * cleanup, promotion, admission and audit together on D1. A later error rolls them all back. */
async function promoteEmailSubject(env: AuthEnv, flow: EmailFlow) {
  const subject = flow.subject_id;
  const current = await emailTarget(env.DB, flow.email, env);
  if (!subject || current?.subject_id !== subject || current.invitation_id !== flow.invitation_id) throw refuseEmail();

  const invited = flow.invitation_id !== null;
  const eligibility = invited
    ? "EXISTS(SELECT 1 FROM nathan_admission_pending p WHERE p.email=user.email AND (p.user_id=user.id OR p.user_id IS NULL)) " +
      "AND EXISTS(SELECT 1 FROM nathan_invitations i WHERE i.id=? AND i.email=user.email AND i.uses=0 AND i.revoked_at IS NULL AND i.expires_at>unixepoch() AND " +
      tenantAdmissionBacked("i") + ")"
    : "(EXISTS(SELECT 1 FROM nathan_scim_users WHERE user_id=user.id AND link_state='linked' AND link_method='jit' AND active=1 AND deleted=0) " +
      "OR EXISTS(SELECT 1 FROM nathan_active_app_provisions WHERE user_id=user.id))";
  const verifySubject = env.DB.prepare('UPDATE "user" SET emailVerified=1' + (invited ? ",name='',image=NULL" : "") +
    " WHERE id=? AND email=? AND emailVerified=0 AND EXISTS(SELECT 1 FROM nathan_email_sign_ins WHERE id=? AND generation=? " +
    "AND subject_id=user.id AND email=user.email AND invitation_id IS ? AND expires_at>unixepoch()) AND " + eligibility)
    .bind(subject, flow.email, flow.id, flow.generation, flow.invitation_id, ...(invited ? [flow.invitation_id] : []));
  const statements = [
    verifySubject,
    // outcome is NOT NULL. If the gated UPDATE matched no row, D1 aborts the batch before any cleanup.
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "VALUES (?,'system:admission',?,'email-otp',CASE WHEN changes()=1 THEN ? ELSE NULL END)")
      .bind(crypto.randomUUID(), invited ? "account_admission" : "email_address_verify", invited ? "admitted_invitation" : "verified"),
    ...retireUnverifiedAccess(env.DB, subject)
  ];
  if (flow.invitation_id) {
    const claim = claimInvitationStatement(flow.invitation_id, "email-otp", subject);
    statements.push(env.DB.prepare(claim.sql).bind(...claim.params),
      env.DB.prepare("DELETE FROM nathan_admission_pending WHERE email=?").bind(flow.email));
  }
  await env.DB.batch(statements);
}

export function nathanDatabaseHooks(env: AuthEnv, flow?: EmailFlow) {
  // Defer Better Auth's pre-verification deletes to the promotion transaction. Its TOTP
  // after-hook still deletes the temporary session it just created for this request.
  const deferCleanup = async (record: { userId?: string; id?: string }, ctx: any) => {
    if (!flow || ctx?.path !== "/sign-in/email-otp" || (flow.issuedSessionId && record.id === flow.issuedSessionId)) return;
    if (record.userId !== flow.subject_id) throw refuseEmail();
    return false as const;
  };
  return {
    user: {
      create: {
        before: async (user: any, ctx: any) => {
          if (flow?.review) throw refuseEmail();
          if (env[managementEmail] && user.email?.toLowerCase() !== env[managementEmail])
            throw new APIError("FORBIDDEN", { message: "Sign in with the identity verified by Cloudflare Access." });
          const invitation = flow?.invitation_id ?? null;
          const guard = await admissionUserCreateGuard(env, user, ctx, invitation);
          if (guard === false || ctx?.path !== "/sign-in/email-otp") return guard;
          if (!flow || !invitation || flow.subject_id !== null) throw refuseEmail();
          return { data: { ...guard?.data, id: "n-email-" + flow.generation } };
        },
        after: (user: any) => admissionUserCreated(env, user)
      },
      update: { before: async (update: any, ctx: any) => {
        // The management mailbox hook already committed verification for the exact subject.
        // Skip Better Auth's second write by email, which could otherwise touch a replaced user.
        if (env[managementEmail] && ctx?.path === "/verify-email" && update.emailVerified) return false as const;
        // A review code is not mailbox proof. Review subjects are verified before configuration.
        if (flow?.review && update.emailVerified) throw refuseEmail();
        if (flow && ctx?.path === "/sign-in/email-otp" && update.emailVerified) await promoteEmailSubject(env, flow);
      } }
    },
    ...(flow ? { account: { delete: { before: deferCleanup } } } : {}),
    session: {
      ...(flow ? { delete: { before: deferCleanup } } : {}),
      create: {
        before: async (session: any) => {
          const email = env[managementEmail];
          if (email && !await env.DB.prepare('SELECT 1 FROM "user" WHERE id=? AND lower(email)=? AND emailVerified=1')
              .bind(session.userId, email).first())
            throw new APIError("FORBIDDEN", { message: "Sign in with the identity verified by Cloudflare Access." });
          await scimSessionGuard(env, session);
          if (flow && !await emailSessionAllowed(env, flow, session.userId)) throw refuseEmail();
          // Re-evaluate review eligibility against the subject Better Auth is actually signing in.
          if (flow?.review && await reviewSubject(env, flow.review.clientId, flow.email, session.userId) !== session.userId) throw refuseEmail();
        },
        after: async (session: any, ctx: any) => {
          const original = ctx?.ownerPasswordAtStart as OwnerPasswordSnapshot | undefined;
          if (original) {
            // A reset can commit after password verification and before session insertion.
            // Check here before Better Auth sets the session cookie or returns its token.
            try {
              if (!await ownerPasswordUnchanged(env, original, session.userId))
                throw new APIError("UNAUTHORIZED", { message: "Your password changed. Sign in again with your new password." });
            } catch (error) {
              await env.DB.prepare('DELETE FROM "session" WHERE id=?').bind(session.id).run();
              throw error;
            }
          }
          if (createdByUpstream(ctx) || await replacesUpstream(env, ctx, session)) {
            // NATH-51: remember that the parent vouched for this session (see upstreamCredentialRefused).
            // Fail closed: a session the guard cannot recognise as the parent's is not issued.
            try {
              await env.DB.prepare("INSERT INTO nathan_upstream_sessions(session_id,user_id,provider) VALUES (?,?,?)")
                .bind(session.id, session.userId, NATHAN_UPSTREAM_ID).run();
            } catch (error) {
              await env.DB.prepare('DELETE FROM "session" WHERE id=?').bind(session.id).run();
              throw error;
            }
          }
          if (!flow) return;
          try {
            await env.DB.prepare("INSERT INTO nathan_email_otp_sessions(session_id,user_id,hosted,method,review_client_id,review_code_hash) VALUES (?,?,1,?,?,?)")
              .bind(session.id, session.userId, flow.review ? "review_code" : "email", flow.review?.clientId ?? null, flow.review?.codeHash ?? null).run();
            flow.issuedSessionId = session.id;
          } catch (error) {
            await env.DB.prepare('DELETE FROM "session" WHERE id=?').bind(session.id).run();
            throw error;
          }
        }
      }
    }
  };
}
