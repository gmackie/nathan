/**
 * NATH-24 Studio API v1: the user directory, and (plan Phase 4) one person's account: sessions,
 * sign-in methods, connected apps, effective access, block state, and the operations on them.
 * Service and rules: ../account-admin.ts.
 */
import { listUsers } from "../admin-service";
import {
  AccountRefusal, accountView, endSession, signOutEverywhere, revokeConsent, revokeMcpConnection, blockAccount, unblockAccount, sendQueuedLogouts
} from "../account-admin";
import type { StudioRoute } from "./router";
import { rejected, studioError } from "./http";
import { directoryQuery } from "./schemas";
import {
  accountQuery, sessionEndInput, signOutEverywhereInput, consentRevokeInput, mcpConnectionRevokeInput, blockInput, unblockInput
} from "./schemas-account";

/** The service's own message for a refusal it raised (never submitted values), else a generic one. */
const refusal: NonNullable<StudioRoute["refusal"]> = error => error instanceof AccountRefusal
  ? error.notFound ? studioError(404, "not_found", error.message) : rejected(error.message)
  : rejected("Account change rejected");

/** Tries the logout notifications a revocation queued once, and reports how many arrived. */
async function withLogouts<T extends { logoutNotifications: number }>(env: Parameters<typeof sendQueuedLogouts>[0], result: T, sessionId: string | null = null) {
  return { ...result, logoutDelivered: await sendQueuedLogouts(env, result.logoutNotifications, sessionId) };
}

export const routes: StudioRoute[] = [
  { method: "GET", path: "/users", action: "users.read", input: directoryQuery,
    run: async ({ env }, query) => ({ users: await listUsers(env, query.q?.trim()) }) },

  { method: "GET", path: "/users/account", action: "users.account.read", input: accountQuery, refusal,
    run: ({ env, principal }, query) => accountView(env, query.id, principal) },
  { method: "POST", path: "/users/sessions/end", action: "users.sessions.end", input: sessionEndInput, maxBytes: 2048, refusal,
    run: async ({ env, actor, principal }, body) => withLogouts(env, await endSession(env, body, actor, principal), body.sessionId) },
  { method: "POST", path: "/users/sessions/end-all", action: "users.sessions.end-all", input: signOutEverywhereInput, maxBytes: 2048, refusal,
    run: async ({ env, actor }, body) => withLogouts(env, await signOutEverywhere(env, body, actor)) },
  { method: "POST", path: "/users/consents/revoke", action: "users.consents.revoke", input: consentRevokeInput, maxBytes: 2048, refusal,
    run: async ({ env, actor }, body) => withLogouts(env, await revokeConsent(env, body, actor)) },
  { method: "POST", path: "/users/mcp-connections/revoke", action: "users.mcp-connections.revoke", input: mcpConnectionRevokeInput, maxBytes: 2048, refusal,
    run: ({ env, actor }, body) => revokeMcpConnection(env, body, actor) },
  { method: "POST", path: "/users/block", action: "users.block", input: blockInput, maxBytes: 2048, refusal,
    run: async ({ env, actor }, body) => withLogouts(env, await blockAccount(env, body, actor)) },
  { method: "POST", path: "/users/unblock", action: "users.unblock", input: unblockInput, maxBytes: 2048, refusal,
    run: ({ env, actor }, body) => unblockAccount(env, body, actor) }
];
