/**
 * Plan Phase 4 (People, sessions and audit): what an administrator sees and does on one person's
 * account. The Studio API routes in ./studio-api/users.ts are the only callers; they have already
 * required a verified, stepped-up administrator and a same-origin JSON request.
 *
 * Read (accountView): sessions, sign-in methods, connected apps, effective access per application
 * and the block state with its source. It never returns a session token, a credential, a passkey
 * public key or credential id, a TOTP secret, a backup code, or an OAuth token.
 *
 * Writes, each with an exact confirmation string and an audit row (succeeded, rejected or failed):
 *   endSession            one session, with the tokens issued through it
 *   signOutEverywhere     every session, access token and refresh token
 *   revokeConsent         one OIDC client's consent and that client's tokens for this person
 *   revokeMcpConnection   one remote MCP connection (applyMcpOperation in ./mcp-oauth.ts)
 *   blockAccount          an administrator's permanent ban; ends sessions and tokens
 *   unblockAccount        lifts a ban; never a directory deprovisioning without the SCIM override
 *
 * Ban rules. This module and SCIM (./scim/lifecycle.ts, ./scim/reviews.ts) are the only writers of
 * a ban, and they agree on whose ban it is:
 * - an administrator is never blocked by themselves, the bootstrap owner is never blocked, and a
 *   block never commits unless another active administrator remains. The last two are checked
 *   again inside the block's own D1 batch (the batch aborts), with the SQL SCIM uses for its
 *   last-administrator guarantee, so two administrators blocking each other cannot both succeed;
 * - while a directory deprovisioning is in force (the person's SCIM link is `deprovisioned` and no
 *   override is recorded), an unblock lifts nothing. The statement that clears the ban carries that
 *   condition itself. The only way through is `directoryOverride`, which runs SCIM's own keep-active
 *   operation: it records the override (override_cause, override_by, override_at), lifts Nathan's
 *   SCIM ban and writes `user.scim_override` to the change feed;
 * - the migration 0011 trigger writes `user.banned` and `user.unbanned` to the change feed for
 *   every flip of the flag, and the 0016 trigger keeps `scim_banned` truthful when an
 *   administrator's block replaces Nathan's SCIM ban.
 *
 * Revocations queue OIDC Back-Channel Logout in the same D1 batch, as SCIM deprovisioning does
 * (nathan_backchannel_deliveries, delivered by ./logout-queue.ts).
 */
import { isText, isBoolean } from "../shared/security.mjs";
import type { JsonValue } from "../shared/json";
import { queryBatch } from "./query-batch.ts";
import type { AuthEnv } from "./env";
import { audit } from "./admin-service";
import { authorizationCodeForClient, revokeUserSessions } from "./session-revocation";
import { issuerOf } from "./rbac";
import { applyMcpOperation } from "./mcp-oauth";
import { adminProtection, otherActiveAdmins, otherActiveAdminsCount, scimBanReason } from "./scim/lifecycle";
import { scimUserOperation } from "./scim/reviews";
import { directoryQueries, directoryView, roleDefinitions, auditStatement } from "../shared/rbac-store.mjs";
import { timestampMs, userBanned } from "../shared/token-claims.mjs";

type DbFlag = boolean | number | string | null | undefined;

type DbDate = string | number | null | undefined;

type Statement = { sql: string; params: unknown[] };

const statement = (sql: string, ...params: unknown[]): Statement => ({ sql, params });
const truthy = (value: DbFlag) => value === 1 || value === true || value === "1";

const iso = (value: DbDate) => {
  const ms = timestampMs(value);

  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
};

/** Bounds of the account read. A list longer than its bound is cut and reported in `truncated`. */
export const ACCOUNT_LIMITS = { sessions: 100, methods: 50, apps: 200, tokens: 1000 };

/** The reason an administrator's block stores in Better Auth's banReason. It never matches Nathan's SCIM ban reason. */
export const ADMIN_BAN_REASON = "Blocked by an administrator";
const SCIM_BAN_REASON = /^SCIM deprovisioned \(connection [a-z][a-z0-9-]{1,62}\)$/;

/** A refusal with a message that is safe to show the administrator (never submitted values). */
export class AccountRefusal extends Error {
  readonly notFound: boolean;
  constructor(message: string, notFound = false) { super(message); this.notFound = notFound; }
}

const refuse = (message: string) => new AccountRefusal(message);

// ---- identifiers and confirmations ---------------------------------------------------------------

const CONTROL = /[\x00-\x1f\x7f]/;

function accountId(value: string): string {
  if (!isText(value) || !value || value.length > 256 || CONTROL.test(value)) throw refuse("Invalid account id");

  return value;
}

function sessionIdOf(value: string): string {
  if (!isText(value) || !/^[A-Za-z0-9._:-]{1,128}$/.test(value)) throw refuse("Invalid session id");

  return value;
}

function clientIdOf(value: string): string {
  if (!isText(value) || !/^[A-Za-z0-9._-]{1,200}$/.test(value)) throw refuse("Invalid client id");

  return value;
}

function grantIdOf(value: string): string {
  if (!isText(value) || !/^nmcp_g_[A-Za-z0-9_-]{43}$/.test(value)) throw refuse("Invalid MCP connection id");

  return value;
}

/** The exact strings an administrator confirms. The email is the account's, in lower case. */
export const ACCOUNT_CONFIRMATIONS = {
  endSession: (sessionId: string) => "CONFIRM END SESSION " + sessionId,
  signOutEverywhere: (email: string) => "CONFIRM SIGN OUT EVERYWHERE " + email,
  revokeConsent: (clientId: string, email: string) => "CONFIRM REVOKE CONSENT " + clientId + " " + email,
  revokeMcpConnection: (grantId: string) => "CONFIRM REVOKE CONNECTION " + grantId,
  block: (email: string) => "CONFIRM BLOCK " + email,
  unblock: (email: string) => "CONFIRM UNBLOCK " + email,
  unblockOverride: (email: string, connection: string) => "CONFIRM UNBLOCK " + email + " OVERRIDE DIRECTORY " + connection
};

function confirmed(input: any, expected: string) {
  if (input?.confirm !== expected) throw refuse("Exact confirmation required");
}

/** Audits a refusal ("rejected") or an unexpected error ("failed") under the operation's action. */
async function guarded<T>(env: AuthEnv, actor: string, action: string, target: string, run: () => Promise<T>): Promise<T> {
  try { return await run(); }
  catch (error) {
    const safe = (isText(target) ? target : "").replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200) || "-";
    await audit(env, actor, action, safe, error instanceof AccountRefusal ? "rejected" : "failed").catch(() => {});
    throw error;
  }
}

type RevocationCounts = { sessions?: number; accessTokens?: number; refreshTokens?: number; logoutNotifications?: number;
  mcpConnections?: number; consents?: number; pendingAuthorization?: number };

async function commit(env: AuthEnv, statements: Statement[]) {
  return env.DB.batch<RevocationCounts>(statements.map(s => env.DB.prepare(s.sql).bind(...s.params)));
}

// ---- account state -------------------------------------------------------------------------------

type UserRow = { id: string; name: string | null; email: string; lowerEmail: string; emailVerified: DbFlag; role: string | null;
  banned: DbFlag; banReason: string | null; banExpires: DbDate; twoFactorEnabled: DbFlag; createdAt: DbDate };

type LinkRow = { connection: string; scimId: string; state: string; deleted: unknown; scimBanned: unknown;
  overrideCause: string | null; overrideBy: string | null; overrideAt: number | null };

// lowerEmail is the form confirmations use, lower-cased by SQLite exactly as SCIM's keep-active compares it.
const USER_SQL = 'SELECT "id" AS id, "name" AS name, "email" AS email, lower("email") AS lowerEmail, "emailVerified" AS emailVerified, "role" AS role, "banned" AS banned, ' +
  '"banReason" AS banReason, "banExpires" AS banExpires, "twoFactorEnabled" AS twoFactorEnabled, "createdAt" AS createdAt FROM "user" WHERE "id"=?';

const LINK_SQL = "SELECT connection_id AS connection, scim_id AS scimId, link_state AS state, deleted, scim_banned AS scimBanned, " +
  "override_cause AS overrideCause, override_by AS overrideBy, override_at AS overrideAt FROM nathan_scim_users WHERE user_id=? LIMIT 1";

/** A directory deprovisioning in force: the SCIM link is deprovisioned and no administrator override is recorded. */
const DEPROVISIONED_SQL = "EXISTS (SELECT 1 FROM nathan_scim_users s WHERE s.user_id=?1 AND s.link_state='deprovisioned' AND s.override_cause IS NULL)";

async function loadAccount(env: AuthEnv, id: string) {
  const [users, links] = await queryBatch<[UserRow, LinkRow]>(env.DB, [env.DB.prepare(USER_SQL).bind(id), env.DB.prepare(LINK_SQL).bind(id)]);
  const user = users.results[0];

  if (!user) throw new AccountRefusal("Unknown account", true);

  return { user, link: links.results.at(0) ?? null, email: String(user.lowerEmail) };
}

export type BlockSource = "administrator" | "scim" | "deprovisioned";

/**
 * Whether the account is blocked and by what:
 * - "administrator": a ban an administrator wrote (any reason but Nathan's SCIM reason);
 * - "scim": Nathan's own SCIM deprovisioning ban;
 * - "deprovisioned": no ban on the account, but the directory deprovisioned it and no override is
 *   recorded, so the session guard (./scim/session-guard.ts) refuses every sign-in and bans again.
 * `deprovisioned` is reported on its own too: an administrator's ban can sit on a deprovisioned account.
 */
export function blockState(user: Pick<UserRow, "banned" | "banReason" | "banExpires">, link: LinkRow | null, now = Date.now()) {
  const flagged = truthy(user.banned);
  const deprovisioned = Boolean(link && link.state === "deprovisioned" && link.overrideCause === null);
  const scim = flagged && user.banExpires == null && SCIM_BAN_REASON.test(String(user.banReason ?? ""));
  const source: BlockSource | null = flagged ? (scim ? "scim" : "administrator") : deprovisioned ? "deprovisioned" : null;

  return {
    // Same rule as GET /users: an expired ban no longer blocks sign-in. A deprovisioned account is blocked either way.
    blocked: (flagged && userBanned({ banned: 1, banExpires: user.banExpires }, now)) || deprovisioned,
    banned: flagged, source, deprovisioned,
    reason: flagged ? String(user.banReason ?? "").slice(0, 300) || null : null,
    expiresAt: flagged ? iso(user.banExpires) : null,
    directory: link ? {
      connection: link.connection, state: link.state,
      override: link.overrideCause ? { cause: link.overrideCause, by: link.overrideBy, at: link.overrideAt ? new Date(Number(link.overrideAt) * 1000).toISOString() : null } : null
    } : null
  };
}

// ---- read ----------------------------------------------------------------------------------------

/** Everything the Account tab of a person shows. One D1 batch, so every list is from one snapshot. */
export async function accountView(env: AuthEnv, idInput: string, viewer: { userId: string; sessionId: string }) {
  const id = accountId(idInput);
  const access = directoryQueries(id);

  type TokenRow = { clientId: string; createdAt: DbDate; expiresAt: DbDate };

  type AccountRows = [
    UserRow, LinkRow, { owner: number; adminGrant: number },
    { id: string; createdAt: DbDate; updatedAt: DbDate; expiresAt: DbDate; ipAddress: string | null; userAgent: string | null },
    { provider: string; createdAt: DbDate; password: number },
    { name: string | null; createdAt: DbDate; deviceType: string; backedUp: DbFlag },
    { factors: number; verified: number }, { clientId: string; scopes: string; createdAt: DbDate; updatedAt: DbDate },
    TokenRow, TokenRow, { clientId: string; name: string | null; disabled: DbFlag },
    { id: string; resource: string; scope: string; createdAt: number; updatedAt: number; expiresAt: number;
      clientId: string; clientName: string; resourceName: string | null; app: string | null },
    { actor: string; at: number }, { app_id: string }, ...object[]
  ];

  const prepare = (sql: string, ...params: unknown[]) => env.DB.prepare(sql).bind(...params);

  const results = await queryBatch<AccountRows>(env.DB, [
    prepare(USER_SQL, id),
    prepare(LINK_SQL, id),
    prepare("SELECT EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=?1) AS owner, " +
      "EXISTS(SELECT 1 FROM nathan_admin_grants g WHERE g.user_id=?1 AND g.enabled=1) AS adminGrant", id),
    // Never the token column.
    prepare('SELECT "id" AS id, "createdAt" AS createdAt, "updatedAt" AS updatedAt, "expiresAt" AS expiresAt, "ipAddress" AS ipAddress, ' +
      '"userAgent" AS userAgent FROM "session" WHERE "userId"=? ORDER BY "createdAt" DESC, "id" LIMIT ?', id, ACCOUNT_LIMITS.sessions * 3),
    // Never accountId, password or the provider's tokens.
    prepare('SELECT "providerId" AS provider, "createdAt" AS createdAt, "password" IS NOT NULL AS password FROM "account" WHERE "userId"=? ' +
      'ORDER BY "createdAt", "id" LIMIT ?', id, ACCOUNT_LIMITS.methods + 1),
    // Never the public key or the credential id.
    prepare('SELECT "name" AS name, "createdAt" AS createdAt, "deviceType" AS deviceType, "backedUp" AS backedUp FROM "passkey" WHERE "userId"=? ' +
      'ORDER BY "createdAt", "id" LIMIT ?', id, ACCOUNT_LIMITS.methods + 1),
    // Never the secret or the backup codes.
    prepare('SELECT count(*) AS factors, count(CASE WHEN "verified" IN (1,\'1\') THEN 1 END) AS verified FROM "twoFactor" WHERE "userId"=?', id),
    prepare('SELECT c."clientId" AS clientId, c."scopes" AS scopes, c."createdAt" AS createdAt, c."updatedAt" AS updatedAt FROM "oauthConsent" c ' +
      'WHERE c."userId"=? ORDER BY c."createdAt" DESC LIMIT ?', id, ACCOUNT_LIMITS.apps + 1),
    prepare('SELECT "clientId" AS clientId, "expiresAt" AS expiresAt, "createdAt" AS createdAt FROM "oauthRefreshToken" WHERE "userId"=? AND "revoked" IS NULL ' +
      'ORDER BY "createdAt" DESC LIMIT ?', id, ACCOUNT_LIMITS.tokens),
    prepare('SELECT "clientId" AS clientId, "expiresAt" AS expiresAt, "createdAt" AS createdAt FROM "oauthAccessToken" WHERE "userId"=? AND "revoked" IS NULL ' +
      'ORDER BY "createdAt" DESC LIMIT ?', id, ACCOUNT_LIMITS.tokens),
    prepare('SELECT "clientId" AS clientId, "name" AS name, "disabled" AS disabled FROM "oauthClient" WHERE "clientId" IN (' +
      'SELECT "clientId" FROM "oauthConsent" WHERE "userId"=?1 UNION SELECT "clientId" FROM "oauthRefreshToken" WHERE "userId"=?1 AND "revoked" IS NULL ' +
      'UNION SELECT "clientId" FROM "oauthAccessToken" WHERE "userId"=?1 AND "revoked" IS NULL) LIMIT 500', id),
    prepare("SELECT g.id AS id, g.resource AS resource, g.scope AS scope, g.created_at AS createdAt, g.updated_at AS updatedAt, g.expires_at AS expiresAt, " +
      "g.client_id AS clientId, c.client_name AS clientName, r.name AS resourceName, r.app_id AS app FROM nathan_mcp_grants g " +
      "JOIN nathan_mcp_clients c ON c.client_id=g.client_id LEFT JOIN nathan_mcp_resources r ON r.identifier=g.resource " +
      "WHERE g.user_id=? AND g.expires_at>unixepoch() ORDER BY g.created_at DESC LIMIT ?", id, ACCOUNT_LIMITS.apps + 1),
    // Who wrote the current administrator block, from this module's own audit row.
    prepare("SELECT actor, created_at AS at FROM nathan_security_audit WHERE target=? AND action='account_block' AND outcome='succeeded' " +
      "ORDER BY created_at DESC LIMIT 1", id),
    prepare("SELECT app_id FROM nathan_active_app_provisions WHERE user_id=?", id),
    ...access.map(s => prepare(s.sql, ...s.params))
  ]);

  // SAFETY: the batch above runs these queries in this order; AccountRows names their columns.
  const rows = results.map(r => (r.results ?? []) as any[]);
  const [users, links, flags, sessionRows, accounts, passkeys, totp, consents, refreshTokens, accessTokens, clients, mcp, blocks, provisions] = rows;
  // SAFETY: the first query selects USER_SQL's columns, which UserRow names.
  const user = users[0] as UserRow | undefined;

  if (!user) throw new AccountRefusal("Unknown account", true);
  const link = links.at(0) ?? null;
  const now = Date.now();

  const live = (row: { expiresAt: unknown }) => {
    const ms = timestampMs(row.expiresAt);

    return !Number.isFinite(ms) || ms > now;
  };

  const liveSessions = sessionRows.filter(live);

  const sessions = liveSessions.slice(0, ACCOUNT_LIMITS.sessions).map(s => ({
    // updatedAt: when Better Auth last extended the session, not the last request.
    id: String(s.id), createdAt: iso(s.createdAt), updatedAt: iso(s.updatedAt), expiresAt: iso(s.expiresAt),
    ipAddress: s.ipAddress ? String(s.ipAddress).slice(0, 64) : null, userAgent: s.userAgent ? String(s.userAgent).slice(0, 400) : null,
    current: s.id === viewer.sessionId
  }));

  // Connected apps: every OIDC client with a consent or a live token for this person.
  const client = new Map<string, { name: string | null; disabled: boolean }>(clients.map(c => [String(c.clientId), { name: c.name ?? null, disabled: truthy(c.disabled) }]));

  const apps = new Map<string, { clientId: string; name: string | null; disabled: boolean; known: boolean; consent: null | { scopes: string[]; grantedAt: string | null; updatedAt: string | null };
    refreshTokens: number; accessTokens: number; lastTokenAt: string | null }>();

  const app = (clientId: string) => {
    if (!apps.has(clientId)) apps.set(clientId, { clientId, name: client.get(clientId)?.name ?? null, disabled: client.get(clientId)?.disabled ?? false,
      known: client.has(clientId), consent: null, refreshTokens: 0, accessTokens: 0, lastTokenAt: null });

    return apps.get(clientId)!;
  };

  for (const c of consents.slice(0, ACCOUNT_LIMITS.apps)) {
    let scopes: JsonValue;

    try { scopes = JSON.parse(c.scopes || "[]"); } catch { scopes = String(c.scopes ?? "").split(/[\s,]+/); }

    app(String(c.clientId)).consent = { scopes: (Array.isArray(scopes) ? scopes : []).filter((s): s is string => isText(s) && s.length > 0).slice(0, 100),
      grantedAt: iso(c.createdAt), updatedAt: iso(c.updatedAt) };
  }

  const count = (tokens: TokenRow[], field: "refreshTokens" | "accessTokens") => {
    for (const t of tokens.filter(live)) {
      const entry = app(String(t.clientId));
      entry[field]++;
      const at = iso(t.createdAt);

      if (at && (!entry.lastTokenAt || at > entry.lastTokenAt)) entry.lastTokenAt = at;
    }
  };

  count(refreshTokens, "refreshTokens"); count(accessTokens, "accessTokens");

  const snapshot = rows.slice(rows.length - access.length);
  const context = { issuer: issuerOf(env), observedAt: new Date(now).toISOString() };
  const view = directoryView({ ...context, results: snapshot });
  // Resolve tenant-only access with the same policy, groups and verified email.
  // Do not expose workspace identities or treat tenant roles as app roles.
  const withoutAppGrants = snapshot.slice();
  withoutAppGrants[2] = [];
  const fallback = directoryView({ ...context, results: withoutAppGrants });
  // Same D1 batch as the decision. Only expose definitions for the person's
  // effective roles, and only to this privileged Studio projection.
  const roleRows = snapshot[4];
  const groupName = new Map<string, string>((view?.groups ?? []).map((g: any) => [g.id, g.name]));

  const applications = Object.entries(view?.applications ?? {}).map(([appId, decision]: [string, any]) => ({
    id: appId, enabled: decision.enabled, accessMode: decision.accessMode, allowed: decision.allowed, reason: decision.reason,
    roles: decision.roles, permissions: decision.permissions,
    tenantAccess: fallback?.applications[appId]?.reason === "granted",
    requiresMember: provisions.some(p => p.app_id === appId),
    roleDefinitions: roleDefinitions(roleRows.filter(r => r.app === appId && decision.roles.includes(r.key))),
    // Why: every grant that reaches this person for the application, directly or through a group.
    via: (view?.grants ?? []).filter((g: any) => g.app === appId)
      .map((g: any) => ({ role: g.role, type: g.via.type, id: g.via.id, ...(g.via.type === "group" && { name: groupName.get(g.via.id) ?? null }) }))
  }));

  const block = blockState(user, link, now);
  const protection = await adminProtection(env, id);

  const blockRefusal = id === viewer.userId ? "An administrator cannot block their own account"
    : protection === "the bootstrap owner" ? "The bootstrap owner is never blocked"
      : protection && await otherActiveAdmins(env, id) === 0 ? "The last administrator is never blocked"
        : block.banned && block.source === "administrator" && block.expiresAt === null ? "This account is already blocked" : null;

  const factors = Number(totp[0]?.factors ?? 0), verifiedFactors = Number(totp[0]?.verified ?? 0);

  return {
    user: { id: user.id, name: user.name ?? "", email: user.email, emailVerified: truthy(user.emailVerified), role: user.role ?? null,
      createdAt: iso(user.createdAt), owner: truthy(flags[0]?.owner), adminGrant: truthy(flags[0]?.adminGrant), administratorProtection: protection },
    block: {
      ...block,
      by: block.source === "administrator" && blocks[0] ? String(blocks[0].actor) : null,
      at: block.source === "administrator" && blocks[0] ? new Date(Number(blocks[0].at) * 1000).toISOString() : null,
      canBlock: blockRefusal === null, blockRefusal,
      canUnblock: block.banned || block.deprovisioned,
      // With a directory deprovisioning in force, only the recorded SCIM override unblocks.
      unblockNeedsDirectoryOverride: block.deprovisioned
    },
    sessions,
    signInMethods: {
      emailVerified: truthy(user.emailVerified),
      password: accounts.some(a => a.provider === "credential" && truthy(a.password)),
      providers: accounts.filter(a => a.provider !== "credential").slice(0, ACCOUNT_LIMITS.methods).map(a => ({ provider: String(a.provider), linkedAt: iso(a.createdAt) })),
      passkeys: passkeys.slice(0, ACCOUNT_LIMITS.methods).map(p => ({ name: p.name ? String(p.name).slice(0, 200) : null, createdAt: iso(p.createdAt),
        deviceType: p.deviceType ?? null, backedUp: truthy(p.backedUp) })),
      // enrolled: an authenticator app whose first code was verified. pending: one that was started and never verified.
      totp: { enrolled: verifiedFactors > 0, pending: factors > verifiedFactors },
      twoFactorEnabled: truthy(user.twoFactorEnabled)
    },
    connectedApps: {
      oidc: [...apps.values()],
      mcp: mcp.slice(0, ACCOUNT_LIMITS.apps).map(g => ({ id: String(g.id), clientId: String(g.clientId), clientName: g.clientName ?? null, resource: String(g.resource),
        resourceName: g.resourceName ?? null, app: g.app ?? null, scopes: String(g.scope ?? "").split(" ").filter(Boolean),
        createdAt: new Date(Number(g.createdAt) * 1000).toISOString(), updatedAt: new Date(Number(g.updatedAt) * 1000).toISOString(),
        expiresAt: new Date(Number(g.expiresAt) * 1000).toISOString() }))
    },
    access: { applications, groups: view?.groups ?? [] },
    truncated: {
      sessions: liveSessions.length > ACCOUNT_LIMITS.sessions || sessionRows.length === ACCOUNT_LIMITS.sessions * 3,
      providers: accounts.length > ACCOUNT_LIMITS.methods, passkeys: passkeys.length > ACCOUNT_LIMITS.methods,
      consents: consents.length > ACCOUNT_LIMITS.apps, mcp: mcp.length > ACCOUNT_LIMITS.apps,
      tokens: refreshTokens.length === ACCOUNT_LIMITS.tokens || accessTokens.length === ACCOUNT_LIMITS.tokens
    },
    observedAt: new Date(now).toISOString()
  };
}

// ---- back-channel logout -------------------------------------------------------------------------

const ENABLED_RECIPIENT = 'c."backchannelLogoutUri" IS NOT NULL AND ifnull(c."disabled",0) IN (0,\'0\',\'false\')';

/** Every enabled client with a back-channel logout URI that holds a token or a consent of the user: the recipients SCIM deprovisioning notifies. */
const USER_RECIPIENTS = 'FROM "oauthClient" c WHERE ' + ENABLED_RECIPIENT + " AND (" +
  'EXISTS (SELECT 1 FROM "oauthAccessToken" t WHERE t."clientId"=c."clientId" AND t."userId"=?1) OR ' +
  'EXISTS (SELECT 1 FROM "oauthRefreshToken" t WHERE t."clientId"=c."clientId" AND t."userId"=?1) OR ' +
  'EXISTS (SELECT 1 FROM "oauthConsent" t WHERE t."clientId"=c."clientId" AND t."userId"=?1))';

/** The clients that hold a token issued through one session. */
const SESSION_RECIPIENTS = 'FROM "oauthClient" c WHERE ' + ENABLED_RECIPIENT + " AND (" +
  'EXISTS (SELECT 1 FROM "oauthAccessToken" t WHERE t."clientId"=c."clientId" AND t."userId"=?1 AND t."sessionId"=?2) OR ' +
  'EXISTS (SELECT 1 FROM "oauthRefreshToken" t WHERE t."clientId"=c."clientId" AND t."userId"=?1 AND t."sessionId"=?2))';

const queueUserLogout = (userId: string, reason: string) => statement(
  "INSERT INTO nathan_backchannel_deliveries(id,client_id,user_id,reason) SELECT lower(hex(randomblob(16))), c.\"clientId\", ?1, ?2 " + USER_RECIPIENTS, userId, reason);

/** Sessions, unrevoked tokens and logout recipients, read in the batch that ends them. */
const userTotals = (userId: string) => statement(
  'SELECT (SELECT count(*) FROM "session" WHERE "userId"=?1) AS sessions, ' +
  '(SELECT count(*) FROM "oauthAccessToken" WHERE "userId"=?1 AND "revoked" IS NULL) AS accessTokens, ' +
  '(SELECT count(*) FROM "oauthRefreshToken" WHERE "userId"=?1 AND "revoked" IS NULL) AS refreshTokens, ' +
  "(SELECT count(*) " + USER_RECIPIENTS + ") AS logoutNotifications, " +
  "(SELECT count(*) FROM nathan_mcp_grants WHERE user_id=?1 AND expires_at>unixepoch()) AS mcpConnections", userId);

const totalsOf = (result: D1Result<RevocationCounts>) => {
  const row = result.results[0] ?? {};

  return { sessions: Number(row.sessions ?? 0), accessTokens: Number(row.accessTokens ?? 0), refreshTokens: Number(row.refreshTokens ?? 0),
    logoutNotifications: Number(row.logoutNotifications ?? 0) };
};

/**
 * Tries the queued logout notifications once, now, so relying parties do not wait for the next
 * maintenance run. Never throws; a delivery that fails stays queued and is retried with backoff.
 * The queue is loaded on demand: it builds a Better Auth instance to sign the logout tokens, which
 * nothing else in this module needs.
 */
export async function sendQueuedLogouts(env: AuthEnv, queued: number, sessionId: string | null = null): Promise<number> {
  if (queued < 1) return 0;

  try {
    const { deliverLogouts } = await import("./logout-queue");

    return (await deliverLogouts(env, { sessionId, limit: 25 })).delivered;
  } catch { return 0; }
}

// ---- sessions and connected apps -----------------------------------------------------------------

/** The session exists and belongs to the account (?1 user, ?2 session): every write of endSession carries it. */
const OWN_SESSION = 'EXISTS (SELECT 1 FROM "session" WHERE "userId"=?1 AND "id"=?2)';

/** Ends one session and revokes the access and refresh tokens issued through it. */
export async function endSession(env: AuthEnv, input: any, actor: string, viewer: { sessionId: string }) {
  return guarded(env, actor, "account_session_end", input?.userId, async () => {
    const id = accountId(input?.userId), sessionId = sessionIdOf(input?.sessionId);
    await loadAccount(env, id);
    confirmed(input, ACCOUNT_CONFIRMATIONS.endSession(sessionId));
    const now = new Date().toISOString();

    const results = await commit(env, [
      statement('SELECT (SELECT count(*) FROM "oauthAccessToken" WHERE "userId"=?1 AND "sessionId"=?2 AND "revoked" IS NULL) AS accessTokens, ' +
        '(SELECT count(*) FROM "oauthRefreshToken" WHERE "userId"=?1 AND "sessionId"=?2 AND "revoked" IS NULL) AS refreshTokens, ' +
        '(SELECT count(*) FROM "session" WHERE "userId"=?1 AND "id"=?2) AS sessions, (SELECT count(*) ' + SESSION_RECIPIENTS + ") AS logoutNotifications", id, sessionId),
      // Queued first: deleting the session clears the tokens' session ids (ON DELETE SET NULL).
      statement("INSERT INTO nathan_backchannel_deliveries(id,client_id,user_id,session_id,reason) " +
        "SELECT lower(hex(randomblob(16))), c.\"clientId\", ?1, ?2, 'admin.session-end' " + SESSION_RECIPIENTS +
        " AND " + OWN_SESSION, id, sessionId),
      statement('UPDATE "oauthAccessToken" SET "revoked"=?3 WHERE "userId"=?1 AND "sessionId"=?2 AND "revoked" IS NULL AND ' + OWN_SESSION, id, sessionId, now),
      // Better Auth interprets a revoked refresh row as a reused token and invalidates the client's
      // whole family for this user. Removing this session's rows also removes cached rotation replies.
      statement('DELETE FROM "oauthRefreshToken" WHERE "userId"=?1 AND "sessionId"=?2 AND ' + OWN_SESSION, id, sessionId),
      statement("DELETE FROM nathan_admin_assurance WHERE session_id=?2 AND user_id=?1", id, sessionId),
      statement('DELETE FROM "session" WHERE "userId"=?1 AND "id"=?2', id, sessionId),
      // Only when the delete above removed the session.
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'account_session_end',?,'succeeded' WHERE changes()=1",
        crypto.randomUUID(), actor, id + ":" + sessionId)
    ]);

    const totals = totalsOf(results[0]);

    if (totals.sessions !== 1) throw refuse("Unknown session for this account; nothing was ended");

    return { id, sessionId, ended: true, current: sessionId === viewer.sessionId, accessTokens: totals.accessTokens, refreshTokens: totals.refreshTokens,
      logoutNotifications: totals.logoutNotifications };
  });
}

/** Ends every session and revokes every access and refresh token of the account. */
export async function signOutEverywhere(env: AuthEnv, input: any, actor: string) {
  return guarded(env, actor, "account_sign_out_everywhere", input?.userId, async () => {
    const id = accountId(input?.userId);
    const { email } = await loadAccount(env, id);
    confirmed(input, ACCOUNT_CONFIRMATIONS.signOutEverywhere(email));

    const results = await commit(env, [
      userTotals(id),
      // Queued first, while the tokens that name the recipients still exist unrevoked.
      queueUserLogout(id, "admin.sign-out"),
      ...revokeUserSessions(id, new Date().toISOString()),
      statement("DELETE FROM nathan_admin_assurance WHERE user_id=?", id),
      auditStatement(actor, "account_sign_out_everywhere", id, "succeeded")
    ]);

    const mcpConnections = Number(results[0].results[0]?.mcpConnections ?? 0);

    return { id, email, ...totalsOf(results[0]), mcpConnections,
      note: "Sessions ended; access and refresh tokens revoked; back-channel logout queued. Sign-in methods are unchanged, so the person can sign in again." +
        (mcpConnections ? " Remote MCP connections are not ended by this: revoke them one at a time." : "") };
  });
}

/** A consent or an unrevoked token of one client for one person (?1 user, ?2 client). */
const CLIENT_GRANT = '(EXISTS (SELECT 1 FROM "oauthConsent" WHERE "userId"=?1 AND "clientId"=?2) ' +
  'OR EXISTS (SELECT 1 FROM "oauthAccessToken" WHERE "userId"=?1 AND "clientId"=?2 AND "revoked" IS NULL) ' +
  'OR EXISTS (SELECT 1 FROM "oauthRefreshToken" WHERE "userId"=?1 AND "clientId"=?2 AND "revoked" IS NULL))';

const PENDING_AUTHORIZATION = 'EXISTS (SELECT 1 FROM "verification" WHERE ' + authorizationCodeForClient("?2", "?1") + ')';

/** Ends one OIDC client's consent, pending authorizations and tokens for this person. */
export async function revokeConsent(env: AuthEnv, input: any, actor: string) {
  return guarded(env, actor, "account_consent_revoke", input?.userId, async () => {
    const id = accountId(input?.userId), clientId = clientIdOf(input?.clientId);
    const { email } = await loadAccount(env, id);
    confirmed(input, ACCOUNT_CONFIRMATIONS.revokeConsent(clientId, email));
    const now = new Date().toISOString();

    const results = await commit(env, [
      statement('SELECT (SELECT count(*) FROM "oauthConsent" WHERE "userId"=?1 AND "clientId"=?2) AS consents, ' +
        '(SELECT count(*) FROM "oauthAccessToken" WHERE "userId"=?1 AND "clientId"=?2 AND "revoked" IS NULL) AS accessTokens, ' +
        '(SELECT count(*) FROM "oauthRefreshToken" WHERE "userId"=?1 AND "clientId"=?2 AND "revoked" IS NULL) AS refreshTokens, ' +
        PENDING_AUTHORIZATION + ' AS pendingAuthorization, ' +
        '(SELECT count(*) FROM "oauthClient" c WHERE c."clientId"=?2 AND ' + ENABLED_RECIPIENT + ' AND ' + CLIENT_GRANT + ") AS logoutNotifications", id, clientId),
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?3,?4,'account_consent_revoke',?5,'succeeded' WHERE " + CLIENT_GRANT + " OR " + PENDING_AUTHORIZATION,
        id, clientId, crypto.randomUUID(), actor, id + ":" + clientId),
      statement("INSERT INTO nathan_backchannel_deliveries(id,client_id,user_id,reason) SELECT lower(hex(randomblob(16))), c.\"clientId\", ?1, 'admin.consent-revoke' " +
        'FROM "oauthClient" c WHERE c."clientId"=?2 AND ' + ENABLED_RECIPIENT + " AND " + CLIENT_GRANT, id, clientId),
      statement('UPDATE "oauthAccessToken" SET "revoked"=?3 WHERE "userId"=?1 AND "clientId"=?2 AND "revoked" IS NULL', id, clientId, now),
      statement('UPDATE "oauthRefreshToken" SET "revoked"=?3 WHERE "userId"=?1 AND "clientId"=?2 AND "revoked" IS NULL', id, clientId, now),
      statement('UPDATE "oauthRefreshToken" SET "rotationReplayResponse"=NULL, "rotationReplayExpiresAt"=NULL WHERE "userId"=?1 AND "clientId"=?2 AND "rotationReplayExpiresAt" IS NOT NULL', id, clientId),
      statement('DELETE FROM "verification" WHERE ' + authorizationCodeForClient("?2", "?1"), id, clientId),
      statement('DELETE FROM "oauthConsent" WHERE "userId"=?1 AND "clientId"=?2', id, clientId)
    ]);

    const row = results[0].results[0] ?? {};
    const consents = Number(row.consents ?? 0), accessTokens = Number(row.accessTokens ?? 0), refreshTokens = Number(row.refreshTokens ?? 0);

    if (!row.pendingAuthorization && consents + accessTokens + refreshTokens === 0)
      throw refuse("Nothing to revoke: this person has no consent, pending authorization or active token for that client");

    return { id, clientId, revoked: true, consents, accessTokens, refreshTokens,
      logoutNotifications: Number(row.logoutNotifications ?? 0),
      note: "Consent removed, pending authorizations canceled, and the client's tokens for this person revoked." };
  });
}

/** Revokes one remote MCP connection of this person through the MCP authorization server's own operation. */
export async function revokeMcpConnection(env: AuthEnv, input: any, actor: string) {
  return guarded(env, actor, "account_mcp_connection_revoke", input?.userId, async () => {
    const id = accountId(input?.userId), grantId = grantIdOf(input?.grantId);
    await loadAccount(env, id);
    confirmed(input, ACCOUNT_CONFIRMATIONS.revokeMcpConnection(grantId));

    const grant = await env.DB.prepare("SELECT user_id AS userId, client_id AS clientId, resource FROM nathan_mcp_grants WHERE id=?").bind(grantId)
      .first<{ userId: string; clientId: string; resource: string }>();

    // A connection of another person is refused exactly like an unknown one.
    if (!grant || grant.userId !== id) throw refuse("Unknown MCP connection for this account");

    try { await applyMcpOperation(env, { op: "grant.revoke", grantId, confirm: "CONFIRM REVOKE " + grantId }, actor); }
    catch (error) {
      if (error instanceof Error && error.message === "Unknown grant") throw refuse("Unknown MCP connection for this account");
      throw error;
    }

    await audit(env, actor, "account_mcp_connection_revoke", id + ":" + grantId, "succeeded");

    return { id, grantId, clientId: grant.clientId, resource: grant.resource, revoked: true };
  });
}

// ---- block and unblock ---------------------------------------------------------------------------

/**
 * Aborts the surrounding D1 batch when the account is the bootstrap owner or no other active
 * administrator would remain: the INSERT then carries a NULL id, which the audit table refuses, and
 * D1 rolls the whole batch back. Otherwise it inserts nothing.
 */
function blockGuard(env: AuthEnv, userId: string): Statement {
  const others = otherActiveAdminsCount(env, userId);

  return statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT NULL,'system:account-admin','account_block',?,'aborted' " +
    "WHERE EXISTS (SELECT 1 FROM nathan_bootstrap_status b WHERE b.admin_user_id=?) OR (" + others.sql + ") < 1", userId, userId, ...others.params);
}

/** Blocks an account: a permanent administrator ban, with every session and token ended. */
export async function blockAccount(env: AuthEnv, input: any, actor: string) {
  return guarded(env, actor, "account_block", input?.userId, async () => {
    const id = accountId(input?.userId);
    const { user, link, email } = await loadAccount(env, id);
    confirmed(input, ACCOUNT_CONFIRMATIONS.block(email));

    if (input?.reason !== undefined && (!isText(input.reason) || input.reason.length > 200 || CONTROL.test(input.reason))) throw refuse("Invalid block reason");

    if (id === actor) throw refuse("An administrator cannot block their own account");
    const protection = await adminProtection(env, id);

    if (protection === "the bootstrap owner") throw refuse("The bootstrap owner is never blocked");

    if (await otherActiveAdmins(env, id) === 0)
      throw refuse(protection ? "The last administrator is never blocked" : "A block needs another active administrator; nothing was blocked");
    const before = blockState(user, link);

    if (before.banned && before.source === "administrator" && before.expiresAt === null) throw refuse("This account is already blocked");
    const note = isText(input?.reason) ? input.reason.trim() : "";
    const now = new Date().toISOString();
    let results;

    try {
      results = await commit(env, [
        blockGuard(env, id),
        userTotals(id),
        // Replaces Nathan's SCIM ban or an expiring ban too: the 0016 trigger then records that the ban is no longer Nathan's.
        statement('UPDATE "user" SET "banned"=1, "banReason"=?, "banExpires"=NULL, "updatedAt"=? WHERE "id"=?', note ? ADMIN_BAN_REASON + ": " + note : ADMIN_BAN_REASON, now, id),
        queueUserLogout(id, "admin.block"),
        ...revokeUserSessions(id, now),
        statement("DELETE FROM nathan_admin_assurance WHERE user_id=?", id),
        auditStatement(actor, "account_block", id, "succeeded")
      ]);
    } catch (error) {
      // The guard aborted the batch (an owner claim or another administrator's block landed meanwhile).
      if (await adminProtection(env, id) === "the bootstrap owner") throw refuse("The bootstrap owner is never blocked");

      if (await otherActiveAdmins(env, id) === 0) throw refuse("The last administrator is never blocked");
      throw error;
    }

    return { id, email, blocked: true, source: "administrator" as const, replaced: before.source, ...totalsOf(results[1]),
      note: "Blocked. Sessions ended, access and refresh tokens revoked, back-channel logout queued." +
        (before.deprovisioned ? " The directory also deactivated this account; unblocking needs the directory override." : "") };
  });
}

/**
 * Unblocks an account. With a directory deprovisioning in force this refuses, unless the
 * administrator confirms `directoryOverride`: then SCIM's keep-active records the override and lifts
 * Nathan's SCIM ban, and any administrator ban left on the account is lifted after it.
 */
export async function unblockAccount(env: AuthEnv, input: any, actor: string) {
  return guarded(env, actor, "account_unblock", input?.userId, async () => {
    const id = accountId(input?.userId);
    const { user, link, email } = await loadAccount(env, id);

    if (input?.directoryOverride !== undefined && !isBoolean(input.directoryOverride)) throw refuse("Invalid directory override");

    if (id === actor) throw refuse("An administrator cannot unblock their own account");
    const before = blockState(user, link);
    const override = input?.directoryOverride === true;

    if (before.deprovisioned) {
      if (!override) throw refuse("The directory deactivated this account (SCIM connection " + link!.connection + "). Unblocking it overrides the directory; confirm the directory override.");
      confirmed(input, ACCOUNT_CONFIRMATIONS.unblockOverride(email, link!.connection));

      // The override the SCIM lifecycle already records; it audits scim_user_keep_active itself.
      try { await scimUserOperation(env, { op: "keep-active", connection: link!.connection, scimId: link!.scimId, confirm: "CONFIRM KEEP ACTIVE " + email }, actor); }
      catch (error) {
        throw error instanceof Error && /^(The directory reports|No linked|Unknown SCIM connection)/.test(error.message)
          ? refuse("The directory's state changed meanwhile; nothing was unblocked") : error;
      }
    } else {
      if (override) throw refuse("No directory deprovisioning is in force for this account; unblock it without the directory override");

      if (!before.banned) throw refuse("This account is not blocked");
      confirmed(input, ACCOUNT_CONFIRMATIONS.unblock(email));
    }

    const outcome = override ? "succeeded_directory_override" : "succeeded";
    await commit(env, [
      // Never while a directory deprovisioning is in force: after the override above it no longer is.
      statement('UPDATE "user" SET "banned"=0, "banReason"=NULL, "banExpires"=NULL, "updatedAt"=?2 WHERE "id"=?1 AND "banned" IN (1,\'1\') AND NOT ' + DEPROVISIONED_SQL + " RETURNING \"id\"",
        id, new Date().toISOString()),
      // The override alone is an unblock, whether or not an administrator ban was left to lift.
      statement("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?2,?3,'account_unblock',?1,?4 WHERE NOT " + DEPROVISIONED_SQL +
        ' AND EXISTS (SELECT 1 FROM "user" WHERE "id"=?1 AND ifnull("banned",0) NOT IN (1,\'1\'))', id, crypto.randomUUID(), actor, outcome)
    ]);
    const after = await loadAccount(env, id);
    const state = blockState(after.user, after.link);

    if (state.banned || state.deprovisioned) throw refuse("The account's block changed meanwhile; it is still blocked");

    return { id, email, blocked: false, directoryOverride: override,
      note: (override ? "Unblocked, and the directory deprovisioning is overridden: replays and resyncs keep this, a new deprovision change from the directory applies again. "
        : "Unblocked. ") + "Sessions and tokens ended earlier are not restored; the person signs in again." };
  });
}
