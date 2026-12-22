import { planBatch } from "./agents/commit.ts";
/**
 * The lifecycle of an OAuth client after it exists: rename, replace redirect URIs, sign-out
 * settings, secret rotation, delete, appearance and its application link.
 *
 * One service, two callers:
 * - Identity Studio (src/auth/studio-api/clients.ts, applications.ts): a verified administrator with
 *   step-up, over the Studio API router (same-origin, schema, body limit).
 * - The admin MCP tools (src/auth/mcp-clients.ts). They add their own, narrower rules on top: only
 *   clients registered over MCP, the live-client lockdown and sealed secret delivery.
 *
 * Better Auth's own update, rotate and delete endpoints accept only the administrator who created a
 * client, so these operations write the oauthClient row directly. That makes the rules here the only
 * ones that apply: every operation classifies the client first (clientFacts) and refuses what its
 * origin does not allow (refusalFor).
 *
 * Rules for every operation:
 * - No result, error or audit row contains a client secret, except the one-time result of
 *   rotateClientSecret.
 * - An operation is one D1 batch whose first statement is its own success audit row, written only if
 *   the client is still in the state that was checked. Otherwise the batch rolls back.
 * - A redirect change ends the client's consents, its refresh and stored access tokens and any
 *   unredeemed authorization code. A JWT access token already issued still verifies at a resource
 *   server until it expires, within 15 minutes.
 * - An application link is never created from a hostname, a suffix or a redirect URI.
 */
import { isText, isBoolean, isRecord } from "../shared/security.mjs";
import type { JsonValue, JsonObject } from "../shared/json";
import { queryBatch } from "./query-batch.ts";
import type { AuthEnv } from "./env";
import { audit, studioRedirectList, applicationLinkStatements, GATEWAY_CALLBACK, GATEWAY_BACKCHANNEL } from "./admin-service.ts";
import { loadVerifiedRealm } from "./domain-realm.ts";
import { NATHAN_MCP_CLIENT_ID, firstPartyMcpClientEnabled } from "./first-party-mcp-client.ts";
import { adminOnlyMcpResource, ensureMcpClientLink, GROUP_OWNER_MCP_SCOPE, legacyMcpResource, MEMBER_MCP_SCOPE,
  nathanMcpResources, roleMcpEnabled, siteMcpEnabled } from "./mcp-endpoints";
import { validateCallbackPath } from "../shared/realm.mjs";
import { resolveAppearance, AppearanceError } from "../ui/appearance.ts";
import { isPublicRoutableHost } from "@better-auth/core/utils/host";
import { authorizationCodeForClient } from "./session-revocation";
import {
  clientName, validateRedirectUris, validateAdminMcpRedirects, applicationTypeFor, newClientSecret, hashClientSecret,
  MAX_REDIRECT_URIS, ADMIN_MCP_PURPOSE, ADMIN_MCP_CLIENT_SCOPES
} from "../mcp/client-registration.mjs";

/** The operation was refused. The message is safe to show: it never holds a secret. */
export class ClientRefusal extends Error {}

/** No client has this ID (404 on a read). */
export class UnknownClient extends ClientRefusal {
  constructor() { super("Unknown OAuth client"); }
}

const CLIENT_ID = /^[A-Za-z0-9._-]{1,200}$/;
const APP_ID = /^[a-z][a-z0-9-]{0,62}$/;

const origin = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin;

/** Nathan's own resources. A client linked to one of them belongs to Nathan, not to an application. */
export const adminMcpResource = (env: AuthEnv) => siteMcpEnabled(env) ? adminOnlyMcpResource(env) : legacyMcpResource(env);

export const adminMcpClientScopes = (env: AuthEnv) => roleMcpEnabled(env)
  ? [...ADMIN_MCP_CLIENT_SCOPES, MEMBER_MCP_SCOPE, GROUP_OWNER_MCP_SCOPE] : [...ADMIN_MCP_CLIENT_SCOPES];

const directoryResource = (env: AuthEnv) => origin(env) + "/directory";
const peopleResource = (env: AuthEnv) => origin(env) + "/people";

/** Runs a pure validator, turning its message into a refusal. */
function checked<T>(validate: () => T): T {
  try { return validate(); }
  catch (error) {
    if (error instanceof ClientRefusal) throw error;
    throw new ClientRefusal(error instanceof Error ? error.message.slice(0, 300) : "Invalid input");
  }
}

function clientIdOf(value: string): string {
  if (!isText(value) || !CLIENT_ID.test(value)) throw new ClientRefusal("Invalid client ID");

  return value;
}

/** The verified domain-wide realm, or null. A realm that is configured but not verified refuses the change. */
async function verifiedRealm(env: AuthEnv) {
  try { return await loadVerifiedRealm(env); }
  catch { throw new ClientRefusal("The domain realm configuration is incomplete or unverified; fix it before changing this client"); }
}

const webHost = (uri: string) => {
  const url = URL.parse(uri);

  return url && (url.protocol === "https:" || url.protocol === "http:") ? url.hostname.replace(/\.$/, "") : null;
};

/**
 * AGENTS.md: the apex and subdomains of a verified realm become clients only by explicit
 * registration, disabled by default. So a change may not bring in a realm host the client does
 * not already use (`already`); that host registers through the realm flow instead.
 */
export async function refuseNewRealmHosts(env: AuthEnv, uris: string[], already: ReadonlySet<string> = new Set()) {
  const realm = await verifiedRealm(env);

  if (!realm) return;

  for (const uri of uris) {
    const host = webHost(uri);

    if (host && (host === realm.apex || host.endsWith("." + realm.apex)) && !already.has(host))
      throw new ClientRefusal("Hosts in the verified realm " + realm.apex + " register through Identity Studio's domain-wide SSO flow");
  }
}

// ---- What a client is --------------------------------------------------------------------------

/**
 * Where a client came from, read from stored rows only (never from a hostname):
 * - first-party: the built-in nathan-mcp client (./first-party-mcp-client.ts);
 * - realm: a domain-wide SSO registration (nathan_realm_clients);
 * - mcp-registered: created by the nathan_client_register MCP tool (nathan_mcp_client_registrations);
 * - directory, people: client-credentials clients of Nathan's directory and People APIs;
 * - machine: any other client without the authorization-code grant;
 * - studio: everything else (created in Identity Studio or by a deploy script).
 */
export type ClientOrigin = "first-party" | "realm" | "mcp-registered" | "directory" | "people" | "machine" | "studio";

export type ClientOperation = "rename" | "redirects" | "logout" | "rotate" | "delete" | "appearance" | "link";

export const CLIENT_OPERATIONS: readonly ClientOperation[] = ["rename", "redirects", "logout", "rotate", "delete", "appearance", "link"];

export type ClientFacts = {
  clientId: string;
  name: string | null;
  disabled: boolean;
  origin: ClientOrigin;
  /** Can get administrator MCP tokens: linked to <issuer>/mcp, registered for it, or nathan-mcp. */
  adminMcp: boolean;
  /** A Nathan gateway's client: its callback and back-channel logout paths are fixed. */
  gateway: boolean;
  native: boolean;
  /** Has a secret and authenticates with it. */
  confidential: boolean;
  /** Registered with token endpoint auth method "none" (PKCE only). Loopback redirects are for these alone. */
  publicClient: boolean;
  /** Signs people in (authorization code). False: client credentials only. */
  interactive: boolean;
  authMethod: string | null;
  applicationType: string | null;
  subjectType: string | null;
  grantTypes: string[];
  redirectUris: string[];
  /** The stored column, compared again inside the write so a concurrent change is refused. */
  redirectUrisStored: string;
  postLogoutRedirectUris: string[];
  endSession: boolean;
  backchannelLogoutUri: string | null;
  resources: string[];
  principalKind: "agent" | "auto";
  application: { id: string; name: string | null } | null;
  registration: { key: string; purpose: string; studioEnableRequired: boolean } | null;
  realm: { hostname: string; kind: string; status: string } | null;
  appearance: unknown;
  createdAt: unknown;
  updatedAt: unknown;
};

type ClientRow = {
  clientId: string; name: string | null; disabled: number | null; hasSecret: number; authMethod: string | null;
  applicationType: string | null; subjectType: string | null; grantTypes: string | null; redirectUris: string | null; postLogoutRedirectUris: string | null;
  endSession: number | null; backchannelLogoutUri: string | null; metadata: string | null; createdAt: unknown; updatedAt: unknown;
  resources: string | null; principalKind: string | null; registrationKey: string | null; registrationPurpose: string | null;
  studioEnableRequired: number | null; realmHostname: string | null; realmKind: string | null; realmStatus: string | null;
  appId: string | null; appName: string | null;
};

const CLIENT_COLUMNS =
  'c."clientId" AS clientId, c."name" AS name, c."disabled" AS disabled, c."clientSecret" IS NOT NULL AS hasSecret, ' +
  'c."tokenEndpointAuthMethod" AS authMethod, c."applicationType" AS applicationType, c."subjectType" AS subjectType, c."grantTypes" AS grantTypes, ' +
  'c."redirectUris" AS redirectUris, c."postLogoutRedirectUris" AS postLogoutRedirectUris, c."enableEndSession" AS endSession, ' +
  'c."backchannelLogoutUri" AS backchannelLogoutUri, c."metadata" AS metadata, c."createdAt" AS createdAt, c."updatedAt" AS updatedAt, ' +
  '(SELECT json_group_array(x."resourceId") FROM "oauthClientResource" x WHERE x."clientId"=c."clientId") AS resources, ' +
  "p.principal_kind AS principalKind, r.registration_key AS registrationKey, r.purpose AS registrationPurpose, " +
  "r.studio_enable_required AS studioEnableRequired, d.hostname AS realmHostname, d.kind AS realmKind, d.status AS realmStatus, " +
  "l.app_id AS appId, a.display_name AS appName";

const CLIENT_FROM =
  ' FROM "oauthClient" c LEFT JOIN nathan_client_principals p ON p.client_id=c."clientId" ' +
  'LEFT JOIN nathan_mcp_client_registrations r ON r.client_id=c."clientId" ' +
  'LEFT JOIN nathan_realm_clients d ON d.oauth_client_id=c."clientId" ' +
  'LEFT JOIN nathan_application_clients l ON l.client_id=c."clientId" ' +
  "LEFT JOIN nathan_applications a ON a.id=l.app_id";

/** Better Auth stores string lists as JSON arrays; a space-separated value is tolerated. */
function list(value: string | null): string[] {
  if (!isText(value) || !value) return [];

  try {
    const parsed = JSON.parse(value);

    if (Array.isArray(parsed)) return parsed.filter((item): item is string => isText(item));
  } catch { /* not JSON */ }

  return value.split(" ").filter(Boolean);
}

function object(value: string | null): JsonObject {
  if (!isText(value) || !value) return {};

  try {
    const parsed = JSON.parse(value);

    return isRecord(parsed) ? Object.fromEntries(Object.entries(parsed)) : {};
  } catch { return {}; }
}

function factsOf(env: AuthEnv, row: ClientRow): ClientFacts {
  const grantTypes = list(row.grantTypes);
  const resources = list(row.resources);
  // Better Auth's default grant is the authorization code, so a row without grant types signs people in.
  const interactive = grantTypes.length === 0 || grantTypes.includes("authorization_code");
  const firstParty = row.clientId === NATHAN_MCP_CLIENT_ID;

  const clientOrigin: ClientOrigin = firstParty ? "first-party" : row.realmHostname ? "realm" : row.registrationKey ? "mcp-registered"
    : interactive ? "studio" : resources.includes(directoryResource(env)) ? "directory" : resources.includes(peopleResource(env)) ? "people" : "machine";

  const backchannel = row.backchannelLogoutUri ? URL.parse(row.backchannelLogoutUri) : null;

  return {
    clientId: row.clientId, name: row.name, disabled: row.disabled === 1, origin: clientOrigin,
    adminMcp: firstParty || row.registrationPurpose === ADMIN_MCP_PURPOSE || nathanMcpResources(env).some(resource => resources.includes(resource)),
    gateway: row.realmKind === "gateway" || backchannel?.pathname === GATEWAY_BACKCHANNEL,
    native: row.applicationType === "native",
    confidential: row.hasSecret === 1 && row.authMethod !== "none", publicClient: row.authMethod === "none",
    interactive, authMethod: row.authMethod, applicationType: row.applicationType, subjectType: row.subjectType, grantTypes,
    redirectUris: list(row.redirectUris), redirectUrisStored: row.redirectUris ?? "",
    postLogoutRedirectUris: list(row.postLogoutRedirectUris), endSession: row.endSession === 1,
    backchannelLogoutUri: row.backchannelLogoutUri, resources,
    principalKind: row.principalKind === "agent" ? "agent" : "auto",
    application: row.appId ? { id: row.appId, name: row.appName } : null,
    registration: row.registrationKey && row.registrationPurpose
      ? { key: row.registrationKey, purpose: row.registrationPurpose, studioEnableRequired: row.studioEnableRequired === 1 } : null,
    realm: row.realmHostname ? { hostname: row.realmHostname, kind: row.realmKind ?? "web", status: row.realmStatus ?? "" } : null,
    appearance: object(row.metadata).appearance ?? null,
    createdAt: row.createdAt, updatedAt: row.updatedAt
  };
}

/** Everything the rules need to know about one client, or null. */
export async function clientFacts(env: AuthEnv, clientId: string): Promise<ClientFacts | null> {
  const row = await env.DB.prepare("SELECT " + CLIENT_COLUMNS + CLIENT_FROM + ' WHERE c."clientId"=? LIMIT 1').bind(clientId).first<ClientRow>();

  return row ? factsOf(env, row) : null;
}

async function knownClient(env: AuthEnv, clientId: string): Promise<ClientFacts> {
  const facts = await clientFacts(env, clientId);

  if (!facts) throw new UnknownClient();

  return facts;
}

const NO_REDIRECTS = "This client signs in with client credentials only: it has no redirect URIs, sign-out or hosted page";
const NATHAN_OWNED = "This client belongs to Nathan itself, not to an application";

/**
 * Why `operation` may not be applied to this client, or null when it may. This is the whole
 * matrix: enable and disable are not listed because every client allows them (setOAuthClientStatus).
 */
export function refusalFor(facts: ClientFacts, operation: ClientOperation): string | null {
  // ensureNathanMcpClient restores this client's shape; anything set here would be undone or would break its checks.
  if (facts.origin === "first-party") return "The built-in nathan-mcp client allows enable and disable only";

  switch (operation) {
    case "rename": case "delete": return null;
    case "redirects": return facts.interactive ? null : NO_REDIRECTS;
    case "rotate": return facts.confidential ? null : "Public clients have no secret to rotate";
    case "logout":
      if (!facts.interactive) return NO_REDIRECTS;

      if (facts.adminMcp) return "Admin MCP clients do not use sign-out redirects";

      return facts.gateway ? "The gateway handles its own sign-out; its back-channel logout stays on" : null;
    case "appearance":
      if (!facts.interactive) return NO_REDIRECTS;

      return facts.adminMcp ? "Consent for administrator MCP access always uses Nathan's stock pages" : null;
    case "link":
      return facts.adminMcp || facts.origin === "directory" || facts.origin === "people" ? NATHAN_OWNED : null;
  }
}

function allow(facts: ClientFacts, operation: ClientOperation) {
  const reason = refusalFor(facts, operation);

  if (reason) throw new ClientRefusal(reason);
}

/** The matrix for one client, for a detail page: which actions to offer, and why not. */
export function clientCapabilities(facts: ClientFacts) {
  // SAFETY: CLIENT_OPERATIONS defines ClientOperation and emits one entry per operation without filtering.
  return Object.fromEntries(CLIENT_OPERATIONS.map(operation => {
    const reason = refusalFor(facts, operation);

    return [operation, reason ? { allowed: false, reason } : { allowed: true }];
  })) as Record<ClientOperation, { allowed: boolean; reason?: string }>;
}

// ---- Shared cores (Studio and MCP) --------------------------------------------------------------

type Statement = D1PreparedStatement;

const now = () => new Date().toISOString();

/** SQL on an oauthClient row: it still is what `confidential` means in ClientFacts. */
const HAS_SECRET = '"clientSecret" IS NOT NULL AND COALESCE("tokenEndpointAuthMethod",\'client_secret_basic\')<>\'none\'';

/** SQL: is the date column in the future? Better Auth writes ISO strings to D1; epoch milliseconds are tolerated. */
const future = (column: string) =>
  "(CASE WHEN typeof(" + column + ") IN ('integer','real') THEN " + column + " > unixepoch()*1000 " +
  "WHEN " + column + " GLOB '[0-9]*' AND " + column + " NOT GLOB '*[^0-9]*' THEN CAST(" + column + " AS INTEGER) > unixepoch()*1000 " +
  "ELSE COALESCE(unixepoch(" + column + ") > unixepoch(), 0) END)";

/**
 * Ends everything a client was granted: consents, refresh tokens, stored (opaque) access tokens and
 * authorization codes not yet redeemed (Better Auth keeps those in `verification`, with the
 * authorization query in `value`). A JWT access token already issued still verifies at a resource
 * server that checks it locally, until it expires (at most 15 minutes).
 */
export function grantRevocation(env: AuthEnv, clientId: string): Statement[] {
  return [
    env.DB.prepare('DELETE FROM "verification" WHERE ' + authorizationCodeForClient("?1")).bind(clientId),
    // Access tokens reference refresh tokens, so they go first.
    ...["oauthAccessToken", "oauthRefreshToken", "oauthConsent"].map(table =>
      env.DB.prepare('DELETE FROM "' + table + '" WHERE "clientId"=?').bind(clientId))
  ];
}

export type RedirectPlan = {
  uris: string[];
  /** A public client's application type follows its redirects (Better Auth takes http loopback only on native clients). */
  applicationType: string | null;
  /** A gateway's back-channel logout URI follows its one origin. */
  backchannelLogoutUri: string | null;
  /** A realm client's registered callback, kept in step with the client. */
  realmCallback: string | null;
};

/** A DNS host name of two or more labels, as src/mcp/client-registration.mjs requires of an HTTPS redirect URI. */
const DNS_HOST = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/;

/**
 * What Better Auth refuses when Studio creates a client, and studioRedirect alone lets through:
 * an HTTPS redirect on a loopback host (web and native clients), and a back-channel logout URI on
 * a private or reserved address (a gateway's follows its callback, and src/auth/logout-queue.ts
 * posts signed logout tokens to it). A change writes the row directly, so it refuses them here,
 * and more: every HTTPS host must be a DNS name of two or more labels whose last label is not a
 * number. That leaves no `localhost`, no IPv4 or IPv6 literal and no trailing dot.
 */
function refuseUnregistrableHosts(urls: URL[], gateway: boolean) {
  for (const url of urls) {
    // A native client's private-use scheme has no host.
    if (url.protocol !== "https:") continue;

    if (!DNS_HOST.test(url.hostname) || /^\d+$/.test(url.hostname.split(".").at(-1) ?? ""))
      throw new ClientRefusal("HTTPS redirect URIs need a DNS host name");

    // Better Auth's own check for a back-channel logout URI (no DNS lookup: names only, such as *.localhost and cloud metadata hosts).
    if (gateway && !isPublicRoutableHost(url.hostname))
      throw new ClientRefusal("A gateway's callback must be on a publicly routable host: its back-channel logout URI follows it");
  }
}

function keepPairwiseSector(facts: ClientFacts, uris: string[]) {
  if (facts.subjectType !== "pairwise") return;
  // Better Auth derives the pairwise subject from the first registered redirect's host and port.
  const sector = URL.parse(facts.redirectUris[0] ?? "")?.host;

  if (sector === undefined || uris.some(uri => {
    const url = new URL(uri);

    return url.host !== sector || (url.host && url.protocol !== "https:" && url.protocol !== "http:");
  })) throw new ClientRefusal("Pairwise clients must keep the same redirect host and port to preserve their users' subject IDs");
}

/**
 * Validates a new redirect URI list with the validators of the client's own kind:
 * - realm client: exactly one callback, on its registered hostname, with a literal callback path
 *   (a gateway's is fixed). Another hostname is another registration, through the realm flow;
 * - MCP-registered and admin MCP clients: validateRedirectUris, plus validateAdminMcpRedirects;
 * - everything else: the rules Studio creates clients with (studioRedirectList in ./admin-service.ts)
 *   and the ones Better Auth then applies to that creation (refuseUnregistrableHosts).
 * So a change never stores a redirect URI that creating a client of the same kind would refuse.
 * `keepsRealmHosts` lets a client keep a realm host it already has; the MCP tools pass false.
 */
export async function planRedirects(env: AuthEnv, facts: ClientFacts, value: readonly string[], keepsRealmHosts = true): Promise<RedirectPlan> {
  allow(facts, "redirects");

  if (facts.realm) {
    const { hostname, kind } = facts.realm;
    const realm = await verifiedRealm(env);

    if (!realm || !(hostname === realm.apex || hostname.endsWith("." + realm.apex)))
      throw new ClientRefusal("This client's domain realm is no longer verified for this issuer");

    if (!Array.isArray(value) || value.length !== 1 || !isText(value[0]))
      throw new ClientRefusal("A domain-wide SSO client has exactly one callback, on its registered hostname");
    const raw: string = value[0];
    const url = URL.parse(raw);

    if (!url || url.protocol !== "https:" || url.hostname !== hostname)
      throw new ClientRefusal("A domain-wide SSO client's callback stays on its registered hostname; register another hostname through domain-wide SSO");
    const path = checked(() => validateCallbackPath(url.pathname));

    if (raw !== "https://" + hostname + path) throw new ClientRefusal("Callback must be exactly https://<registered hostname><path>");

    if (kind === "gateway" && path !== GATEWAY_CALLBACK) throw new ClientRefusal("Gateway callback must use " + GATEWAY_CALLBACK);
    keepPairwiseSector(facts, [raw]);

    return { uris: [raw], applicationType: null, realmCallback: raw,
      backchannelLogoutUri: kind === "gateway" ? "https://" + hostname + GATEWAY_BACKCHANNEL : null };
  }

  let plan: RedirectPlan;

  if (facts.adminMcp || facts.origin === "mcp-registered") {
    const uris: string[] = checked(() => validateRedirectUris(value, { issuerOrigin: origin(env), confidential: !facts.publicClient }));

    if (facts.adminMcp) checked(() => validateAdminMcpRedirects(uris));
    // A public client's application type follows its redirects. A registered admin MCP client is
    // always native; one made as a web client becomes native when it gets a loopback redirect.
    const type: string = facts.registration?.purpose === ADMIN_MCP_PURPOSE ? "native" : applicationTypeFor(uris);
    plan = { uris, backchannelLogoutUri: null, realmCallback: null,
      applicationType: !facts.publicClient ? null : facts.adminMcp && type !== "native" ? null : type };
  } else {
    const urls = checked(() => studioRedirectList(value, { native: facts.native, gateway: facts.gateway }));
    refuseUnregistrableHosts(urls, facts.gateway);
    plan = { uris: urls.map(url => url.href), applicationType: null, realmCallback: null,
      backchannelLogoutUri: facts.gateway ? urls[0].origin + GATEWAY_BACKCHANNEL : null };
  }

  const already = new Set(keepsRealmHosts ? facts.redirectUris.flatMap(uri => {
    const host = webHost(uri);

    return host ? [host] : [];
  }) : []);

  await refuseNewRealmHosts(env, plan.uris, already);
  keepPairwiseSector(facts, plan.uris);

  return plan;
}

/** Replaces the redirect URIs and ends what was granted for the old ones. */
export function redirectStatements(env: AuthEnv, clientId: string, plan: RedirectPlan): Statement[] {
  return [
    env.DB.prepare('UPDATE "oauthClient" SET "redirectUris"=?, "applicationType"=COALESCE(?,"applicationType"), ' +
      '"backchannelLogoutUri"=COALESCE(?,"backchannelLogoutUri"), "updatedAt"=? WHERE "clientId"=?')
      .bind(JSON.stringify(plan.uris), plan.applicationType, plan.backchannelLogoutUri, now(), clientId),
    ...(plan.realmCallback ? [env.DB.prepare("UPDATE nathan_realm_clients SET callback_uri=?, updated_at=unixepoch() WHERE oauth_client_id=?")
      .bind(plan.realmCallback, clientId)] : []),
    // Consents and tokens were given for the old destinations.
    ...grantRevocation(env, clientId)
  ];
}

/**
 * A new secret, stored as Better Auth stores it (hashClientSecret), replacing the old one in the
 * same statement, so the old one is refused at once. Sealed copies of the old secret still waiting
 * for pickup are dropped. The caller decides how the plaintext leaves: once in a Studio response,
 * or sealed to the caller's key over MCP.
 */
export async function secretRotation(env: AuthEnv, clientId: string) {
  const previous = await env.DB.prepare('SELECT "clientSecret" AS hash FROM "oauthClient" WHERE "clientId"=? AND ' + HAS_SECRET)
    .bind(clientId).first<{ hash: string }>();

  if (!previous) throw new ClientRefusal("This confidential client no longer has a secret to rotate");
  const secret: string = newClientSecret();
  const stored: string = await hashClientSecret(secret);

  return { secret, match: '"clientSecret"=? AND ' + HAS_SECRET, priorHash: previous.hash, statements: [
    // COALESCE: a row with a secret and no stored method authenticates with it (Better Auth's default is client_secret_basic).
    env.DB.prepare('UPDATE "oauthClient" SET "clientSecret"=?, "updatedAt"=? WHERE "clientId"=? AND ' + HAS_SECRET).bind(stored, now(), clientId),
    env.DB.prepare("DELETE FROM nathan_mcp_secret_handoffs WHERE client_id=?").bind(clientId)
  ] };
}

/**
 * Deletes a client and everything that hangs off it: grants (grantRevocation), resource links,
 * principal kind, application link, logout participation, every registration record (MCP, realm,
 * start-disabled) and pending secret handoffs. App Review logins for it are revoked, not deleted,
 * so their history stays. Most of this also cascades from oauthClient; it is listed so that the
 * result does not depend on foreign keys being enforced.
 */
export function removalStatements(env: AuthEnv, clientId: string): Statement[] {
  const drop = (sql: string) => env.DB.prepare(sql).bind(clientId);

  return [
    ...grantRevocation(env, clientId),
    drop('DELETE FROM "oauthClientResource" WHERE "clientId"=?'),
    drop("DELETE FROM nathan_client_principals WHERE client_id=?"),
    drop("DELETE FROM nathan_application_clients WHERE client_id=?"),
    drop("DELETE FROM nathan_app_rp_sessions WHERE client_id=?"),
    drop("UPDATE nathan_review_logins SET revoked_at=unixepoch() WHERE client_id=? AND revoked_at IS NULL"),
    drop('DELETE FROM "oauthClient" WHERE "clientId"=?'),
    drop("DELETE FROM nathan_mcp_secret_handoffs WHERE client_id=?"),
    drop("DELETE FROM nathan_mcp_client_registrations WHERE client_id=?"),
    drop("DELETE FROM nathan_client_registrations WHERE client_id=?"),
    drop("DELETE FROM nathan_realm_clients WHERE oauth_client_id=?")
  ];
}

/** The body of Better Auth's admin create call for a client of Nathan's own admin MCP server (NATH-68). */
export function adminMcpClientBody(env: AuthEnv, name: string, redirectUris: string[], metadata: JsonObject) {
  return {
    client_name: name, redirect_uris: redirectUris, token_endpoint_auth_method: "none",
    // Native: Better Auth accepts http loopback redirects only on native clients (which still accept https).
    application_type: "native", grant_types: ["authorization_code", "refresh_token"], response_types: ["code"],
    require_pkce: true, skip_consent: false,
    // The admin MCP scopes, and the /mcp audience through Better Auth's per-client resource link
    // (enforced by default). The worker forces consent for every client linked to /mcp.
    scope: adminMcpClientScopes(env).join(" "), resources: [adminMcpResource(env)],
    metadata: { ...metadata, nathan_admin_mcp: true }
  };
}

/** Redirect URIs for a new client of the admin MCP server: public, exact, each with a callback path. */
export function adminMcpRedirects(env: AuthEnv, value: readonly string[]): string[] {
  return validateAdminMcpRedirects(validateRedirectUris(value, { issuerOrigin: origin(env), confidential: false }));
}

// ---- Reads ---------------------------------------------------------------------------------------

export const CLIENT_CONFIRMATIONS = {
  redirects: (clientId: string) => "CONFIRM REDIRECTS " + clientId,
  rotate: (clientId: string) => "CONFIRM ROTATE " + clientId,
  delete: (clientId: string) => "CONFIRM DELETE " + clientId
} as const;

/** What a change would end. A dialog shows these before a redirect change, a rotation or a delete. */
export async function clientImpact(env: AuthEnv, clientId: string) {
  const id = clientIdOf(clientId);
  const live = '"clientId"=?1 AND "revoked" IS NULL AND ' + future('"expiresAt"');

  const row = await env.DB.prepare(
    'SELECT (SELECT count(*) FROM "oauthClient" WHERE "clientId"=?1) AS found, ' +
    '(SELECT count(*) FROM "oauthConsent" WHERE "clientId"=?1) AS consents, ' +
    '(SELECT count(*) FROM "oauthRefreshToken" WHERE ' + live + ") AS refreshTokens, " +
    '(SELECT count(*) FROM "oauthAccessToken" WHERE ' + live + ") AS accessTokens, " +
    '(SELECT count(*) FROM (SELECT "userId" FROM "oauthConsent" WHERE "clientId"=?1 AND "userId" IS NOT NULL ' +
    'UNION SELECT "userId" FROM "oauthRefreshToken" WHERE ' + live + ")) AS people, " +
    '(SELECT count(*) FROM "oauthClientResource" WHERE "clientId"=?1) AS resources, ' +
    "(SELECT count(*) FROM nathan_mcp_secret_handoffs WHERE client_id=?1 AND expires_at>unixepoch()) AS pendingHandoffs"
  ).bind(id).first<{ found: number; consents: number; refreshTokens: number; accessTokens: number; people: number; resources: number; pendingHandoffs: number }>();

  if (!row?.found) throw new UnknownClient();
  const { found: _found, ...counts } = row;

  return {
    clientId: id, ...counts,
    confirm: { redirects: CLIENT_CONFIRMATIONS.redirects(id), rotate: CLIENT_CONFIRMATIONS.rotate(id), delete: CLIENT_CONFIRMATIONS.delete(id) },
    note: "JWT access tokens already issued still verify at a resource server until they expire (at most 15 minutes)."
  };
}

/** A list row. The first five keys are the ones GET /clients has always returned (`disabled` is a boolean here). */
function summary(facts: ClientFacts) {
  return {
    id: facts.clientId, name: facts.name, redirectUris: facts.redirectUris, disabled: facts.disabled, authMethod: facts.authMethod,
    origin: facts.origin, adminMcp: facts.adminMcp, gateway: facts.gateway, public: !facts.confidential, interactive: facts.interactive,
    grantTypes: facts.grantTypes, principalKind: facts.principalKind, application: facts.application,
    linkable: refusalFor(facts, "link") === null, createdAt: facts.createdAt
  };
}

export type ClientSummary = ReturnType<typeof summary>;

export type ClientQuery = { q?: string; offset?: number; limit?: number; link?: "linked" | "unlinked"; app?: string };

export const CLIENT_PAGE_DEFAULT = 50, CLIENT_PAGE_MAX = 100;

/**
 * Clients, newest first, with search and paging. `q` matches the name, the client ID or a redirect
 * URI. `link` and `app` filter by the explicit application link, never by hostname.
 */
export async function searchClients(env: AuthEnv, query: ClientQuery = {}) {
  const q = (query.q ?? "").trim().slice(0, 200);
  const limit = Math.min(Math.max(Math.trunc(query.limit ?? CLIENT_PAGE_DEFAULT), 1), CLIENT_PAGE_MAX);
  const offset = Math.min(Math.max(Math.trunc(query.offset ?? 0), 0), 100000);

  const where = " WHERE (?1='' OR instr(lower(COALESCE(c.\"name\",'')),lower(?1))>0 OR instr(lower(c.\"clientId\"),lower(?1))>0 " +
    'OR instr(lower(c."redirectUris"),lower(?1))>0) ' +
    "AND (?2='' OR (?2='linked' AND l.app_id IS NOT NULL) OR (?2='unlinked' AND l.app_id IS NULL)) AND (?3='' OR l.app_id=?3)";

  const filters = [q, query.link ?? "", query.app ?? ""];

  const [rows, count] = await queryBatch<[ClientRow, { n: number }]>(env.DB, [
    env.DB.prepare("SELECT " + CLIENT_COLUMNS + CLIENT_FROM + where + ' ORDER BY c."createdAt" DESC, c."clientId" LIMIT ?4 OFFSET ?5').bind(...filters, limit, offset),
    env.DB.prepare("SELECT count(*) AS n" + CLIENT_FROM + where).bind(...filters)
  ]);

  const clients = rows.results.map(row => summary(factsOf(env, row)));
  const total = Number(count.results[0]?.n ?? 0);

  return { clients, page: { offset, limit, total, nextOffset: offset + clients.length < total ? offset + clients.length : null } };
}

/** One client in full: what it is, what may be done to it, and what a change would end. Never its secret. */
export async function clientDetail(env: AuthEnv, clientId: string) {
  const id = clientIdOf(clientId);
  const facts = await knownClient(env, id);
  const { redirectUrisStored: _stored, clientId: _id, confidential, publicClient: _public, ...rest } = facts;

  return {
    client: { id, ...rest, public: !confidential, hasSecret: confidential },
    capabilities: clientCapabilities(facts),
    impact: await clientImpact(env, id)
  };
}

/** The clients that can get tokens for Nathan's own admin MCP server (linked to <issuer>/mcp), nathan-mcp included. */
export async function listAdminMcpClients(env: AuthEnv) {
  const resource = adminMcpResource(env);

  const rows = await env.DB.prepare("SELECT " + CLIENT_COLUMNS + CLIENT_FROM +
    ' WHERE c."clientId"=?1 OR r.purpose=?2 OR EXISTS(SELECT 1 FROM "oauthClientResource" x WHERE x."clientId"=c."clientId" AND x."resourceId" IN (?3,?4)) ' +
    'ORDER BY c."createdAt" DESC, c."clientId" LIMIT 200').bind(NATHAN_MCP_CLIENT_ID, ADMIN_MCP_PURPOSE, ...nathanMcpResources(env)).all<ClientRow>();

  const clients = (rows.results ?? []).map(row => {
    const facts = factsOf(env, row);

    return { ...summary(facts), firstParty: facts.origin === "first-party", registration: facts.registration,
      linkedToResource: facts.resources.includes(resource), capabilities: clientCapabilities(facts) };
  });

  return {
    resource, adminEndpoint: adminOnlyMcpResource(env), scopes: adminMcpClientScopes(env), clients,
    // The built-in client's row is created on its first authorization request, so it may not be listed yet.
    builtIn: { clientId: NATHAN_MCP_CLIENT_ID, present: clients.some(client => client.firstParty), deploymentEnabled: firstPartyMcpClientEnabled(env) },
    available: env.NATHAN_ADMIN_ORIGIN === undefined,
    note: "Every sign-in of these clients shows the consent screen. They are enabled only in Identity Studio."
  };
}

// ---- Identity Studio operations -----------------------------------------------------------------

const auditInsert = "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) ";

/**
 * The success audit row of a change, as the first statement of its batch. `still` is a condition on
 * the oauthClient row (alias c): if the client is gone or no longer in the checked state, the
 * outcome is NULL, the NOT NULL column refuses it and the whole batch rolls back.
 */
export function guardedSuccess(env: AuthEnv, actor: string, action: string, target: string, clientId: string, still = "1", params: unknown[] = [], outcome = "succeeded") {
  return env.DB.prepare(auditInsert + 'SELECT ?,?,?,?, CASE WHEN EXISTS(SELECT 1 FROM "oauthClient" c WHERE c."clientId"=? AND ' + still + ") THEN ? END")
    .bind(crypto.randomUUID(), actor, action, target, clientId, ...params, outcome);
}

const CHANGED = "The client changed while this was being prepared; reload it and try again";

export async function commit(env: AuthEnv, statements: Statement[]) {
  try { return await planBatch(env, statements); }
  catch (error) {
    if (/NOT NULL constraint failed: nathan_security_audit\.outcome/.test(error instanceof Error ? error.message : "")) throw new ClientRefusal(CHANGED);
    throw error;
  }
}

/** "attempted" first; then "refused" for a rule or input refusal, "failed" for anything else. The work writes its own success row. */
async function studioChange<T>(env: AuthEnv, actor: string, action: string, clientId: string, work: (id: string) => Promise<T>): Promise<T> {
  const id = clientIdOf(clientId);
  await audit(env, actor, action, id, "attempted");

  try { return await work(id); }
  catch (error) {
    await audit(env, actor, action, id, error instanceof ClientRefusal ? "refused" : "failed").catch(() => {});
    throw error;
  }
}

function confirmed(body: any, expected: string) {
  if (body?.confirm !== expected) throw new ClientRefusal("Explicit confirmation required");
}

const quoted = (values: readonly string[]) => JSON.stringify(values);

export async function renameClient(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_rename", body?.clientId, async id => {
    const name: string = checked(() => clientName(body.name));
    const facts = await knownClient(env, id);
    allow(facts, "rename");

    if (name === facts.name) throw new ClientRefusal("The name is unchanged");
    await commit(env, [
      guardedSuccess(env, actor, "client_rename", id + " from=" + JSON.stringify(facts.name ?? "") + " to=" + JSON.stringify(name), id),
      env.DB.prepare('UPDATE "oauthClient" SET "name"=?, "updatedAt"=? WHERE "clientId"=?').bind(name, now(), id)
    ]);

    return { clientId: id, name, previous: facts.name };
  });
}

export async function replaceRedirects(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_redirects", body?.clientId, async id => {
    const facts = await knownClient(env, id);
    const plan = await planRedirects(env, facts, body.redirectUris);
    confirmed(body, CLIENT_CONFIRMATIONS.redirects(id));

    if (quoted(plan.uris) === quoted(facts.redirectUris)) throw new ClientRefusal("The redirect URIs are unchanged");
    const { consents, refreshTokens, accessTokens, people } = await clientImpact(env, id);
    await commit(env, [
      // The old and the new destinations, in the same transaction as the change.
      guardedSuccess(env, actor, "client_redirects", id + " from=" + quoted(facts.redirectUris) + " to=" + quoted(plan.uris), id,
        'c."redirectUris"=?', [facts.redirectUrisStored]),
      ...redirectStatements(env, id, plan)
    ]);

    return { clientId: id, redirectUris: plan.uris, previous: facts.redirectUris, disabled: facts.disabled,
      ended: { consents, refreshTokens, accessTokens, people },
      note: "The next sign-in requires fresh consent. Existing app or gateway sessions may continue until they expire, " +
        "and issued access tokens may remain usable for up to 15 minutes." };
  });
}

/** Post-logout redirect URIs (0 to 5, exact) under the client's own redirect rules, in normal form. */
function postLogoutUris(facts: ClientFacts, value: readonly string[]): string[] {
  if (!Array.isArray(value) || value.length > MAX_REDIRECT_URIS) throw new ClientRefusal("Give up to " + MAX_REDIRECT_URIS + " exact post-logout redirect URIs");

  if (!value.length) return [];

  // Better Auth compares the request's post_logout_redirect_uri with the stored string; the list form is exact.
  return checked(() => studioRedirectList(value, { native: facts.native && facts.publicClient })).map(url => url.href);
}

/** Sets where a browser may return after RP-initiated logout, and whether the client may start one. */
export async function setLogout(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_logout", body?.clientId, async id => {
    const facts = await knownClient(env, id);
    allow(facts, "logout");

    if (!isBoolean(body.endSession)) throw new ClientRefusal("endSession must be true or false");
    const uris = postLogoutUris(facts, body.postLogoutRedirectUris);

    if (uris.length && !body.endSession) throw new ClientRefusal("Post-logout redirect URIs need end-session turned on");

    const already = new Set([...facts.redirectUris, ...facts.postLogoutRedirectUris].flatMap(uri => {
      const host = webHost(uri);

      return host ? [host] : [];
    }));

    await refuseNewRealmHosts(env, uris, already);

    if (quoted(uris) === quoted(facts.postLogoutRedirectUris) && body.endSession === facts.endSession)
      throw new ClientRefusal("The sign-out settings are unchanged");
    await commit(env, [
      guardedSuccess(env, actor, "client_logout", id + " endSession=" + body.endSession + " from=" + quoted(facts.postLogoutRedirectUris) + " to=" + quoted(uris), id),
      // NULL, not an empty list or 0: a client with sign-out turned off again looks as it did before.
      env.DB.prepare('UPDATE "oauthClient" SET "postLogoutRedirectUris"=?, "enableEndSession"=?, "updatedAt"=? WHERE "clientId"=?')
        .bind(uris.length ? JSON.stringify(uris) : null, body.endSession ? 1 : null, now(), id)
    ]);

    return { clientId: id, postLogoutRedirectUris: uris, endSession: body.endSession,
      previous: { postLogoutRedirectUris: facts.postLogoutRedirectUris, endSession: facts.endSession },
      note: "ID tokens issued from now on carry the session ID that a logout hint needs." };
  });
}

/**
 * Replaces a confidential client's secret. The result holds the new secret once, under the same
 * keys Better Auth's create response uses (client_id, client_secret); it is stored only hashed and
 * cannot be read again. The previous secret stops working in the same statement.
 */
export async function rotateClientSecret(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_rotate", body?.clientId, async id => {
    const facts = await knownClient(env, id);
    allow(facts, "rotate");
    confirmed(body, CLIENT_CONFIRMATIONS.rotate(id));
    const { secret, match, priorHash, statements } = await secretRotation(env, id);
    await commit(env, [
      guardedSuccess(env, actor, "client_rotate", id, id, match, [priorHash]),
      ...statements
    ]);

    return { client_id: id, client_secret: secret, client_secret_expires_at: 0, rotated: true, disabled: facts.disabled,
      note: "Store the client secret now; it is not shown again. The previous secret no longer works." };
  });
}

export async function removeClient(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_delete", body?.clientId, async id => {
    const facts = await knownClient(env, id);
    allow(facts, "delete");
    confirmed(body, CLIENT_CONFIRMATIONS.delete(id));
    const { consents, refreshTokens, accessTokens, people, resources } = await clientImpact(env, id);
    await commit(env, [
      guardedSuccess(env, actor, "client_delete", id + " origin=" + facts.origin + (facts.application ? " app=" + facts.application.id : "") +
        (facts.registration ? " registration=" + facts.registration.key : "") + (facts.realm ? " realm=" + facts.realm.hostname : ""), id),
      ...removalStatements(env, id)
    ]);

    return { clientId: id, deleted: true, origin: facts.origin,
      removed: { consents, refreshTokens, accessTokens, people, resources, application: facts.application?.id ?? null,
        registration: facts.registration?.key ?? null, realmHostname: facts.realm?.hostname ?? null },
      note: "The client and its stored grants were deleted. Existing app or gateway sessions may continue until they expire. " +
        "Remove the client credentials from the application." };
  });
}

/** The operator's instance appearance (NATHAN_APPEARANCE), parsed. Throws when it is not JSON. */
export function instanceAppearance(env: AuthEnv): JsonValue | undefined {
  return env.NATHAN_APPEARANCE ? JSON.parse(env.NATHAN_APPEARANCE) : undefined;
}

/**
 * Sets or clears (null) the appearance a client's hosted sign-in, consent and email use. Only the
 * validated appearance object is accepted (resolveAppearance, layered over the instance appearance):
 * no free-form CSS and no remote asset can be stored.
 */
export async function setClientAppearance(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_appearance", body?.clientId, async id => {
    const facts = await knownClient(env, id);
    allow(facts, "appearance");
    const appearance = body.appearance ?? null;

    if (appearance !== null) {
      let instance: unknown;

      try { instance = instanceAppearance(env); resolveAppearance(instance); }
      catch { throw new ClientRefusal("The instance appearance (NATHAN_APPEARANCE) is invalid; fix it before setting an application's"); }

      try { resolveAppearance(instance, appearance); }
      catch (error) {
        throw new ClientRefusal(error instanceof AppearanceError ? error.message.slice(0, 600) : "Invalid appearance");
      }
    } else if (facts.appearance === null) throw new ClientRefusal("The client has no appearance to clear");
    const stored = 'CASE WHEN json_valid("metadata") AND json_type("metadata")=\'object\' THEN "metadata" ELSE \'{}\' END';
    await commit(env, [
      guardedSuccess(env, actor, "client_appearance", id + (appearance === null ? " cleared" : " set " + JSON.stringify(appearance).slice(0, 1000)), id),
      appearance === null
        ? env.DB.prepare('UPDATE "oauthClient" SET "metadata"=NULLIF(json_remove(' + stored + ",'$.appearance'),'{}'), \"updatedAt\"=? WHERE \"clientId\"=?").bind(now(), id)
        : env.DB.prepare('UPDATE "oauthClient" SET "metadata"=json_set(' + stored + ",'$.appearance',json(?)), \"updatedAt\"=? WHERE \"clientId\"=?")
          .bind(JSON.stringify(appearance), now(), id)
    ]);

    return { clientId: id, appearance };
  });
}

function appIdOf(value: string): string {
  if (!isText(value) || !APP_ID.test(value)) throw new ClientRefusal("Invalid application id");

  return value;
}

/** Links a client to an application. Explicit only: an administrator names both. */
export async function linkClientApplication(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_app_link", body?.clientId, async id => {
    const app = appIdOf(body.app);
    const facts = await knownClient(env, id);
    allow(facts, "link");

    if (facts.application?.id === app) throw new ClientRefusal("The client is already linked to this application");

    if (facts.application) throw new ClientRefusal("The client is linked to another application; unlink it there first");

    if (!await env.DB.prepare("SELECT 1 FROM nathan_applications WHERE id=? LIMIT 1").bind(app).first()) throw new ClientRefusal("Unknown application");
    await commit(env, applicationLinkStatements(env, id, app, actor));

    return { clientId: id, application: app, linked: true };
  });
}

export async function unlinkClientApplication(env: AuthEnv, body: any, actor: string) {
  return studioChange(env, actor, "client_app_unlink", body?.clientId, async id => {
    const app = appIdOf(body.app);
    const facts = await knownClient(env, id);

    if (facts.application?.id !== app) throw new ClientRefusal("The client is not linked to this application");
    await commit(env, [
      guardedSuccess(env, actor, "client_app_unlink", id + " app=" + app, id,
        "EXISTS(SELECT 1 FROM nathan_application_clients x WHERE x.client_id=c.\"clientId\" AND x.app_id=?)", [app]),
      env.DB.prepare("DELETE FROM nathan_application_clients WHERE client_id=? AND app_id=?").bind(id, app)
    ]);

    return { clientId: id, application: app, linked: false };
  });
}

/**
 * Registers a client of Nathan's own admin MCP server from Identity Studio: public, PKCE, exact
 * redirect URIs (validateAdminMcpRedirects), linked to the /mcp resource only, forced consent
 * (the worker forces it for every client linked to /mcp). It is created disabled, in the insert
 * itself (the start-disabled reservation, migration 0037 and 0056) and checked again afterwards.
 * It has no MCP registration record, so the MCP tools cannot change it.
 */
export async function registerAdminMcpClient(auth: any, env: AuthEnv, headers: Headers, body: any, actor: string) {
  let name: string, redirectUris: string[];

  try {
    if (env.NATHAN_ADMIN_ORIGIN !== undefined) throw new ClientRefusal("Nathan's admin MCP is disabled on a shared issuer with Cloudflare Access");
    name = checked(() => clientName(body?.name));
    redirectUris = checked(() => adminMcpRedirects(env, body.redirectUris));
    await refuseNewRealmHosts(env, redirectUris);
  } catch (error) {
    await audit(env, actor, "admin_mcp_client_register", "admin-mcp", "refused").catch(() => {});
    throw error;
  }

  const target = "admin-mcp:" + new URL(redirectUris[0]).origin + (redirectUris.length > 1 ? " +" + (redirectUris.length - 1) : "");
  const registration = crypto.randomUUID();
  await audit(env, actor, "admin_mcp_client_register", target, "attempted");
  let clientId: string | undefined;

  try {
    // The reservation makes the inserted client disabled in the same statement (0037, 0056).
    await env.DB.prepare("INSERT INTO nathan_client_registrations(registration_id,requested_by,redirect_uri) VALUES (?,?,?)")
      .bind(registration, actor, redirectUris.length === 1 ? redirectUris[0] : JSON.stringify(redirectUris)).run();

    const created: any = await auth.api.adminCreateOAuthClient({ headers,
      body: adminMcpClientBody(env, name, redirectUris, { nathan_client_registration: registration }) });

    clientId = isText(created?.client_id) && CLIENT_ID.test(created.client_id) ? created.client_id : undefined;

    if (!clientId) throw Error("Client creation failed");

    // Whatever the insert did, the client is disabled before anything is returned.
    const [disabled, linked] = await env.DB.batch([
      env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=? RETURNING "clientId"').bind(clientId),
      env.DB.prepare("UPDATE nathan_client_registrations SET client_id=? WHERE registration_id=? AND client_id IS NULL RETURNING client_id").bind(clientId, registration),
      ensureMcpClientLink(env, clientId, adminOnlyMcpResource(env))
    ]);

    if (!disabled.results?.length || !linked.results?.length) throw Error("Client was not created disabled");
    await audit(env, actor, "admin_mcp_client_register", target + " client=" + clientId, "succeeded_disabled");

    return {
      created: true, clientId, name, disabled: true, redirectUris, tokenEndpointAuthMethod: "none",
      resource: adminMcpResource(env), adminEndpoint: adminOnlyMcpResource(env), scopes: adminMcpClientScopes(env),
      next: "Enable this client here in Identity Studio, then configure the MCP client with url " + adminMcpResource(env) +
        ", OAuth client ID " + clientId + " and scopes nathan:read (add nathan:admin for writes, offline_access for refresh tokens). " +
        "Every sign-in shows the consent screen."
    };
  } catch (error) {
    // Leave nothing half-made: no enabled client, no dangling reservation.
    if (clientId) await env.DB.batch(removalStatements(env, clientId)).catch(() =>
      env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(clientId).run().catch(() => {}));
    await env.DB.prepare("DELETE FROM nathan_client_registrations WHERE registration_id=? AND client_id IS NULL").bind(registration).run().catch(() => {});
    await audit(env, actor, "admin_mcp_client_register", target, "failed").catch(() => {});
    throw error;
  }
}
