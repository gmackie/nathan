/**
 * NATH-57: OIDC client registration through the admin MCP server, with sealed secret delivery.
 *
 * Callers reach these only through handleMcp's write gate (src/auth/mcp.ts): writes enabled on the
 * deployment, a /mcp access token with nathan:admin, a verified allowlisted administrator whose
 * token `sid` is a live session passing admin assurance (enrollment and step-up), the per-minute
 * limit, and the tool's exact confirm string.
 *
 * - Registration goes through Better Auth's own adminCreateOAuthClient, called as that same
 *   administrator session, so its validation and clientPrivileges check apply. The client is
 *   disabled before anything is returned.
 * - Better Auth's update, rotate and delete endpoints accept only the admin who created the client,
 *   so those operations write the oauthClient row directly, through the client lifecycle service
 *   they share with Identity Studio (./client-lifecycle.ts): the same redirect validators, the same
 *   revocation on a redirect change, the same secret storage and the same delete. The rules that are
 *   only for MCP stay here: the operations apply only to clients registered here
 *   (nathan_mcp_client_registrations), so Studio, realm, gateway and MCP-admin clients are refused;
 *   a change to a live client locks it down; and a secret leaves only sealed.
 * - No result, error or audit row contains a client secret. A new or rotated secret leaves the
 *   Worker only as a JWE sealed to the caller's one-time key, parked for one pickup.
 */
import type { AuthEnv } from "./env";
import type { PublicJwk } from "./agents/proofs.ts";
import { ACTIVATE, pinnedTarget } from "./agents/onboarding-policy.ts";
import { depositHandoff } from "./agents/custody";
import { approvedStep, planBatch } from "./agents/commit.ts";
import { makeSignature } from "better-auth/crypto";
import { audit } from "./admin-service";
import { z } from "zod";
import { adminAssurance } from "./bootstrap";
import { createDirectoryClient, directoryResource, DIRECTORY_SCOPE } from "./directory";
import { applyTokenOperation } from "./tokens";
import { matchesSignInPolicy, signInGrants, signInScopes } from "./sign-in-scopes";
import { markStudioEnableReason } from "./client-approval";
import { adminOnlyMcpResource, ensureMcpClientLink, nathanMcpResources } from "./mcp-endpoints";
import {
  ClientRefusal, clientFacts, planRedirects, redirectStatements, secretRotation, removalStatements, refuseNewRealmHosts, guardedSuccess, commit,
  adminMcpClientBody, adminMcpClientScopes, adminMcpResource, type ClientFacts
} from "./client-lifecycle";
import {
  hashClientSecret, registrationKey, clientName, clientAuth, validateRedirectUris, importSealKey, sealPayload, validClientId,
  newHandoffId, validHandoffId, HANDOFF_TTL_SECONDS,
  registrationPurpose, validateAdminMcpRedirects, applicationTypeFor, ADMIN_MCP_PURPOSE
} from "../mcp/client-registration.mjs";

export type McpPrincipal = { actor: string; scopes: string[]; sessionId: string | null };
type Args = Record<string, any>;

/** A claim with no linked client after this long is treated as abandoned (the Worker died mid-create). */
const STALE_CLAIM_SECONDS = 120;

const origin = (env: AuthEnv) => new URL(env.NATHAN_ISSUER).origin;
const issuer = (env: AuthEnv) => origin(env) + "/api/auth";
/** Redirect URIs for a registration of `purpose` (sign-in or admin-mcp). */
function redirectsFor(env: AuthEnv, purpose: string, value: unknown, confidential: boolean) {
  const uris = validateRedirectUris(value, { issuerOrigin: origin(env), confidential });
  return purpose === ADMIN_MCP_PURPOSE ? validateAdminMcpRedirects(uris) : uris;
}

/**
 * Better Auth request headers for the administrator session bound into the MCP token. The cookie
 * is built here, signed with BETTER_AUTH_SECRET exactly as Better Auth signs it, used for one
 * internal call and never returned. handleMcp has already checked that the session is live and
 * belongs to the token's administrator.
 */
async function asAdminSession<T>(env: AuthEnv, auth: any, principal: McpPrincipal, call: (headers: Headers) => Promise<T>): Promise<T> {
  if (!principal.sessionId) throw Error("A live administrator session is required");
  const row = await env.DB.prepare('SELECT "token","expiresAt","updatedAt" FROM "session" WHERE "id"=? AND "userId"=? LIMIT 1')
    .bind(principal.sessionId, principal.actor).first<{ token: string; expiresAt: unknown; updatedAt: unknown }>();
  if (!row?.token) throw Error("A live administrator session is required");
  const context = await auth.$context;
  const signature = await makeSignature(row.token, context.secret);
  const headers = new Headers({ Cookie: context.authCookies.sessionToken.name + "=" + encodeURIComponent(row.token + "." + signature) });
  try { return await call(headers); }
  finally {
    // Better Auth's session lookup may slide the browser session's expiry; an MCP write must not
    // keep the administrator's browser session alive, so put the original values back.
    await env.DB.prepare('UPDATE "session" SET "expiresAt"=?, "updatedAt"=? WHERE "id"=?')
      .bind(row.expiresAt, row.updatedAt, principal.sessionId).run().catch(() => {});
  }
}

/** Hosts inside a verified domain-wide realm register through the realm flow, not here. */
const refuseRealmHosts = (env: AuthEnv, uris: string[]) => refuseNewRealmHosts(env, uris);

type Managed = { registration_key: string; client_id: string; purpose: string; tokenEndpointAuthMethod: string | null; hasSecret: number; disabled: number | null; redirectUris: string; linked: number };

const NOT_MANAGED = "Not a client registered through nathan_client_register; manage it in Identity Studio";
const REGISTERED = "EXISTS(SELECT 1 FROM nathan_mcp_client_registrations r WHERE r.client_id=c.clientId AND r.registration_key=?)";

const STILL_MANAGED = REGISTERED + ' AND COALESCE(c."disabled",0)=? ' +
  'AND NOT EXISTS(SELECT 1 FROM "oauthClientResource" x WHERE x."clientId"=c."clientId" AND NOT (?=\'admin-mcp\' AND x."resourceId" IN (?,?))) ' +
  'AND NOT EXISTS(SELECT 1 FROM nathan_client_principals p WHERE p.client_id=c."clientId")';

const managedState = (env: AuthEnv, client: Managed) =>
  [client.registration_key, client.disabled ?? 0, client.purpose, ...nathanMcpResources(env)];
async function managedClient(env: AuthEnv, clientId: string): Promise<Managed> {
  // NATH-68: an admin-mcp registration is linked to the /mcp resource by design; any other link is Studio's.
  const row = await env.DB.prepare(
    'SELECT r.registration_key, r.client_id, r.purpose, c."tokenEndpointAuthMethod", c."clientSecret" IS NOT NULL AS hasSecret, c."disabled", c."redirectUris", ' +
    '(EXISTS (SELECT 1 FROM "oauthClientResource" x WHERE x."clientId"=c."clientId" AND NOT (r.purpose=? AND x."resourceId" IN (?,?))) ' +
    'OR EXISTS (SELECT 1 FROM nathan_client_principals p WHERE p.client_id=c."clientId")) AS linked ' +
    'FROM nathan_mcp_client_registrations r JOIN "oauthClient" c ON c."clientId"=r.client_id WHERE r.client_id=? LIMIT 1'
  ).bind(ADMIN_MCP_PURPOSE, ...nathanMcpResources(env), clientId).first<Managed>();
  if (!row) throw Error(NOT_MANAGED);

  // Studio linked it to an API resource or set its principal kind: it is no longer a plain app client.
  if (row.linked) throw Error("This client was given API resources or a principal kind in Identity Studio; manage it there");

  return row;
}

/** What the shared lifecycle rules know about a managed client. */
async function managedFacts(env: AuthEnv, clientId: string): Promise<ClientFacts> {
  const facts = await clientFacts(env, clientId);

  if (!facts) throw Error(NOT_MANAGED);

  return facts;
}

/**
 * A redirect change or rotation on a client that is live (enabled) could hand a running app's
 * sign-in to whoever holds the token. So it disables the client, revokes its tokens and consents,
 * and requires a person to enable it again (Identity Studio, or the NATH-68 passkey approval link).
 * Why is recorded with markStudioEnableReason. Disabled, never-enabled clients (onboarding) stay
 * under MCP control.
 */
function liveClientLockdown(env: AuthEnv, client: Managed) {
  if (client.disabled === 1) return [];
  return [
    env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(client.client_id),
    env.DB.prepare("UPDATE nathan_mcp_client_registrations SET studio_enable_required=1 WHERE client_id=?").bind(client.client_id),
    ...["oauthAccessToken", "oauthRefreshToken", "oauthConsent"].map(table =>
      env.DB.prepare('DELETE FROM "' + table + '" WHERE "clientId"=?').bind(client.client_id))
  ];
}

/** Seals `secret` to the caller's key and parks it; returns the statements and the public handoff details. */
async function prepareHandoff(env: AuthEnv, sealTo: PublicJwk, actor: string, clientId: string, registration: string, secret: string,
  onboarding?: { destination: string; childIssuer?: string }) {
  // Any earlier handoff for this client holds a secret that this one replaces.
  const { key, thumbprint } = await importSealKey(sealTo);
  const id = newHandoffId();
  const now = Math.floor(Date.now() / 1000), expires = now + HANDOFF_TTL_SECONDS;
  const sealed = await sealPayload(key, thumbprint, {
    v: 1, issuer: issuer(env), client_id: clientId, client_secret: secret, registration, handoff: id, iat: now, exp: expires, ...(onboarding && { onboarding })
  });

  const external = await depositHandoff(env, { handoffId: id, clientId, keyThumbprint: thumbprint, expiresAt: expires, sealed });

  if (external) return external;

  return {
    statements: [
      env.DB.prepare("DELETE FROM nathan_mcp_secret_handoffs WHERE expires_at<? OR client_id=?").bind(now, clientId),
      env.DB.prepare("INSERT INTO nathan_mcp_secret_handoffs(id,client_id,key_thumbprint,sealed,created_by,expires_at) VALUES (?,?,?,?,?,?)")
        .bind(id, clientId, thumbprint, sealed, actor, expires)
    ],
    handoff: { id, keyThumbprint: thumbprint, expiresAt: expires, pickup: origin(env) + (onboarding ? "/agents/handoff" : "/mcp/handoff") }
  };
}

const auditRow = (env: AuthEnv, actor: string, action: string, target: string, outcome: string) =>
  env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
    .bind(crypto.randomUUID(), actor, action, target, outcome);

/** Runs `work`, recording "attempted" first and "failed" if it throws (the success row is written by `work`). */
async function audited<T>(env: AuthEnv, actor: string, action: string, target: string, work: () => Promise<T>): Promise<T> {
  await audit(env, actor, action, target, "attempted");
  try { return await work(); }
  catch (error) {
    await audit(env, actor, action, target, error instanceof CreationReconciliation ? "reconciliation_required" : "failed").catch(() => {});
    throw error;
  }
}

export class CreationReconciliation extends Error {
  constructor() {
    super("Client creation was not acknowledged. Reconcile the stored receipt before retrying.");
  }
}

// A lost D1 response can mean that the handoff and its receipt already
// committed. Compensate only if this is still the next unrecorded step.
// Check inside the cleanup transaction so even a late commit cannot race
// a separate read and delete. Any uncertainty stops the executor.
async function compensateCreation(env: AuthEnv, writes: D1PreparedStatement[]) {
  const step = approvedStep(env);

  if (!step) return env.DB.batch(writes);
  const id = crypto.randomUUID();

  try {
    return await env.DB.batch([
      env.DB.prepare("INSERT INTO nathan_group_operation_assertions(id,valid) VALUES (?,CASE WHEN EXISTS (" +
        "SELECT 1 FROM nathan_agent_plans p JOIN json_each(p.steps) s ON s.key=? WHERE p.id=? AND p.state='running' " +
        "AND json_extract(s.value,'$.fingerprint')=? AND json_type(COALESCE(p.result,'[]'))='array' " +
        "AND json_array_length(COALESCE(p.result,'[]'))=s.key) THEN 1 ELSE 0 END)")
        .bind(id, step.index, step.planId, step.fingerprint),
      ...writes,
      env.DB.prepare("DELETE FROM nathan_group_operation_assertions WHERE id=?").bind(id)
    ]);
  } catch { throw new CreationReconciliation(); }
}

// Commit only the public tool result alongside the registration and sealed
// pickup authority. The scoped plan batch checks the running plan, fingerprint
// and exact next index before appending. Losing the later MCP audit must never
// strand a committed delivery or cause a second issuance.
async function commitCreation<T extends object>(env: AuthEnv, writes: D1PreparedStatement[], result: T) {
  const step = approvedStep(env);

  if (step) {
    const receipt = JSON.stringify({ index: step.index, outcome: "succeeded", result });
    writes.push(env.DB.prepare("UPDATE nathan_agent_plans SET result=json_insert(COALESCE(result,'[]'),'$[#]',json(?)) " +
      "WHERE id=? AND state='running'").bind(receipt, step.planId));
  }

  await commit(env, writes);

  return result;
}

function deliverCommand(env: AuthEnv, handoffId: string, registration: string) {
  const [app, stage] = registration.split("/");
  return "node scripts/nathan.mjs client deliver --handoff " + handoffId + " --issuer " + issuer(env) +
    " --app " + app + " --stage " + stage + " --cwd <" + app + " repo> --apply";
}

export async function registerClient(env: AuthEnv, auth: any, principal: McpPrincipal, args: Args) {
  const key = registrationKey(args.app, args.stage);
  const name = clientName(args.name);
  const purpose = registrationPurpose(args.purpose);
  const adminMcp = purpose === ADMIN_MCP_PURPOSE;

  if (adminMcp && args.scopes !== undefined) throw Error("Admin MCP scopes are fixed");
  const allowed = signInScopes(args.scopes);

  // NATH-68: an admin MCP client is always public (PKCE S256, no secret): it runs on someone's machine.
  if (adminMcp && args.clientType !== undefined && args.clientType !== "public") throw Error("Admin MCP clients are public (PKCE, no secret)");
  const { confidential, method } = clientAuth(adminMcp ? "public" : args.clientType, args.tokenEndpointAuthMethod);
  const redirectUris = redirectsFor(env, purpose, args.redirectUris, confidential);
  if (confidential && args.sealTo === undefined) throw Error("Confidential clients need sealTo (run `node scripts/nathan.mjs client key`)");
  if (!confidential && args.sealTo !== undefined) throw Error("Public clients have no secret; omit sealTo");
  // Refuse a bad key before anything is created.
  const recipient = confidential ? await importSealKey(args.sealTo) : null;
  await refuseRealmHosts(env, redirectUris);

  return audited(env, principal.actor, "mcp_client_register", key, async () => {
    const claimToken = crypto.randomUUID();

    const [claimed] = await planBatch(env, [env.DB.prepare(
      "INSERT INTO nathan_mcp_client_registrations(registration_key,claim_token,requested_by,purpose) VALUES (?,?,?,?) " +
      "ON CONFLICT(registration_key) DO UPDATE SET claim_token=excluded.claim_token, requested_by=excluded.requested_by, purpose=excluded.purpose, claimed_at=unixepoch() " +
      "WHERE nathan_mcp_client_registrations.client_id IS NULL AND nathan_mcp_client_registrations.claimed_at<unixepoch()-? " +
      "RETURNING claim_token"
    ).bind(key, claimToken, principal.actor, purpose, STALE_CLAIM_SECONDS)]);

    if (!claimed.results.length) {
      const existing = await env.DB.prepare(
        'SELECT r.client_id, r.purpose, c."disabled", c."redirectUris", c."tokenEndpointAuthMethod", c.scopes, c.grantTypes FROM nathan_mcp_client_registrations r ' +
        'LEFT JOIN "oauthClient" c ON c."clientId"=r.client_id WHERE r.registration_key=? LIMIT 1'
      ).bind(key).first<{ client_id: string | null; purpose: string; disabled: number | null; redirectUris: string | null; tokenEndpointAuthMethod: string | null; scopes: string | null; grantTypes: string | null }>();
      if (!existing?.client_id) throw Error("Registration of " + key + " is in progress; retry in " + STALE_CLAIM_SECONDS + " seconds");
      if (existing.purpose !== purpose) throw Error(key + " is already registered with purpose " + existing.purpose + "; use another app or stage label");
      if (existing.redirectUris === null) throw Error("The client registered for " + key + " no longer exists; delete it with nathan_client_delete first");

      if (args.scopes !== undefined && !matchesSignInPolicy(existing, allowed))
        throw Error("The existing registration has different scopes or grants");
      const current: string[] = JSON.parse(existing.redirectUris);

      // If the registration reply was lost, only the original actor and recipient
      // can locate the same unspent envelope. Never mint or rotate on a retry.
      const handoff = recipient && args.requirePasskeyApproval === true && existing.disabled === 1
        ? await env.DB.prepare("SELECT id, key_thumbprint AS keyThumbprint, expires_at AS expiresAt " +
          "FROM nathan_mcp_secret_handoffs WHERE client_id=? AND created_by=? AND key_thumbprint=? AND expires_at>unixepoch()")
          .bind(existing.client_id, principal.actor, recipient.thumbprint).first() : null;
      await audit(env, principal.actor, "mcp_client_register", key + " client=" + existing.client_id, "existing");
      return {
        created: false, registration: key, purpose, clientId: existing.client_id, issuer: issuer(env), disabled: existing.disabled === 1,
        ...(handoff && { handoff: { ...handoff, pickup: origin(env) + "/mcp/handoff" } }),
        redirectUris: current, tokenEndpointAuthMethod: existing.tokenEndpointAuthMethod,
        redirectUrisMatch: current.length === redirectUris.length && current.every((u, i) => u === redirectUris[i]),
        note: "Already registered; no secret was issued. If the secret was never delivered, use nathan_client_rotate_secret. " +
          "Use nathan_client_update_redirects if the redirect URIs differ."
      };
    }

    let clientId: string | undefined;
    try {
      const created: any = await asAdminSession(env, auth, principal, (headers): Promise<any> => auth.api.adminCreateOAuthClient({
        headers,
        body: {
          client_name: name, redirect_uris: redirectUris, token_endpoint_auth_method: method,
          application_type: applicationTypeFor(redirectUris), grant_types: signInGrants(allowed), response_types: ["code"],
          require_pkce: true, skip_consent: false,
          // A sign-in client: no Nathan API or MCP scopes.
          scope: allowed.join(" "), metadata: { nathan_mcp_registration: key },
          // NATH-68: an admin MCP client has the shape Identity Studio registers too (adminMcpClientBody).
          ...(adminMcp && adminMcpClientBody(env, name, redirectUris, { nathan_mcp_registration: key }))
        }
      }));
      clientId = typeof created?.client_id === "string" ? validClientId(created.client_id) : undefined;
      if (!clientId) throw Error("Client creation failed");
      const secret = created.client_secret;
      if (confidential && (typeof secret !== "string" || secret.length < 16)) throw Error("Client creation returned no secret");
      const disabled = await env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=? RETURNING "disabled"').bind(clientId).first();
      if (!disabled) throw Error("Client creation failed");
      const step = approvedStep(env);

      const deferred = step && step.index === 0 ? await env.DB.prepare(
        "SELECT json_extract(steps,'$[#-1].arguments') AS target FROM nathan_agent_plans WHERE id=? " +
        "AND state='running' AND json_extract(steps,'$[#-1].tool')=?"
      ).bind(step.planId, ACTIVATE).first<{ target: string }>() : null;

      const route = deferred ? pinnedTarget(env, JSON.parse(deferred.target)) : null;
      const destination = route ? { destination: route.destination, childIssuer: route.childIssuer } : undefined;
      const handoff = confidential ? await prepareHandoff(env, args.sealTo, principal.actor, clientId, key, secret, destination) : null;
      // Consume only our own claim in the same batch that parks the
      // sealed secret. A lost reservation or revoked plan rolls both back.
      const target = key + (adminMcp ? " purpose=admin-mcp" : "") + " client=" + clientId;

      const writes = [
        guardedSuccess(env, principal.actor, "mcp_client_register", target, clientId,
          "c.disabled=1 AND c.userId=? AND c.name=? AND c.requirePKCE=1 AND c.redirectUris=? AND c.tokenEndpointAuthMethod=? " +
          "AND EXISTS (SELECT 1 FROM nathan_mcp_client_registrations WHERE registration_key=? AND claim_token=? AND client_id IS NULL)",
          [principal.actor, name, JSON.stringify(redirectUris), method, key, claimToken], "succeeded_disabled"),
        env.DB.prepare("UPDATE nathan_mcp_client_registrations SET client_id=?, linked_at=unixepoch(), studio_enable_required=?, studio_enable_reasons=? " +
          "WHERE registration_key=? AND claim_token=? AND client_id IS NULL")
          .bind(clientId, adminMcp || args.requirePasskeyApproval === true ? 1 : 0,
            args.requirePasskeyApproval === true ? "fleet_setup" : null, key, claimToken),
        ...(handoff?.statements ?? []),
        ...(adminMcp ? [ensureMcpClientLink(env, clientId, adminOnlyMcpResource(env))] : [])
      ];

      if (adminMcp) return await commitCreation(env, writes, {
        created: true, registration: key, purpose, clientId, issuer: issuer(env), disabled: true, redirectUris,
        tokenEndpointAuthMethod: method, resource: adminMcpResource(env), adminEndpoint: adminOnlyMcpResource(env), scopes: adminMcpClientScopes(env),
        next: "Request passkey approval with nathan_client_set_disabled (disabled: false) and check nathan_client_approval_status. Then configure the MCP client with " +
          "url " + adminMcpResource(env) + ", OAuth client ID " + clientId + " and scopes nathan:read (add nathan:admin for writes, " +
          "offline_access for refresh tokens). Every sign-in shows the consent screen."
      });

      const receipt = {
        created: true, registration: key, purpose, clientId, issuer: issuer(env), disabled: true, redirectUris,
        tokenEndpointAuthMethod: method,
        next: "Deliver the credentials, deploy the app, then enable the client with nathan_client_set_disabled " +
          "(confirm \"CONFIRM ENABLE " + clientId + "\")."
      };

      if (!handoff) return await commitCreation(env, writes, receipt);

      if (step && route) {
        // Capture the revision inside the registration commit. An intervening
        // rotation or redirect edit cannot become the approved baseline.
        writes.push(env.DB.prepare("INSERT INTO nathan_agent_onboarding(plan_id,client_id,revision,handoff_id,app_id) " +
          "VALUES (?1,?2,(SELECT v.revision FROM nathan_agent_client_revisions v JOIN oauthClient c ON c.clientId=v.client_id " +
          "WHERE v.client_id=?2 AND c.clientSecret=?3 AND c.disabled=1 AND c.grantTypes=?4 AND c.scopes=?5 " +
          "AND NOT EXISTS(SELECT 1 FROM oauthClientResource WHERE clientId=?2)),?6,?7)")
          .bind(step.planId, clientId, await hashClientSecret(secret), JSON.stringify(signInGrants(allowed)), JSON.stringify(allowed), handoff.handoff.id, route.app));

        const deliver = deliverCommand(env, handoff.handoff.id, key) + " --destination " + route.destination +
          " --client-id " + clientId + " --key-thumbprint " + handoff.handoff.keyThumbprint +
          (route.childIssuer ? " --child-issuer " + route.childIssuer : "") + " --agent-dir <agent-key-dir>";

        return await commitCreation(env, writes, { ...receipt, handoff: handoff.handoff, deliver,
          next: "Deliver only to the reviewed stage, complete the authorized deployment, then resume the original plan." });
      }

      const deliver = deliverCommand(env, handoff.handoff.id, key) +
        ("receiptId" in handoff.handoff ? " --agent-dir <agent-key-dir> --client-id " + clientId + " --key-thumbprint " + handoff.handoff.keyThumbprint : "");

      return await commitCreation(env, writes, { ...receipt, handoff: handoff.handoff, deliver });
    } catch (error) {
      // Leave nothing half-made: no client without its registration, no claim without a client.
      const release = env.DB.prepare("DELETE FROM nathan_mcp_client_registrations WHERE registration_key=? AND claim_token=? AND client_id IS NULL")
        .bind(key, claimToken);

      if (clientId) {
        try {
          await compensateCreation(env, [
            env.DB.prepare("UPDATE nathan_mcp_client_registrations SET client_id=NULL, linked_at=NULL WHERE client_id=? AND claim_token=?")
              .bind(clientId, claimToken),
            env.DB.prepare('DELETE FROM "oauthClient" WHERE "clientId"=?').bind(clientId),
            release
          ]);
        } catch (cleanup) {
          if (cleanup instanceof CreationReconciliation) throw cleanup;
          await audit(env, principal.actor, "mcp_client_register", key + " client=" + clientId, "orphaned").catch(() => {});
          throw Error("Registration failed and client " + clientId + " could not be removed; disable or delete it in Identity Studio");
        }
      } else await release.run().catch(() => {});

      if (error instanceof ClientRefusal) throw Error("Registration of " + key + " changed or was taken over by another call");
      throw error;
    }
  });
}

export async function updateRedirects(env: AuthEnv, principal: McpPrincipal, args: Args) {
  const clientId = validClientId(args.clientId);
  return audited(env, principal.actor, "mcp_client_redirects", clientId, async () => {
    const client = await managedClient(env, clientId);
    // The validators of the client's kind, and no realm host at all (not even one it already has).
    const plan = await planRedirects(env, await managedFacts(env, clientId), args.redirectUris, false);
    const redirectUris = plan.uris;
    const lockdown = liveClientLockdown(env, client);
    await commit(env, [
      guardedSuccess(env, principal.actor, "mcp_client_redirects", clientId + " " + redirectUris.join(" ") + " previous=" + client.redirectUris,
        clientId, STILL_MANAGED + ' AND c."redirectUris"=?', [...managedState(env, client), client.redirectUris],
        lockdown.length ? "succeeded_disabled_studio_enable_required" : "succeeded"),
      // The new list; consents, tokens and unredeemed codes for the old destinations end with it.
      ...redirectStatements(env, clientId, plan),
      ...lockdown,
      // NATH-68 review S3: a marked client's approval page shows this change and the redirects before it.
      markStudioEnableReason(env, clientId, "redirects_changed", client.redirectUris)
    ]);
    return { clientId, redirectUris, previous: JSON.parse(client.redirectUris), disabled: true,
      ...(lockdown.length ? { studioEnableRequired: true, note: "The client was live, so it was disabled and its tokens revoked. Only a person may enable it again: " +
        "in Identity Studio, or with the passkey approval link nathan_client_set_disabled {disabled:false} returns for an administrator." } : {}) };
  });
}

export async function rotateSecret(env: AuthEnv, principal: McpPrincipal, args: Args) {
  const clientId = validClientId(args.clientId);
  await importSealKey(args.sealTo);
  return audited(env, principal.actor, "mcp_client_rotate", clientId, async () => {
    const client = await managedClient(env, clientId);
    if (client.tokenEndpointAuthMethod === "none" || !client.hasSecret) throw Error("Public clients have no secret to rotate");
    const { secret, match, priorHash, statements } = await secretRotation(env, clientId);
    const handoff = await prepareHandoff(env, args.sealTo, principal.actor, clientId, client.registration_key, secret);
    const lockdown = liveClientLockdown(env, client);
    // The new secret replaces the old one and its handoff is parked in the same transaction.
    await commit(env, [
      guardedSuccess(env, principal.actor, "mcp_client_rotate", clientId, clientId, STILL_MANAGED + " AND " + match,
        [...managedState(env, client), priorHash], lockdown.length ? "succeeded_disabled_studio_enable_required" : "succeeded"),
      ...statements,
      ...handoff.statements,
      ...lockdown,
      markStudioEnableReason(env, clientId, "secret_rotated")
    ]);
    return { clientId, rotated: true, registration: client.registration_key, handoff: handoff.handoff,
      deliver: deliverCommand(env, handoff.handoff.id, client.registration_key),
      note: lockdown.length
        ? "The client was live, so it was disabled and its tokens revoked. Deliver the new secret and redeploy. Only a person may enable it again: " +
          "in Identity Studio, or with the passkey approval link nathan_client_set_disabled {disabled:false} returns for an administrator."
        : "The previous secret no longer works. Deliver the new one and redeploy the app." };
  });
}

export async function deleteClient(env: AuthEnv, principal: McpPrincipal, args: Args) {
  const clientId = validClientId(args.clientId);
  return audited(env, principal.actor, "mcp_client_delete", clientId, async () => {
    const client = await env.DB.prepare("SELECT registration_key FROM nathan_mcp_client_registrations WHERE client_id=? LIMIT 1")
      .bind(clientId).first<{ registration_key: string }>();
    if (!client) throw Error(NOT_MANAGED);
    // The client and everything that hangs off it, as Identity Studio's delete removes it.
    await commit(env, [
      guardedSuccess(env, principal.actor, "mcp_client_delete", client.registration_key + " client=" + clientId,
        clientId, REGISTERED, [client.registration_key]),
      ...removalStatements(env, clientId)
    ]);
    return { clientId, deleted: true, registration: client.registration_key,
      note: "Issued tokens and consents for this client were deleted. Remove the app's NATHAN_CLIENT_* secrets." };
  });
}

/**
 * POST /mcp/handoff {"handoff":"nh_..."}: one-time pickup of a sealed secret. Unauthenticated by
 * design: the response is a JWE only the holder of the caller's one-time private key can open.
 * The row is deleted as it is read, so a second pickup (or an expired one) gets 404.
 */
export async function pickupHandoff(request: Request, env: AuthEnv) {
  const headers = { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer" };
  const fail = (status: number, error: string) => new Response(JSON.stringify({ error }), { status, headers });
  if (request.method !== "POST") return new Response(null, { status: 405, headers: { Allow: "POST" } });
  if (!request.headers.get("Content-Type")?.startsWith("application/json")) return fail(415, "json_required");
  if (Number(request.headers.get("Content-Length") ?? "0") > 256) return fail(400, "invalid_request");
  let body: any;
  try {
    const raw = await request.text();
    if (raw.length > 256) throw Error();
    body = JSON.parse(raw);
  } catch { return fail(400, "invalid_request"); }
  if (!validHandoffId(body?.handoff)) return fail(400, "invalid_request");
  const ip = request.headers.get("CF-Connecting-IP") ?? "unknown";
  const bucket = Math.floor(Date.now() / 60000);
  const hits = await env.DB.prepare(
    "INSERT INTO nathan_mcp_limits(id,request_count,expires_at) VALUES (?,1,?) ON CONFLICT(id) DO UPDATE SET request_count=request_count+1 RETURNING request_count"
  ).bind("handoff:" + ip + ":" + bucket, (bucket + 2) * 60).first<{ request_count: number }>();
  if (!hits || hits.request_count > 20) return fail(429, "rate_limited");
  const row = await env.DB.prepare(
    "DELETE FROM nathan_mcp_secret_handoffs WHERE id=? AND NOT EXISTS " +
    "(SELECT 1 FROM nathan_agent_onboarding WHERE handoff_id=nathan_mcp_secret_handoffs.id) " +
    "RETURNING client_id, key_thumbprint, sealed, created_by, expires_at"
  ).bind(body.handoff).first<{ client_id: string; key_thumbprint: string; sealed: string; created_by: string; expires_at: number }>();
  if (!row || row.expires_at < Math.floor(Date.now() / 1000)) return fail(404, "not_found");
  // The picker is not authenticated: record where it came from, not who issued the handoff. An
  // audit failure must not lose the (already deleted) handoff.
  await audit(env, "handoff_pickup", "mcp_secret_handoff", row.client_id + " issued_by=" + row.created_by + " ip=" + ip.slice(0, 64), "picked_up").catch(() => {});
  return new Response(JSON.stringify({ sealed: row.sealed, clientId: row.client_id, keyThumbprint: row.key_thumbprint }), { status: 200, headers });
}

/** Directory credentials have a fixed scope and resource. They are never ordinary API clients. */
export async function createSealedDirectoryClient(env: AuthEnv, auth: any, principal: McpPrincipal, args: Args) {
  // Directory readers cover the entire issuer, even when ordinary admin step-up is optional.
  if (!principal.sessionId || !(await adminAssurance(env, principal.actor, principal.sessionId, true)).ok)
    throw Error("Recent administrator verification required");
  const name = z.string().safeParse(args.name).data?.trim() ?? "";

  if (!name || name.length > 100 || /[\x00-\x1f\x7f]/.test(name) || args.confirm !== "CONFIRM DIRECTORY CLIENT " + name)
    throw Error("Invalid directory client name or confirmation");
  await importSealKey(args.sealTo);

  return asAdminSession(env, auth, principal, async headers => {
    // One reservation per name across retries and concurrent administrators. Studio deletion
    // releases it via removalStatements. Never reissue a secret in response to a replay.
    const reservation = "directory:" + name;
    // A terminated Worker may leave a name without a client. Recover only an
    // abandoned reservation. A renamed client still owns its metadata marker.

    const unclaimed = `NOT EXISTS (SELECT 1 FROM oauthClient WHERE name=? OR
      CASE WHEN json_valid(metadata) THEN json_extract(metadata,'$.nathan_client_registration') END=?)`;

    const recovery = crypto.randomUUID();

    const [, , held] = await planBatch<{ created_at: number }>(env, [
      env.DB.prepare(`INSERT INTO nathan_security_audit(id,actor,action,target,outcome)
        SELECT ?, ?, 'directory_reservation_recovered', registration_id, 'succeeded'
        FROM nathan_client_registrations
        WHERE registration_id=? AND client_id IS NULL AND redirect_uri='[]'
          AND created_at <= unixepoch()-3600
          AND ${unclaimed}`)
        .bind(recovery, principal.actor, reservation, name, reservation),
      env.DB.prepare(`DELETE FROM nathan_client_registrations WHERE registration_id=?
        AND EXISTS (SELECT 1 FROM nathan_security_audit WHERE id=?)`).bind(reservation, recovery),
      env.DB.prepare(`INSERT INTO nathan_client_registrations(registration_id, requested_by, redirect_uri)
        SELECT ?, ?, '[]' WHERE ${unclaimed}
        ON CONFLICT(registration_id) DO NOTHING RETURNING created_at`).bind(reservation, principal.actor, name, reservation)
    ]);

    const createdAt = held.results[0]?.created_at;

    if (!Number.isSafeInteger(createdAt)) throw Error("Directory client name already in use or awaiting reconciliation");
    let clientId: string | undefined;

    try {
      const made = await createDirectoryClient(auth, env, headers, { name, confirm: args.confirm }, principal.actor, reservation);

      if (!z.string().min(1).safeParse(made.client_id).success) throw Error();
      const id: string = made.client_id;
      clientId = id;

      if (!z.string().min(1).safeParse(made.client_secret).success) throw Error();
      const delivery = await prepareHandoff(env, args.sealTo, principal.actor, id, "directory", made.client_secret);

      return await commitCreation(env, [
        guardedSuccess(env, principal.actor, "directory_client_handoff", id, id,
          'c."disabled"=1 AND c."userId"=? AND c."name"=? AND json_extract(c.metadata,?)=? ' +
          'AND EXISTS(SELECT 1 FROM nathan_mcp_service_clients WHERE client_id=c.clientId AND kind=?) ' +
          `AND c.clientSecret=? AND c.tokenEndpointAuthMethod='client_secret_basic'
           AND c.grantTypes=json_array('client_credentials') AND c.clientCredentialsScopes=json_array(?)
           AND (SELECT COUNT(*) FROM oauthClientResource WHERE clientId=c.clientId)=1
           AND EXISTS (SELECT 1 FROM oauthClientResource WHERE clientId=c.clientId AND resourceId=?)
           AND EXISTS (SELECT 1 FROM nathan_client_registrations
             WHERE registration_id=? AND requested_by=? AND client_id IS NULL AND created_at=?)`,
          [principal.actor, name, "$.nathan_client_registration", reservation, "directory", await hashClientSecret(made.client_secret),
            DIRECTORY_SCOPE, directoryResource(env), reservation, principal.actor, createdAt]),
        env.DB.prepare("UPDATE nathan_client_registrations SET client_id=? WHERE registration_id=?").bind(clientId, reservation),
        ...delivery.statements
      ], { clientId, name, disabled: true, tokenRequest: made.tokenRequest, handoff: delivery.handoff });
    } catch {
      // A disabled client must remain linked so Studio deletion releases its name.
      // Leave a successful but unacknowledged commit untouched. Never expose provider errors.
      await compensateCreation(env, [
        env.DB.prepare('UPDATE nathan_client_registrations SET client_id=(SELECT "clientId" FROM "oauthClient" ' +
          'WHERE "userId"=? AND disabled=1 AND CASE WHEN json_valid(metadata) THEN json_extract(metadata,?) END=?) ' +
          'WHERE registration_id=? AND requested_by=? AND client_id IS NULL AND created_at=?')
          .bind(principal.actor, "$.nathan_client_registration", reservation, reservation, principal.actor, createdAt),
        env.DB.prepare(`DELETE FROM nathan_client_registrations WHERE registration_id=? AND requested_by=?
          AND client_id IS NULL AND created_at=? AND ${unclaimed}`)
          .bind(reservation, principal.actor, createdAt, name, reservation)
      ]).catch(error => { if (error instanceof CreationReconciliation) throw error; });
      await audit(env, principal.actor, "directory_client_handoff", clientId ?? name, "failed").catch(() => {});
      throw Error("Directory client delivery was not confirmed. Reconcile the registration before retrying.");
    }
  });
}

/**
 * A confidential client-credentials (machine) client for one registered token audience, created by
 * Studio's own machine.create operation as the administrator's session. The secret is never
 * returned: it is sealed to the caller's one-time key and parked for one pickup at /mcp/handoff.
 */
export async function createMachineClient(env: AuthEnv, auth: any, principal: McpPrincipal, args: Args) {
  await importSealKey(args.sealTo);
  const name = typeof args.name === "string" ? args.name.trim() : "";
  return asAdminSession(env, auth, principal, async headers => {
    const made: any = await applyTokenOperation(auth, env, headers,
      { op: "machine.create", name, audience: args.audience, kind: "machine", confirm: "CONFIRM MACHINE CLIENT " + name }, principal.actor, true);
    const clientId = made?.client_id, secret = made?.client_secret;
    if (typeof clientId !== "string" || typeof secret !== "string") throw Error("Client creation failed");

    try {
      const handoff = await prepareHandoff(env, args.sealTo, principal.actor, clientId, "machine:" + String(args.audience), secret);

      return await commitCreation(env, [
        guardedSuccess(env, principal.actor, "machine_client_handoff", clientId, clientId,
          'c.disabled=1 AND EXISTS(SELECT 1 FROM nathan_mcp_service_clients WHERE client_id=c.clientId AND kind=?)', ["machine"]),
        ...handoff.statements
      ], { clientId, name, disabled: true, audience: args.audience, principalKind: "machine", tokenRequest: made.tokenRequest, handoff: handoff.handoff,
        note: "The secret is sealed to sealTo for one pickup at handoff.pickup; it is not shown again." });
    } catch {
      // Nobody can hold the secret of a client whose handoff failed: remove it rather than leave a live credential.
      try {
        await compensateCreation(env, [
          ...removalStatements(env, clientId),
          auditRow(env, principal.actor, "machine_client_handoff", clientId, "failed_removed")
        ]);
      } catch (cleanup) {
        if (cleanup instanceof CreationReconciliation) throw cleanup;
        await env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(clientId).run().catch(() => {});
        await audit(env, principal.actor, "machine_client_handoff", clientId, "orphaned").catch(() => {});
      }
      throw Error("Secret delivery failed; the client was removed");
    }
  });
}

/** Registers a token audience (Studio's audience.register) as the administrator's session. */
export async function registerTokenAudience(env: AuthEnv, auth: any, principal: McpPrincipal, args: Args) {
  return asAdminSession(env, auth, principal, headers =>
    applyTokenOperation(auth, env, headers, { op: "audience.register", identifier: args.identifier, app: args.app, keepOwner: true }, principal.actor));
}
