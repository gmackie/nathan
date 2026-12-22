import { observeNathanRequest } from "./dataflare";
import { serveUiAsset } from "../ui/assets.ts";
import { pruneReviewSessions, withoutReviewSession } from "./review-login";
import { handleOwnerGroupsApi, type OwnerSession } from "./groups/owner-api";
import { groupsPage } from "../ui/pages/groups/GroupsPage.tsx";
import { handlePeopleApi, type PeopleSession } from "./people/api";
import { handlePublishedPeopleApi } from "./people/published-api";
import { peoplePage } from "../ui/pages/people/PeoplePage.tsx";
import { runGroupWork } from "./groups/engine";
import { WorkerEntrypoint } from "cloudflare:workers";
import { consentCheck, consentScopes, consentSubject } from "./consent-assurance";
import { verifyOAuthQueryParams } from "@better-auth/oauth-provider";
import { emailEnabled, emailSignIn } from "./email-sign-in";
import { beginEmailSignIn as beginSingleAppSignIn, clientIp, finishEmailSignIn as finishSingleAppSignIn } from "./single-app";
import { isEmailSession } from "./email-sign-in-policy";
import { emailSignInPage } from "./email-sign-in-page";
import { pruneEmailOtpLimits } from "./email-otp-policy.mjs";
import { signedOAuthQuery } from "./oauth-query.mjs";
import { normalizeEmail } from "./admission-policy.mjs";
import { createAuth } from "./instance";
import {isRawManagementEndpoint} from "./management-boundary.mjs";
import { managementPassword, managementPasswordPath, passwordTarget } from "./management-password";
import { parseCookie } from "../shared/security.mjs";
import { expireFleetInvitations } from "./fleet/invitations";
import { fleetOwner, fleetOwnerCookie } from "./fleet/owner-start";
import { showChildConsent } from "./fleet/consent";
import { proveInvitation } from "./fleet/enrollment-proof";
import { isFleetOperator } from "./env";
import { APPROVAL_PATH } from "./client-approval";
import { handleClientApproval } from "./client-approval-page";
import { handleProvisionApproval, PROVISION_PATH } from "./provision-approval.tsx";
import { handleAgentApi, ENROLL_APPROVAL_PATH, PLAN_APPROVAL_PATH } from "./agents/api";
import { handleMobile } from "./agents/mobile";
import { mobileAssociation, ownsMobileAssociation } from "./agents/mobile-association";
import { handleAgentApproval } from "./agents/approve";
import { handleAgentsPage } from "./agents/manage";
import { hasManagementIngress, managementIngress } from "./management-ingress";
import { loadSocialCredentials, providerStatus, upsertSocialProvider, setSocialProviderEnabled } from "./provider-store";
import { enabledProviderIds, providerLabels, beginProviderTest, completeProviderTest } from "./provider-store";
import { providerTestResultPage } from "./provider-ui.mjs";
import {bootstrapStatus,completeBootstrap,mayAdminister,redeemEnrollmentCode} from "./bootstrap";
import { totpQrResponse } from "./totp-qr";
import {effectiveAdminPolicy,managementAllowsTotp,tightenAdminPolicy} from "./security-policy";
import {handleScim} from "./scim/gateway";
import {listScimConnections,createScimConnection,setScimConnectionEnabled,rotateScimToken} from "./scim/admin";
import { hasSsoConnection } from "./saml-policy.mjs";
import {samlProtocolGate,handleSamlRoutes} from "./saml-routes";

export { NathanGrantAuthority } from "./agents/grant-binding";
export { NathanAppAuth } from "./app-auth";
export {NathanScimDirectory} from "./scim/directory";
export { NathanAppProvisioner } from "./app-provisioning";

export { NathanRunwayOwner } from "../runway-owner";

import { studioPage } from "../ui/pages/studio/StudioPage.tsx";
import { signInPage, consentPage, hostedAppearance } from "./hosted-pages.tsx";
import { securityPage } from "./security-ui";
import { loadVerifiedRealm, listRealmClients,registerRealmClient,registerRealmClientsBatch } from "./domain-realm";
import { browserOrigin, managementEmail, mayUseAdminSurface, type AuthEnv, type ParentProof } from "./env";
import { scopedApplication, outOfScope, type BindingProps } from "./app-binding";
import { handleMcp, protectedResourceMetadata } from "./mcp";
import { ADMIN_MCP_PATH, MCP_METADATA_PATH, MCP_PATH, nathanMcpResources, siteMcpEnabled } from "./mcp-endpoints";
import { mcpServerCardResponse } from "./mcp-extras";
import { pickupHandoff } from "./mcp-clients";
import { ensureNathanMcpClient, firstPartyMcpClientEnabled, NATHAN_MCP_CLIENT_ID, AGENT_CALLBACK_PATH } from "./first-party-mcp-client";
import { agentCallbackPage } from "./agent-callback";
import { listApplications, listSso, upsertApplication, registerEnterpriseOidc, requestEnterpriseVerification, verifyEnterpriseDomain,
  createOAuthClient, listUsers, isAdminPrincipal, isBootstrapOwner, listAdminGrants, grantAdmin, revokeAdminGrant, AdminGrantRefusal,
  listClients, recentAudit } from "./admin-service";
import { resolveAccess, directoryPrincipal, directoryChanges, pruneRbacChanges, rbacOverview, listGroups, groupMembers, applyRbacOperation } from "./rbac";
import { handleAppEntitlements } from "./app-entitlements";
import { boundApp, canAuthorizeBoundApp } from "./app-claims";
import { handleDirectory, createDirectoryClient } from "./directory";
import { tokenOverview, applyTokenOperation, pruneRefreshReplays } from "./tokens";
import { isMcpOAuthPath, handleMcpOAuth, mcpReturnRedirect, MCP_RETURN_COOKIE, mcpGrantStatus, mcpOverview, applyMcpOperation, pruneMcp } from "./mcp-oauth";
import { updateScimSettings, changeScimMapping, scimConnectionView, SCIM_ADMIN_ERRORS } from "./scim/lifecycle-admin";
import { deliverLogouts } from "./logout-queue";
import { scimUserOperation, scimOutboxView, skipScimOutbox, SCIM_REVIEW_ERRORS } from "./scim/reviews";
import { admissionOverview, applyAdmissionOperation } from "./admission";
import { healthResponse } from "./health";
import { handleSamlIdp, samlIdpReturnRedirect, pruneSamlIdp } from "./saml-idp";
// NATH-24: typed Identity Studio JSON API v1 and the service functions shared with the routes below.
import { handleStudioApiV1, STUDIO_API_V1 } from "./studio-api";
import { studioStatus, pluginCatalog } from "./studio-api/status";
import { setOAuthClientStatus, setApplicationStatus, StudioInputError } from "./studio-api/clients";
import { providerRefusalMessage } from "./studio-api/providers";
import { scimMessage } from "./studio-api/scim";
import { rbacRefusalMessage } from "./studio-api/rbac";
import { tokenRefusalMessage } from "./studio-api/tokens";
import { mcpRefusalMessage } from "./studio-api/mcp";
import { admissionRefusalMessage } from "./studio-api/admission";

function reject(status: number, reason: string) {
  return Response.json({ error: reason }, { status, headers: { "Cache-Control": "no-store" } });
}
async function isAdmin(session:any,env:AuthEnv):Promise<boolean>{
  return Boolean(session?.user && await isAdminPrincipal(session.user,env));
}

async function resumeSignIn(request: Request, env: AuthEnv, auth?: ReturnType<typeof createAuth>) {
  if (parseCookie(request.headers.get("Cookie"), MCP_RETURN_COOKIE)) {
    const identity = auth ?? createAuth(env, await loadSocialCredentials(env));
    const pending = await mcpReturnRedirect(request, env, identity);
    if (pending) return pending;
  }
  return samlIdpReturnRedirect(request, env);
}

/** Resolve pending sign-in flows before a mounted Worker serves its home route. */
export function resumeNathanSignIn(request: Request, env: AuthEnv): Promise<Response | null> {
  return resumeSignIn(request, env);
}

async function handle(request: Request, env: AuthEnv, ctx: ExecutionContext): Promise<Response> {
  const issuer = new URL(browserOrigin(env));
  const url = new URL(request.url);
  if (url.origin !== issuer.origin || url.protocol !== "https:") return reject(421, "Misdirected request");
  // NATH-17: also reports unusable social providers (id and reason only); see ./health.ts.
  if (url.pathname === "/healthz" || url.pathname === "/__nathan/healthz") return healthResponse(env);
  // NATH-32: hashed Kumo CSS and island modules, bundled into this Worker (src/ui/assets.ts).
  const uiAsset = serveUiAsset(request);

  if (uiAsset) return uiAsset;

  // The hosted installer uploads inactive code before it creates a public route.
  if (env.NATHAN_INSTALL_ACTIVE === "false") return reject(503, "Installation not active");

  if (ownsMobileAssociation(env, url.pathname)) return mobileAssociation(request, env);

  if (url.pathname === MCP_PATH + "/server-card" || url.pathname === ADMIN_MCP_PATH + "/server-card") {
    if (!mayUseAdminSurface(env)) return reject(404, "MCP discovery unavailable");
    const endpoint = siteMcpEnabled(env) || url.pathname.startsWith(ADMIN_MCP_PATH) ? ADMIN_MCP_PATH : MCP_PATH;

    return mcpServerCardResponse(request, env.NATHAN_ISSUER, endpoint);
  }

  if (url.pathname === MCP_METADATA_PATH + ADMIN_MCP_PATH) return protectedResourceMetadata(env, ADMIN_MCP_PATH);

  if (url.pathname === MCP_METADATA_PATH || url.pathname === MCP_METADATA_PATH + MCP_PATH) {
    if (siteMcpEnabled(env)) return reject(404, "Site MCP metadata is served by the mounted application");
    return protectedResourceMetadata(env);
  }
  if(url.pathname.startsWith("/scim/v2/"))return handleScim(request,env);
  if (url.pathname === "/sign-in/email/request") return emailSignIn(request, env, ctx, "request");
  if (url.pathname === "/sign-in/email/verify") return emailSignIn(request, env, ctx, "verify");
  if (url.pathname === "/sign-in/email" && request.method === "GET" && emailEnabled(env)) {
    const query = signedOAuthQuery(url.search);
    if (url.search && (!query || !await verifyOAuthQueryParams(query, env.BETTER_AUTH_SECRET))) return reject(400, "Invalid or expired sign-in request");
    return emailSignInPage(query ? normalizeEmail(new URLSearchParams(query).get("login_hint")) : null);
  }

  const socialProviders=await loadSocialCredentials(env);
  const auth = createAuth(env,socialProviders);

  if (url.pathname === "/security/fleet/start" || url.pathname === "/security/fleet/claim")
    return fleetOwner(request, env, auth, url.pathname.endsWith("/start"));

  if (url.pathname === managementPasswordPath) return managementPassword(request,env,auth);

  // NATH-14: authorization server for remote MCP servers, consent and MCP connections (src/auth/mcp-oauth.ts).
  if (isMcpOAuthPath(url.pathname)) return handleMcpOAuth(request, env, auth);

  if (url.pathname === MCP_PATH || url.pathname === ADMIN_MCP_PATH) return handleMcp(request,env,auth);
  // NATH-57: one-time pickup of a sealed client secret (opened only by `nathan.mjs client deliver`).
  if (url.pathname === "/mcp/handoff") return pickupHandoff(request,env);

  if (url.pathname.startsWith("/apps/v1/")) return handleAppEntitlements(request, env, auth);
  // NATH-68: a person approves, with a fresh passkey, enabling a client an agent asked for (./client-approval.ts).
  if (url.pathname.startsWith(APPROVAL_PATH)) return handleClientApproval(request,env,auth);

  if (url.pathname.startsWith(PROVISION_PATH)) return handleProvisionApproval(request,env,auth);

  // Agent principals and phone-approved plans (./agents/, docs/agents.md); off unless NATHAN_AGENTS_ENABLED=true.
  if (url.pathname === "/agents/mobile" || url.pathname.startsWith("/agents/mobile/")) return handleMobile(request, env, auth);

  if (url.pathname.startsWith("/agents/")) return handleAgentApi(request,env);

  if (url.pathname === "/agents") return handleAgentsPage(request,env,auth);

  if (url.pathname.startsWith(ENROLL_APPROVAL_PATH) || url.pathname.startsWith(PLAN_APPROVAL_PATH)) return handleAgentApproval(request,env,auth);

  if (url.pathname.startsWith("/directory/")) return handleDirectory(request,env,auth);
  if (url.pathname.startsWith("/people/v1/")) return handlePublishedPeopleApi(request,env,auth);
  // NATH-12: Nathan as a SAML IdP for downstream service providers (src/auth/saml-idp.ts).
  const samlIdp = await handleSamlIdp(request, env, auth, url);
  if (samlIdp) return samlIdp;

  // NATH-59: copy-back page for the first-party nathan-mcp client (./agent-callback.ts).
  if (url.pathname === AGENT_CALLBACK_PATH) {
    if (env.NATHAN_MCP_REQUIRE_AGENT_PLANS === "true") return new Response(null, {
      status: 410, headers: { "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" }
    });

    return agentCallbackPage(request);
  }
  if (url.pathname.startsWith("/api/auth/") || url.pathname.startsWith("/.well-known/")) {
    if(isRawManagementEndpoint(url.pathname))return reject(404,"Management route unavailable; use the protected Identity Studio");
    // NATH-59 / NATH-68: admin MCP clients, i.e. the first-party nathan-mcp client
    // (./first-party-mcp-client.ts) and every client linked to the <origin>/mcp resource (an MCP
    // client such as T3 Code registered with nathan_client_register purpose admin-mcp, or Studio's
    // "MCP administrator" kind).
    if (url.pathname === "/api/auth/oauth2/authorize") {
      const clientId = url.searchParams.get("client_id");
      const prompt = url.searchParams.get("prompt")?.split(" ") ?? [];

      if (request.method === "GET" && clientId && request.headers.has("Cookie") &&
          !prompt.includes("login") && !prompt.includes("select_account")) {
        const profile = await boundApp(env, clientId, "oidc");

        if (profile) {
          const session = await auth.api.getSession({ headers: request.headers });

          if (session?.user?.id && !await canAuthorizeBoundApp(env, profile.app_id, session.user.id))
            return reject(403, "Your account cannot use this application.");
        }
      }
      const adminMcp = await adminMcpAuthorization(request, url, env);
      if (adminMcp === "invalid") return reject(400, "Invalid client_id");
      if (adminMcp) {
        // GET only: the prompt rule below reads the query, and Better Auth would read a POST's form body instead.
        if (request.method !== "GET") return reject(400, "Admin MCP clients authorize by GET only");
        const firstParty = adminMcp.includes(NATHAN_MCP_CLIENT_ID);
        if (firstParty && !firstPartyMcpClientEnabled(env)) return reject(400, "The nathan-mcp client is turned off on this issuer");
        // An admin-scoped client always shows the consent screen. Better Auth would otherwise reuse a
        // remembered consent, and prompt=none could then mint an administrator code without the owner
        // seeing it. Stored consents for it are also dropped, so no resume path can find one.
        const prompts = (url.searchParams.get("prompt") ?? "").split(" ").filter(Boolean);
        if (prompts.includes("none")) return reject(400, "Admin MCP clients require interactive consent");
        await env.DB.batch(adminMcp.map(id => env.DB.prepare('DELETE FROM "oauthConsent" WHERE "clientId"=?').bind(id)));
        if (!prompts.includes("consent")) {
          url.searchParams.set("prompt", [...prompts, "consent"].join(" "));
          return Response.redirect(url.href, 302);
        }
        if (firstParty) await ensureNathanMcpClient(env, auth);
      }
    }
    const samlGate=await samlProtocolGate(request,env,url);
    if(samlGate)return samlGate;
    return auth.handler(request);
  }
  if (url.pathname === "/") {
    const pending = await resumeSignIn(request, env, auth);
    if (pending) return pending;
    // A signed-in browser with nothing to resume lands on its account page; sending it to
    // /sign-in looped every successful sign-in back to the sign-in page.
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!session?.user?.id) return Response.redirect(issuer.origin + "/sign-in", 302);
    if (env[managementEmail]) return Response.redirect(issuer.origin + "/studio/users", 302);
    return Response.redirect(issuer.origin + "/security", 302);
  }
  if (url.pathname === "/sign-in" && request.method === "GET") {
    // With a session and no signed authorization to resume (an app's /oauth2/authorize adds `sig`),
    // there is nothing to sign in to; a prompt=login authorization keeps its signed query and the page.
    const studioSignIn = !url.searchParams.has("sig") && url.searchParams.get("setup") === "admin";
    if (!url.searchParams.has("sig")) {
      const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
      if (session?.user?.id) {
        const destination = studioSignIn ? "/studio" : env[managementEmail] ? "/studio/users" : "/security";
        return Response.redirect(issuer.origin + destination, 302);
      }
    }
    const providers = enabledProviderIds(socialProviders);
    const query = signedOAuthQuery(url.search);
    const emailHref = !studioSignIn && emailEnabled(env) ? "/sign-in/email" + (query ? "?" + query : "") : undefined;
    const showSso = env.ENTERPRISE_SSO === "true" && await hasSsoConnection(env.DB);

    return signInPage(providers, env.ENABLE_PASSWORD === "true", showSso,
      { issuer: issuer.host, error: url.searchParams.get("error"), emailHref, labels: providerLabels(socialProviders),
        appearance: await hostedAppearance(env, url.search),
        managementAccount: env[managementEmail],
        passkeySetup: Boolean(env[managementEmail]) && !query && url.searchParams.get("setup") === "passkey",
        managementPasswordHref:await passwordTarget(env) ? managementPasswordPath : undefined });
  }
  if (url.pathname === "/consent" && request.method === "GET") {
    const { secret } = await auth.$context;
    const verified = await verifyOAuthQueryParams(url.search.slice(1), secret);
    const clientId = url.searchParams.get("client_id") ?? "Application";
    const scope = url.searchParams.get("scope") ?? "";
    const scopes = consentScopes(scope, url.searchParams.getAll("resource"));

    const current = verified && (scopes.admin || scopes.group || scopes.mobile)
      ? await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers })) : null;

    if (current && !await consentSubject(env, url.searchParams, current.user.id, true))
      return reject(403, "Account changed. Restart authorization with the original account.");
    const check = verified ? await consentCheck(env, current, scopes) : null;

    if (check?.owner === "claim" && (clientId !== NATHAN_MCP_CLIENT_ID ||
        !parseCookie(request.headers.get("Cookie"), fleetOwnerCookie))) check.owner = "restart";

    return consentPage(Boolean(verified), clientId, scope,
      { issuer: issuer.host, check, account: current?.user?.email, appearance: await hostedAppearance(env, url.search),
        // NATH-59: say plainly that this is administrator access and where the code will go.
        ...(verified && clientId === NATHAN_MCP_CLIENT_ID && scopes.admin
          && { adminAgent: { redirectUri: url.searchParams.get("redirect_uri") ?? "" } }) });

  }
  // NATH-67: the people directory (org chart, profiles, status, celebrations) for members.
  if (url.pathname.startsWith("/people/api/")) {
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    // Administrators who are not members may look too, but only with a current administrator session.
    const admin = Boolean(session?.user && await isAdmin(session, env) && await mayAdminister(env, session.user.id, session.session.id));
    return handlePeopleApi(request, env, url, session as PeopleSession, admin);
  }
  if ((url.pathname === "/people" || url.pathname.startsWith("/people/")) && request.method === "GET") {
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!session?.user?.id) return Response.redirect(issuer.origin + "/sign-in", 302);
    const rest = url.pathname.slice("/people".length).replace(/^\//, "");
    if (rest === "") return peoplePage({ view: "directory" });
    if (rest === "chart") return peoplePage({ view: "chart", personId: url.searchParams.get("focus") });
    if (rest === "me") return peoplePage({ view: "me" });
    if (/^[A-Za-z0-9_-]{1,64}$/.test(rest)) return peoplePage({ view: "person", personId: rest });
  }
  // NATH-65: group owners (not necessarily administrators) manage their groups here.
  if (url.pathname.startsWith("/groups/api/")) {
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    return handleOwnerGroupsApi(request, env, url, session as OwnerSession);
  }
  if (url.pathname === "/groups" && request.method === "GET") {
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!session?.user?.id) return Response.redirect(issuer.origin + "/sign-in", 302);
    return groupsPage(session.user.email);
  }
  if (url.pathname === "/security" && request.method === "GET") {
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!session?.user?.id)return Response.redirect(issuer.origin+"/sign-in",302);
    return securityPage(session.user.email, Boolean(env[managementEmail]));
  }

  if(url.pathname==="/security/api/totp-qr" && request.method==="POST"){
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    return totpQrResponse(request,issuer.origin,Boolean(session?.user?.id));
  }
  if(url.pathname==="/security/api/bootstrap" && request.method==="GET"){
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!session?.user?.id)return reject(401,"Authenticated session required");
    const owner = await isBootstrapOwner(session.user, env);
    const admin = owner || await isAdmin(session, env);
    return Response.json({...await bootstrapStatus(env,session.user.id,session.session.id),
      managementHost:Boolean(env[managementEmail]), managementTotp:managementAllowsTotp(env), isAdministrator:admin,
      requiresSignIn:admin && await isEmailSession(env.DB, session.session.id),
      sessionReady:admin && await mayAdminister(env,session.user.id,session.session.id)},
      {headers:{"Cache-Control":"no-store"}});
  }
  // NATH-51 review B1: the owner enters the operator's one-time enrollment code; it is consumed and
  // bound to this session, which alone may then enroll the first factor (src/auth/bootstrap.ts).
  if(url.pathname==="/security/api/enrollment-code" && request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin || request.headers.get("Sec-Fetch-Site")==="cross-site")
      return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({headers:request.headers}));
    if(!session?.user?.id)return reject(401,"Authenticated session required");
    if(await isEmailSession(env.DB,session.session.id))
      return reject(403,"Sign in with your administrator identity provider, password, or passkey to use an enrollment code");
    const raw=await request.text();
    if(raw.length>1024)return reject(413,"Request too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    const result=await redeemEnrollmentCode(env,session.user.id,session.session.id,body?.code);
    if(result.ok)return Response.json({accepted:true},{headers:{"Cache-Control":"no-store"}});
    if(result.reason==="rate_limited")return reject(429,"Wait a minute before trying another enrollment code");
    if(result.reason==="not_required")return reject(409,"This account doesn't need an enrollment code in this session");
    return reject(403,"That enrollment code is wrong, expired or already used. Ask your operator for a new one.");
  }
  if(url.pathname==="/security/api/bootstrap/complete" && request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin || request.headers.get("Sec-Fetch-Site")==="cross-site")
      return reject(403,"Cross-origin request denied");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isBootstrapOwner(session?.user,env))return reject(403,"Verified initial admin account required");
    if (await isEmailSession(env.DB, session!.session.id)) return reject(403,"Sign in with an existing authenticator to complete administrator enrollment");
    try{
      return Response.json(await completeBootstrap(env,session!.user.id),{headers:{"Cache-Control":"no-store"}});
    }catch{return reject(409,"Finish the required authenticator enrollment first");}
  }

  if ((url.pathname === "/studio" || url.pathname === "/studio/users") && request.method === "GET") {
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!session && env[managementEmail]) return Response.redirect(issuer.origin + "/sign-in", 302);
    if (!session && request.headers.get("Accept")?.includes("text/html"))
      return Response.redirect(issuer.origin + "/sign-in?setup=admin", 302);
    if (!await isAdmin(session, env)) {
      if (session && await isBootstrapOwner(session.user, env)) return Response.redirect(issuer.origin + "/security?setup=admin", 302);

      return reject(403, "Admin session required");
    }

    if (!await mayAdminister(env,session!.user.id,session!.session.id)) return Response.redirect(issuer.origin+"/security?setup=admin",302);

    if (url.pathname === "/studio/users") {
      const query = (url.searchParams.get("q") ?? "").trim();

      if (query.length > 254) return reject(400, "Invalid directory search");
      const destination = new URL("/studio#/people/directory", issuer);

      if (query) destination.searchParams.set("q", query);

      return Response.redirect(destination.href, 302);
    }
    return studioPage(session!.user.email, new URL(env.NATHAN_ISSUER).origin, {
      fleet: isFleetOperator(env, session!.user.email), fleetChild: await showChildConsent(env, session!.user),
      classCheck: env.NATHAN_APP_ID === "classcheck"
    });
  }
  if (url.pathname === STUDIO_API_V1 || url.pathname.startsWith(STUDIO_API_V1 + "/")) return handleStudioApiV1(request, env, auth);
  if (["/studio/api/clients", "/studio/api/status", "/studio/api/plugins", "/studio/api/audit", "/studio/api/apps", "/studio/api/sso", "/studio/api/users", "/studio/api/realm", "/studio/api/realm/clients", "/studio/api/providers", "/studio/api/scim/connections", "/studio/api/admins", "/studio/api/security-policy"].includes(url.pathname) && request.method === "GET") {
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!await isAdmin(session, env) || !await mayAdminister(env,session!.user.id,session!.session.id)) return reject(403, "Admin enrollment incomplete");
    if (url.pathname === "/studio/api/status") {
      return Response.json(await studioStatus(env), {headers: {"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/security-policy") {
      return Response.json(await effectiveAdminPolicy(env),{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/admins") {
      return Response.json(await listAdminGrants(env),{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/scim/connections") {
      return Response.json({connections:await listScimConnections(env)},{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/providers") {
      return Response.json({providers:await providerStatus(env)}, {headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/realm") {
      try{return Response.json({realm:await loadVerifiedRealm(env)},{headers:{"Cache-Control":"no-store"}})}
      catch{return reject(503,"Domain realm configuration is incomplete or unverified")}
    }
    if (url.pathname === "/studio/api/realm/clients") {
      try{return Response.json(await listRealmClients(env),{headers:{"Cache-Control":"no-store"}})}
      catch{return reject(503,"Cannot load domain realm clients")}
    }
    if (url.pathname === "/studio/api/users") {
      const query = (url.searchParams.get("q") ?? "").trim();
      if (query.length>254) return reject(400,"Search is too long");
      return Response.json({users:await listUsers(env,query)},{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/apps") {
      return Response.json({applications:await listApplications(env)},{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/sso") {
      return Response.json({providers:await listSso(env)},{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/plugins") {
      return Response.json(pluginCatalog,{headers:{"Cache-Control":"no-store"}});
    }
    if (url.pathname === "/studio/api/audit") {
      return Response.json({events:await recentAudit(env)},{headers:{"Cache-Control":"no-store"}});
    }
    return Response.json({clients:await listClients(env)},{headers:{"Cache-Control":"no-store"}});
  }

  if (["/studio/api/apps","/studio/api/apps/status","/studio/api/sso/oidc","/studio/api/sso/token","/studio/api/sso/verify"].includes(url.pathname) && request.method === "POST") {
    if (request.headers.get("Origin") !== issuer.origin ||
        request.headers.get("Sec-Fetch-Site") === "cross-site") return reject(403,"Cross-origin request denied");
    if (request.headers.get("Content-Type")?.split(";")[0] !== "application/json")
      return reject(415,"JSON required");
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id)) return reject(403,"Admin enrollment incomplete");
    const raw=await request.text();
    if(raw.length>16384)return reject(413,"Request too large");
    let body:any;
    try{body=JSON.parse(raw);}catch{return reject(400,"Invalid JSON");}
    try {
      if(url.pathname==="/studio/api/apps") {
        return Response.json(await upsertApplication(env,body,session!.user.id),{headers:{"Cache-Control":"no-store"}});
      }
      if(url.pathname==="/studio/api/apps/status") {
        return Response.json(await setApplicationStatus(env,body,session!.user.id),{headers:{"Cache-Control":"no-store"}});
      }
      const value=url.pathname==="/studio/api/sso/token"
        ?await requestEnterpriseVerification(auth,env,request.headers,body,session!.user.id)
        :url.pathname==="/studio/api/sso/verify"
          ?await verifyEnterpriseDomain(auth,env,request.headers,body,session!.user.id)
          :await registerEnterpriseOidc(auth,env,request.headers,body,session!.user.id);
      return Response.json(value,{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      if(error instanceof StudioInputError)return reject(400,"Explicit confirmation required");
      return reject(400,"Operation denied or rejected by identity provider");
    }
  }


  if(["/studio/api/realm/clients","/studio/api/realm/clients/batch"].includes(url.pathname) && request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))return reject(403,"Admin enrollment incomplete");
    const raw=await request.text();
    if(raw.length>8192)return reject(413,"Registration too large");
    let input:any;
    try{input=JSON.parse(raw)}catch{return reject(400,"Invalid JSON");}
    try{
      const client=url.pathname.endsWith("/batch")
        ? await registerRealmClientsBatch(auth,env,request.headers,input,session!.user.id)
        : await registerRealmClient(auth,env,request.headers,input,session!.user.id);
      return Response.json(client,{headers:{"Cache-Control":"no-store"}});
    }catch{
      return reject(409,"Registration denied or incomplete. Check the exact hostname, existing realm clients and security audit before retrying.");
    }
  }


  // NATH-9: a Studio test sign-in lands here after the provider callback. The session may
  // belong to the test account, so authority comes from the admin-issued single-use ticket.
  if(url.pathname==="/studio/providers/test-complete" && request.method==="GET"){
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    try{
      const result=await completeProviderTest(env,url.searchParams.get("ticket"),
        session?.session?.id&&session.user?.id?{sessionId:session.session.id,userId:session.user.id}:null);
      return providerTestResultPage(true,result.id,session?.user?.email??"",result.adminVerified);
    }catch{
      return providerTestResultPage(false,null,session?.user?.email??"");
    }
  }

  if(["/studio/api/providers","/studio/api/providers/status","/studio/api/providers/test"].includes(url.pathname) && request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))return reject(403,"Admin enrollment incomplete");
    const raw=await request.text();
    if(raw.length>16384)return reject(413,"Provider input too large");
    let input:any;try{input=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const updated=url.pathname.endsWith("/status")
        ? await setSocialProviderEnabled(env,input,session!.user.id)
        : url.pathname.endsWith("/test")
          ? await beginProviderTest(env,input,session!.user.id)
          : await upsertSocialProvider(env,input,session!.user.id);
      return Response.json(updated,{headers:{"Cache-Control":"no-store"}});
    }catch(e){
      // Only registry/rule errors carry a publicMessage; they never contain submitted values.
      return reject(409,providerRefusalMessage(e));
    }
  }


  if(["/studio/api/scim/connections","/studio/api/scim/status","/studio/api/scim/rotate"].includes(url.pathname)&&request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Verified administrator with completed enrollment required");
    const raw=await request.text();
    if(raw.length>16384)return reject(413,"SCIM configuration too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const result=url.pathname.endsWith("/status")
        ?await setScimConnectionEnabled(env,body,session!.user.id)
        :url.pathname.endsWith("/rotate")
          ?await rotateScimToken(env,body,session!.user.id)
          :await createScimConnection(env,body,session!.user.id);
      return Response.json(result,{headers:{"Cache-Control":"no-store"}});
    }catch{
      return reject(409,"SCIM change rejected. Verify connection name, server binding and explicit confirmation.");
    }
  }



  if(url.pathname==="/studio/api/security-policy/tighten"&&request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) ||
       !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment and privileged session required");
    const raw=await request.text();
    if(raw.length>2048)return reject(413,"Policy input too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const result=await tightenAdminPolicy(env,body,session!.user.id,session!.session.id);
      return Response.json(result,{headers:{"Cache-Control":"no-store"}});
    }catch{return reject(409,"Verify the required authenticator first. On shared issuers using passkey-or-TOTP, the owner and all enabled administrators must enroll a passkey before requiring it.");}
  }

  if(["/studio/api/admins/grant","/studio/api/admins/revoke"].includes(url.pathname)&&request.method==="POST"){
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env)||
       !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Complete admin enrollment and verify your authenticator");
    const raw=await request.text();
    if(raw.length>4096)return reject(413,"Admin operation too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const value=url.pathname.endsWith("/grant")
        ?await grantAdmin(env,body,session!.user.id)
        :await revokeAdminGrant(env,body,session!.user.id);
      return Response.json(value,{headers:{"Cache-Control":"no-store"}});
    }catch(e){
      if(e instanceof AdminGrantRefusal)return Response.json({error:e.message,code:e.code},{status:409,headers:{"Cache-Control":"no-store"}});
      return reject(409,"Admin grant/revocation denied; check verified identity, confirmation and recovery policy");
    }
  }

  if (url.pathname === "/studio/api/clients/status" && request.method === "POST") {
    if (request.headers.get("Origin") !== issuer.origin) return reject(403, "Cross-origin request denied");
    if (request.headers.get("Content-Type")?.split(";")[0] !== "application/json") return reject(415, "JSON required");
    const session = await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!await isAdmin(session, env) || !await mayAdminister(env,session!.user.id,session!.session.id)) return reject(403, "Admin enrollment incomplete");
    const raw = await request.text();
    if (raw.length > 4096) return reject(413, "Request too large");
    let body: any;
    try { body = JSON.parse(raw); } catch { return reject(400, "Invalid JSON"); }
    try {
      return Response.json(await setOAuthClientStatus(auth,env,request.headers,body,session!.user.id),{headers:{"Cache-Control":"no-store"}});
    } catch (error) {
      if (error instanceof StudioInputError) return reject(400, "Invalid client status update");
      return reject(400,"Client update failed or not authorized");
    }
  }
  if (url.pathname === "/studio/api/clients" && request.method === "POST") {
    if (request.headers.get("Origin") !== issuer.origin ||
        request.headers.get("Sec-Fetch-Site") === "cross-site") return reject(403,"Cross-origin request denied");
    if (request.headers.get("Content-Type")?.split(";")[0] !== "application/json") return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if (!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id)) return reject(403,"Admin enrollment incomplete");
    const raw=await request.text();
    if(raw.length>8192)return reject(413,"Request too large");
    try{
      const client=await createOAuthClient(auth,env,request.headers,JSON.parse(raw),session!.user.id);
      return Response.json(client,{headers:{"Cache-Control":"no-store"}});
    }catch{
      return reject(400,"Client creation rejected; verify exact redirect URI, permitted scopes and provider configuration");
    }
  }

  // NATH-11: SCIM lifecycle (linking/JIT toggles, group mappings, status). Admin-only, stepped up, audited.
  if (url.pathname === "/studio/api/scim/connection" && request.method === "GET") {
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    try{return Response.json(await scimConnectionView(env,url.searchParams.get("id"),
      {reviewState:url.searchParams.get("reviewState"),reviewOffset:url.searchParams.get("reviewOffset")}),{headers:{"Cache-Control":"no-store"}})}
    catch(error){
      if(error instanceof Error&&error.message==="Invalid review filter")return reject(400,"Invalid review filter");
      return reject(404,"Unknown SCIM connection");
    }
  }
  if (["/studio/api/scim/settings","/studio/api/scim/mappings"].includes(url.pathname) && request.method === "POST") {
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Verified administrator with completed enrollment required");
    const raw=await request.text();
    if(raw.length>4096)return reject(413,"SCIM configuration too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const value=url.pathname.endsWith("/settings")
        ?await updateScimSettings(env,body,session!.user.id)
        :await changeScimMapping(env,body,session!.user.id);
      return Response.json(value,{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      return reject(409,scimMessage(SCIM_ADMIN_ERRORS,"SCIM lifecycle change rejected")(error));
    }
  }

  // NATH-11 review fixes: administrator reviews, keep active / unlink, outbox head and skip.
  // Admin-only with fresh step-up (mayAdminister), same-origin JSON writes, exact confirmation, audited.
  if (url.pathname === "/studio/api/scim/outbox" && request.method === "GET") {
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    try{return Response.json(await scimOutboxView(env,url.searchParams.get("id")),{headers:{"Cache-Control":"no-store"}})}
    catch(error){return reject(409,scimMessage(SCIM_REVIEW_ERRORS,"SCIM outbox unavailable")(error));}
  }
  if (["/studio/api/scim/users","/studio/api/scim/outbox"].includes(url.pathname) && request.method === "POST") {
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Verified administrator with completed enrollment required");
    const raw=await request.text();
    if(raw.length>4096)return reject(413,"SCIM operation too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const value=url.pathname.endsWith("/users")
        ?await scimUserOperation(env,body,session!.user.id)
        :await skipScimOutbox(env,body,session!.user.id);
      return Response.json(value,{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      return reject(409,scimMessage(SCIM_REVIEW_ERRORS,"SCIM operation rejected")(error));
    }
  }

  // NATH-13: roles and minimal RBAC (reads and writes need an enrolled, stepped-up administrator).
  if (["/studio/api/rbac","/studio/api/rbac/groups","/studio/api/rbac/group"].includes(url.pathname) && request.method === "GET") {
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    try{
      const value=url.pathname==="/studio/api/rbac/groups"?await listGroups(env)
        :url.pathname==="/studio/api/rbac/group"?await groupMembers(env,url.searchParams.get("id"))
        :await rbacOverview(env,url.searchParams.get("app"));
      return Response.json(value,{headers:{"Cache-Control":"no-store"}});
    }catch{return reject(404,"Unknown application or group");}
  }
  if (["/studio/api/rbac","/studio/api/directory/clients"].includes(url.pathname) && request.method === "POST") {
    if(request.headers.get("Origin")!==issuer.origin ||
       request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
    if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
      return reject(415,"JSON required");
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    const raw=await request.text();
    if(raw.length>65536)return reject(413,"Request too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      const value=url.pathname==="/studio/api/directory/clients"
        ?await createDirectoryClient(auth,env,request.headers,body,session!.user.id)
        :await applyRbacOperation(env,body,session!.user.id);
      return Response.json(value,{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      return reject(409,rbacRefusalMessage(error));
    }
  }

  // NATH-15: Gatekeeper-ready access tokens: audiences, client principal kinds, machine clients.
  if (url.pathname === "/studio/api/tokens" && (request.method === "GET" || request.method === "POST")) {
    if(request.method==="POST"){
      if(request.headers.get("Origin")!==issuer.origin ||
         request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
      if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
        return reject(415,"JSON required");
    }
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    if(request.method==="GET")return Response.json(await tokenOverview(env),{headers:{"Cache-Control":"no-store"}});
    const raw=await request.text();
    if(raw.length>8192)return reject(413,"Request too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      return Response.json(await applyTokenOperation(auth,env,request.headers,body,session!.user.id),{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      return reject(409,tokenRefusalMessage(error));
    }
  }

  // NATH-14: remote MCP servers and their connections (admin + step-up; writes same-origin and audited).
  if (url.pathname === "/studio/api/mcp" && (request.method === "GET" || request.method === "POST")) {
    if(request.method==="POST"){
      if(request.headers.get("Origin")!==issuer.origin ||
         request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
      if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
        return reject(415,"JSON required");
    }
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    if(request.method==="GET")return Response.json(await mcpOverview(env),{headers:{"Cache-Control":"no-store"}});
    const raw=await request.text();
    if(raw.length>65536)return reject(413,"Request too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      return Response.json(await applyMcpOperation(env,body,session!.user.id),{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      return reject(409,mcpRefusalMessage(error));
    }
  }
  // NATH-16: account admission mode and invitations (admin + step-up; writes same-origin, confirmed and audited).
  if (url.pathname === "/studio/api/admission" && (request.method === "GET" || request.method === "POST")) {
    if(request.method==="POST"){
      if(request.headers.get("Origin")!==issuer.origin ||
         request.headers.get("Sec-Fetch-Site")==="cross-site")return reject(403,"Cross-origin request denied");
      if(request.headers.get("Content-Type")?.split(";")[0]!=="application/json")
        return reject(415,"JSON required");
    }
    const session=await withoutReviewSession(env, await auth.api.getSession({ headers: request.headers }));
    if(!await isAdminPrincipal(session?.user,env) || !await mayAdminister(env,session!.user.id,session!.session.id))
      return reject(403,"Admin enrollment incomplete");
    if(request.method==="GET")return Response.json(await admissionOverview(env),{headers:{"Cache-Control":"no-store"}});
    const raw=await request.text();
    if(raw.length>4096)return reject(413,"Request too large");
    let body:any;try{body=JSON.parse(raw)}catch{return reject(400,"Invalid JSON")}
    try{
      return Response.json(await applyAdmissionOperation(env,body,session!.user.id),{headers:{"Cache-Control":"no-store"}});
    }catch(error){
      return reject(409,admissionRefusalMessage(error));
    }
  }
  const saml=await handleSamlRoutes(request,env,auth,url);
  if(saml)return saml;

  return reject(404, "Not found");
}

/** Last opportunistic group-work pass in this isolate (NATH-62): at most one a minute. */
let groupWorkAt = 0;
/**
 * Dynamic groups follow directory and group changes without a frequent cron: after SCIM pushes and
 * group or directory writes, and at most once a minute otherwise, a bounded pass runs after the
 * response (src/auth/groups/engine.ts). The daily cron is the backstop.
 */
function scheduleGroupWork(request: Request, response: Response, env: AuthEnv, ctx: ExecutionContext) {
  const path = new URL(request.url).pathname;
  // Only an accepted write starts work at once (a refused or unauthenticated request never does);
  // runGroupWork's lease keeps it to one pass at a time either way.
  const write = request.method !== "GET" && request.method !== "HEAD" && response.status < 400 &&
    (path.startsWith("/scim/v2/") || path.startsWith("/groups/api/") || path.startsWith("/studio/api/"));
  if (!write && Date.now() - groupWorkAt < 60_000) return;
  groupWorkAt = Date.now();
  ctx.waitUntil(runGroupWork(env).catch(() => {}));
}

export async function handleNathanRequest(request: Request, env: AuthEnv, ctx: ExecutionContext) {
  const response = await managementIngress(request, env, ctx, handle);
  try { scheduleGroupWork(request, response, env, ctx); } catch { /* never affects the response */ }
  if (response.headers.get("Content-Type")?.split(";", 1)[0].trim().toLowerCase() !== "text/html") return response;
  // Preserve the HTML after management ingress seals cookies and sets its cache policy.
  const page = new Response(response.body, response);
  page.headers.set("Cache-Control", "private, no-store, no-transform");
  return page;
}

export async function runNathanMaintenance(event: ScheduledController, env: AuthEnv): Promise<void> {
  if (event.cron === "* * * * *" && env.NATHAN_APP_ORIGIN) {
    await deliverLogouts(env,{limit:100});
    // Review sessions end within a minute of their login expiring, not at the daily run.
    await pruneReviewSessions(env);
    await runGroupWork(env).catch(()=>{});
    return;
  }
  await env.DB.prepare("DELETE FROM nathan_mcp_limits WHERE expires_at < unixepoch()").run();
  await pruneEmailOtpLimits(env.DB);
  await env.DB.batch([
    env.DB.prepare("DELETE FROM nathan_email_sign_ins WHERE expires_at<=unixepoch()"),
    env.DB.prepare("DELETE FROM nathan_email_delivery_order WHERE expires_at<=unixepoch()"),
    env.DB.prepare("DELETE FROM nathan_email_flow_requests WHERE expires_at<=unixepoch()"),
    env.DB.prepare("DELETE FROM verification WHERE (identifier GLOB 'nathan-email:*' OR identifier GLOB 'hosted-email-*' OR identifier GLOB 'nathan-consent:*') AND unixepoch(expiresAt)<=unixepoch()")
  ]);
  await pruneRbacChanges(env);
  await pruneMcp(env);
  await pruneRefreshReplays(env);
  await pruneSamlIdp(env);
  await pruneReviewSessions(env);
  await expireFleetInvitations(env);
  // NATH-11: retry due back-channel logouts (connection Durable Objects also retry their own).
  await deliverLogouts(env,{limit:100}).catch(()=>{});
  // NATH-62: override expiry, attestation freezes, generators and queued evaluations (backstop).
  await runGroupWork(env,{force:true,statements:800}).catch(()=>{});
}

export default {
  fetch: (request: Request, env: AuthEnv, ctx: ExecutionContext) => observeNathanRequest(request, env, ctx, handleNathanRequest),
  scheduled: runNathanMaintenance
};

/** Owned child Workers bind this enrollment-only RPC entrypoint. */
export class NathanFleetEnrollment extends WorkerEntrypoint<AuthEnv, { childIssuer?: string }> {
  proveInvitation(input: unknown): Promise<ParentProof | null> { return proveInvitation(this.env, this.ctx.props?.childIssuer, input); }
}

/** Protocol and Studio routes for a trusted peer, with the same ingress and credentials as HTTPS. */
/**
 * RPC callers can set their own headers, so a peer's request uses the shared unknown-address rate
 * bucket. A host Worker that serves Nathan on its own public origin (NATH-58) opts in with the
 * binding prop `forwardsClientIp: true`, which only a binding's deploy config can set. Cloudflare's
 * edge sets CF-Connecting-IP for internet requests to that origin. A subrequest from another Worker
 * in the same zone can choose it, so this keeps rate limits per browser but is not an identity.
 */
function peerRequest(request: Request, props: unknown): Request {
  const headers = new Headers(request.headers);
  const forwarded = (props as { forwardsClientIp?: unknown } | undefined)?.forwardsClientIp === true
    ? clientIp(headers.get("CF-Connecting-IP")) : "unknown";
  for (const name of ["CF-Connecting-IP", "True-Client-IP", "X-Forwarded-For", "X-Real-IP"]) headers.delete(name);
  if (forwarded !== "unknown") headers.set("CF-Connecting-IP", forwarded);
  return new Request(request, { headers });
}

export class NathanService extends WorkerEntrypoint<AuthEnv> {
  handle(request: Request): Promise<Response> {
    return handleNathanRequest(peerRequest(request, this.ctx.props), this.env, this.ctx);
  }

  /**
   * A pending MCP or SAML sign-in to finish at "/", for a host Worker that owns its home page and
   * forwards Nathan's other routes through handle(). Null when there is nothing to resume, the
   * installation is inactive, or the request is not for the issuer's origin.
   */
  async resume(request: Request): Promise<Response | null> {
    const url = new URL(request.url);
    if (this.env.NATHAN_INSTALL_ACTIVE === "false" || request.method !== "GET" || url.pathname !== "/" ||
        url.origin !== new URL(this.env.NATHAN_ISSUER).origin || hasManagementIngress(this.env)) return null;
    return resumeSignIn(peerRequest(request, this.ctx.props), this.env);
  }
}

/**
 * The user behind a Nathan session cookie. Deliberately a module function, not a NathanVerifier
 * method: every method of a WorkerEntrypoint (TypeScript `private` included) is callable over RPC,
 * and this answer must never reach an app Worker without the per-app access decision.
 */
async function cookieSubject(env: AuthEnv, cookie: unknown): Promise<string | null> {
  if (env.NATHAN_INSTALL_ACTIVE === "false" || typeof cookie !== "string" || !cookie || cookie.length > 8192) return null;
  const auth = createAuth(env, await loadSocialCredentials(env));
  // An App Review session is only for its native client's OIDC flow, never an app Worker's cookie principal.
  const session = await withoutReviewSession(env, await auth.api.getSession({ headers: new Headers({ Cookie: cookie }) }));
  return typeof session?.user?.id === "string" ? session.user.id : null;
}

export interface AppPrincipal {
  sub: string;
  email: string | null;
  applicationId: string;
  roles: string[];
  permissions: string[];
}

async function appPrincipal(env: AuthEnv, applicationId: string, cookie: unknown): Promise<AppPrincipal | null> {
  const sub = await cookieSubject(env, cookie);
  if (!sub) return null;
  const decision = await resolveAccess(env, applicationId, sub);
  if (!decision.allowed) return null;
  return { sub, email: decision.email, applicationId, roles: decision.roles, permissions: decision.permissions };
}

/** In-process access for a host Worker. Pass its configured application ID and the incoming request. */
export async function getAppPrincipal(request: Request, env: AuthEnv, applicationId: string): Promise<AppPrincipal | null> {
  const url = new URL(request.url);
  if (url.protocol !== "https:" || url.origin !== new URL(env.NATHAN_ISSUER).origin) return null;
  return appPrincipal(env, applicationId, request.headers.get("Cookie"));
}

/** Service binding pinned to a single application by the calling Worker's deployment configuration. */
/** A service binding that answers access checks for its configured application. */
export class NathanVerifier extends WorkerEntrypoint<AuthEnv, BindingProps> {
  /**
   * NATH-18: the signed-in user behind a Nathan session cookie, for the binding's pinned application
   * only. Returns null unless the evaluator allows that user for that application, so an app Worker
   * holding a cookie learns nothing about people who may not use it. The global Better Auth role is
   * never returned: use `roles`/`permissions`, which are the app's own.
   */
  async getPrincipal(cookie: string): Promise<AppPrincipal | null> {
    const scope = scopedApplication(this.ctx.props, undefined);
    if (!scope.ok) return null;
    return appPrincipal(this.env, scope.app, cookie);
  }
  /** Cookie-based check for Workers that hold a Nathan session cookie. Same evaluator as every other path. */
  async authorize(input: { applicationId?: string; cookie: string }): Promise<boolean> {
    return (await this.access(input)).allowed;
  }
  /** The access decision for a cookie's user; `sub` only when allowed (NATH-18). */
  async access(input: { applicationId?: string; cookie: string }) {
    const scope = scopedApplication(this.ctx.props, input?.applicationId);
    if (!scope.ok) return { ...outOfScope(scope.reason), sub: null };
    const sub = await cookieSubject(this.env, input?.cookie);
    const decision = await resolveAccess(this.env, scope.app, sub);
    return { ...decision, sub: decision.allowed ? sub : null };
  }
  /**
   * NATH-13 gateway and SDK path: effective roles and permissions of an OIDC subject for the pinned
   * app. Subjects are Nathan user ids (public subject type); a pairwise subject resolves to no user
   * and is denied. `applicationId`, when given, must equal the pinned application.
   */
  async resolveAccess(input: { applicationId?: string; subject: string }) {
    const scope = scopedApplication(this.ctx.props, input?.applicationId);
    if (!scope.ok) return outOfScope(scope.reason);
    if (this.env.NATHAN_INSTALL_ACTIVE === "false") return outOfScope("installation_inactive");
    return resolveAccess(this.env, scope.app, input?.subject);
  }
  /**
   * NATH-52: email sign-in for a pinned single-app binding. The app draws the form.
   * The answer is a subject and email, never a session cookie, token, or admin role.
   */
  async beginEmailSignIn(input: { email?: string; ip?: string }) {
    const scope = scopedApplication(this.ctx.props, undefined);
    if (!scope.ok) return { ok: false, error: "unavailable" as const };
    return beginSingleAppSignIn(this.env, input, this.ctx);
  }
  async finishEmailSignIn(input: { email?: string; code?: string; ip?: string }) {
    const scope = scopedApplication(this.ctx.props, undefined);
    if (!scope.ok) return { ok: false, error: "unavailable" as const };
    return finishSingleAppSignIn(this.env, input, this.ctx);
  }
  /**
   * NATH-14 grant check for remote MCP servers (the SDK's nathanMcp()): verifies the access token,
   * and returns the scopes it may use now = token ∩ live grant ∩ the user's current permissions.
   * Like every call here it is app-scoped: only resources of the pinned application are answered.
   * The answer also says whether the server's tool catalog is enforced and which tools the token
   * may call now. `gate` and `seen` are the SDK gate's check-in (its version, and tool names it saw
   * the application serve); they are bookkeeping for Identity Studio and never change the answer.
   */
  async mcpGrant(input: { token: string; resource: string; gate?: string | number; seen?: string | string[] }) {
    const scope = scopedApplication(this.ctx.props, undefined);

    if (!scope.ok || this.env.NATHAN_INSTALL_ACTIVE === "false" || !input || typeof input.token !== "string" || typeof input.resource !== "string") return { active: false };

    return mcpGrantStatus(this.env, createAuth(this.env, await loadSocialCredentials(this.env)), input.token, input.resource, scope.app,
      { gate: input.gate, seen: input.seen });
  }
}

/**
 * NATH-68: the admin MCP client IDs an /oauth2/authorize request names, or null. A client counts
 * when it is nathan-mcp or is linked to the <origin>/mcp resource (Better Auth issues /mcp tokens only
 * to linked clients). A POST is read as a form and as JSON, and a body that merely mentions
 * nathan-mcp counts, so the GET-only rule cannot be sidestepped by encoding.
 */
async function adminMcpAuthorization(request: Request, url: URL, env: AuthEnv): Promise<string[] | "invalid" | null> {
  const ids = new Set(url.searchParams.getAll("client_id"));
  let mentionsFirstParty = false;
  if (request.method !== "GET") {
    const text = (await request.clone().text().catch(() => "")).slice(0, 65536);
    mentionsFirstParty = text.includes(NATHAN_MCP_CLIENT_ID);
    for (const id of new URLSearchParams(text).getAll("client_id")) ids.add(id);
    try {
      const json = JSON.parse(text);
      if (typeof json?.client_id === "string") ids.add(json.client_id);
    } catch { /* not JSON */ }
  }

  if (mentionsFirstParty) ids.add(NATHAN_MCP_CLIENT_ID);
  const named = [...ids].filter(Boolean);

  if (!named.length) return null;

  // Better Auth reads one client_id; more than a few, or an oversized one, is not a real request.
  if (named.length > 5 || named.some(id => id.length > 200)) return "invalid";

  const linked = await env.DB.prepare('SELECT DISTINCT "clientId" AS id FROM "oauthClientResource" WHERE "resourceId" IN (?,?) AND "clientId" IN (' +
    named.map(() => "?").join(",") + ")").bind(...nathanMcpResources(env), ...named).all<{ id: string }>();
  const found = new Set((linked.results ?? []).map(r => r.id));
  if (named.includes(NATHAN_MCP_CLIENT_ID)) found.add(NATHAN_MCP_CLIENT_ID);
  return found.size ? [...found] : null;
}
