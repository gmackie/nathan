import { planBatch } from "./agents/commit.ts";
import { isText } from "../shared/security.mjs";
import { queryBatch } from "./query-batch.ts";
import { resolveAppearance } from "../ui/appearance.ts";
import { clientNeedsPerson, markStudioEnableReason, requestClientApproval } from "./client-approval.ts";
import { ENROLLMENT_CODE_SECONDS, enrollmentCodeDigest, newEnrollmentCode } from "../shared/enrollment-code.mjs";
import { allowsAdminTotp, managementEmail, type AuthEnv } from "./env.ts";
import { userBanned } from "../shared/token-claims.mjs";
import { isReverseDomainPrivateUseRedirectUri } from "@better-auth/core/utils/redirect-uri";

export type AdminActor = { id:string; email:string; role:"admin"; emailVerified:true };
export function isAdminUser(user: unknown, env:AuthEnv): user is AdminActor {
  if(!user || typeof user!=="object")return false;
  const u=user as Record<string,unknown>;
  const emails=(env.NATHAN_ADMIN_EMAILS||"").split(",").map(e=>e.trim().toLowerCase()).filter(Boolean);
  return Boolean(u.emailVerified===true && u.role==="admin" && typeof u.id==="string"
    && typeof u.email==="string" && emails.includes(u.email.toLowerCase()));
}
function isManualAdmin(user: unknown, env: AuthEnv) {
  return env.NATHAN_BOOTSTRAP_REQUIRED !== "true" && isAdminUser(user, env);
}
export async function audit(env:AuthEnv,actor:string,action:string,target:string,outcome:string) {
  await env.DB.prepare("INSERT INTO nathan_security_audit (id,actor,action,target,outcome) VALUES (?,?,?,?,?)")
    .bind(crypto.randomUUID(),actor,action,target,outcome).run();
}
export async function listClients(env:AuthEnv) {
  const rows=await env.DB.prepare(
    'SELECT "clientId" AS id, "name" AS name, "redirectUris" AS redirectUris, "disabled" AS disabled, "tokenEndpointAuthMethod" AS authMethod FROM "oauthClient" ORDER BY "createdAt" DESC LIMIT 100'
  ).all<{id:string,name:string,redirectUris:string,disabled:number,authMethod:string}>();
  return rows.results.map(c=>({...c,redirectUris:JSON.parse(c.redirectUris||"[]")}));
}
export async function listApplications(env:AuthEnv) {
  // NATH-13: access comes from access_mode plus per-app roles and grants; the legacy roles column is no longer read.
  const rows=await env.DB.prepare("SELECT id,hostname,enabled,access_mode AS accessMode,created_at,updated_at FROM nathan_applications ORDER BY id LIMIT 200")
    .all<{id:string;hostname:string;enabled:number;accessMode:string;created_at:number;updated_at:number}>();

  return rows.results;
}

const APPLICATION_ID=/^[a-z][a-z0-9-]{0,62}$/;
const applicationRow="a.id,a.display_name AS name,a.hostname,a.enabled,a.access_mode AS accessMode,a.created_at AS createdAt,a.updated_at AS updatedAt";

/** Refused application input or an unknown application; the message is safe to show. */
export class ApplicationRefusal extends Error {}

/**
 * Applications with search and paging, and how much hangs off each one. The counts come from rows
 * that carry the application's id (roles and grants, token audiences, MCP servers, SAML service
 * providers) and from the explicit client link (0056). No hostname is compared anywhere.
 */
export async function searchApplications(env:AuthEnv,query:{q?:string;offset?:number;limit?:number}={}){
  const q=(query.q??"").trim().slice(0,200);
  const limit=Math.min(Math.max(Math.trunc(query.limit??50),1),100);
  const offset=Math.min(Math.max(Math.trunc(query.offset??0),0),100000);

  const where=" FROM nathan_applications a WHERE ?1='' OR instr(lower(a.id),lower(?1))>0 OR instr(lower(a.hostname),lower(?1))>0 "+
    "OR instr(lower(COALESCE(a.display_name,'')),lower(?1))>0";

  const count=(table:string,column="app_id")=>"(SELECT count(*) FROM "+table+" x WHERE x."+column+"=a.id)";

  type ApplicationSummary = { id: string; hostname: string; name: string | null; enabled: number; accessMode: string; createdAt: number; updatedAt: number;
    clients: number; audiences: number; mcpServers: number; samlServiceProviders: number; roles: number; grants: number };

  const [rows,total]=await queryBatch<[ApplicationSummary, { n: number }]>(env.DB, [
    env.DB.prepare("SELECT "+applicationRow+","+count("nathan_application_clients")+" AS clients,"+count("nathan_token_audiences")+" AS audiences,"+
      count("nathan_mcp_resources")+" AS mcpServers,"+count("nathan_saml_service_providers")+" AS samlServiceProviders,"+
      count("nathan_rbac_roles")+" AS roles,"+count("nathan_rbac_grants")+" AS grants"+where+" ORDER BY a.id LIMIT ?2 OFFSET ?3").bind(q,limit,offset),
    env.DB.prepare("SELECT count(*) AS n"+where).bind(q)
  ]);

  const applications=rows.results.map(({clients,audiences,mcpServers,samlServiceProviders,roles,grants,enabled,...app})=>
    ({...app,enabled:enabled===1,counts:{clients,audiences,mcpServers,samlServiceProviders,roles,grants}}));

  const n=Number(total.results[0]?.n??0);

  return {applications,page:{offset,limit,total:n,nextOffset:offset+applications.length<n?offset+applications.length:null}};
}

/** Sets or clears (null) an application's display name. Its id stays the key everywhere. */
export async function setApplicationName(env:AuthEnv,input:any,actor:string){
  if(!isText(input?.id)||!APPLICATION_ID.test(input.id))throw new ApplicationRefusal("Invalid application id");
  const name=input.name===null||input.name===undefined?null:isText(input.name)?input.name.trim():"";

  if(name!==null&&(!name||name.length>100||/[\x00-\x1f\x7f<>]/.test(name)))throw new ApplicationRefusal("The name must be 1-100 printable characters");

  // The change and its audit row commit together; an unknown application writes neither.
  const [changed]=await env.DB.batch([
    env.DB.prepare("UPDATE nathan_applications SET display_name=?,updated_at=unixepoch() WHERE id=? RETURNING id").bind(name,input.id),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,'application_rename',?,'succeeded' WHERE changes()=1")
      .bind(crypto.randomUUID(),actor,input.id+" name="+JSON.stringify(name))
  ]);

  if(!changed.results?.length){
    await audit(env,actor,"application_rename",input.id,"refused").catch(()=>{});
    throw new ApplicationRefusal("Unknown application");
  }

  return {id:input.id,name};
}
export async function listSso(env:AuthEnv) {
  const rows=await env.DB.prepare('SELECT "providerId" AS id, "issuer" AS issuer, "domain" AS domain, "organizationId" AS organizationId, "oidcConfig" IS NOT NULL AS oidc, "samlConfig" IS NOT NULL AS saml, "domainVerified" AS domainVerified FROM "ssoProvider" ORDER BY "providerId" LIMIT 100')
    .all();
  return rows.results;
}
export async function recentAudit(env:AuthEnv) {
  const rows=await env.DB.prepare("SELECT id,actor,action,target,outcome,created_at FROM nathan_security_audit ORDER BY created_at DESC LIMIT 75").all();
  return rows.results;
}
export function validateApplication(input:any){
  if(!input || !/^[a-z][a-z0-9-]{0,62}$/.test(input.id||""))throw new Error("Invalid application id");
  let url:URL;
  try{url=new URL("https://"+input.hostname);}catch{throw new Error("Invalid hostname");}
  if(!/^[a-z0-9.-]+$/.test(input.hostname) || url.hostname!==input.hostname || input.hostname.includes(".."))
    throw new Error("Invalid hostname");
  // NATH-13: global required-role lists were replaced by per-application roles and grants.
  if(input.roles!==undefined && (!Array.isArray(input.roles) || input.roles.length>0))
    throw new Error("Required-role lists are replaced by per-application roles and grants");
  return {id:input.id,hostname:input.hostname};
}
export async function upsertApplication(env:AuthEnv,input:any,actor:string){
  const app=validateApplication(input);
  // New protected applications start disabled, never online by default.
  // New applications use the 'approved' access mode: nobody gets in until a role is granted.
  await env.DB.prepare("INSERT INTO nathan_applications(id,hostname,roles,enabled) VALUES (?,?,'[]',0) ON CONFLICT(id) DO UPDATE SET hostname=excluded.hostname,updated_at=unixepoch()")
    .bind(app.id,app.hostname).run();
  await audit(env,actor,"application_upsert",app.id,"succeeded");
  return {...app,enabled:false,note:"Existing enabled status and access mode are retained; new records are disabled and deny everyone until roles are granted"};
}
export async function setApplicationEnabled(env:AuthEnv,id:string,enabled:boolean,actor:string){
  if(!/^[a-z][a-z0-9-]{0,62}$/.test(id))throw Error("Invalid application id");
  // The access change, change feed and success audit are a single D1 commit.

  const [result]=await planBatch(env,[
    env.DB.prepare("UPDATE nathan_applications SET enabled=?,updated_at=unixepoch() WHERE id=?").bind(enabled?1:0,id),
    env.DB.prepare("INSERT INTO nathan_rbac_changes(kind,app_id,detail,actor) SELECT ?,?,?,? WHERE changes()=1")
      .bind(enabled?"app.enabled":"app.disabled",id,"{}",actor),
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) SELECT ?,?,?,?,'succeeded' WHERE changes()=1")
      .bind(crypto.randomUUID(),actor,enabled?"application_enable":"application_disable",id)
  ]);

  if(!result.meta?.changes)throw Error("Unknown application");

  return {id,enabled};
}

/** A Nathan gateway's fixed paths on the origin it protects. */
export const GATEWAY_CALLBACK = "/__nathan/callback";
export const GATEWAY_BACKCHANNEL = "/__nathan/backchannel";
const MAX_STUDIO_REDIRECT_URIS = 5;
const WEB_HOST = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/i;

/**
 * One redirect URI under the rules Identity Studio applies when it creates a client
 * (createOAuthClient). Better Auth then applies its own to the creation: no HTTPS redirect on a
 * loopback host, and no back-channel logout URI on a private or reserved address. A redirect
 * change reuses these rules and, because it does not go through Better Auth, adds those refusals
 * itself (planRedirects in ./client-lifecycle.ts), so a URI that could not be registered cannot be
 * edited in. `native`: an app-claimed HTTPS or reverse-domain private-use callback, in normal
 * form. Otherwise an exact HTTPS URL on a host name. A gateway's callback path is fixed.
 */
export function studioRedirect(raw: string, rule: { native?: boolean; gateway?: boolean } = {}): URL {
  if (!isText(raw)) throw Error("Invalid redirect URI");
  let redirect: URL;

  try { redirect = new URL(raw); } catch { throw Error("Invalid redirect URI"); }

  if (rule.native) {
    const privateUse = isReverseDomainPrivateUseRedirectUri(redirect) && redirect.protocol.length <= 254 &&
      redirect.protocol.slice(0, -1).split(".").every(label => label.length <= 63);

    if ((redirect.protocol !== "https:" && !privateUse) || raw !== redirect.href ||
        raw.length > 2048 || /[\s\\*#]|%2a/i.test(raw) || redirect.username || redirect.password)
      throw Error("Native clients require an exact app-claimed HTTPS or reverse-domain private-use callback");
  } else if (raw.length > 2048 || !WEB_HOST.test(redirect.hostname) || redirect.protocol !== "https:" ||
      redirect.username || redirect.password || redirect.hash || redirect.origin === "null") {
    throw Error("Clients require an exact HTTPS redirect URL");
  }

  if (rule.gateway && redirect.pathname !== GATEWAY_CALLBACK) throw Error("Gateway callback must use " + GATEWAY_CALLBACK);

  return redirect;
}

/**
 * 1 to 5 distinct redirect URIs under studioRedirect. A list is also held to its exact text: each
 * URI must already be in normal form (what Better Auth will compare a request against), with no
 * wildcard, fragment, backslash or whitespace. The single redirectUri of a creation request keeps
 * its older behaviour (it is stored in normal form). A gateway serves one origin, so it has exactly one.
 */
export function studioRedirectList(value: readonly string[], rule: { native?: boolean; gateway?: boolean } = {}): URL[] {
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_STUDIO_REDIRECT_URIS)
    throw Error("Give 1 to " + MAX_STUDIO_REDIRECT_URIS + " exact redirect URIs");
  const out: URL[] = [];

  for (const raw of value) {
    const url = studioRedirect(raw, rule);

    if (url.href !== raw || /[\s\\*#]|%2a/i.test(url.href))
      throw Error("Redirect URIs must be exact: an absolute URL in normal form, with no wildcard, fragment, backslash or whitespace");

    if (out.some(other => other.href === url.href)) throw Error("Duplicate redirect URI");
    out.push(url);
  }

  if (rule.gateway && out.length !== 1) throw Error("A gateway client has exactly one callback, <origin>" + GATEWAY_CALLBACK);

  return out;
}

/** Statements that link a client to an application and audit it, in one batch. Used at creation too. */
export function applicationLinkStatements(env: AuthEnv, clientId: string, appId: string, actor: string): D1PreparedStatement[] {
  return [
    // No link, no row: the outcome is NULL (and the batch rolls back) unless the client and the
    // application both exist and the client has no link yet.
    env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      'SELECT ?,?,?,?, CASE WHEN EXISTS(SELECT 1 FROM "oauthClient" WHERE "clientId"=?) ' +
      "AND EXISTS(SELECT 1 FROM nathan_applications WHERE id=?) AND NOT EXISTS(SELECT 1 FROM nathan_application_clients WHERE client_id=?) THEN 'succeeded' END")
      .bind(crypto.randomUUID(), actor, "client_app_link", clientId + " app=" + appId, clientId, appId, clientId),
    env.DB.prepare("INSERT INTO nathan_application_clients(client_id,app_id,linked_by) VALUES (?,?,?)").bind(clientId, appId, actor)
  ];
}

/**
 * Links a client that was just created to its application. Never throws: the client's one-time
 * secret is already issued, so a failed link is reported in the result instead.
 */
async function linkCreatedClient(env:AuthEnv,client:any,application:string,actor:string){
  if(!isText(client?.client_id))return {application:null,applicationNote:"The client was created but could not be linked; link it from the application's page."};

  try{
    await env.DB.batch(applicationLinkStatements(env,client.client_id,application,actor));

    return {application};
  }catch{
    await audit(env,actor,"client_app_link",client.client_id+" app="+application,"failed").catch(()=>{});

    return {application:null,applicationNote:"The client was created but could not be linked; link it from the application's page."};
  }
}
export async function createOAuthClient(auth:any,env:AuthEnv,headers:Headers,input:any,actor:string){
  if(typeof input?.name!=="string" || !input.name.trim() || input.name.length>100)throw Error("Invalid client name");

  if(!["external","worker","gateway","mcp","native"].includes(input.kind))throw Error("Invalid client kind");
  const native = input.kind === "native";

  if(native && input.publicClient !== undefined && input.publicClient !== true)throw Error("Native clients must be public");

  if(input.publicClient && input.kind==="gateway")throw Error("Gateway must be confidential");

  // One URI (redirectUri, as before) or 1 to 5 exact URIs (redirectUris), each under the kind's rule.
  if(input.redirectUris!==undefined && input.redirectUri!==undefined)throw Error("Give redirectUri or redirectUris, not both");
  const rule={native,gateway:input.kind==="gateway"};
  const redirects=input.redirectUris!==undefined?studioRedirectList(input.redirectUris,rule):[studioRedirect(input.redirectUri,rule)];
  const redirect=redirects[0], redirectUris=redirects.map(url=>url.href);

  if (input.appearance !== undefined) resolveAppearance(env.NATHAN_APPEARANCE ? JSON.parse(env.NATHAN_APPEARANCE) : undefined, input.appearance);

  if (input.startDisabled !== undefined && typeof input.startDisabled !== "boolean") throw Error("Invalid start-disabled setting");
  // Optional: the application this client belongs to. Named by the administrator, never inferred.
  let application:string|null=null;

  if(input.application!==undefined && input.application!==null && input.application!==""){
    if(!isText(input.application) || !/^[a-z][a-z0-9-]{0,62}$/.test(input.application))throw Error("Invalid application id");

    if(input.kind==="mcp")throw Error("An MCP administrator client belongs to Nathan itself, not to an application");

    if(!await env.DB.prepare("SELECT 1 FROM nathan_applications WHERE id=? LIMIT 1").bind(input.application).first())throw Error("Unknown application");
    application=input.application;
  }

  const extras=input.kind==="gateway" ? {backchannel_logout_uri:redirect.origin+GATEWAY_BACKCHANNEL,enable_end_session:true} : {};
  const resource=input.kind==="mcp" ? {resources:[new URL(env.NATHAN_ISSUER).origin+"/mcp"]} : {};

  const target = input.kind + ":" + (redirect.origin === "null" ? redirect.protocol : redirect.origin) +
    (redirects.length > 1 ? " +" + (redirects.length - 1) : "");
  // NATH-23: the reservation makes the inserted client disabled in the same statement (0037; several URIs, 0056).
  const registration = input.startDisabled === true ? crypto.randomUUID() : undefined;
  const metadata = {
    ...(input.appearance === undefined ? {} : { appearance: input.appearance }),
    ...(registration ? { nathan_client_registration: registration } : {})
  };
  await audit(env,actor,"client_create",target,"attempted");
  if (registration) await env.DB.prepare("INSERT INTO nathan_client_registrations(registration_id,requested_by,redirect_uri) VALUES (?,?,?)")
    .bind(registration, actor, redirects.length === 1 ? redirect.href : JSON.stringify(redirectUris)).run();
  try {
    const client=await auth.api.adminCreateOAuthClient({
      headers,body:{
        client_name:input.name.trim(),
        ...(Object.keys(metadata).length ? { metadata } : {}),
        redirect_uris:redirectUris,
        token_endpoint_auth_method:native || input.publicClient ? "none" : "client_secret_basic",
        application_type:native ? "native" : "web",
        grant_types:["authorization_code","refresh_token"],
        require_pkce:true,
        skip_consent:false,
        ...extras,...resource
      }
    });
    if (registration) {
      // Return the one-time secret only for a client proven disabled and linked to this reservation.
      const clientId = client?.client_id;
      const linked = typeof clientId === "string" ? await env.DB.prepare(
        "UPDATE nathan_client_registrations SET client_id=? WHERE registration_id=? AND client_id IS NULL " +
        'AND EXISTS (SELECT 1 FROM "oauthClient" WHERE "clientId"=? AND "disabled"=1) RETURNING client_id'
      ).bind(clientId, registration, clientId).first<{ client_id: string }>() : null;
      if (linked?.client_id !== clientId) {
        if (typeof clientId === "string")
          await env.DB.prepare('UPDATE "oauthClient" SET "disabled"=1 WHERE "clientId"=?').bind(clientId).run();
        throw Error("Client was not created disabled; it was disabled for review and its secret withheld");
      }

      await audit(env,actor,"client_create",target,"succeeded_disabled");

      return { ...client, disabled: true, ...(application && await linkCreatedClient(env,client,application,actor)) };
    }

    await audit(env,actor,"client_create",target,"succeeded");

    return application ? { ...client, ...await linkCreatedClient(env,client,application,actor) } : client;
  } catch(e) {
    await audit(env,actor,"client_create",target,"failed");
    throw e;
  }
}
export async function updateOAuthClientStatus(auth:any,env:AuthEnv,headers:Headers,input:any,actor:string){
  if(typeof input?.clientId!=="string" || !/^[A-Za-z0-9._-]{1,200}$/.test(input.clientId) || typeof input.disabled!=="boolean")
    throw Error("Invalid client status update");
  await audit(env,actor,"client_status",input.clientId,"attempted");
  try {
    await auth.api.adminUpdateOAuthClient({headers,body:{client_id:input.clientId,update:{disabled:input.disabled}}});
    await audit(env,actor,"client_status",input.clientId,"succeeded");
    return {clientId:input.clientId,disabled:input.disabled};
  } catch(e) {
    await audit(env,actor,"client_status",input.clientId,"failed");
    throw e;
  }
}
export async function registerEnterpriseOidc(auth:any,env:AuthEnv,headers:Headers,input:any,actor:string){
  if(env.ENTERPRISE_SSO!=="true")throw Error("Enterprise SSO plugin is disabled; redeploy with ENTERPRISE_SSO=true");
  if(!/^[a-z][a-z0-9-]{1,62}$/.test(input?.providerId||""))throw Error("Invalid provider id");
  if(typeof input?.domain!=="string"||!/^[a-z0-9.-]+\.[a-z]{2,}$/.test(input.domain))throw Error("Invalid domain");
  let issuer:URL;
  try{issuer=new URL(input.issuer);}catch{throw Error("Invalid OIDC issuer");}
  if(issuer.protocol!=="https:"||issuer.username||issuer.password||issuer.hash||issuer.search||
     /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)/.test(issuer.hostname))
    throw Error("OIDC issuer must be a public HTTPS URL");
  if(typeof input.clientId!=="string"||input.clientId.length<1||input.clientId.length>512||
     typeof input.clientSecret!=="string"||input.clientSecret.length<8||input.clientSecret.length>4096)
    throw Error("Missing or invalid enterprise OIDC credentials");
  await audit(env,actor,"enterprise_sso_register",input.providerId,"attempted");
  try {
    const result=await auth.api.registerSSOProvider({
      headers,
      body:{providerId:input.providerId,issuer:issuer.href.replace(/\/$/,""),domain:input.domain,
        oidcConfig:{clientId:input.clientId,clientSecret:input.clientSecret,pkce:true}}
    });
    await audit(env,actor,"enterprise_sso_register",input.providerId,"succeeded");
    const token=typeof (result as any)?.domainVerificationToken==="string"
      ?(result as any).domainVerificationToken:null;
    return {registered:true,providerId:input.providerId,
      callback:new URL("/api/auth/sso/callback/"+input.providerId,env.NATHAN_ISSUER).href,
      domainVerified:false,
      verification:{txtHost:"_better-auth-token-"+input.providerId+"."+input.domain,
        ...(token?{txtValue:token}:{}),note:token
          ?"Publish this TXT record under the enterprise-owned DNS zone, then verify."
          :"Request a new domain verification token from Identity Studio."}};
  } catch(e) {
    await audit(env,actor,"enterprise_sso_register",input.providerId,"failed");
    throw e;
  }
}

/** Privileged internal mutation for OAuth-authenticated MCP administrators. */
/** `requesterClientId` is the MCP OAuth client whose token asked; an approval request records it for the page. */
export async function setOAuthClientDisabledWithMcp(env:AuthEnv,clientId:string,disabled:boolean,actor:string,requesterClientId:string|null=null){
  if(!/^[A-Za-z0-9._-]{1,200}$/.test(clientId))throw Error("Invalid client id");
  // Only a person enables a client that:
  // - NATH-57: had its redirects or secret changed over MCP, or was disabled over MCP, while live, so
  //   disable, change redirects, enable can't take over a running app's sign-in;
  // - NATH-68 review B1: can get administrator MCP tokens (purpose admin-mcp, linked to /mcp, or the
  //   built-in nathan-mcp), whatever its history.
  // NATH-68 owner decision: the agent gets a pending approval link instead of an error; an
  // administrator approves it with a fresh passkey (./client-approval.ts) or enables it in Studio.
  if(!disabled&&await clientNeedsPerson(env,clientId))return requestClientApproval(env,clientId,actor,requesterClientId);
  // A live client disabled over MCP is enabled again only by a person (see above). Marked before the
  // disable, so a failure between the two leaves it enabled and marked, never disabled and unmarked.
  // The reason (shown on the approval page) is recorded in the same transaction, only for a live client.

  const marks=disabled?[
    env.DB.prepare('UPDATE nathan_mcp_client_registrations SET studio_enable_required=1 WHERE client_id=?1 '+
      'AND EXISTS(SELECT 1 FROM "oauthClient" WHERE "clientId"=?1 AND COALESCE("disabled",0)=0)').bind(clientId),
    markStudioEnableReason(env,clientId,"disabled_live",null,true)
  ]:[];

  const results=await planBatch(env,[...marks,env.DB.prepare('UPDATE "oauthClient" SET "disabled"=? WHERE "clientId"=?')
    .bind(disabled?1:0,clientId)]);

  const result=results[marks.length];
  if(!result.meta?.changes)throw Error("Unknown OAuth client");
  await env.DB.prepare("UPDATE nathan_realm_clients SET status=?,updated_at=unixepoch() WHERE oauth_client_id=?")
    .bind(disabled?"disabled":"registered",clientId).run();
  await audit(env,actor,disabled?"oauth_client_disable":"oauth_client_enable",clientId,"succeeded");
  return {clientId,disabled,note:"Existing bearer access tokens may remain valid until expiration; revoke tokens separately if required."};
}

export type DirectoryUser = {id:string;name:string;email:string;emailVerified:number;role:string|null;banned:number|null;
  banExpires:string|number|null;createdAt:string;owner:number;adminGrant:number;deprovisioned:number};

/** Search the full directory, including accounts older than the recent-users list. */
export async function listUsers(env:AuthEnv, query = "", offset = 0, limit = 100) {
  const rows=await env.DB.prepare(
    `SELECT u.id,u.name,u.email,u.emailVerified,u.role,u.banned,u.banExpires,u.createdAt,
      EXISTS(SELECT 1 FROM nathan_bootstrap_status b WHERE b.id='primary' AND b.admin_user_id=u.id) AS owner,
      EXISTS(SELECT 1 FROM nathan_admin_grants g WHERE g.user_id=u.id AND g.email=lower(u.email) AND g.enabled=1) AS adminGrant,
      EXISTS(SELECT 1 FROM nathan_scim_users d WHERE d.user_id=u.id AND d.link_state='deprovisioned' AND d.override_cause IS NULL) AS deprovisioned
     FROM "user" u WHERE ?1='' OR instr(lower(u.email),lower(?1))>0 OR instr(lower(u.name),lower(?1))>0
     ORDER BY u.createdAt DESC,u.id LIMIT ?2 OFFSET ?3`
  ).bind(query,limit,offset).all<DirectoryUser>();
  return rows.results.map(({banExpires,...u}) => {
    const blocked = userBanned({...u,banExpires});
    const administrator = !blocked && !u.deprovisioned && u.emailVerified === 1 && u.role === "admin" &&
      (u.adminGrant === 1 || isManualAdmin({...u,emailVerified:true},env));
    return {...u,blocked,administrator};
  });
}

function validatedProviderId(value:any):string{
  if(typeof value!=="string" || !/^[a-z][a-z0-9-]{1,62}$/.test(value))
    throw Error("Invalid enterprise provider ID");
  return value;
}
export async function requestEnterpriseVerification(auth:any,env:AuthEnv,headers:Headers,input:any,actor:string){
  const id=validatedProviderId(input?.providerId);
  if(env.ENTERPRISE_SSO!=="true")throw Error("Enterprise SSO disabled");
  await audit(env,actor,"enterprise_sso_token_request",id,"attempted");
  try{
    const record=await env.DB.prepare(
      'SELECT "domain" AS domain FROM "ssoProvider" WHERE "providerId"=? LIMIT 1'
    ).bind(id).first<{domain:string}>();
    if(!record)throw Error("SSO provider not found");
    const result=await auth.api.requestDomainVerification({
      headers,body:{providerId:id}
    }) as any;
    const value=typeof result?.domainVerificationToken==="string"
      ?result.domainVerificationToken:typeof result?.verificationToken==="string"?result.verificationToken:null;
    await audit(env,actor,"enterprise_sso_token_request",id,"succeeded");
    return {
      providerId:id,domain:record.domain,
      txtHost:"_better-auth-token-"+id+"."+record.domain,
      ...(value?{txtValue:value}:{}),
      note:"Add the returned TXT record, allow DNS propagation, and verify. The token is not fabricated by Nathan."
    };
  }catch(e){
    await audit(env,actor,"enterprise_sso_token_request",id,"failed");
    throw e;
  }
}
export async function verifyEnterpriseDomain(auth:any,env:AuthEnv,headers:Headers,input:any,actor:string){
  const id=validatedProviderId(input?.providerId);
  if(env.ENTERPRISE_SSO!=="true")throw Error("Enterprise SSO disabled");
  await audit(env,actor,"enterprise_sso_domain_verify",id,"attempted");
  try{
    await auth.api.verifyDomain({headers,body:{providerId:id}});
    const record=await env.DB.prepare(
      'SELECT "domainVerified" AS verified FROM "ssoProvider" WHERE "providerId"=? LIMIT 1'
    ).bind(id).first<{verified:number}>();
    if(!record || record.verified!==1)throw Error("Better Auth domain verification did not finish");
    await audit(env,actor,"enterprise_sso_domain_verify",id,"succeeded");
    return {providerId:id,verified:true,
      note:"The enterprise domain is verified by Better Auth. Complete a staging login test before production use."};
  }catch(e){
    await audit(env,actor,"enterprise_sso_domain_verify",id,"failed");
    throw e;
  }
}

/**
 * The Cloudflare-bound bootstrap owner is a special root-of-trust. Other admins
 * require a verified account, an admin role and an explicit current D1 grant.
 */
export async function isBootstrapOwner(user:unknown,env:AuthEnv):Promise<boolean>{
  if(env.NATHAN_BOOTSTRAP_REQUIRED!=="true")return isManualAdmin(user,env);
  if(!isAdminUser(user,env))return false;
  const u=user as AdminActor;
  const row=await env.DB.prepare(
    "SELECT admin_user_id,admin_email,state FROM nathan_bootstrap_status WHERE id='primary' LIMIT 1"
  ).first<{admin_user_id:string|null;admin_email:string;state:string}>();
  return Boolean(row && row.admin_user_id===u.id &&
    row.admin_email===u.email.trim().toLowerCase() && row.state!=="pending");
}
export async function isAdminPrincipal(user:unknown,env:AuthEnv):Promise<boolean>{
  if(!user||typeof user!=="object")return false;
  const u=user as Record<string,unknown>;
  if(u.emailVerified!==true||u.role!=="admin" ||
     typeof u.id!=="string"||typeof u.email!=="string")return false;
  if (env[managementEmail] && u.email.trim().toLowerCase() !== env[managementEmail]) return false;
  if(await isBootstrapOwner(u,env)){
    const b=await env.DB.prepare(
      "SELECT state FROM nathan_bootstrap_status WHERE id='primary' LIMIT 1"
    ).first<{state:string}>();
    return env.NATHAN_BOOTSTRAP_REQUIRED!=="true"||b?.state==="complete";
  }
  const grant=await env.DB.prepare(
    "SELECT enabled FROM nathan_admin_grants WHERE user_id=? AND email=? LIMIT 1"
  ).bind(u.id,u.email.trim().toLowerCase()).first<{enabled:number}>();
  return grant?.enabled===1;
}
export async function listAdminGrants(env:AuthEnv){
  const [grants,owner]=await Promise.all([
    env.DB.prepare(
      "SELECT g.user_id AS id,g.email AS email,g.enabled AS enabled,"+
      "g.granted_by AS grantedBy,g.created_at AS createdAt "+
      "FROM nathan_admin_grants g ORDER BY g.created_at DESC LIMIT 100"
    ).all(),
    env.DB.prepare(
      "SELECT admin_user_id AS id,admin_email AS email,state FROM nathan_bootstrap_status WHERE id='primary' LIMIT 1"
    ).first()
  ]);
  return {owner,grants:grants.results.map((r:any)=>({...r,enabled:r.enabled===1}))};
}
/**
 * NATH-51 review nit 4: a grant refusal with a stable code and a message safe to show the granting
 * administrator (no input values). Studio maps it to its own error code (src/auth/studio-api/admins.ts).
 */
export class AdminGrantRefusal extends Error {
  readonly code:"admin_reenrollment_conflict";
  constructor(code:"admin_reenrollment_conflict",message:string){super(message);this.code=code;}
}
const REENROLLMENT_CONFLICT="This user is already an administrator. The Nathan upstream can reach their account, so a grant must remove "+
  "their passkeys and authenticator apps and issue a new enrollment code, which Nathan doesn't do to an active administrator. "+
  "To make them re-enroll, revoke their grant first, then grant it again.";
export async function grantAdmin(env:AuthEnv,input:any,actor:string){
  const email=String(input?.email||"").trim().toLowerCase();
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||email.length>254)
    throw Error("Select an existing verified user by exact email");
  if(input?.confirm!=="CONFIRM GRANT ADMIN "+email)
    throw Error("Explicit admin grant confirmation required");
  const users=await env.DB.prepare(
    'SELECT id,emailVerified AS verified,banned,banExpires FROM "user" WHERE lower(email)=? LIMIT 2'
  ).bind(email).all<{id:string;verified:number;banned:number|null;banExpires:string|number|null}>();
  const [selected] = users.results;
  if(users.results.length!==1 || selected.verified!==1 || userBanned(selected))
    throw Error("User must exist, have a verified email and not be suspended");
  const id=selected.id;
  if (input.id !== undefined && input.id !== id) throw Error("The selected account has changed");
  const original=await env.DB.prepare(
    "SELECT admin_user_id FROM nathan_bootstrap_status WHERE id='primary' LIMIT 1"
  ).first<{admin_user_id:string|null}>();
  if(id===original?.admin_user_id)throw Error("Initial bootstrap owner already has administrator authority");
  // NATH-51 review S1: a factor enrolled from a parent session is the parent's, not the grantee's.
  // Nathan doesn't record which session enrolled a factor, so when the parent can reach this account
  // (it is linked to `nathan`, or this instance has the Nathan upstream configured and the parent could
  // link it by email at any time), the grant deletes the grantee's passkeys and authenticator apps and
  // issues a one-time enrollment code, shown once to the granting administrator. The grantee then
  // enrolls their first factor from the session that redeems it on /security (firstFactorGate).
  const reach=await env.DB.prepare(
    "SELECT EXISTS(SELECT 1 FROM \"account\" WHERE \"userId\"=? AND \"providerId\"='nathan') "+
    "OR EXISTS(SELECT 1 FROM nathan_oauth_providers WHERE id='nathan') AS reachable"
  ).bind(id).first<{reachable:number}>();
  const reenroll=Boolean(reach?.reachable)||Boolean((env as unknown as Record<string,unknown>).NATHAN_PROVIDER_NATHAN);
  const code=reenroll?newEnrollmentCode():null;
  const digest=code?await enrollmentCodeDigest(code):null;
  await audit(env,actor,"admin_grant",id,"attempted");
  try {
    // Nit 4: re-granting an active administrator would wipe their factors (or abort on the 0028/0029
    // last-passkey trigger). Refuse it plainly; revoke and grant again to re-enroll them.
    if (reenroll && await env.DB.prepare("SELECT 1 FROM nathan_admin_grants WHERE user_id=? AND enabled=1 LIMIT 1").bind(id).first())
      throw new AdminGrantRefusal("admin_reenrollment_conflict",REENROLLMENT_CONFLICT);
    // Recheck the selected account and shared-issuer passkey policy in the same transaction as the grant.
    const sharedPolicy = Number(allowsAdminTotp(env));
    // Exactly the account conditions of the grant below (the selected, unchanged ban state included),
    // so the factor wipe and the enrollment code land whenever the grant does. The grant also requires
    // the stored code, so a re-enrollment grant can never land without them.
    const account = "u.emailVerified=1 AND u.banned IS ? AND u.banExpires IS ? AND (SELECT count(*) FROM user WHERE lower(email)=lower(u.email))=1 "+
      "AND NOT EXISTS(SELECT 1 FROM nathan_bootstrap_status WHERE id='primary' AND admin_user_id=u.id) "+
      "AND NOT EXISTS(SELECT 1 FROM nathan_scim_users WHERE user_id=u.id AND link_state='deprovisioned' AND override_cause IS NULL)";
    const eligible = "EXISTS(SELECT 1 FROM user u WHERE u.id=? AND lower(u.email)=? AND "+account+")";
    const who = [id,email,selected.banned,selected.banExpires] as const;
    const wipe = digest ? [
      // Before the grant, so the last-passkey trigger (0028/0029) doesn't yet see an administrator.
      env.DB.prepare('DELETE FROM "passkey" WHERE "userId"=? AND '+eligible).bind(id,...who),
      env.DB.prepare('DELETE FROM "twoFactor" WHERE "userId"=? AND '+eligible).bind(id,...who),
      env.DB.prepare('UPDATE "user" SET "twoFactorEnabled"=0 WHERE id=? AND '+eligible).bind(id,...who),
      env.DB.prepare(
        "INSERT INTO nathan_enrollment_codes(user_id,code_digest,issued_by,created_at,expires_at) "+
        "SELECT ?,?,?,unixepoch(),unixepoch()+? WHERE "+eligible+" "+
        "ON CONFLICT(user_id) DO UPDATE SET code_digest=excluded.code_digest,issued_by=excluded.issued_by,created_at=excluded.created_at,"+
        "expires_at=excluded.expires_at,used_at=NULL,session_id=NULL,failed_attempts=0"
      ).bind(id,digest,actor,ENROLLMENT_CODE_SECONDS,...who)
    ] : [];
    const [grant] = (await env.DB.batch([
      ...wipe,
      env.DB.prepare(`INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled)
        SELECT u.id,lower(u.email),?,1 FROM user u WHERE u.id=? AND lower(u.email)=? AND ${account}
        AND (?=0 OR ?=1 OR NOT EXISTS(SELECT 1 FROM nathan_security_overrides WHERE id='primary' AND require_recent_admin_passkey=1)
          OR EXISTS(SELECT 1 FROM passkey WHERE userId=u.id))
        AND (? IS NULL OR EXISTS(SELECT 1 FROM nathan_enrollment_codes c WHERE c.user_id=u.id AND c.code_digest=? AND c.used_at IS NULL))
        ON CONFLICT(user_id) DO UPDATE SET email=excluded.email,granted_by=excluded.granted_by,enabled=1,updated_at=unixepoch()
        RETURNING user_id`).bind(actor,...who,sharedPolicy,Number(reenroll),digest,digest),
      env.DB.prepare("UPDATE user SET role='admin' WHERE id=? AND changes()=1").bind(id),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
        "SELECT ?,?,'admin_grant',?,'succeeded' WHERE changes()=1").bind(crypto.randomUUID(),actor,id),
      // A deletion started as an ordinary user must see last-key protection once promotion commits.
      env.DB.prepare("UPDATE nathan_security_overrides SET protect_last_passkey=1 WHERE id='primary' " +
        "AND ?=1 AND changes()=1 AND require_recent_admin_passkey=1 AND protect_last_passkey=0").bind(sharedPolicy),
      // Review S1: the grantee starts over. Every session and token from before the grant ends.
      ...['UPDATE "oauthAccessToken" SET revoked=? WHERE "userId"=? AND revoked IS NULL',
        'UPDATE "oauthRefreshToken" SET revoked=? WHERE "userId"=? AND revoked IS NULL']
        .map(sql=>env.DB.prepare(sql+" AND EXISTS(SELECT 1 FROM nathan_admin_grants WHERE user_id=? AND enabled=1)").bind(new Date().toISOString(),id,id)),
      env.DB.prepare('DELETE FROM "session" WHERE "userId"=? AND EXISTS(SELECT 1 FROM nathan_admin_grants WHERE user_id=? AND enabled=1)').bind(id,id),
      env.DB.prepare("DELETE FROM nathan_admin_assurance WHERE user_id=? AND EXISTS(SELECT 1 FROM nathan_admin_grants WHERE user_id=? AND enabled=1)").bind(id,id),
      // Re-review SF-1: no code is due (the upstream can't reach this account), so a stale unredeemed code
      // row, left from a grant while the upstream was configured, must not keep the first-factor gate at
      // code_required while migration 0041 refuses every factor insert. After the grant, and only once it
      // is active, so a refused grant leaves the code (and the gate) as they were.
      ...(digest ? [] : [env.DB.prepare("DELETE FROM nathan_enrollment_codes WHERE user_id=? AND "+
        "EXISTS(SELECT 1 FROM nathan_admin_grants WHERE user_id=? AND enabled=1)").bind(id,id)])
    ]).catch((e:unknown)=>{
      // A grant that became active between the check above and this batch.
      if (/last administrator passkey/.test(String((e as Error)?.message))) throw new AdminGrantRefusal("admin_reenrollment_conflict",REENROLLMENT_CONFLICT);
      throw e;
    })).slice(wipe.length);
    if (!grant.results.length) throw Error("Check the verified user and their required passkey enrollment");
    // The admin_grant success row is written in the grant's own transaction above.
    await audit(env,actor,"admin_grant_sessions_revoked",id,"succeeded");
    if (code) await audit(env,actor,"admin_enrollment_code",id,"issued");
    return {id,email,enabled:true,
      ...(code ? {
        enrollmentCode: code,
        note:"Administrator added and signed out everywhere. The Nathan upstream can reach this account, so its passkeys and authenticator apps were "+
          "removed. Give them this one-time enrollment code (valid "+ENROLLMENT_CODE_SECONDS/60+" minutes) in person: they sign in, enter it on "+
          "/security and enroll a new passkey or authenticator app in that same session. It is shown only once."
      } : { note:"Administrator added and signed out everywhere. Their next session must meet the installation's enrollment and verification requirements." })};
  }catch(e){await audit(env,actor,"admin_grant",id,"failed");throw e;}
}
export async function revokeAdminGrant(env:AuthEnv,input:any,actor:string){
  const id=input?.id;
  if(typeof id!=="string"||id.length>256||
     input.confirm!=="CONFIRM REVOKE ADMIN "+id)throw Error("Invalid revocation confirmation");
  const owner=await env.DB.prepare(
    "SELECT admin_user_id FROM nathan_bootstrap_status WHERE id='primary' LIMIT 1"
  ).first<{admin_user_id:string|null}>();
  if(id===owner?.admin_user_id)throw Error("Cannot revoke the bootstrap root through Identity Studio");
  if(id===actor)throw Error("An administrator cannot revoke their own grant through this endpoint");
  const grant=await env.DB.prepare("SELECT enabled FROM nathan_admin_grants WHERE user_id=? LIMIT 1")
    .bind(id).first<{enabled:number}>();
  if(!grant||grant.enabled!==1)throw Error("Active admin grant not found");
  await env.DB.batch([
    env.DB.prepare("UPDATE nathan_admin_grants SET enabled=0,grant_generation=grant_generation+1,updated_at=unixepoch() WHERE user_id=?")
      .bind(id),
    env.DB.prepare('UPDATE "user" SET "role"=? WHERE "id"=?')
      .bind("user",id),
    env.DB.prepare('DELETE FROM "session" WHERE "userId"=?').bind(id),
    env.DB.prepare('DELETE FROM nathan_admin_assurance WHERE user_id=?').bind(id),
    env.DB.prepare("DELETE FROM verification WHERE value=? AND identifier GLOB 'reset-password:*'").bind(id),
    // Re-review SF-1: an enrollment code belongs to the grant. Left unredeemed, its row would make
    // migration 0041 refuse every passkey and authenticator app this (now ordinary) user adds.
    env.DB.prepare("DELETE FROM nathan_enrollment_codes WHERE user_id=?").bind(id)
  ]);
  await audit(env,actor,"admin_revoke",id,"succeeded");
  return {id,enabled:false,note:"Better Auth sessions were revoked; existing external JWTs need expiry/online introspection."};
}
