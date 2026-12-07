import { createLocalJWKSet, jwtVerify } from "jose";
import { mayUseAdminSurface, type AuthEnv } from "./env";
import {mayAdminister} from "./bootstrap";
import {listScimConnections} from "./scim/admin";
import { isAdminPrincipal, listClients, listApplications, listSso, listUsers, recentAudit,
  setApplicationEnabled, setOAuthClientDisabledWithMcp, audit } from "./admin-service";
import {loadVerifiedRealm,listRealmClients} from "./domain-realm";
import { liveSession } from "../shared/token-claims.mjs";
import { registerClient, updateRedirects, rotateSecret, deleteClient } from "./mcp-clients";
import { applyGroupOperation, groupDetail, listGenerators, listGroups, previewRule } from "./groups/service";
import { MCP_VERSION, STANDARD_MCP_VERSIONS, READ_TOOLS, WRITE_TOOLS, isWriteTool,
  requiredConfirm, decodeMcpRequest, decodeStandardRequest, mcpResult, mcpError, textContent } from "../mcp/protocol.mjs";

const RESPONSE_HEADERS={
  "Content-Type":"application/json; charset=utf-8",
  "Cache-Control":"no-store",
  "X-Content-Type-Options":"nosniff",
  "Referrer-Policy":"no-referrer"
};
function issuer(env:AuthEnv){return new URL(env.NATHAN_ISSUER).origin+"/api/auth";}
function resource(env:AuthEnv){return new URL(env.NATHAN_ISSUER).origin+"/mcp";}
/**
 * NATH-68: the scopes a standard MCP client asks for. The MCP SDK (SEP-835) takes the 401 challenge's
 * `scope`, else these scopes_supported, and only then its own configured scopes, so advertising only
 * nathan:read left SDK clients such as T3 Code read-only and without refresh tokens. offline_access
 * yields a refresh token only for clients allowed the refresh_token grant; nathan-mcp is not.
 */
const ADVERTISED_SCOPES=["nathan:read","nathan:admin","offline_access"];
function authorizedMetadata(env:AuthEnv) {
  return {
    resource:resource(env),authorization_servers:[issuer(env)],
    scopes_supported:ADVERTISED_SCOPES,
    bearer_methods_supported:["header"]
  };
}
export function protectedResourceMetadata(env:AuthEnv) {
  return Response.json(authorizedMetadata(env),{headers:RESPONSE_HEADERS});
}
function unauthorized(env:AuthEnv) {
  return new Response(JSON.stringify({error:"authorization_required"}),{
    status:401,headers:{...RESPONSE_HEADERS,
      "WWW-Authenticate":'Bearer resource_metadata="'+new URL(env.NATHAN_ISSUER).origin+'/.well-known/oauth-protected-resource", scope="'+ADVERTISED_SCOPES.join(" ")+'"'}
  });
}
function forbidden(env:AuthEnv) {
  return new Response(JSON.stringify({error:"forbidden"}),{status:403,headers:{
    ...RESPONSE_HEADERS,
    "WWW-Authenticate":'Bearer error="insufficient_scope", scope="nathan:admin", resource_metadata="'+new URL(env.NATHAN_ISSUER).origin+'/.well-known/oauth-protected-resource"'
  }});
}
async function authenticatedPrincipal(request:Request,env:AuthEnv,auth:any) {
  const header=request.headers.get("Authorization");
  if(!header?.startsWith("Bearer "))return null;
  const token=header.slice("Bearer ".length);
  if(token.length<32||token.length>16000||!/^[-._~+/=A-Za-z0-9]+$/.test(token))return null;
  const keys=await auth.api.getJwks();
  if(!keys || !Array.isArray(keys.keys))return null;
  const set=createLocalJWKSet(keys);
  const {payload}=await jwtVerify(token,set,{
    issuer:issuer(env),audience:resource(env),
    algorithms:["RS256","ES256","EdDSA"],clockTolerance:30
  });
  // DPoP-bound tokens cannot be treated as bearer tokens without validating proofs.
  if(payload.cnf)return null;
  if(typeof payload.sub!=="string" || payload.sub.length>256)return null;
  const scopes=typeof payload.scope==="string"?payload.scope.split(/\s+/):[];
  if(!scopes.includes("nathan:read")&&!scopes.includes("nathan:admin"))return null;
  const account=await env.DB.prepare('SELECT "id","email","emailVerified","role","banned" FROM "user" WHERE "id"=? LIMIT 1')
    .bind(payload.sub).first<{id:string,email:string,emailVerified:number,role:string,banned:number}>();
  if(!account || account.banned===1 || !await isAdminPrincipal({
    id:account.id,email:account.email,emailVerified:account.emailVerified===1,role:account.role
  },env) || !await mayAdminister(env,account.id,typeof payload.sid==="string"?payload.sid:undefined))return null;
  return {actor:account.id,scopes,sessionId:typeof payload.sid==="string"?payload.sid:null};
}
async function checkWritePrivilege(env:AuthEnv,principal:{actor:string;scopes:string[];sessionId:string|null}) {
  if(env.NATHAN_MCP_WRITE_ENABLED!=="true"||!principal.scopes.includes("nathan:admin"))return false;
  // Online session check: independently revoked/expired sessions must not authorize writes.
  if(!principal.sessionId)return false;
  // NATH-57: Better Auth stores ISO timestamps; Number() of one is NaN, which refused every write.
  const session=await env.DB.prepare('SELECT "id","userId","expiresAt" FROM "session" WHERE "id"=? AND "userId"=? LIMIT 1')
    .bind(principal.sessionId,principal.actor).first();
  return liveSession(session,{userId:principal.actor,sessionId:principal.sessionId});
}
async function limit(env:AuthEnv,actor:string){
  const bucket=Math.floor(Date.now()/60000);
  const key=actor+":"+bucket;
  const row=await env.DB.prepare(
    'INSERT INTO nathan_mcp_limits(id,request_count,expires_at) VALUES (?,1,?) '+
    'ON CONFLICT(id) DO UPDATE SET request_count=request_count+1 RETURNING request_count'
  ).bind(key,(bucket+2)*60).first<{request_count:number}>();
  return Boolean(row && row.request_count<=60);
}
async function executeTool(name:string,args:Record<string,any>,env:AuthEnv,auth:any,principal:{actor:string;scopes:string[];sessionId:string|null}) {
  if(name==="nathan_status")return {
    issuer:issuer(env),resource:resource(env),
    features:{oidc:true,mcp:MCP_VERSION,mcpStandardVersions:[...STANDARD_MCP_VERSIONS],enterpriseSso:env.ENTERPRISE_SSO==="true"},
    mcpWritesEnabled:env.NATHAN_MCP_WRITE_ENABLED==="true"
  };
  if(name==="nathan_clients_list")return {clients:await listClients(env)};
  if(name==="nathan_users_list")return {users:await listUsers(env)};
  if(name==="nathan_realm_status")return {realm:await loadVerifiedRealm(env)};
  if(name==="nathan_realm_clients_list")return await listRealmClients(env);
  if(name==="nathan_apps_list")return {applications:await listApplications(env)};
  if(name==="nathan_sso_list")return {providers:await listSso(env)};
  if(name==="nathan_scim_list")return {connections:await listScimConnections(env)};
  if(name==="nathan_audit_recent")return {events:await recentAudit(env)};
  // NATH-65: the MCP principal is a stepped-up Nathan administrator (authenticatedPrincipal).
  const admin={userId:principal.actor,admin:true};
  if(name==="nathan_groups_list")return listGroups(env,admin,{search:args.search,kind:args.kind,attention:args.attention===true});
  if(name==="nathan_group_get")return groupDetail(env,admin,args.group,{offset:Number(args.offset??0),search:args.search});
  if(name==="nathan_group_preview")return previewRule(env,admin,{group:args.group,rule:args.rule});
  if(name==="nathan_group_generators_list")return listGenerators(env);
  if(isWriteTool(name)){
    if(!await checkWritePrivilege(env,principal))throw Error("Write tools require explicit server enablement, nathan:admin scope and a live session");
    if(args.confirm!==requiredConfirm(name,args))throw Error("Explicit confirmation string does not match requested change");
    if(name==="nathan_app_set_enabled"){
      if(typeof args.enabled!=="boolean")throw Error("Invalid enabled flag");
      return setApplicationEnabled(env,args.id,args.enabled,principal.actor);
    }
    if(name==="nathan_client_set_disabled"){
      if(typeof args.disabled!=="boolean")throw Error("Invalid disabled flag");
      return setOAuthClientDisabledWithMcp(env,args.clientId,args.disabled,principal.actor);
    }
    // NATH-57: client registration with sealed secret delivery (./mcp-clients.ts).
    if(name==="nathan_client_register")return registerClient(env,auth,principal,args);
    if(name==="nathan_client_update_redirects")return updateRedirects(env,principal,args);
    if(name==="nathan_client_rotate_secret")return rotateSecret(env,principal,args);
    if(name==="nathan_client_delete")return deleteClient(env,principal,args);
    // NATH-65: group writes go through the same service (and its audit) as Studio.
    const groupOp:Record<string,(a:any)=>any>={
      nathan_group_create:a=>({op:"group.create",id:a.id,name:a.name,description:a.description,kind:a.kind,rule:a.rule,owner:a.owner}),
      nathan_group_set_rule:a=>({op:"rule.set",group:a.group,rule:a.rule}),
      nathan_group_member:a=>({op:a.action==="remove"?"member.remove":"member.add",group:a.group,email:a.email}),
      nathan_group_override:a=>a.effect==="none"?{op:"override.remove",group:a.group,email:a.email}
        :{op:"override.set",group:a.group,email:a.email,effect:a.effect,expiresAt:a.expiresAt,reason:a.reason},
      nathan_group_owner:a=>({op:"owner.set",group:a.group,email:a.email,role:a.role,confirm:a.confirm}),
      nathan_group_unfreeze:a=>({op:"unfreeze",group:a.group,fingerprint:a.fingerprint,confirm:a.confirm}),
      nathan_group_attest:a=>({op:"attest",group:a.group,note:a.note}),
      nathan_group_generator:a=>({op:"generator.upsert",id:a.id,name:a.name,kind:a.kind,attribute:a.attribute,scope:a.scope,filter:a.filter,owner:a.owner,enabled:a.enabled}),
      nathan_group_delete:a=>({op:"group.delete",group:a.group,confirm:a.confirm})
    };
    if(groupOp[name])return applyGroupOperation(env,{userId:principal.actor,admin:true},groupOp[name](args));
  }
  throw Error("Tool not supported");
}
export async function handleMcp(request:Request,env:AuthEnv,auth:any) {
  // Shared Access mode keeps the admin MCP, like Studio, off the public issuer (no verified Access marker).
  if(!mayUseAdminSurface(env))return Response.json({error:"The admin MCP is disabled on a shared issuer with Cloudflare Access"},{status:403,headers:{"Cache-Control":"no-store"}});
  if(request.method!=="POST")return new Response(null,{status:405,headers:{Allow:"POST"}});
  const expected=new URL(env.NATHAN_ISSUER).origin;
  const source=request.headers.get("Origin");
  if(source && source!==expected)return new Response("Cross-origin calls denied",{status:403});
  if(Number(request.headers.get("Content-Length")||"0")>65536)return new Response("Body too large",{status:413});
  let principal;
  try{principal=await authenticatedPrincipal(request,env,auth);}catch{return unauthorized(env);}
  if(!principal)return unauthorized(env);
  if(!await limit(env,principal.actor))return new Response("Rate limit exceeded",{status:429});
  let raw:string;
  let parsed:any;
  try{
    raw=await request.text();
    if(raw.length>65536)throw Error("Body too large");
    parsed=JSON.parse(raw);
  }catch{
    return new Response(JSON.stringify(mcpError(null,-32700,"Invalid JSON")),{status:400,headers:RESPONSE_HEADERS});
  }
  // NATH-68: MCP-Protocol-Version picks the dialect. 2026-07-28 keeps its own strict decoder; anything
  // else is standard Streamable HTTP (initialize, then 2025-06-18 or 2025-11-25 in the header).
  if(request.headers.get("MCP-Protocol-Version")!==MCP_VERSION)return standardMcp(request,parsed,env,auth,principal);
  let body:any;
  try{
    body=decodeMcpRequest(request,parsed);
  }catch(e){
    return new Response(JSON.stringify(mcpError(null,-32600,"Invalid MCP request or unsupported protocol version")),
      {status:400,headers:RESPONSE_HEADERS});
  }
  const id=body.id;
  let result:any;
  if(body.method==="server/discover") {
    result={resultType:"complete",protocolVersion:MCP_VERSION,serverInfo:SERVER_INFO,
      capabilities:{tools:{listChanged:false}}};
  }else if(body.method==="tools/list"){
    result={resultType:"complete",tools:await listTools(env,principal)};
  }else if(body.method==="tools/call"){
    const name=body.params?.name;
    if(!knownTool(name)) {
      return Response.json(mcpError(id,-32601,"Unknown tool"),{headers:RESPONSE_HEADERS});
    }
    result=await callTool(name,body.params?.arguments,env,auth,principal);
  }else {
    return Response.json(mcpError(id,-32601,"Method not supported"),{headers:RESPONSE_HEADERS});
  }
  return Response.json(mcpResult(id,result),{headers:RESPONSE_HEADERS});
}

type Principal={actor:string;scopes:string[];sessionId:string|null};
const SERVER_INFO={name:"nathan-admin",version:"0.1.0"};
const knownTool=(name:unknown)=>typeof name==="string"&&[...READ_TOOLS,...WRITE_TOOLS].some(x=>x.name===name);
async function listTools(env:AuthEnv,principal:Principal){
  return [...READ_TOOLS,...(await checkWritePrivilege(env,principal)?WRITE_TOOLS:[])];
}
/** Runs one tool for either dialect; write tools are audited as before. Returns a 2026-style result. */
async function callTool(name:string,rawArgs:unknown,env:AuthEnv,auth:any,principal:Principal) {
  const args=(rawArgs && typeof rawArgs==="object" && !Array.isArray(rawArgs)) ? rawArgs as Record<string,any> : {};
  try{
    const out=await executeTool(name,args,env,auth,principal);
    if(isWriteTool(name))await audit(env,principal.actor,"mcp_write",name,"succeeded");
    return textContent(out);
  }catch(e){
    if(isWriteTool(name))await audit(env,principal.actor,"mcp_write",String(name),"failed");
    return {resultType:"complete",isError:true,content:[{type:"text",text:"Tool denied or failed: "+(e instanceof Error?e.message:"Unknown error")}]};
  }
}

/**
 * NATH-68: standard Streamable HTTP MCP (2025-06-18, 2025-11-25) for SDK clients such as T3 Code.
 * Runs after the same Origin check, body limit, bearer verification, administrator checks and rate
 * limit as the 2026 dialect, and calls the same tools with the same write gate, confirm strings and
 * audit. Stateless: no Mcp-Session-Id is issued, so each message carries its negotiated version.
 */
async function standardMcp(request:Request,parsed:unknown,env:AuthEnv,auth:any,principal:Principal) {
  let decoded:{kind:string;message:any;version:string};
  try{
    decoded=decodeStandardRequest(request,parsed);
  }catch{
    return new Response(JSON.stringify(mcpError(null,-32600,"Invalid MCP request or unsupported protocol version")),
      {status:400,headers:RESPONSE_HEADERS});
  }
  // Notifications (notifications/initialized, cancelled, ...) and responses: accepted, no body.
  if(decoded.kind!=="request")return new Response(null,{status:202,headers:{"Cache-Control":"no-store"}});
  const {message,version}=decoded;
  const id=message.id;
  const reply=(result:any)=>Response.json(mcpResult(id,result),{headers:{...RESPONSE_HEADERS,"MCP-Protocol-Version":version}});
  const fail=(code:number,text:string)=>Response.json(mcpError(id,code,text),{headers:{...RESPONSE_HEADERS,"MCP-Protocol-Version":version}});
  if(message.method==="initialize")return reply({
    protocolVersion:version,
    capabilities:{tools:{listChanged:false}},
    serverInfo:{...SERVER_INFO,title:"Nathan admin"},
    instructions:"Nathan identity provider administration. Read tools need nathan:read; write tools are listed only when this "+
      "deployment enables MCP writes and the token has nathan:admin with a live, stepped-up administrator session. "+
      "Every write needs its exact confirm string."
  });
  if(message.method==="ping")return reply({});
  if(message.method==="tools/list")return reply({tools:await listTools(env,principal)});
  if(message.method==="tools/call"){
    const name=message.params?.name;
    if(!knownTool(name))return fail(-32602,"Unknown tool");
    const {resultType:_,...result}=await callTool(name,message.params?.arguments,env,auth,principal);
    return reply(result);
  }
  return fail(-32601,"Method not supported");
}
