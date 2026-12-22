import { enableMcpServiceClient, type ApprovedStep } from "./agents/service-clients";
import { isText } from "../shared/security.mjs";
import { setRegisteredClientsOnly, createRegisteredClient, setRegisteredClientDisabled } from "./mcp-registered-clients";
import { z } from "zod";
import { browserOrigin, mayUseAdminSurface, type AuthEnv } from "./env";
import {createScimConnection, listScimConnections, setScimConnectionEnabled} from "./scim/admin";
import { importSealKey, sealPayload } from "../mcp/client-registration.mjs";
import { listClients, listApplications, listSso, listUsers, recentAudit,
  setApplicationEnabled, setOAuthClientDisabledWithMcp, audit } from "./admin-service";
import {loadVerifiedRealm,listRealmClients} from "./domain-realm";
import { readBoundedText } from "./bounded-body.mjs";
import { authenticatedMcpContext, canWriteMcp, type McpContext as VerifiedMcpContext } from "./mcp-context";
import { callMcpReadTool, readCatalog, readMcpResource, getMcpPrompt, completeMcpArgument, McpReadError,
  MCP_RESOURCES, MCP_RESOURCE_TEMPLATES, MCP_PROMPTS } from "./mcp-read-model";
import { dispatchMcpWork, workCapabilities, workTools, McpWorkError, type McpWorkNegotiation } from "./mcp-work";
import { EXTRA_EXTENSIONS, extraResourceDescriptors, readExtraResource, listMcpSkills, getMcpSkill, decorateUiTools } from "./mcp-extras";
import { CreationReconciliation, registerClient, updateRedirects, rotateSecret, deleteClient, createMachineClient, createSealedDirectoryClient } from "./mcp-clients";
// Inside this module a tool call's context always carries the MCP resource it arrived on.
import type { McpRequestContext as McpContext } from "./mcp-management";
import { syncCatalogTools, readAppAccess, listMcpResources, registerApp, syncAppRbac, grantRole, revokeRole, registerMcpResource, setMcpResourceEnabled, registerAudience } from "./mcp-access";
import { clientApprovalStatus } from "./client-approval";
import { JsonValue, JsonRecord, type Json, type JsonObject } from "./agents/json";
import { agentCaller } from "./agents/api";
import { agentTools, callAgentTool, type AgentPrincipal } from "./agents/mcp";
import { NATHAN_MCP_CLIENT_ID } from "./first-party-mcp-client";
import { executeMemberTool, MemberToolRefusal } from "./member-mcp-tools";
import { MEMBER_READ_TOOLS, MEMBER_WRITE_TOOLS, memberTool } from "../mcp/member-tools.mjs";
import { ADMIN_MCP_PATH, GROUP_OWNER_MCP_SCOPE, MCP_METADATA_PATH, MCP_PATH, MEMBER_MCP_SCOPE,
  adminOnlyMcpResource, legacyMcpResource, roleMcpEnabled, siteMcpEnabled } from "./mcp-endpoints";
import { applyGroupOperation, groupDetail, listGenerators, listGroups, previewRule } from "./groups/service";
import { MCP_VERSION, STANDARD_MCP_VERSIONS, READ_TOOLS, WRITE_TOOLS, isWriteTool,
  requiredConfirm, decodeMcpRequest, decodeStandardRequest, McpProtocolError, mcpResult, mcpError, textContent } from "../mcp/protocol.mjs";

const RESPONSE_HEADERS={
  "Content-Type":"application/json; charset=utf-8",
  "Cache-Control":"no-store",
  "X-Content-Type-Options":"nosniff",
  "Referrer-Policy":"no-referrer"
};

function issuer(env:AuthEnv){return new URL(env.NATHAN_ISSUER).origin+"/api/auth";}

function resource(env:AuthEnv){return siteMcpEnabled(env)?adminOnlyMcpResource(env):legacyMcpResource(env);}
/**
 * NATH-68: the scopes a standard MCP client asks for. The MCP SDK (SEP-835) takes the 401 challenge's
 * `scope`, else these scopes_supported, and only then its own configured scopes, so advertising only
 * nathan:read left SDK clients such as T3 Code read-only and without refresh tokens. offline_access
 * yields a refresh token only for clients allowed the refresh_token grant; nathan-mcp is not.
 */
const ADVERTISED_SCOPES=["nathan:read","nathan:admin","offline_access"];
const MEMBER_ADVERTISED_SCOPES=[MEMBER_MCP_SCOPE, "offline_access"];
const allowsMembers=(env:AuthEnv,path:string)=>path===MCP_PATH&&roleMcpEnabled(env);

function authorizedMetadata(env:AuthEnv,path:string) {
  return {
    resource:new URL(env.NATHAN_ISSUER).origin+path,authorization_servers:[issuer(env)],
    scopes_supported:allowsMembers(env,path)?[...MEMBER_ADVERTISED_SCOPES,GROUP_OWNER_MCP_SCOPE,
      ...(mayUseAdminSurface(env)?ADVERTISED_SCOPES.slice(0,2):[])]:ADVERTISED_SCOPES,
    bearer_methods_supported:["header"]
  };
}

export function protectedResourceMetadata(env:AuthEnv,path=MCP_PATH) {
  return Response.json(authorizedMetadata(env,path),{headers:RESPONSE_HEADERS});
}

function unauthorized(env:AuthEnv,path:string) {
  const metadataPath=path===ADMIN_MCP_PATH?MCP_METADATA_PATH+ADMIN_MCP_PATH:MCP_METADATA_PATH;
  const scopes=allowsMembers(env,path)?MEMBER_ADVERTISED_SCOPES:ADVERTISED_SCOPES;
  return new Response(JSON.stringify({error:"authorization_required"}),{
    status:401,headers:{...RESPONSE_HEADERS,
      "WWW-Authenticate":'Bearer resource_metadata="'+new URL(env.NATHAN_ISSUER).origin+metadataPath+'", scope="'+scopes.join(" ")+'"'}
  });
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

async function executeTool(name:string,args:ReturnType<typeof toolInput>,env:AuthEnv,auth:any,principal:McpContext,approvedStep?:ApprovedStep) {
  if(name==="nathan_status")return {
    issuer:issuer(env),resource:principal.resource ?? resource(env),
    features:{oidc:true,mcp:MCP_VERSION,mcpStandardVersions:[...STANDARD_MCP_VERSIONS],enterpriseSso:env.ENTERPRISE_SSO==="true"},
    mcpWritesEnabled:env.NATHAN_MCP_WRITE_ENABLED==="true"
  };
  const read = await callMcpReadTool(name,args,env,principal);
  if(read!==null)return read;
  if(name==="nathan_clients_list")return {clients:await listClients(env)};
  if(name==="nathan_users_list")return {users:await listUsers(env)};
  if(name==="nathan_realm_status")return {realm:await loadVerifiedRealm(env)};
  if(name==="nathan_realm_clients_list")return await listRealmClients(env);
  if(name==="nathan_apps_list")return {applications:await listApplications(env)};
  if(name==="nathan_sso_list")return {providers:await listSso(env)};
  if(name==="nathan_scim_list")return {connections:await listScimConnections(env)};
  if(name==="nathan_audit_recent")return {events:await recentAudit(env)};
  if(name==="nathan_app_access_get")return readAppAccess(env,args);
  if(name==="nathan_mcp_resources_list")return listMcpResources(env);

  if(name==="nathan_mcp_catalog_preview")return syncCatalogTools(env,principal,args,false);
  if(name==="nathan_client_approval_status")return clientApprovalStatus(env,args.clientId);
  // NATH-65: the MCP principal is a stepped-up Nathan administrator (authenticatedPrincipal).
  const admin={userId:principal.actor,admin:true};
  if(name==="nathan_groups_list")return listGroups(env,admin,{search:args.search,kind:args.kind,attention:args.attention===true});
  if(name==="nathan_group_get")return groupDetail(env,admin,args.group,{offset:Number(args.offset??0),search:args.search});
  if(name==="nathan_group_preview")return previewRule(env,admin,{group:args.group,rule:args.rule});
  if(name==="nathan_group_generators_list")return listGenerators(env);
  if(isWriteTool(name)){
    if(!await canWriteMcp(env,principal))throw Error("Write tools require explicit server enablement, nathan:admin scope and a live session");
    if(args.confirm!==requiredConfirm(name,args))throw Error("Explicit confirmation string does not match requested change");
    if(name==="nathan_app_set_enabled"){
      if(typeof args.enabled!=="boolean")throw Error("Invalid enabled flag");
      return setApplicationEnabled(env,args.id,args.enabled,principal.actor);
    }

    if(name==="nathan_client_set_disabled"){
      if(typeof args.disabled!=="boolean")throw Error("Invalid disabled flag");

      if(!args.disabled){
        const enabled=await enableMcpServiceClient(env,args.clientId,principal.actor,approvedStep);

        if(enabled)return enabled;
      }

      return setOAuthClientDisabledWithMcp(env,args.clientId,args.disabled,principal.actor,principal.clientId);
    }

    if(name==="nathan_scim_create"){
      const {key,thumbprint}=await importSealKey(args.sealTo);

      return createScimConnection(env,args,principal.actor,async (token,id)=>({
        keyThumbprint:thumbprint,
        sealed:await sealPayload(key,thumbprint,{
          v:1,purpose:"scim",origin:new URL(env.NATHAN_ISSUER).origin,id,bearerToken:token
        })
      }));
    }

    if(name==="nathan_scim_set_enabled")return setScimConnectionEnabled(env,args,principal.actor);
    // NATH-57: client registration with sealed secret delivery (./mcp-clients.ts).
    if(name==="nathan_client_register")return registerClient(env,auth,principal,args);
    if(name==="nathan_client_update_redirects")return updateRedirects(env,principal,args);
    if(name==="nathan_client_rotate_secret")return rotateSecret(env,principal,args);
    if(name==="nathan_client_delete")return deleteClient(env,principal,args);
    // App access as code (./mcp-access.ts): Studio's services and request schemas.
    if(name==="nathan_app_register")return registerApp(env,args,principal.actor);
    if(name==="nathan_app_rbac_sync")return syncAppRbac(env,args,principal.actor);
    if(name==="nathan_role_grant")return grantRole(env,args,principal.actor);
    if(name==="nathan_role_revoke")return revokeRole(env,args,principal.actor);

    if(name==="nathan_mcp_catalog_publish")return syncCatalogTools(env,principal,args,true);
    if(name==="nathan_mcp_resource_register")return registerMcpResource(env,args,principal.actor);
    if(name==="nathan_mcp_resource_set_enabled")return setMcpResourceEnabled(env,args,principal.actor);
    if(name==="nathan_token_audience_register")return registerAudience(env,auth,principal,args);
    // Migration 0066: servers that accept only administrator-registered clients (./mcp-registered-clients.ts).

    if(name==="nathan_mcp_resource_set_registered_only")return setRegisteredClientsOnly(env,args,principal.actor,principal.clientId);

    if(name==="nathan_mcp_registered_client_create")return createRegisteredClient(env,args,principal.actor);

    if(name==="nathan_mcp_registered_client_set_disabled")return setRegisteredClientDisabled(env,args,principal.actor,principal.clientId);

    if(name==="nathan_directory_client_create")return createSealedDirectoryClient(env,auth,principal,args);
    if(name==="nathan_machine_client_create")return createMachineClient(env,auth,principal,args);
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
const SERVER_INFO={name:"io.github.gmackie/nathan",version:"0.1.0",title:"Nathan / People"};
const CORE_CAPABILITIES={tools:{},resources:{},prompts:{},completions:{}};
const LEGACY_CAPABILITIES={tools:{listChanged:false},resources:{listChanged:false,subscribe:false},prompts:{listChanged:false},completions:{}};
const cache = <T extends object>(result:T)=>({resultType:"complete" as const,...result,ttlMs:0,cacheScope:"private" as const});
const capabilities=(env:AuthEnv)=>({...CORE_CAPABILITIES,extensions:{...EXTRA_EXTENSIONS,...workCapabilities(env).extensions}});
const definitions=(env:AuthEnv)=>[...READ_TOOLS,...WRITE_TOOLS,...workTools(env)];
const knownTool=(env:AuthEnv,name:unknown)=>typeof name==="string"&&definitions(env).some(tool=>tool.name===name);
const schemaCache=new Map<string,z.ZodType>();
function toolInput(env:AuthEnv,name:string,args:unknown):Record<string,any>{
  const tool=definitions(env).find(value=>value.name===name);
  if(!tool)throw new McpReadError("Unknown tool");
  let schema=schemaCache.get(name);
  if(!schema){schema=z.fromJSONSchema(tool.inputSchema as Parameters<typeof z.fromJSONSchema>[0]);schemaCache.set(name,schema);}
  const checked=schema.safeParse(args??{});
  if(!checked.success)throw new McpReadError("Tool arguments do not match its advertised schema");
  return checked.data as Record<string,any>;
}

/**
 * The per-tool switch an administrator sets in Identity Studio (migration 0059). A row switches a
 * tool off; there is no row that switches one on, so the switch only ever subtracts from what the
 * deployment allows (NATHAN_MCP_WRITE_ENABLED, NATHAN_MCP_TASKS_ENABLED, NATHAN_MCP_EVENTS_ENABLED).
 * If it cannot be read, the caller fails: an unreadable switch never counts as "on".
 */
async function switchedOffTools(env:AuthEnv):Promise<Set<string>>{
  const rows=await env.DB.prepare("SELECT name FROM nathan_mcp_admin_tool_settings WHERE off=1 LIMIT 500").all<{name:string}>();

  return new Set((rows.results??[]).map(row=>row.name));
}

/** Validates a tool's arguments against its advertised input schema (agent plans, ./agents/plan-steps.ts). */
export const checkToolInput=(env:AuthEnv,name:string,args:JsonObject):JsonObject=>toolInput(env,name,args);

/**
 * Runs one step of an approved agent plan (./agents/approve.ts) exactly as an MCP write: same
 * Studio switch, deployment write gate, confirm string, services and audit. `principal` is the
 * approving administrator's passkey-verified browser session, never the agent.
 */
export async function runPlanStep(name:string,args:JsonObject,env:AuthEnv,auth:any,principal:McpContext,step:ApprovedStep,
  checkpoint?:(result:Json)=>Promise<void>):Promise<Json>{
  const target=name+" plan="+step.planId+" "+principal.clientId+" index="+step.index+" fingerprint="+step.fingerprint;

  if((await switchedOffTools(env)).has(name)){
    await audit(env,principal.actor,"mcp_write",target,"refused_switched_off").catch(()=>{});
    throw Error("Tool switched off in Identity Studio");
  }

  let result:Json;

  try{
    const out=await executeTool(name,toolInput(env,name,args),env,auth,principal,step);
    result=JsonValue.parse(JSON.parse(JSON.stringify(out??null)));
  }catch(error){
    const outcome=error instanceof CreationReconciliation?"reconciliation_required":"failed_agent_plan";
    await audit(env,principal.actor,"mcp_write",target,outcome).catch(()=>{});

    throw error;
  }

  // A completed service call cannot be retried as a failed mutation just
  // because its separate plan audit failed. Keep the result and stop the plan.
  try{
    const stopped=JsonRecord.safeParse(result).data?.approvalRequired===true;

    if(!stopped)await checkpoint?.(result);
    await audit(env,principal.actor,"mcp_write",target,stopped?"stopped_agent_plan":"succeeded_agent_plan");

    return result;
  }catch(error){
    await audit(env,principal.actor,"mcp_write",target,"reconciliation_required").catch(()=>{});

    throw error;
  }
}

/** Every tool this server implements, including optional ones the deployment has disabled. */
const implementedTools=(env:AuthEnv)=>[...READ_TOOLS,...WRITE_TOOLS,...workTools({...env,NATHAN_MCP_TASKS_ENABLED:"true"})];

export const adminToolConfirmations={
  off:(name:string)=>"CONFIRM SWITCH OFF MCP TOOL "+name,
  restore:(name:string)=>"CONFIRM RESTORE MCP TOOL "+name
};

export const ADMIN_TOOL_OPERATIONS=["tool.off","tool.restore"] as const;

/**
 * Identity Studio: switch one admin MCP tool off, or remove that switch. Removing it returns the
 * tool to what the deployment allows and nothing more. The caller (the Studio API router) has
 * verified an enrolled, stepped-up administrator and same-origin JSON. Every outcome is audited.
 */
export async function applyAdminToolSwitch(env:AuthEnv,body:any,actor:string){
  const op=body?.op, name=isText(body?.name)?body.name:"";
  const target=name.replace(/[\x00-\x1f\x7f]/g,"").slice(0,128)||"-";

  const refuse=async(message:string):Promise<never>=>{
    await audit(env,actor,op==="tool.off"?"mcp_admin_tool_off":op==="tool.restore"?"mcp_admin_tool_restore":"mcp_admin_tool_unknown",target,"rejected").catch(()=>{});
    throw Error(message);
  };

  if(!ADMIN_TOOL_OPERATIONS.includes(op))return refuse("Unknown admin MCP tool operation");

  if(!implementedTools(env).some(tool=>tool.name===name))return refuse("Unknown tool");
  const off=op==="tool.off";

  if(body.confirm!==(off?adminToolConfirmations.off(name):adminToolConfirmations.restore(name)))return refuse("Explicit confirmation required");
  const action=off?"mcp_admin_tool_off":"mcp_admin_tool_restore";

  try{
    await env.DB.batch([
      off?env.DB.prepare("INSERT INTO nathan_mcp_admin_tool_settings(name,off,updated_by) VALUES (?,1,?) "+
          "ON CONFLICT(name) DO UPDATE SET updated_by=excluded.updated_by,updated_at=unixepoch()").bind(name,actor)
        :env.DB.prepare("DELETE FROM nathan_mcp_admin_tool_settings WHERE name=?").bind(name),
      env.DB.prepare("INSERT INTO nathan_security_audit(id,actor,action,target,outcome) VALUES (?,?,?,?,?)").bind(crypto.randomUUID(),actor,action,name,"succeeded")
    ]);
  }catch(error){await audit(env,actor,action,name,"failed").catch(()=>{});throw error;}

  const deploymentAllows=isWriteTool(name)?env.NATHAN_MCP_WRITE_ENABLED==="true":name!=="nathan_approval_watch"||env.NATHAN_MCP_TASKS_ENABLED==="true";

  return {name,switchedOff:off,deploymentAllows,
    note:off?"The tool is no longer listed and refuses calls":deploymentAllows
      ?"The tool is back to what the deployment allows":"The deployment still disables this tool; Identity Studio cannot enable it"};
}

type Principal = McpContext | AgentPrincipal;

const sessionWrites = (env: AuthEnv, context: VerifiedMcpContext) =>
  env.NATHAN_MCP_REQUIRE_AGENT_PLANS !== "true" && canWriteMcp(env, context);

async function listTools(env:AuthEnv,principal:McpContext,clientCapabilities:unknown={}){
  const off=await switchedOffTools(env);

  return decorateUiTools([...READ_TOOLS,...(await sessionWrites(env,principal)?WRITE_TOOLS:[]),...workTools(env)].filter(tool=>!off.has(tool.name)),clientCapabilities);
}

async function memberTools(env:AuthEnv,principal:VerifiedMcpContext){
  if(!principal.memberTools)return [];

  if(env.NATHAN_MCP_WRITE_ENABLED!=="true"||!principal.scopes.includes(GROUP_OWNER_MCP_SCOPE))return [...MEMBER_READ_TOOLS];
  const owns=await env.DB.prepare("SELECT 1 FROM nathan_group_owners WHERE user_id=? LIMIT 1").bind(principal.actor).first();

  return owns?[...MEMBER_READ_TOOLS,...MEMBER_WRITE_TOOLS]:[...MEMBER_READ_TOOLS];
}

/** Truthful caller-specific inventory for Studio and nathan://server; no credential or session details. */
export async function mcpServerInventory(env:AuthEnv,context:VerifiedMcpContext,source:"oauth"|"browser"="oauth"){
  // Verified Studio ingress does not make issuer-host MCP available in shared Access mode.
  const available=env.NATHAN_ADMIN_ORIGIN===undefined&&mayUseAdminSurface(env),writes=available&&await sessionWrites(env,context);
  // Inventory includes implemented but disabled observation work; tools/list remains flag-gated.
  const all=implementedTools(env),off=await switchedOffTools(env);

  // The deployment is the ceiling: its reason is reported first, and the Studio switch only subtracts.
  const deploymentReason=(name:string)=>!available?"Issuer MCP is unavailable in shared Cloudflare Access mode"
    :name==="nathan_approval_watch"&&env.NATHAN_MCP_TASKS_ENABLED!=="true"?"Optional observation tasks are disabled by the operator"
    :isWriteTool(name)&&env.NATHAN_MCP_REQUIRE_AGENT_PLANS==="true"?"Administrator MCP writes require an approved agent plan"
    :isWriteTool(name)&&!writes?"Requires enabled MCP writes, nathan:admin and a live administrator session":null;
  return {
    serverInfo:SERVER_INFO,endpoint:resource(env),adminEndpoint:adminOnlyMcpResource(env),protocolVersions:[MCP_VERSION,...STANDARD_MCP_VERSIONS],
    transport:{type:"streamable-http",stateless:true,json:true,sse:false},
    available,access:{kind:"nathan-admin",actor:context.actor,clientId:source==="oauth"?context.clientId:null,source,
      authorizationExpiresAt:context.expiresAt,writeEnabled:env.NATHAN_MCP_WRITE_ENABLED==="true",writesAvailable:writes,
      ...(source==="browser"?{note:"This read-only Studio view has no delegated OAuth write scope. A connected MCP client needs its own authorized token."}:{}),
      humanApproval:"Nathan browser with current authorization and recent passkey verification"},
    capabilities:available?capabilities(env):{},
    tools:all.map(tool=>{
      const reason=deploymentReason(tool.name),switchedOff=off.has(tool.name);

      return {...tool,available:reason===null&&!switchedOff,switchedOff,
        ...(reason!==null?{unavailableReason:reason}:switchedOff?{unavailableReason:"Switched off in Identity Studio"}:{})};
    }),
    // What Identity Studio can and cannot change about this server's tools.
    toolSwitches:{settable:"off-only",switchedOff:[...off].filter(name=>all.some(tool=>tool.name===name)).sort(),
      deployment:{writes:env.NATHAN_MCP_WRITE_ENABLED==="true",tasks:env.NATHAN_MCP_TASKS_ENABLED==="true",events:env.NATHAN_MCP_EVENTS_ENABLED==="true"},
      note:"Identity Studio can switch a tool off. Writes, tasks and events are deployment settings and are never enabled from Studio."},
    resources:[...MCP_RESOURCES,...extraResourceDescriptors()],resourceTemplates:[...MCP_RESOURCE_TEMPLATES],prompts:[...MCP_PROMPTS],
    extensions:[
      {id:"io.modelcontextprotocol/ui",enabled:available,requiresClientCapability:true},
      {id:"io.modelcontextprotocol/skills",enabled:available,requiresClientCapability:false},
      {id:"io.modelcontextprotocol/tasks",enabled:available&&env.NATHAN_MCP_TASKS_ENABLED==="true",beta:true,observationOnly:true,requiresClientCapability:true},
      {id:"io.modelcontextprotocol/events",enabled:available&&env.NATHAN_MCP_EVENTS_ENABLED==="true",beta:true,delivery:["poll"],requiresClientCapability:true}
    ],
    remoteAuthorizationRegistry:"/studio/api/v1/mcp"
  };
}

/** One execution path for both wire versions. Private OA commands are deliberately absent. */
async function callTool(name:string,rawArgs:unknown,params:any,env:AuthEnv,auth:any,principal:McpContext,negotiation:McpWorkNegotiation){
  try{
    const args=toolInput(env,name,rawArgs);
    const work=await dispatchMcpWork(env,principal,"tools/call",{...params,name,arguments:args},negotiation);
    if(work!==null)return work;
    const out=await executeTool(name,args,env,auth,principal);
    // NATH-68 review N3: asking to enable a Studio-only client only creates an approval request.
    const approvalOnly=typeof out==="object"&&out!==null&&(out as {approvalRequired?:unknown}).approvalRequired===true;
    if(isWriteTool(name))await audit(env,principal.actor,"mcp_write",name,approvalOnly?"approval_requested":"succeeded");
    return textContent(out);
  }catch(error){
    if(error instanceof McpWorkError)throw error;
    if(isWriteTool(name))await audit(env,principal.actor,"mcp_write",name,"failed");
    return {resultType:"complete",isError:true,content:[{type:"text",text:"Tool denied or failed: "+
      (error instanceof Error?error.message.slice(0,500):"Unknown error")}]};
  }
}
const withoutMeta=(params:any)=>{
  if(!params||typeof params!=="object"||Array.isArray(params))return {};
  const {_meta,...rest}=params;return rest;
};

/** Returns a current-protocol result; legacy adaptation is explicit at the response boundary. */
async function dispatchMcp(method:string,params:any,env:AuthEnv,auth:any,principal:Principal,negotiation:McpWorkNegotiation):Promise<any>{
  const input=withoutMeta(params);

  if(method==="server/discover"){
    if(Object.keys(input).length)throw new McpReadError("Discovery accepts only request metadata");

    return cache({supportedVersions:[MCP_VERSION,...STANDARD_MCP_VERSIONS],capabilities:"principal_kind" in principal || principal.memberOnly?{tools:{}}:capabilities(env),
      _meta:{"io.modelcontextprotocol/serverInfo":SERVER_INFO}});
  }

  if ("principal_kind" in principal) {
    if (method === "tools/call") return callAgentTool(env, principal, input);

    if (method !== "tools/list") throw new McpReadError("Method not supported", -32601);

    if (Object.keys(input).length) throw new McpReadError("Agent tool listing accepts only metadata");

    return cache({ tools: agentTools(env) });
  }

  if(method==="tools/list"){
    if(input.cursor!==undefined)throw new McpReadError("This bounded tool catalog has no continuation cursor");
    const members=await memberTools(env,principal);

    return cache({tools:principal.memberOnly?members:[...await listTools(env,principal,negotiation.clientCapabilities),...members]});
  }

  if(method==="tools/call"){
    if(principal.memberTools&&memberTool(input.name)){
      if(!(await memberTools(env,principal)).some(tool=>tool.name===input.name))throw new McpReadError("Unknown tool");

      try{
        return textContent(await executeMemberTool(env,{userId:principal.actor,sessionId:principal.sessionId},input.name,input.arguments));
      }catch(error){
        const message=error instanceof MemberToolRefusal?error.message:"Member tool unavailable";

        return {resultType:"complete",isError:true,content:[{type:"text",text:message}]};
      }
    }

    if(principal.memberOnly)throw new McpReadError("Unknown tool");

    if(!knownTool(env,input.name))throw new McpReadError("Unknown tool");

    if (env.NATHAN_MCP_REQUIRE_AGENT_PLANS === "true" && isWriteTool(input.name)) {
      await audit(env, principal.actor, "mcp_write", input.name, "refused_agent_plan_required");

      throw new McpReadError("Administrator MCP writes require an approved agent plan");
    }

    // Refused before any argument is read or any work starts (migration 0059).
    if((await switchedOffTools(env)).has(input.name)){
      if(isWriteTool(input.name))await audit(env,principal.actor,"mcp_write",input.name,"refused_switched_off").catch(()=>{});
      throw new McpReadError("Tool switched off in Identity Studio");
    }

    if(input.arguments!==undefined&&(!input.arguments||typeof input.arguments!=="object"||Array.isArray(input.arguments)))
      throw new McpReadError("Tool arguments must be an object");

    return callTool(input.name,input.arguments,params,env,auth,principal,negotiation);
  }

  if(principal.memberOnly)throw new McpReadError("Method not supported",-32601);
  if(method==="resources/list"){
    const result=readCatalog("resources",input);
    return {...result,resources:[...MCP_RESOURCES,...extraResourceDescriptors()]};
  }
  if(method==="resources/templates/list")return readCatalog("templates",input);
  if(method==="resources/read"){
    if(typeof input.uri!=="string"||Object.keys(input).some(key=>key!=="uri"))throw new McpReadError("Invalid resource parameters");
    return await readExtraResource(input.uri,browserOrigin(env))??readMcpResource(env,principal,input,()=>mcpServerInventory(env,principal));
  }
  if(method==="prompts/list")return readCatalog("prompts",input);
  if(method==="prompts/get")return getMcpPrompt(env,principal,input);
  if(method==="completion/complete")return completeMcpArgument(env,input);
  if(method==="skills/list"||method==="skills/get"){
    if(negotiation.protocolVersion!==MCP_VERSION)throw new McpReadError("Method not supported",-32601);
    try{return method==="skills/list"?await listMcpSkills(input):await getMcpSkill(input);}
    catch{throw new McpReadError("Invalid skill request");}
  }
  const work=await dispatchMcpWork(env,principal,method,params,negotiation);
  if(work!==null)return work;
  throw new McpReadError("Method not supported",-32601);
}
function protocolError(id:string|number|null,error:unknown,modern=false){
  const known=error instanceof McpReadError||error instanceof McpWorkError||error instanceof McpProtocolError;
  const code=known?error.code:-32603;
  const response=mcpError(id,modern&&code===-32002?-32602:code,known?error.message:"MCP operation unavailable");
  const data=(error instanceof McpWorkError||error instanceof McpProtocolError)?error.data:undefined;
  const result={...response,error:{...response.error,...(data?{data}:{})}};
  if(modern&&id===null){const {id:unused,...withoutId}=result;return withoutId;}
  return result;
}
const messageId=(value:any):string|number|null=>(typeof value?.id==="string"&&value.id.length>0&&value.id.length<=200)||Number.isSafeInteger(value?.id)?value.id:null;
const modernStatus=(error:unknown)=>{
  const code=error instanceof McpReadError||error instanceof McpWorkError||error instanceof McpProtocolError?error.code:-32603;

  return code===-32601?404:[-32020,-32021,-32022].includes(code)?400:200;
};

export async function handleMcp(request:Request,env:AuthEnv,auth:any){
  const path=new URL(request.url).pathname;

  if(path!==ADMIN_MCP_PATH&&(path!==MCP_PATH||siteMcpEnabled(env)))return new Response(null,{status:404});
  const byRole=allowsMembers(env,path);

  // Public issuer access never substitutes for the verified management ingress.
  if(!byRole&&!mayUseAdminSurface(env))return Response.json({error:"The admin MCP is disabled on a shared issuer with Cloudflare Access"},{status:403,headers:RESPONSE_HEADERS});

  if(request.method!=="POST")return new Response(null,{status:405,headers:{Allow:"POST"}});
  const source=request.headers.get("Origin");

  if(source&&source!==new URL(env.NATHAN_ISSUER).origin)return new Response("Cross-origin calls denied",{status:403});
  const audience = new URL(env.NATHAN_ISSUER).origin + path;
  let principal: Principal;

  if (request.headers.get("Authorization")?.startsWith("DPoP ")) {
    const agent = await agentCaller(request, env, audience);

    if (agent instanceof Response) return agent;

    principal = { principal_kind: "agent", agent };
  } else {
    const human = await authenticatedMcpContext(request, env, auth, audience, byRole).catch(() => null);

    if (!human || (env.NATHAN_MCP_REQUIRE_AGENT_PLANS === "true" && human.clientId === NATHAN_MCP_CLIENT_ID)) return unauthorized(env, path);

    if (!await limit(env, human.actor)) return new Response("Rate limit exceeded", { status: 429 });

    principal = { ...human, resource: audience };
  }
  let parsed:any;
  try{
    const raw=await readBoundedText(request,65536);
    if(raw===null)return new Response("Body too large",{status:413,headers:RESPONSE_HEADERS});
    parsed=JSON.parse(raw);
  }catch{return Response.json(protocolError(null,new McpProtocolError(-32700,"Invalid JSON"),request.headers.get("MCP-Protocol-Version")===MCP_VERSION),{status:400,headers:RESPONSE_HEADERS});}
  const version=request.headers.get("MCP-Protocol-Version"),metaVersion=parsed?.params?._meta?.["io.modelcontextprotocol/protocolVersion"];
  if(version!==MCP_VERSION&&metaVersion===undefined){
    if(parsed?.method==="initialize"||(version!==null&&STANDARD_MCP_VERSIONS.includes(version)))return standardMcp(request,parsed,env,auth,principal);
    const error=version?new McpProtocolError(-32022,"Unsupported MCP protocol version",{supported:[MCP_VERSION,...STANDARD_MCP_VERSIONS],requested:version})
      :new McpProtocolError(-32020,"Missing MCP-Protocol-Version header");
    return Response.json(protocolError(messageId(parsed),error,true),{status:400,headers:RESPONSE_HEADERS});
  }
  let body:any;
  try{body=decodeMcpRequest(request,parsed);}
  catch(error){return Response.json(protocolError(messageId(parsed),error,true),{status:400,headers:RESPONSE_HEADERS});}
  const negotiation:McpWorkNegotiation={protocolVersion:MCP_VERSION,clientCapabilities:body.params._meta["io.modelcontextprotocol/clientCapabilities"]};
  try{return Response.json(mcpResult(body.id,await dispatchMcp(body.method,body.params,env,auth,principal,negotiation)),{headers:RESPONSE_HEADERS});}
  catch(error){return Response.json(protocolError(body.id,error,true),{status:modernStatus(error),headers:RESPONSE_HEADERS});}
}

/** NATH-68 compatibility stays stateless and shares the same live principal and native services. */
async function standardMcp(request:Request,parsed:Json,env:AuthEnv,auth:any,principal:Principal){
  let decoded:{kind:string;message:any;version:string};
  try{decoded=decodeStandardRequest(request,parsed);}
  catch{return Response.json(mcpError(null,-32600,"Invalid MCP request or unsupported protocol version"),{status:400,headers:RESPONSE_HEADERS});}

  if(decoded.kind!=="request")return new Response(null,{status:202,headers:{"Cache-Control":"no-store"}});
  const {message,version}=decoded;
  const headers={...RESPONSE_HEADERS,"MCP-Protocol-Version":version};
  const reply=(result:any)=>Response.json(mcpResult(message.id,result),{headers});

  if (message.method === "initialize") {
    const agent = "principal_kind" in principal;
    const member = !agent && principal.memberOnly;

    return reply({
      protocolVersion: version, capabilities: agent || member ? { tools: { listChanged: false } } : LEGACY_CAPABILITIES,
      serverInfo: SERVER_INFO,
      instructions: agent ? "Submit a plan for a person to approve. You can check your own identity and plan receipts." :
        member ? "Nathan People directory and your groups. Group membership changes require current ownership, a recent passkey check and an exact confirmation." :
        env.NATHAN_MCP_REQUIRE_AGENT_PLANS === "true" ? "Administrator MCP writes require an approved agent plan." :
        "Nathan identity administration and authorized People reads. Write tools require enabled MCP writes, nathan:admin and a live administrator session, with an exact confirmation. Open Approval decisions and application require the Nathan browser workflow. Beta Tasks and Events use the separate 2026 extensions; this legacy transport does not negotiate them."
    });
  }
  if(message.method==="ping")return reply({});
  if(message.method==="server/discover"||message.method.startsWith("tasks/")||message.method.startsWith("events/")||message.method.startsWith("skills/"))
    return Response.json(mcpError(message.id,-32601,"Method not supported"),{headers});
  try{
    const result=await dispatchMcp(message.method,message.params,env,auth,principal,{protocolVersion:version});
    const {resultType,ttlMs,cacheScope,...legacy}=result;
    return reply(legacy);
  }catch(error){return Response.json(protocolError(message.id,error),{headers});}
}
