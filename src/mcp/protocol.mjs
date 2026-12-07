/**
 * Stateless MCP request validation for Nathan's admin MCP server (/mcp).
 *
 * Two dialects share one endpoint, picked by the MCP-Protocol-Version header:
 * - 2026-07-28 (MCP_VERSION): `server/discover`, Mcp-Method/Mcp-Name headers and per-request _meta.
 * - NATH-68, standard Streamable HTTP (STANDARD_MCP_VERSIONS) as the official SDKs speak it, e.g.
 *   T3 Code: `initialize` negotiates a version, then every message carries that version in the
 *   header. Nathan stays stateless: no Mcp-Session-Id, no SSE stream (GET is 405), and one JSON-RPC
 *   message per POST (batches were removed in 2025-06-18).
 */
export const MCP_VERSION = "2026-07-28";
/** Newest first. A client asking for anything else in `initialize` is offered the newest. */
export const STANDARD_MCP_VERSIONS = Object.freeze(["2025-11-25", "2025-06-18"]);
export const LATEST_STANDARD_MCP_VERSION = STANDARD_MCP_VERSIONS[0];
export const READ_TOOLS = Object.freeze([
  { name: "nathan_status", title: "Nathan status", description: "Read issuer capabilities and configured providers", inputSchema: { type:"object", properties:{}, additionalProperties:false }, annotations:{readOnlyHint:true} },
  { name: "nathan_clients_list", title: "OIDC clients", description: "List OIDC clients without secrets", inputSchema: {type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_users_list", title:"Users", description:"Read recent identity accounts without credentials", inputSchema:{type:"object",properties:{},additionalProperties:false}, annotations:{readOnlyHint:true} },
  { name: "nathan_realm_status", title: "Domain-wide SSO", description: "Read verified base domain, central issuer and coverage", inputSchema:{type:"object",properties:{},additionalProperties:false}, annotations:{readOnlyHint:true} },
  { name: "nathan_realm_clients_list", title: "Registered domain clients", description: "List approved, exact-host OIDC clients without secrets", inputSchema:{type:"object",properties:{},additionalProperties:false}, annotations:{readOnlyHint:true} },
  { name: "nathan_apps_list", title: "Protected applications", description: "List configured gateways and authorization policies", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_scim_list", title:"SCIM directory connections", description:"List staged directory connections without bearer tokens", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_sso_list", title: "Enterprise SSO", description: "List upstream OIDC/SAML registrations with secrets redacted", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_audit_recent", title: "Recent security events", description: "List the last 75 security audit events", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  // NATH-65: group management (src/auth/groups/service.ts, docs/groups.md).
  { name: "nathan_groups_list", title: "Groups", description: "List groups with kind (static, rule, generated), state (active or frozen), members, grants, primary owner and attestation status. attention=true lists only groups that need action: frozen, attestation due or overdue, without an owner, or orphaned.",
    inputSchema:{type:"object",properties:{search:{type:"string",maxLength:100},kind:{type:"string",enum:["static","rule","generated"]},attention:{type:"boolean"}},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_group_get", title: "Group detail", description: "Read one group: its rule in words, owners, members (100 per page, offset), overrides, a change held by a freeze, attestation history and role grants.",
    inputSchema:{type:"object",properties:{group:{type:"string"},offset:{type:"integer",minimum:0},search:{type:"string",maxLength:100}},required:["group"],additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_group_preview", title: "Preview a group rule", description: "Show who a rule matches and, for an existing group, who it would add and remove and whether the change would freeze the group (more than 25% and at least 5 people). Changes nothing.",
    inputSchema:{type:"object",properties:{group:{type:"string"},rule:{type:"object",description:"Group rule (JSON). One of: {all:[...]}, {any:[...]}, {not:rule}, {match:{attribute:costCenter|department|division|organization|employeeNumber|title|employeeType|level, op:eq|neq|in|exists, value}}, {level:{gte?,lte?}} (level ladder ranks), {reportsTo:{email or user, depth:direct|all}}, {isManager:true|false}. Text matches ignore case."}},required:["rule"],additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_group_generators_list", title: "Group generators", description: "List generators (one group per attribute value, or per manager) with their filters, owners and group counts.",
    inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} }
]);
export const WRITE_TOOLS = Object.freeze([
  { name:"nathan_app_set_enabled",title:"Enable/disable protected application",description:"Change application policy after explicit confirmation", inputSchema:{type:"object",properties:{id:{type:"string"},enabled:{type:"boolean"},confirm:{type:"string"}},required:["id","enabled","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_client_set_disabled",title:"Enable/disable OAuth client",description:"Change an OAuth client's disabled state after explicit confirmation",inputSchema:{type:"object",properties:{clientId:{type:"string"},disabled:{type:"boolean"},confirm:{type:"string"}},required:["clientId","disabled","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  // NATH-57: client registration with sealed secret delivery (src/auth/mcp-clients.ts, docs/mcp.md).
  { name:"nathan_client_register",title:"Register OIDC client",
    description:"Register an OIDC client for one app and stage. It starts disabled. Idempotent: a retry for the same app and stage returns the existing client. The secret is never returned: it is sealed to sealTo (the public JWK from `node scripts/nathan.mjs client key`) for a one-time pickup by `nathan.mjs client deliver`. confirm must be \"CONFIRM REGISTER <app>/<stage>\". purpose \"admin-mcp\" registers a public PKCE client for this admin MCP server instead (an MCP client such as T3 Code): scopes nathan:read, nathan:admin and offline_access, audience <issuer origin>/mcp, consent shown at every sign-in, exact redirect URIs (http only on 127.0.0.1 or [::1], each with a path), enabled only in Identity Studio; its confirm is \"CONFIRM REGISTER ADMIN MCP <app>/<stage>\".",
    inputSchema:{type:"object",properties:{
      app:{type:"string",description:"Lowercase app label, e.g. levelforge"},
      stage:{type:"string",description:"Lowercase stage label, e.g. staging or production"},
      name:{type:"string",description:"Display name shown on the consent screen"},
      clientType:{type:"string",enum:["confidential","public"],description:"confidential (default, web app with a secret) or public (PKCE, no secret)"},
      tokenEndpointAuthMethod:{type:"string",enum:["client_secret_basic","client_secret_post","none"]},
      purpose:{type:"string",enum:["sign-in","admin-mcp"],description:"sign-in (default): an app's OIDC sign-in client. admin-mcp: a public MCP client for this admin MCP server"},
      redirectUris:{type:"array",items:{type:"string"},minItems:1,maxItems:5,description:"Exact redirect URIs: https, no wildcard or fragment"},
      sealTo:{type:"object",description:"Public EC P-256 JWK (kty, crv, x, y). Required for confidential clients"},
      confirm:{type:"string"}},
      required:["app","stage","name","redirectUris","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_client_update_redirects",title:"Replace OIDC client redirect URIs",
    description:"Replace the redirect URIs of a client registered with nathan_client_register. confirm must be \"CONFIRM REDIRECTS <clientId>\".",
    inputSchema:{type:"object",properties:{clientId:{type:"string"},redirectUris:{type:"array",items:{type:"string"},minItems:1,maxItems:5},confirm:{type:"string"}},
      required:["clientId","redirectUris","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_client_rotate_secret",title:"Rotate OIDC client secret",
    description:"Replace the secret of a confidential client registered with nathan_client_register. The old secret stops working at once. The new one is sealed to sealTo for `nathan.mjs client deliver`, never returned. confirm must be \"CONFIRM ROTATE <clientId>\".",
    inputSchema:{type:"object",properties:{clientId:{type:"string"},sealTo:{type:"object"},confirm:{type:"string"}},
      required:["clientId","sealTo","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_client_delete",title:"Delete OIDC client",
    description:"Delete a client registered with nathan_client_register, with its tokens and consents. confirm must be \"CONFIRM DELETE <clientId>\".",
    inputSchema:{type:"object",properties:{clientId:{type:"string"},confirm:{type:"string"}},required:["clientId","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,readOnlyHint:false} },
  // NATH-65: group management. Groups grant nothing by themselves; grant roles in Studio.
  { name:"nathan_group_create",title:"Create group",description:"Create a static or rule group, optionally with a primary owner (email). A rule group fills from its rule at once. confirm must be \"CONFIRM CREATE GROUP <id>\".",
    inputSchema:{type:"object",properties:{id:{type:"string"},name:{type:"string"},description:{type:"string"},kind:{type:"string",enum:["static","rule"]},rule:{type:"object",description:"Group rule (JSON). One of: {all:[...]}, {any:[...]}, {not:rule}, {match:{attribute:costCenter|department|division|organization|employeeNumber|title|employeeType|level, op:eq|neq|in|exists, value}}, {level:{gte?,lte?}} (level ladder ranks), {reportsTo:{email or user, depth:direct|all}}, {isManager:true|false}. Text matches ignore case."},owner:{type:"string"},confirm:{type:"string"}},
      required:["id","name","confirm"],additionalProperties:false},annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_group_set_rule",title:"Change a group's rule",description:"Replace a rule group's rule (or turn a static group into a rule group). Preview first: a change of more than 25% of members (and at least 5) freezes the group for its primary owner. confirm must be \"CONFIRM RULE <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},rule:{type:"object",description:"Group rule (JSON). One of: {all:[...]}, {any:[...]}, {not:rule}, {match:{attribute:costCenter|department|division|organization|employeeNumber|title|employeeType|level, op:eq|neq|in|exists, value}}, {level:{gte?,lte?}} (level ladder ranks), {reportsTo:{email or user, depth:direct|all}}, {isManager:true|false}. Text matches ignore case."},confirm:{type:"string"}},required:["group","rule","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_group_member",title:"Add or remove a static group member",description:"Add or remove one person (email) in a static group. Rule groups use nathan_group_override. confirm must be \"CONFIRM MEMBER <add|remove> <group> <email>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},email:{type:"string"},action:{type:"string",enum:["add","remove"]},confirm:{type:"string"}},required:["group","email","action","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_group_override",title:"Include or exclude someone in a rule group",description:"Set effect include or exclude for one person, permanent or until expiresAt (ISO time, at most a year), or none to remove the override. confirm must be \"CONFIRM OVERRIDE <INCLUDE|EXCLUDE|NONE> <group> <email>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},email:{type:"string"},effect:{type:"string",enum:["include","exclude","none"]},expiresAt:{type:"string"},reason:{type:"string",maxLength:200},confirm:{type:"string"}},
      required:["group","email","effect","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_group_owner",title:"Set a group owner",description:"Make someone a secondary owner, transfer the primary role to them (the old primary stays secondary), or remove them (role none). confirm must be \"CONFIRM OWNER <group> <email>\" (secondary), \"CONFIRM TRANSFER <group> TO <email>\" (primary) or \"CONFIRM REMOVE OWNER <group> <email>\" (none).",
    inputSchema:{type:"object",properties:{group:{type:"string"},email:{type:"string"},role:{type:"string",enum:["primary","secondary","none"]},confirm:{type:"string"}},required:["group","email","role","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_group_unfreeze",title:"Approve a frozen group's change",description:"Unfreeze a group frozen by a large change and apply exactly the held change you reviewed: read it with nathan_group_get and pass held.fingerprint. If the held change moved on since, the call is refused; anything outside the approved change freezes again. Groups frozen for a missed attestation are unfrozen by attesting. confirm must be \"CONFIRM UNFREEZE <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},fingerprint:{type:"string"},confirm:{type:"string"}},required:["group","fingerprint","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_group_attest",title:"Attest a group's membership",description:"Record that the current membership was reviewed (quarterly). Unfreezes a group frozen for a missed attestation. confirm must be \"CONFIRM ATTEST <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},note:{type:"string",maxLength:500},confirm:{type:"string"}},required:["group","confirm"],additionalProperties:false},annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_group_generator",title:"Create or change a group generator",description:"One group per attribute value (kind attribute, attribute costCenter|department|division|organization|title|employeeType|level) or per manager (kind manager, scope direct|all), optionally narrowed by a filter rule. owner (email) becomes each group's primary owner; for manager groups the manager is a secondary owner. Groups are never deleted when a value disappears. confirm must be \"CONFIRM GENERATOR <id>\".",
    inputSchema:{type:"object",properties:{id:{type:"string"},name:{type:"string"},kind:{type:"string",enum:["attribute","manager"]},attribute:{type:"string"},scope:{type:"string",enum:["direct","all"]},filter:{type:"object",description:"Group rule (JSON). One of: {all:[...]}, {any:[...]}, {not:rule}, {match:{attribute:costCenter|department|division|organization|employeeNumber|title|employeeType|level, op:eq|neq|in|exists, value}}, {level:{gte?,lte?}} (level ladder ranks), {reportsTo:{email or user, depth:direct|all}}, {isManager:true|false}. Text matches ignore case."},owner:{type:"string"},enabled:{type:"boolean"},confirm:{type:"string"}},
      required:["id","name","kind","confirm"],additionalProperties:false},annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_group_delete",title:"Delete group",description:"Delete a group with its memberships, owners, overrides and role grants. confirm must be \"CONFIRM DELETE GROUP <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},confirm:{type:"string"}},required:["group","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} }
]);
export function isWriteTool(name) { return WRITE_TOOLS.some(t=>t.name===name); }
export function requiredConfirm(name, input) {
  if(name==="nathan_app_set_enabled")return "CONFIRM "+(input.enabled?"ENABLE ":"DISABLE ")+String(input.id);
  if(name==="nathan_client_set_disabled")return "CONFIRM "+(input.disabled?"DISABLE ":"ENABLE ")+String(input.clientId);
  if(name==="nathan_client_register")return "CONFIRM REGISTER "+(input.purpose==="admin-mcp"?"ADMIN MCP ":"")+String(input.app)+"/"+String(input.stage);
  if(name==="nathan_client_update_redirects")return "CONFIRM REDIRECTS "+String(input.clientId);
  if(name==="nathan_client_rotate_secret")return "CONFIRM ROTATE "+String(input.clientId);
  if(name==="nathan_client_delete")return "CONFIRM DELETE "+String(input.clientId);
  const email=String(input.email??"").trim().toLowerCase();
  if(name==="nathan_group_create")return "CONFIRM CREATE GROUP "+String(input.id);
  if(name==="nathan_group_set_rule")return "CONFIRM RULE "+String(input.group);
  if(name==="nathan_group_member")return "CONFIRM MEMBER "+String(input.action)+" "+String(input.group)+" "+email;
  if(name==="nathan_group_override")return "CONFIRM OVERRIDE "+String(input.effect).toUpperCase()+" "+String(input.group)+" "+email;
  if(name==="nathan_group_owner")return input.role==="primary"?"CONFIRM TRANSFER "+String(input.group)+" TO "+email
    :input.role==="none"?"CONFIRM REMOVE OWNER "+String(input.group)+" "+email:"CONFIRM OWNER "+String(input.group)+" "+email;
  if(name==="nathan_group_unfreeze")return "CONFIRM UNFREEZE "+String(input.group);
  if(name==="nathan_group_attest")return "CONFIRM ATTEST "+String(input.group);
  if(name==="nathan_group_generator")return "CONFIRM GENERATOR "+String(input.id);
  if(name==="nathan_group_delete")return "CONFIRM DELETE GROUP "+String(input.group);
  return "";
}
export function decodeMcpRequest(request, body) {
  if (request.method !== "POST") throw new Error("Only POST is supported");
  if (request.headers.get("MCP-Protocol-Version") !== MCP_VERSION) throw new Error("Unsupported MCP protocol version");
  if (!request.headers.get("Content-Type")?.startsWith("application/json")) throw new Error("Content-Type must be application/json");
  if (!body || typeof body!=="object" || Array.isArray(body) || body.jsonrpc!=="2.0" || !Object.hasOwn(body,"id"))
    throw new Error("Invalid JSON-RPC message");
  if (typeof body.method!=="string" || request.headers.get("Mcp-Method")!==body.method)
    throw new Error("Mcp-Method must match JSON-RPC method");
  const meta=body.params?._meta;
  if(!meta || meta["io.modelcontextprotocol/protocolVersion"]!==MCP_VERSION ||
     !meta["io.modelcontextprotocol/clientCapabilities"] ||
     typeof meta["io.modelcontextprotocol/clientCapabilities"]!=="object")
    throw new Error("Missing MCP per-request metadata");
  if(body.method==="tools/call"){
    if(typeof body.params.name!=="string" || request.headers.get("Mcp-Name")!==body.params.name)
      throw new Error("Mcp-Name must match tool name");
  } else if(request.headers.has("Mcp-Name")) {
    throw new Error("Mcp-Name is only supported on tools/call");
  }
  return body;
}
/** The version `initialize` answers with: the client's own when Nathan speaks it, otherwise the newest. */
export function negotiateVersion(requested) {
  return STANDARD_MCP_VERSIONS.includes(requested) ? requested : LATEST_STANDARD_MCP_VERSION;
}
const validId = id => (typeof id === "string" && id.length > 0 && id.length <= 200) || Number.isSafeInteger(id);
/**
 * NATH-68: one standard (2025-06-18 / 2025-11-25) JSON-RPC message. Returns
 * `{ kind: "request" | "notification" | "response", message, version }`; throws on anything else.
 * `initialize` is the only message without a version header (the client has none yet); every other
 * message must name a supported version (no header would mean 2025-03-26, which Nathan refuses).
 */
export function decodeStandardRequest(request, body) {
  if (request.method !== "POST") throw new Error("Only POST is supported");
  if (!request.headers.get("Content-Type")?.startsWith("application/json")) throw new Error("Content-Type must be application/json");
  if (!body || typeof body !== "object" || Array.isArray(body) || body.jsonrpc !== "2.0") throw new Error("Invalid JSON-RPC message");
  const hasId = Object.hasOwn(body, "id");
  if (hasId && !validId(body.id)) throw new Error("Invalid JSON-RPC id");
  const header = request.headers.get("MCP-Protocol-Version");
  if (typeof body.method === "string") {
    if (!body.method || body.method.length > 100) throw new Error("Invalid JSON-RPC method");
    if (body.params !== undefined && (!body.params || typeof body.params !== "object" || Array.isArray(body.params)))
      throw new Error("JSON-RPC params must be an object");
    if (body.method === "initialize") {
      const requested = body.params?.protocolVersion;
      if (!hasId || typeof requested !== "string" || requested.length > 32) throw new Error("initialize needs an id and a protocolVersion");
      return { kind: "request", message: body, version: negotiateVersion(requested) };
    }
    if (!STANDARD_MCP_VERSIONS.includes(header)) throw new Error("Unsupported MCP protocol version");
    return { kind: hasId ? "request" : "notification", message: body, version: header };
  }
  // A response to a server-to-client request. Nathan sends none, so it is accepted and dropped.
  if (hasId && !Object.hasOwn(body, "method") && (Object.hasOwn(body, "result") || Object.hasOwn(body, "error"))) {
    if (!STANDARD_MCP_VERSIONS.includes(header)) throw new Error("Unsupported MCP protocol version");
    return { kind: "response", message: body, version: header };
  }
  throw new Error("Invalid JSON-RPC message");
}
export const mcpResult = (id,result)=>({jsonrpc:"2.0",id,result});
export const mcpError = (id,code,message)=>({jsonrpc:"2.0",id,error:{code,message}});
export function textContent(value){
  return {resultType:"complete",content:[{type:"text",text:JSON.stringify(value)}]};
}
