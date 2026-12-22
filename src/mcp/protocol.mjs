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

const CATALOG_FIELDS = {
  app: { type: "string", pattern: "^[a-z][a-z0-9-]{0,62}$" },
  identifier: { type: "string", minLength: 1, maxLength: 512 },
  tools: { type: "object", description: "Submit scoped reads, or a separate batch of Gatekeeper Portal writes that each need only mcp:call.",
    additionalProperties: { type: "object", properties: {
      effect: { type: "string", enum: ["read", "write", "destructive"] }, scopes: { type: "array", minItems: 1, maxItems: 20, items: { type: "string", maxLength: 200 } }
    }, required: ["effect", "scopes"], additionalProperties: false } }
};
const PAGE_INPUT = { offset: { type: "integer", minimum: 0, maximum: 999999 }, limit: { type: "integer", minimum: 1, maximum: 100 } };
const PERSON_ID = { type: "string", minLength: 1, maxLength: 256 };
const GROUP_ID = { type: "string", pattern: "^[a-z][a-z0-9_-]{0,79}$" };
const APPROVAL_ID = { type: "string", pattern: "^nhc_[a-f0-9]{64}$" };
const APPROVAL_INPUT = { type: "object", properties: { group: GROUP_ID, requestId: APPROVAL_ID }, required: ["group"], additionalProperties: false };
const PAGE_OUTPUT = { total: { type: "integer" }, offset: { type: "integer" }, limit: { type: "integer" }, hasMore: { type: "boolean" } };
const APPROVAL_OUTPUT = { type: "object", properties: {
  enabled: { type: "boolean" }, required: { type: "boolean" }, available: { type: "boolean" }, observedAt: { type: "string" },
  request: { type: ["object", "null"] }, receipt: { type: "object" }, closure: { type: "object" }, reviewUrl: { type: "string" }, message: { type: "string" }
}, required: ["enabled", "required", "available", "observedAt", "request", "reviewUrl"], additionalProperties: false };
export const PEOPLE_READ_TOOLS = Object.freeze([
  { name: "nathan_people_list", title: "Find people", description: "Search Nathan's authoritative People directory with department, employee type and account-state filters. Returns at most 100 people per page (24 by default), totals and bounded global facets. Administrator access required.",
    inputSchema: { type: "object", properties: { q: { type: "string", maxLength: 254 }, department: { type: "string", maxLength: 128 },
      employeeType: { type: "string", maxLength: 128 }, state: { type: "string", enum: ["active", "blocked", "deprovisioned"] }, ...PAGE_INPUT }, additionalProperties: false },
    outputSchema: { type: "object", properties: { people: { type: "array", items: { type: "object" } }, ...PAGE_OUTPUT,
      departments: { type: "array", items: { type: "string" } }, employeeTypes: { type: "array", items: { type: "string" } },
      departmentsMore: { type: "boolean" }, employeeTypesMore: { type: "boolean" } }, required: ["people", "total", "offset", "limit", "hasMore", "departments", "employeeTypes", "departmentsMore", "employeeTypesMore"], additionalProperties: false },
    annotations: { readOnlyHint: true } },
  { name: "nathan_person_get", title: "Person and reporting line", description: "Read one canonical Nathan person with bounded group ownership, membership and direct reports. Includes authorized directory attributes; never credentials or remote photos.",
    inputSchema: { type: "object", properties: { id: PERSON_ID }, required: ["id"], additionalProperties: false },
    outputSchema: { type: "object", properties: { person: { type: "object" }, groups: { type: "array", items: { type: "object" } }, groupsMore: { type: "boolean" },
      reports: { type: "array", items: { type: "object" } }, reportsMore: { type: "boolean" }, directory: { type: "object" } }, required: ["person", "groups", "groupsMore", "reports", "reportsMore", "directory"], additionalProperties: false },
    annotations: { readOnlyHint: true } },
  { name: "nathan_org_get", title: "Organization branch", description: "Read a bounded organization branch. Omit id for roots; otherwise returns the person's manager and one page of direct reports. Does not recursively export the directory.",
    inputSchema: { type: "object", properties: { id: PERSON_ID, ...PAGE_INPUT }, additionalProperties: false },
    outputSchema: { type: "object", properties: { focus: { type: ["object", "null"] }, manager: { type: ["object", "null"] }, people: { type: "array", items: { type: "object" } }, ...PAGE_OUTPUT, roots: { type: "boolean" } }, required: ["focus", "manager", "people", "total", "offset", "limit", "hasMore", "roots"], additionalProperties: false },
    annotations: { readOnlyHint: true } },
  { name: "nathan_approval_get", title: "Read a held-change review", description: "Read the latest or named Open Approval request for an authorized group. Returns sanitized status, exact request revision, counts, history and native receipt. An accepted receipt never means effective membership was independently verified.",
    inputSchema: APPROVAL_INPUT, outputSchema: APPROVAL_OUTPUT, annotations: { readOnlyHint: true } },
  { name: "nathan_approval_review", title: "Open the human review", description: "Read an Open Approval request and return its Nathan browser review link. This tool does not submit, approve, reject, cancel or apply a membership change. Human actions require current browser authorization and recent passkey verification.",
    inputSchema: APPROVAL_INPUT, outputSchema: { type: "object", properties: { approval: APPROVAL_OUTPUT, reviewUrl: { type: "string" }, browserRequired: { const: true }, message: { type: "string" } }, required: ["approval", "reviewUrl", "browserRequired", "message"], additionalProperties: false },
    annotations: { readOnlyHint: true } }
]);
export const READ_TOOLS = Object.freeze([
  { name: "nathan_status", title: "Nathan status", description: "Read issuer capabilities and configured providers", inputSchema: { type:"object", properties:{}, additionalProperties:false }, annotations:{readOnlyHint:true} },
  { name: "nathan_clients_list", title: "OIDC clients", description: "List OIDC clients without secrets", inputSchema: {type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_users_list", title:"Users", description:"Read recent identity accounts without credentials", inputSchema:{type:"object",properties:{},additionalProperties:false}, annotations:{readOnlyHint:true} },
  { name: "nathan_realm_status", title: "Domain-wide SSO", description: "Read verified base domain, central issuer and coverage", inputSchema:{type:"object",properties:{},additionalProperties:false}, annotations:{readOnlyHint:true} },
  { name: "nathan_realm_clients_list", title: "Registered domain clients", description: "List approved, exact-host OIDC clients without secrets", inputSchema:{type:"object",properties:{},additionalProperties:false}, annotations:{readOnlyHint:true} },
  { name: "nathan_apps_list", title: "Protected applications", description: "List configured gateways and authorization policies", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_scim_list", title:"SCIM directory connections", description:"List staged directory connections without bearer tokens", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_sso_list", title: "Enterprise SSO", description: "List upstream OIDC/SAML registrations with secrets redacted", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  // NATH-68: a Studio-only client's enable approval (src/auth/client-approval.ts). Never returns the approval link.
  { name: "nathan_client_approval_status", title: "OAuth client enable approval", description: "Whether an OAuth client is enabled and whether a passkey approval requested with nathan_client_set_disabled is pending, void, approved or denied. If needsPlan is true, submit a passkey-approved activation plan for this MCP service client. The approval link itself is returned only once, by nathan_client_set_disabled.",
    inputSchema:{type:"object",properties:{clientId:{type:"string",maxLength:200}},required:["clientId"],additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_audit_recent", title: "Recent security events", description: "List the last 75 security audit events", inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  // NATH-65: group management (src/auth/groups/service.ts, docs/groups.md).
  { name: "nathan_groups_list", title: "Groups", description: "List groups with kind (static, rule, generated), state (active or frozen), members, grants, primary owner and attestation status. attention=true lists only groups that need action: frozen, attestation due or overdue, without an owner, or orphaned.",
    inputSchema:{type:"object",properties:{search:{type:"string",maxLength:100},kind:{type:"string",enum:["static","rule","generated"]},attention:{type:"boolean"}},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_group_get", title: "Group detail", description: "Read one group: its rule in words, owners, members (100 per page, offset), overrides, a change held by a freeze, attestation history and role grants.",
    inputSchema:{type:"object",properties:{group:{type:"string"},offset:{type:"integer",minimum:0},search:{type:"string",maxLength:100}},required:["group"],additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_group_preview", title: "Preview a group rule", description: "Show who a rule matches and, for an existing group, who it would add and remove and whether the change would freeze the group (more than 25% and at least 5 people). Changes nothing.",
    inputSchema:{type:"object",properties:{group:{type:"string"},rule:{type:"object",description:"Group rule (JSON). One of: {all:[...]}, {any:[...]}, {not:rule}, {match:{attribute:costCenter|department|division|organization|employeeNumber|title|employeeType|level, op:eq|neq|in|exists, value}}, {level:{gte?,lte?}} (level ladder ranks), {reportsTo:{email or user, depth:direct|all}}, {isManager:true|false}. Text matches ignore case."}},required:["rule"],additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_group_generators_list", title: "Group generators", description: "List generators (one group per attribute value, or per manager) with their filters, owners and group counts.",
    inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  // App access as code (src/auth/mcp-access.ts): the services and request schemas Studio uses.
  { name: "nathan_app_access_get", title: "Application roles and grants", description: "Read one application's record, access mode, permissions, roles and role grants.",
    inputSchema:{type:"object",properties:{app:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"}},required:["app"],additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_mcp_resources_list", title: "Remote MCP servers", description: "List remote MCP servers (resources) with their application, scope catalog and live connections.",
    inputSchema:{type:"object",properties:{},additionalProperties:false},annotations:{readOnlyHint:true} },
  { name: "nathan_mcp_catalog_preview", title: "Preview additions to an MCP catalog",
    description: "Preview scoped reads on an enforced remote server, or separately review write or destructive Gatekeeper Portal tools (<source>__<tool>, only mcp:call) already reviewed in Gatekeeper. Check the exact resource, names, effects and scopes before publishing.",
    inputSchema: { type: "object", properties: CATALOG_FIELDS, required: ["app", "identifier", "tools"], additionalProperties: false },
    annotations: { readOnlyHint: true } },
  ...PEOPLE_READ_TOOLS
]);
export const WRITE_TOOLS = Object.freeze([
  { name:"nathan_app_set_enabled",title:"Enable/disable protected application",description:"Change application policy after explicit confirmation", inputSchema:{type:"object",properties:{id:{type:"string"},enabled:{type:"boolean"},confirm:{type:"string"}},required:["id","enabled","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_client_set_disabled",title:"Enable/disable OAuth client",description:"Change an OAuth client's disabled state after explicit confirmation. New MCP machine and directory clients require a passkey-approved plan to enable. Enabling a client that only a person may enable (administrator MCP clients, and live clients changed or disabled over MCP) does not enable it: the result has approvalRequired true and an approvalUrl for an administrator to approve with a passkey within 10 minutes.",inputSchema:{type:"object",properties:{clientId:{type:"string"},disabled:{type:"boolean"},confirm:{type:"string"}},required:["clientId","disabled","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_scim_create",title:"Create SCIM connection",
    description:"Create a disabled, directory-only SCIM connection. The bearer token is encrypted to sealTo (the public JWK from the Nathan CLI client key command). Use client open-scim to decrypt it locally. confirm must be 'CONFIRM CREATE SCIM <id>'.",
    inputSchema:{type:"object",properties:{id:{type:"string"},domain:{type:"string"},organizationId:{type:"string"},sealTo:{type:"object"},confirm:{type:"string"}},
      required:["id","domain","sealTo","confirm"],additionalProperties:false},annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_scim_set_enabled",title:"Enable or disable SCIM connection",
    description:"Change SCIM connection status. confirm must be 'CONFIRM ENABLE <id>' or 'CONFIRM DISABLE <id>'.",
    inputSchema:{type:"object",properties:{id:{type:"string"},enabled:{type:"boolean"},confirm:{type:"string"}},
      required:["id","enabled","confirm"],additionalProperties:false},annotations:{destructiveHint:true,idempotentHint:true,readOnlyHint:false} },
  // NATH-57: client registration with sealed secret delivery (src/auth/mcp-clients.ts, docs/mcp.md).
  { name:"nathan_client_register",title:"Register OIDC client",
    description:"Register an OIDC client for one app and stage. It starts disabled. Set scopes to limit sign-in and omit offline_access to disable refresh tokens. Idempotent: a retry for the same app and stage returns the existing client. The secret is never returned: it is sealed to sealTo (the public JWK from `node scripts/nathan.mjs client key`) for a one-time pickup by `nathan.mjs client deliver`. confirm must be \"CONFIRM REGISTER <app>/<stage>\". purpose \"admin-mcp\" registers a public PKCE client for this admin MCP server instead (an MCP client such as T3 Code): scopes nathan:read, nathan:admin and offline_access, audience <issuer origin>/mcp, consent shown at every sign-in, exact redirect URIs (http only on 127.0.0.1 or [::1], each with a path), enabled only by a person through hosted passkey approval or Studio; its confirm is \"CONFIRM REGISTER ADMIN MCP <app>/<stage>\".",
    inputSchema:{type:"object",properties:{
      app:{type:"string",description:"Lowercase app label, e.g. levelforge"},
      stage:{type:"string",description:"Lowercase stage label, e.g. staging or production"},
      name:{type:"string",description:"Display name shown on the consent screen"},
      clientType:{type:"string",enum:["confidential","public"],description:"confidential (default, web app with a secret) or public (PKCE, no secret)"},
      tokenEndpointAuthMethod:{type:"string",enum:["client_secret_basic","client_secret_post","none"]},
      scopes:{type:"array",items:{type:"string",enum:["openid","profile","email","offline_access"]},minItems:1,maxItems:4,
        description:"Sign-in only. Include openid. Defaults to openid, profile, email and offline_access."},
      requirePasskeyApproval:{type:"boolean",description:"Require a person to approve initial activation. Cannot weaken an existing restriction."},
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
  { name:"nathan_group_unfreeze",title:"Approve a frozen group's change",description:"Unfreeze a group frozen by a large change and apply exactly the held change you reviewed: read it with nathan_group_get and pass held.fingerprint. Groups requiring Open Approval refuse this tool and require the authorized browser review and application flow. If the held change moved on since, the call is refused; anything outside the approved change freezes again. Groups frozen for a missed attestation are unfrozen by attesting. confirm must be \"CONFIRM UNFREEZE <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},fingerprint:{type:"string"},confirm:{type:"string"}},required:["group","fingerprint","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_group_attest",title:"Attest a group's membership",description:"Record that the current membership was reviewed (quarterly). Unfreezes a group frozen for a missed attestation. confirm must be \"CONFIRM ATTEST <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},note:{type:"string",maxLength:500},confirm:{type:"string"}},required:["group","confirm"],additionalProperties:false},annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_group_generator",title:"Create or change a group generator",description:"One group per attribute value (kind attribute, attribute costCenter|department|division|organization|title|employeeType|level) or per manager (kind manager, scope direct|all), optionally narrowed by a filter rule. owner (email) becomes each group's primary owner; for manager groups the manager is a secondary owner. Groups are never deleted when a value disappears. confirm must be \"CONFIRM GENERATOR <id>\".",
    inputSchema:{type:"object",properties:{id:{type:"string"},name:{type:"string"},kind:{type:"string",enum:["attribute","manager"]},attribute:{type:"string"},scope:{type:"string",enum:["direct","all"]},filter:{type:"object",description:"Group rule (JSON). One of: {all:[...]}, {any:[...]}, {not:rule}, {match:{attribute:costCenter|department|division|organization|employeeNumber|title|employeeType|level, op:eq|neq|in|exists, value}}, {level:{gte?,lte?}} (level ladder ranks), {reportsTo:{email or user, depth:direct|all}}, {isManager:true|false}. Text matches ignore case."},owner:{type:"string"},enabled:{type:"boolean"},confirm:{type:"string"}},
      required:["id","name","kind","confirm"],additionalProperties:false},annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_group_delete",title:"Delete group",description:"Delete a group with its memberships, owners, overrides and role grants. confirm must be \"CONFIRM DELETE GROUP <group>\".",
    inputSchema:{type:"object",properties:{group:{type:"string"},confirm:{type:"string"}},required:["group","confirm"],additionalProperties:false},annotations:{destructiveHint:true,readOnlyHint:false} },
  // App access as code (src/auth/mcp-access.ts): Studio's services, schemas, limits and audit.
  { name:"nathan_app_register",title:"Register an application",
    description:"Create an application record (id and hostname) so it can have permissions, roles and remote MCP servers. It starts disabled and in approved access mode: nobody is admitted until a role is granted. Idempotent for the same hostname; never changes an existing application's hostname (use Identity Studio). confirm must be \"CONFIRM REGISTER APP <id>\".",
    inputSchema:{type:"object",properties:{id:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"},hostname:{type:"string",maxLength:253,pattern:"^[a-z0-9.-]+$"},confirm:{type:"string"}},
      required:["id","hostname","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_app_rbac_sync",title:"Sync permissions and roles as code",
    description:"Apply a permissions-and-roles manifest ({accessMode?, permissions:{key:description}, roles:{key:{description, permissions:[...]}}}) to an application, the same plan as Studio's Permissions and roles as code. dryRun returns the plan and changes nothing. prune also deletes permissions and roles missing from the manifest and needs confirmPrune \"CONFIRM PRUNE <app>\". accessMode any_signed_in (admit every signed-in user) is refused here; set it in Identity Studio. Grants are not part of the manifest. confirm must be \"CONFIRM RBAC SYNC <app>\".",
    inputSchema:{type:"object",properties:{app:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"},manifest:{type:"object"},prune:{type:"boolean"},dryRun:{type:"boolean"},
      confirmPrune:{type:"string",maxLength:600},confirm:{type:"string"}},
      required:["app","manifest","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_role_grant",title:"Grant an application role",
    description:"Grant one of an application's roles to an existing user (exact email) or a group. Idempotent. confirm must be \"CONFIRM GRANT <app>/<role> <email or group>\" (email lowercase).",
    inputSchema:{type:"object",properties:{app:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"},role:{type:"string",maxLength:200},principalType:{type:"string",enum:["user","group"]},
      email:{type:"string",maxLength:254},group:{type:"string",maxLength:64},confirm:{type:"string"}},
      required:["app","role","principalType","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_role_revoke",title:"Revoke an application role grant",
    description:"Revoke one role grant by its id (from nathan_app_access_get). Gateways stop honoring it within their access cache window. confirm must be \"CONFIRM REVOKE GRANT <grantId>\".",
    inputSchema:{type:"object",properties:{app:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"},grantId:{type:"string",maxLength:200},confirm:{type:"string"}},
      required:["app","grantId","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_mcp_resource_register",title:"Register a remote MCP server",
    description:"Register (or update the catalog of) a remote MCP server: an exact HTTPS resource identifier whose tokens Nathan issues through /mcp-oauth for one application. Scopes must be that application's declared permissions; scopes is a map scope -> {label, description, group, requires, sensitive, adminOnly} or an array of entries with scope. A resource that belongs to another application, or whose trailing-slash twin is registered, is refused. Replacing an existing resource's catalog also needs confirmUpdate \"CONFIRM UPDATE MCP <identifier>\" and returns the previous catalog. excludedScopes lists application permissions the server's catalog never contains: never offered, consented or issued to any MCP client, even administrators, and no alias or Full access marker can reach them (kept when omitted). Resources cannot be removed from here. New servers start disabled. Use nathan_mcp_resource_set_enabled after review. For create-only registration pass enabled: false with confirm \"CONFIRM REGISTER DISABLED MCP <identifier>\" to reject existing identifiers. Catalog updates preserve status. With enabled omitted, confirm must be \"CONFIRM REGISTER MCP <identifier>\".",
    inputSchema:{type:"object",properties:{identifier:{type:"string",maxLength:512},app:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"},name:{type:"string",maxLength:100},
      enabled:{type:"boolean",const:false},full:{type:["string","null"],maxLength:200},aliases:{type:"object"},scopes:{type:["object","array"]},
      excludedScopes:{type:"array",maxItems:64,items:{type:"string",maxLength:200}},confirmUpdate:{type:"string",maxLength:600},confirm:{type:"string"}},
      required:["identifier","app","name","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,idempotentHint:true,readOnlyHint:false} },
  { name: "nathan_mcp_catalog_publish", title: "Publish reviewed MCP tools",
    description: "Add exactly the reads or writes reviewed with nathan_mcp_catalog_preview. Resend the same app, identifier and tools with the returned review and exact confirm string. Existing tools and enforcement stay unchanged.",
    inputSchema: { type: "object", properties: { ...CATALOG_FIELDS, review: { type: "string", maxLength: 64 }, confirm: { type: "string", maxLength: 640 } },
      required: ["app", "identifier", "tools", "review", "confirm"], additionalProperties: false },
    annotations: { readOnlyHint: false, destructiveHint: false } },
  { name:"nathan_mcp_resource_set_enabled",title:"Enable/disable a remote MCP server",
    description:"Turn a registered remote MCP server's token issuance on or off. confirm must be \"CONFIRM ENABLE MCP <identifier>\" or \"CONFIRM DISABLE MCP <identifier>\".",
    inputSchema:{type:"object",properties:{identifier:{type:"string",maxLength:512},enabled:{type:"boolean"},confirm:{type:"string"}},
      required:["identifier","enabled","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_mcp_resource_set_registered_only",title:"Allow only registered clients on a remote MCP server",
    description:"Ask a person to turn a remote MCP server's administrator-registered-clients-only setting on or off. Either way it returns approvalUrl for an administrator's passkey approval and never switches the setting itself. On: only clients from nathan_mcp_registered_client_create work, and approving revokes every connection of self-registered clients to this server for good (grants, refresh tokens, pending codes). Off: self-registered clients can connect again with new consent; revoked connections stay revoked. Other servers are unaffected. confirm must be \"CONFIRM REGISTERED CLIENTS ONLY <identifier>\" (on) or \"CONFIRM OPEN REGISTRATION <identifier>\" (off).",
    inputSchema:{type:"object",properties:{identifier:{type:"string",maxLength:512},enabled:{type:"boolean"},confirm:{type:"string"}},
      required:["identifier","enabled","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_mcp_registered_client_create",title:"Register an MCP client for one server",
    description:"Create a public OAuth client (no secret, S256 PKCE) for exactly one remote MCP server, with exact redirect URIs (https, or http on 127.0.0.1/localhost; the port is part of the match). It is refused for every other server, never expires and starts disabled. Enable it with nathan_mcp_registered_client_set_disabled. confirm must be \"CONFIRM REGISTER MCP CLIENT <name> FOR <resource>\".",
    inputSchema:{type:"object",properties:{resource:{type:"string",maxLength:512},name:{type:"string",minLength:1,maxLength:100},
      redirectUris:{type:"array",minItems:1,maxItems:10,items:{type:"string",maxLength:2048}},confirm:{type:"string"}},
      required:["resource","name","redirectUris","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,readOnlyHint:false} },
  { name:"nathan_mcp_registered_client_set_disabled",title:"Enable or disable a registered MCP client",
    description:"disabled:true disables an administrator-registered MCP client at once. disabled:false never enables it: it returns approvalUrl, which a person opens and approves with a fresh passkey within 10 minutes; the approval names the client and its one server. Check with nathan_client_approval_status. confirm must be \"CONFIRM DISABLE MCP CLIENT <clientId>\" or \"CONFIRM ENABLE MCP CLIENT <clientId>\".",
    inputSchema:{type:"object",properties:{clientId:{type:"string",maxLength:200},disabled:{type:"boolean"},confirm:{type:"string"}},
      required:["clientId","disabled","confirm"],additionalProperties:false},
    annotations:{destructiveHint:true,readOnlyHint:false} },
  { name:"nathan_token_audience_register",title:"Register a token audience",
    description:"Register an exact HTTPS token audience for one application, for machine clients and API tokens (not a remote MCP server). Tokens for it last at most 900 s with Nathan's fixed scopes. An audience that belongs to another application, or whose trailing-slash twin is registered, is refused. confirm must be \"CONFIRM REGISTER AUDIENCE <identifier> FOR <app>\".",
    inputSchema:{type:"object",properties:{identifier:{type:"string",maxLength:512},app:{type:"string",pattern:"^[a-z][a-z0-9-]{0,62}$"},confirm:{type:"string"}},
      required:["identifier","app","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,idempotentHint:true,readOnlyHint:false} },
  { name:"nathan_directory_client_create",title:"Create a directory reader",
    description:"Create a confidential client with read access to this issuer's entire directory, including membership and roles. Only client_credentials with nathan:directory.read is allowed. The client starts disabled. Its secret is sealed to sealTo (public EC P-256 JWK) for one pickup at /mcp/handoff. Enable through a passkey-approved nathan_client_set_disabled plan step. Use a distinct name per consumer. Confirm with CONFIRM DIRECTORY CLIENT <name>.",
    inputSchema:{type:"object",properties:{name:{type:"string",minLength:1,maxLength:100},sealTo:{type:"object"},confirm:{type:"string"}},
      required:["name","sealTo","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,idempotentHint:false,readOnlyHint:false} },
  { name:"nathan_machine_client_create",title:"Create a machine client",
    description:"Create a confidential client-credentials client (principal kind machine) for one registered token audience. The secret is never returned: it is sealed to sealTo (public EC P-256 JWK from `node scripts/nathan.mjs client key`) for a one-time pickup at /mcp/handoff. The client starts disabled. Enable through a passkey-approved nathan_client_set_disabled plan step. confirm must be \"CONFIRM MACHINE CLIENT <name> FOR <audience>\".",
    inputSchema:{type:"object",properties:{name:{type:"string",minLength:1,maxLength:100},audience:{type:"string",maxLength:512},sealTo:{type:"object"},confirm:{type:"string"}},
      required:["name","audience","sealTo","confirm"],additionalProperties:false},
    annotations:{destructiveHint:false,readOnlyHint:false} }
]);

export function isWriteTool(name) { return WRITE_TOOLS.some(t=>t.name===name); }

export function requiredConfirm(name, input) {
  if(name==="nathan_scim_create")return "CONFIRM CREATE SCIM "+String(input.id);

  if(name==="nathan_scim_set_enabled")return "CONFIRM "+(input.enabled?"ENABLE ":"DISABLE ")+String(input.id);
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
  if(name==="nathan_app_register")return "CONFIRM REGISTER APP "+String(input.id);
  if(name==="nathan_app_rbac_sync")return "CONFIRM RBAC SYNC "+String(input.app);
  if(name==="nathan_role_grant")return "CONFIRM GRANT "+String(input.app)+"/"+String(input.role)+" "+(input.principalType==="group"?String(input.group):email);
  if(name==="nathan_role_revoke")return "CONFIRM REVOKE GRANT "+String(input.grantId);

  if(name==="nathan_mcp_resource_register")return (input.enabled===false?"CONFIRM REGISTER DISABLED MCP ":"CONFIRM REGISTER MCP ")+String(input.identifier);

  if(name==="nathan_mcp_resource_set_registered_only")return (input.enabled?"CONFIRM REGISTERED CLIENTS ONLY ":"CONFIRM OPEN REGISTRATION ")+String(input.identifier);

  if(name==="nathan_mcp_registered_client_create")return "CONFIRM REGISTER MCP CLIENT "+String(input.name??"").trim()+" FOR "+String(input.resource);

  if(name==="nathan_mcp_registered_client_set_disabled")return "CONFIRM "+(input.disabled?"DISABLE":"ENABLE")+" MCP CLIENT "+String(input.clientId);

  if(name==="nathan_token_audience_register")return "CONFIRM REGISTER AUDIENCE "+String(input.identifier)+" FOR "+String(input.app);

  if(name==="nathan_directory_client_create")return "CONFIRM DIRECTORY CLIENT "+String(input.name??"").trim();
  if(name==="nathan_machine_client_create")return "CONFIRM MACHINE CLIENT "+String(input.name??"").trim()+" FOR "+String(input.audience);

  if (name === "nathan_mcp_catalog_publish") {
    const effects = Object.values(input.tools ?? {}).map(tool => tool?.effect);
    const action = effects.includes("destructive") ? "DESTRUCTIVE WRITES" : effects.includes("write") ? "WRITES" : "READS";

    return "CONFIRM PUBLISH MCP " + action + " " + String(input.identifier) + " " + String(input.review);
  }
  if(name==="nathan_mcp_resource_set_enabled")return "CONFIRM "+(input.enabled?"ENABLE":"DISABLE")+" MCP "+String(input.identifier);
  return "";
}
export class McpProtocolError extends Error {
  /** @param {number} code @param {string} message @param {Record<string,unknown>|undefined} data */
  constructor(code, message, data = undefined) { super(message); this.code = code; this.data = data; }
}
/** Decode the current transport's case-sensitive Base64 UTF-8 sentinel before comparing targets. */
export function decodeMcpName(value) {
  if (typeof value !== "string" || value.length > 12000) throw new McpProtocolError(-32020, "Missing or malformed Mcp-Name header");
  if (!value.startsWith("=?base64?")) {
    if (!/^[\x09\x20-\x7e]*$/.test(value) || value.trim() !== value)
      throw new McpProtocolError(-32020, "Malformed Mcp-Name header");
    return value;
  }
  try {
    const encoded = /^=\?base64\?((?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?)\?=$/.exec(value)?.[1];
    if (encoded === undefined) throw new Error();
    const bytes = Uint8Array.from(atob(encoded), char => char.charCodeAt(0));
    return new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch { throw new McpProtocolError(-32020, "Malformed encoded Mcp-Name header"); }
}
export function decodeMcpRequest(request, body) {
  if (request.method !== "POST") throw new McpProtocolError(-32600, "Only POST is supported");
  if (!/^application\/json(?:\s*;|$)/i.test(request.headers.get("Content-Type") ?? ""))
    throw new McpProtocolError(-32020, "Content-Type must be application/json");
  if (!body || typeof body!=="object" || Array.isArray(body) || body.jsonrpc!=="2.0" || !Object.hasOwn(body,"id") || !validId(body.id))
    throw new McpProtocolError(-32600, "Invalid JSON-RPC message");
  if (typeof body.method!=="string" || !body.method || body.method.length>100) throw new McpProtocolError(-32600, "Invalid JSON-RPC method");
  if (request.headers.get("Mcp-Method")!==body.method) throw new McpProtocolError(-32020, "Mcp-Method must match JSON-RPC method");
  if (!body.params || typeof body.params!=="object" || Array.isArray(body.params)) throw new McpProtocolError(-32600, "Invalid request parameters");
  const meta=body.params?._meta;
  if(!meta || typeof meta!=="object" || Array.isArray(meta)) throw new McpProtocolError(-32600, "Missing MCP per-request metadata");
  const requested=request.headers.get("MCP-Protocol-Version");
  if(!requested || requested!==meta["io.modelcontextprotocol/protocolVersion"])
    throw new McpProtocolError(-32020, "MCP-Protocol-Version must match request metadata");
  if(requested!==MCP_VERSION)throw new McpProtocolError(-32022,"Unsupported MCP protocol version",{supported:[MCP_VERSION,...STANDARD_MCP_VERSIONS],requested});
  if(!meta["io.modelcontextprotocol/clientCapabilities"] ||
     typeof meta["io.modelcontextprotocol/clientCapabilities"]!=="object" || Array.isArray(meta["io.modelcontextprotocol/clientCapabilities"]))
    throw new McpProtocolError(-32600, "Missing MCP per-request client capabilities");
  const namedParameter={"tools/call":"name","prompts/get":"name","resources/read":"uri",
    "tasks/get":"taskId","tasks/update":"taskId","tasks/cancel":"taskId",
    "events/poll":"name","events/stream":"name","events/subscribe":"name","events/unsubscribe":"name"}[body.method];
  if(namedParameter){
    const name=body.params[namedParameter];
    if(typeof name!=="string" || !name || name.length>2048 || decodeMcpName(request.headers.get("Mcp-Name"))!==name)
      throw new McpProtocolError(-32020, "Mcp-Name must match the requested operation target");
  } else if(body.method==="skills/get" && request.headers.has("Mcp-Name")) {
    // Skills does not mandate this header; if a client supplies it, it cannot name a different URI.
    if(typeof body.params.uri!=="string" || decodeMcpName(request.headers.get("Mcp-Name"))!==body.params.uri)
      throw new McpProtocolError(-32020, "Mcp-Name must match the requested skill URI");
  } else if(request.headers.has("Mcp-Name")) {
    throw new McpProtocolError(-32020, "Mcp-Name is not supported on this method");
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
  return {resultType:"complete",content:[{type:"text",text:JSON.stringify(value)}],
    ...(value && typeof value==="object" && !Array.isArray(value) ? {structuredContent:value} : {})};
}
