import { ACTIVATE, Activation, activationConfirm, activationState, describeActivation, validateOnboarding } from "./onboarding-policy.ts";
import { snapshotRows as rows } from "./commit.ts";
/**
 * What an agent's plan may contain (docs/agents.md).
 *
 * Steps use existing admin MCP write tools and their exact arguments and confirmations.
 * The final plan-only onboarding step can activate only its own generated registration. Only the tools in STEP_TOOLS may appear; each has a fixed risk tier, a target key,
 * a plain-language description for the approval page, and a fingerprint of the target's current
 * state. Nathan stores the fingerprints with the plan, shows the plan only while they still match,
 * and rechecks each one immediately before running that step. Two steps may not share a target, so
 * an earlier step can never invalidate a later one in the same plan.
 *
 * Deliberately absent: secret rotation, client deletion, token audiences, SCIM, RBAC
 * sync, groups, admin MCP clients, and anything that enables a client only a person may enable (those
 * keep their own approval link). Policy may only ever raise a tier.
 */
import type { AuthEnv } from "../env.ts";
import { requiredConfirm } from "../../mcp/protocol.mjs";
import { registrationKey } from "../../mcp/client-registration.mjs";
import { clientState, checkClientChange, checkRegistration, checkSealKey, describeClientChange, registrationState } from "./client-steps.ts";
import { signInScopes } from "../sign-in-scopes.ts";
import { z } from "zod";
import { JsonRecord, type Json, type JsonObject } from "./json.ts";
import { sha256Hex } from "./proofs.ts";

export type Tier = "low" | "high" | "critical";

export const TIER_RANK: Record<Tier, number> = { low: 0, high: 1, critical: 2 };
export const MAX_STEPS = 10;

export class PlanStepError extends Error {}

type Args = JsonObject;

type StepRule = {
  tier: (args: Args) => Tier;
  target: (args: Args) => string;
  /** Rows the step's effect depends on; any change to them voids the step. */
  state: (env: AuthEnv, args: Args) => Promise<Json>;
  describe: (args: Args, env: AuthEnv) => string | Promise<string>;
  /** Extra refusals, checked when the plan is submitted and again before the step runs. */
  refuse?: (env: AuthEnv, args: Args) => Promise<string | null>;
};

const lower = (v: Json | undefined) => String(v ?? "").trim().toLowerCase();

const list = (v: Json | undefined) => Array.isArray(v) ? v.map(String) : [];

const appRow = (env: AuthEnv, id: Json | undefined) =>
  rows(env, "SELECT a.id,a.hostname,a.roles,a.enabled,a.access_mode,a.display_name,m.mode,m.domains," +
    "p.claim_name,p.tenants_field,p.admin_role,p.tenant_role_order,p.tenant_creation,p.account_invitations " +
    "FROM nathan_applications a LEFT JOIN nathan_app_admission m ON m.app_id=a.id " +
    "LEFT JOIN nathan_app_claim_profiles p ON p.app_id=a.id WHERE a.id=?", String(id));

const rolePolicy = async (env: AuthEnv, a: Args) => (await rows(env,
  "SELECT scope,requires_quorum FROM nathan_agent_role_policy WHERE app_id=? AND key=?", String(a.app), String(a.role)))[0];

async function mcpRow(env: AuthEnv, args: Args) {
  const id = String(args.identifier);

  // Reusing an identifier after removal creates a different server even with the same catalog.
  const resource = await rows(env, "SELECT rowid AS generation,identifier,app_id,name,full_scope,aliases,enabled,tool_enforcement," +
    "registered_clients_only,excluded_scopes FROM nathan_mcp_resources WHERE identifier=?", id);

  const app = String(args.app ?? resource[0]?.app_id ?? "");

  return {
    resource,
    audience: await rows(env, "SELECT * FROM nathan_token_audiences WHERE identifier=?", id),
    policy: await rows(env, "SELECT * FROM oauthResource WHERE identifier=?", id),
    permissions: await rows(env, "SELECT * FROM nathan_rbac_permissions WHERE app_id=? ORDER BY key", app),
    scopes: await rows(env, "SELECT * FROM nathan_mcp_scopes WHERE resource=? ORDER BY scope", id),
    tools: await rows(env, "SELECT * FROM nathan_mcp_tools WHERE resource=? ORDER BY name", id)
  };
}

const permissions = (env: AuthEnv, a: Args) => rows(env,
  "SELECT permission_key FROM nathan_rbac_role_permissions WHERE app_id=? AND role_key=? ORDER BY permission_key", String(a.app), String(a.role));

// A new service client is inserted disabled by the provider before we seal
// its secret. Unsealed reservations have no authority. Excluding them lets
// the final handoff compare against the same set as the approved request.
const issued = "NOT EXISTS (SELECT 1 FROM nathan_mcp_service_clients s WHERE s.client_id=c.clientId AND s.sealed=0)";

const RULES = {
  [ACTIVATE]: {
    tier: () => "high", target: a => "activation:" + registrationKey(a.app, a.stage),
    state: activationState, describe: describeActivation
  },
  nathan_app_register: {
    tier: () => "low", target: a => "app:" + a.id,
    state: (env, a) => appRow(env, a.id),
    describe: a => "Register application " + a.id + " at " + a.hostname + ". It starts disabled and admits nobody."
  },
  nathan_app_set_enabled: {
    tier: () => "low", target: a => "app:" + a.id,
    state: (env, a) => appRow(env, a.id),
    describe: a => (a.enabled ? "Enable" : "Disable") + " application " + a.id + "."
  },
  nathan_role_grant: {
    tier: () => "high",
    target: a => "grant:" + a.app + "/" + a.role + "/" + (a.principalType === "group" ? "group:" + a.group : "user:" + lower(a.email)),
    state: async (env, a) => ({
      app: await appRow(env, a.app),
      permissions: await permissions(env, a),
      role: await rows(env, 'SELECT * FROM nathan_rbac_roles WHERE app_id=? AND "key"=?', String(a.app), String(a.role)),
      user: await rows(env, 'SELECT "id","emailVerified","banned","role" FROM "user" WHERE lower("email")=?', lower(a.email)),
      grants: await rows(env, "SELECT id FROM nathan_rbac_grants WHERE app_id=? AND role_key=? AND principal_type='user' " +
        'AND principal_id IN (SELECT "id" FROM "user" WHERE lower("email")=?) ORDER BY id', String(a.app), String(a.role), lower(a.email))
    }),
    describe: async (a, env) => {
      const rights = (await permissions(env, a)).map(r => String(r.permission_key));

      return "Give " + lower(a.email) + " the role " + a.role + " on application " + a.app + "." +
        (rights.length ? " Permissions include " + rights.join(", ") + "." : "");
    },
    refuse: async (env, a) => {
      if (a.principalType !== "user") return "Plans grant roles to users only";
      const role = await rolePolicy(env, a);

      if (role?.scope === "tenant") return "Tenant roles require a workspace grant";

      return (role?.requires_quorum === 1 || lower(a.role) === "platform_admin") && env.NATHAN_PLAN_PROVIDER !== "openapproval"
        ? "Privileged roles require a critical approval" : null;
    }
  },
  nathan_role_revoke: {
    tier: () => "high", target: a => "grant-id:" + a.grantId,
    state: (env, a) => rows(env, "SELECT id,app_id,role_key,principal_type,principal_id FROM nathan_rbac_grants WHERE id=? AND app_id=?", String(a.grantId), String(a.app)),
    describe: a => "Revoke role grant " + a.grantId + " on application " + a.app + "."
  },
  nathan_client_register: {
    tier: () => "low", target: a => "registration:" + registrationKey(a.app, a.stage),
    state: registrationState,
    describe: a => "Register a " + (a.clientType === "public" ? "public" : "confidential") + " PKCE sign-in client “" + String(a.name).trim() +
      "” for " + a.app + "/" + a.stage + ". New clients start disabled. Redirect URIs: " + list(a.redirectUris).join(", ") +
      ". Scopes: " + signInScopes(a.scopes).join(" ") + "." + (a.sealTo ? " Its secret is sealed to the agent's one-time key." : ""),
    refuse: checkRegistration
  },
  nathan_client_set_disabled: {
    tier: () => "high", target: a => "client:" + a.clientId,
    state: (env, a) => clientState(env, a.clientId),
    describe: describeClientChange,
    refuse: checkClientChange
  },
  nathan_client_update_redirects: {
    tier: () => "high", target: a => "client:" + a.clientId,
    state: (env, a) => clientState(env, a.clientId),
    describe: a => "Replace the redirect URIs of OAuth client " + a.clientId + " with: " + list(a.redirectUris).join(", ") + ".",
    refuse: checkClientChange
  },
  nathan_machine_client_create: {
    tier: () => "high", target: a => "machine:" + a.audience + "/" + String(a.name).trim(),
    state: async (env, a) => ({
      audience: await rows(env, "SELECT a.identifier,a.app_id,r.disabled,r.allowedScopes FROM nathan_token_audiences a " +
        "JOIN oauthResource r ON r.identifier=a.identifier WHERE a.identifier=?", String(a.audience)),
      clients: await rows(env, "SELECT c.clientId FROM oauthClient c JOIN oauthClientResource l ON c.clientId=l.clientId " +
        "WHERE c.name=? AND l.resourceId=? AND " + issued + " ORDER BY c.clientId", String(a.name).trim(), String(a.audience))
    }),
    describe: a => "Create a disabled machine client “" + String(a.name).trim() + "” for " + a.audience + " with one sealed secret pickup.",
    refuse: (_env, a) => checkSealKey(a)
  },
  nathan_directory_client_create: {
    tier: () => "high", target: a => "directory:" + String(a.name).trim(),
    state: (env, a) => rows(env, "SELECT c.clientId FROM oauthClient c WHERE c.name=? AND " + issued + " ORDER BY c.clientId", String(a.name).trim()),
    describe: a => "Create a disabled directory client “" + String(a.name).trim() +
      "” with one sealed secret pickup. Once enabled it can read every account, membership and role.",
    refuse: (_env, a) => checkSealKey(a)
  },
  nathan_mcp_resource_register: {
    tier: () => "high", target: a => "mcp:" + a.identifier,
    state: (env, a) => mcpRow(env, a),
    describe: a => "Register MCP server " + a.identifier + " for application " + a.app + (a.name ? " (“" + a.name + "”)" : "") + "."
  },
  nathan_mcp_resource_set_enabled: {
    tier: () => "high", target: a => "mcp:" + a.identifier,
    state: (env, a) => mcpRow(env, a),
    describe: a => (a.enabled ? "Enable" : "Disable") + " MCP server " + a.identifier + "."
  },
} satisfies Record<string, StepRule>;

/** The rule for each tool a plan may use. */
export const STEP_TOOLS: ReadonlyMap<string, StepRule> = new Map(Object.entries(RULES));

/** The rule for `tool`, which the caller has already checked is listed. */
function ruleFor(tool: string): StepRule {
  const rule = STEP_TOOLS.get(tool);

  if (!rule) throw new PlanStepError("This tool cannot be used in a plan");

  return rule;
}

const StepsInput = z.array(z.object({ tool: z.string(), arguments: JsonRecord.optional() }).strict());

export type PlannedStep = { tool: string; arguments: Args; target: string; fingerprint: string; tier: Tier; description: string };

/** The fingerprint of a step's target as it is now. */
export async function stepFingerprint(env: AuthEnv, tool: string, args: Args): Promise<string> {
  const rule = ruleFor(tool);

  return sha256Hex(JSON.stringify(["nathan-plan-step-v1", tool, rule.target(args), await rule.state(env, args) ?? null]));
}

export async function effectiveTier(env: AuthEnv, tool: string, args: Args): Promise<Tier> {
  if (tool === "nathan_role_grant") {
    const role = await rolePolicy(env, args);

    if (role?.requires_quorum === 1 || lower(args.role) === "platform_admin") return "critical";
  }

  return ruleFor(tool).tier(args);
}

/** Refusal for a step as things are now, or null. */
export async function stepRefusal(env: AuthEnv, tool: string, args: Args): Promise<string | null> {
  try { return await ruleFor(tool).refuse?.(env, args) ?? null; }
  catch (error) { return error instanceof Error ? error.message : "Invalid step"; }
}

/**
 * Validates submitted steps (`check` validates arguments against the tool's own input schema) and
 * computes what the approver will see. Throws PlanStepError with a message safe to return.
 */
export async function planSteps(env: AuthEnv, raw: Json | undefined, check: (tool: string, args: Args) => Args): Promise<PlannedStep[]> {
  const input = StepsInput.safeParse(raw);

  if (!input.success) throw new PlanStepError("Give steps as a list of {tool, arguments}");

  if (input.data.length < 1 || input.data.length > MAX_STEPS) throw new PlanStepError("A plan has 1 to " + MAX_STEPS + " steps");

  const targets = new Set<string>(), planned: PlannedStep[] = [];

  for (const [index, step] of input.data.entries()) {
    const where = "Step " + (index + 1) + ": ", tool = step.tool;

    if (!STEP_TOOLS.has(tool)) throw new PlanStepError(where + "this tool cannot be used in a plan");

    let args: Args;

    try { args = tool === ACTIVATE ? Activation.parse(step.arguments) : check(tool, step.arguments ?? {}); } catch { throw new PlanStepError(where + "arguments do not match the tool's schema"); }

    if (args.confirm !== (tool === ACTIVATE ? activationConfirm(args) : requiredConfirm(tool, args))) throw new PlanStepError(where + "the confirm string does not match the change");
    const rule = ruleFor(tool);
    let target: string;

    try { target = rule.target(args); } catch (error) { throw new PlanStepError(where + (error instanceof Error ? error.message : "invalid target")); }

    if (targets.has(target)) throw new PlanStepError(where + "another step already changes " + target + "; use separate plans");
    targets.add(target);
    const refusal = await stepRefusal(env, tool, args);

    if (refusal) throw new PlanStepError(where + refusal);
    const description = await rule.describe(args, env);

    if (description.length > 4096 || /[\u202a-\u202e\u2066-\u2069]/u.test(description + JSON.stringify(args)))
      throw new PlanStepError(where + "the change cannot be displayed safely");
    const tier = await effectiveTier(env, tool, args);

    planned.push({ tool, arguments: args, target, fingerprint: await stepFingerprint(env, tool, args), tier, description });
  }

  await validateOnboarding(env, planned);

  return planned;
}

export const planTier = (steps: PlannedStep[]): Tier =>
  steps.reduce<Tier>((max, s) => TIER_RANK[s.tier] > TIER_RANK[max] ? s.tier : max, "low");

/** The digest the approver is shown (as a short code) and the decision is bound to. */
export const planDigest = (planId: string, agentId: string, summary: string, steps: PlannedStep[]) =>
  sha256Hex(JSON.stringify(["nathan-plan-v1", planId, agentId, summary, steps.map(s => [s.tool, s.arguments, s.target, s.fingerprint, s.tier, s.description])]));

/** Eight characters of the digest, grouped, for the agent and the approver to compare. */
export const approvalCode = (digest: string) => (digest.slice(0, 4) + "-" + digest.slice(4, 8)).toUpperCase();
