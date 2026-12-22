/** A signed enrollment request conveys no authority until Steward verifies and issues it. */
import { z } from "zod";
import { InitialGrant as initialGrantSchema } from "../../shared/initial-grant.mjs";
import { clientNeedsPerson } from "../client-approval.ts";
import type { AuthEnv } from "../env.ts";
import { ownedApp } from "./authority.ts";
import type { PlannedStep } from "./plan-steps.ts";

export const InitialGrant = initialGrantSchema;

export type InitialGrant = z.infer<typeof InitialGrant>;

const tenant = z.string().regex(/^[a-zA-Z0-9][a-zA-Z0-9._:/-]{0,255}$/);
const bindingMethod = z.function();

async function ordinaryTarget(env: AuthEnv, pair: InitialGrant["permissions"][number]) {
  const [kind, id] = pair.resource.split(":");
  const enabled = pair.action.endsWith(".enable");

  const step: Pick<PlannedStep, "tool" | "arguments" | "tier"> = kind === "app"
    ? { tool: "nathan_app_set_enabled", tier: "low", arguments: { id, enabled } }
    : { tool: "nathan_client_set_disabled", tier: "high", arguments: { clientId: id, disabled: !enabled } };

  const app = await ownedApp(env, [step]);

  if (!app || (kind === "client" && await clientNeedsPerson(env, id))) return false;

  const blocked = await env.DB.prepare(
    "SELECT 1 FROM nathan_agent_role_policy WHERE app_id=? AND requires_quorum=1 " +
    "UNION ALL SELECT 1 FROM nathan_mcp_admin_tool_settings WHERE name=? AND off=1 " +
    "UNION ALL SELECT 1 FROM nathan_client_principals WHERE ?='client' AND client_id=? LIMIT 1"
  ).bind(app, step.tool, kind, id).first();

  return !blocked;
}

/** Validate before persisting a request and again before issuing the exact approved scope. */
export async function validateInitialGrant(env: AuthEnv, input: InitialGrant | undefined): Promise<string | null> {
  if (input === undefined) return null;
  const parsed = InitialGrant.safeParse(input);

  if (!parsed.success || env.NATHAN_MCP_WRITE_ENABLED !== "true" || !tenant.safeParse(env.NATHAN_STEWARD_TENANT).success ||
    !bindingMethod.safeParse(env.STEWARD_GRANTS?.check).success || !bindingMethod.safeParse(env.STEWARD_ISSUER?.issue).success ||
    !env.NATHAN_STEWARD_SIGNING_KEY || new URL(env.NATHAN_ISSUER).protocol !== "https:")
    throw Error("Initial grant requests are unavailable");

  try {
    const bytes = Uint8Array.from(atob(env.NATHAN_STEWARD_SIGNING_KEY), value => value.charCodeAt(0));
    await crypto.subtle.importKey("pkcs8", bytes, "Ed25519", false, ["sign"]);

    for (const pair of parsed.data.permissions) {
      if (!await ordinaryTarget(env, pair)) throw Error("Unsupported grant scope");
    }
  } catch { throw Error("Initial grant requests are unavailable"); }

  return JSON.stringify(parsed.data);
}
