import { z } from "zod";
import type { AuthEnv } from "../env.ts";
import type { PlannedStep } from "./plan-steps.ts";
import { snapshotRows } from "./commit.ts";
import { PublicJwk, thumbprint } from "./proofs.ts";
import { signInScopes } from "../sign-in-scopes.ts";
import { clientAuth, registrationKey } from "../../mcp/client-registration.mjs";
import type { JsonObject } from "./json.ts";

export const ACTIVATE = "nathan_client_activate_registered";
export const onboarding = (steps: PlannedStep[]) => steps.at(-1)?.tool === ACTIVATE;

const issuer = z.string().max(300).url().refine(value => {
  const url = new URL(value);

  return url.protocol === "https:" && !url.port && value === url.origin + "/api/auth";
});

const Target = z.strictObject({
  app: z.string().regex(/^[a-z][a-z0-9-]{0,39}$/), stage: z.string().regex(/^[a-z][a-z0-9-]{0,31}$/),
  issuer, childIssuer: issuer.optional(), releaseDigest: z.string().regex(/^[0-9a-f]{64}$/),
  destination: z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\/[A-Za-z0-9][A-Za-z0-9._-]{0,99}$/)
});

const Pin = Target.extend({
  ownerId: z.string().min(1), childOwnerId: z.string().min(1).optional(),
  keyThumbprint: z.string().regex(/^[A-Za-z0-9_-]{43}$/)
});

export const Activation = Target.extend({
  requestId: z.string().regex(/^[A-Za-z0-9_-]{16,64}$/), confirm: z.string()
});

export const activationConfirm = (a: JsonObject) => "CONFIRM ACTIVATE REGISTERED " + registrationKey(a.app, a.stage);

// Routes are operator-owned. In particular a submitted child hostname or an
// agent's assertion that both issuers have the same owner conveys no authority.
export function pinnedTarget(env: AuthEnv, a: JsonObject) {
  const wanted = Target.strip().parse(Activation.parse(a));

  const matches = z.array(Pin).parse(JSON.parse(env.NATHAN_ONBOARDING_TARGETS ?? "[]"))
    .filter(t => t.app === wanted.app && t.stage === wanted.stage);

  const pin = matches[0];

  if (!env.NATHAN_ONBOARDING || matches.length !== 1 ||
      wanted.issuer !== new URL(env.NATHAN_ISSUER).origin + "/api/auth" ||
      JSON.stringify(Target.strip().parse(pin)) !== JSON.stringify(wanted) ||
      (pin.childIssuer ? pin.childIssuer === pin.issuer || pin.childOwnerId !== pin.ownerId : pin.childOwnerId !== undefined))
    throw Error("Onboarding destination is not authorized");

  return pin;
}

export async function activationState(env: AuthEnv, a: JsonObject) {
  const target = pinnedTarget(env, a);
  const applications = await snapshotRows(env, "SELECT * FROM nathan_applications WHERE id=?", target.app);

  const switches = await snapshotRows(env, "SELECT name FROM nathan_mcp_admin_tool_settings WHERE off=1 AND name IN " +
    "('nathan_client_register','nathan_client_set_disabled','nathan_app_set_enabled','nathan_role_grant') ORDER BY name");

  if (switches.length || applications.length !== 1 || applications[0].enabled !== 0) throw Error("Onboarding target unavailable");

  const roles = await snapshotRows(env, "SELECT * FROM nathan_rbac_roles WHERE app_id=? ORDER BY key", target.app);

  const permissions = await snapshotRows(env,
    "SELECT * FROM nathan_rbac_role_permissions WHERE app_id=? ORDER BY role_key,permission_key", target.app);

  return { target, applications, roles, permissions };
}

export function describeActivation(a: JsonObject, env: AuthEnv) {
  const t = pinnedTarget(env, a);
  const child = t.childIssuer ? " Same-owner child " + t.childIssuer + " will trust verified email from this parent." : "";

  return "Issuer " + t.issuer + "." + child + " Deliver the new " + t.app + "/" + t.stage +
    " client only to " + t.destination + " (" + (t.stage === "development" ? "shared development" : t.stage) + "), sealed to key " + t.keyThumbprint +
    ". After verified delivery and independent release authorization, deploy " + t.releaseDigest +
    ". Enable the application and this new client together only after verified healthy deployment. No existing client may be substituted.";
}

export async function validateOnboarding(env: AuthEnv, steps: PlannedStep[], owner?: string) {
  if (!steps.some(s => s.tool === ACTIVATE)) return;

  const last = steps.at(-1);
  const enable = steps.at(-2);
  const registration = steps[0];
  const a = registration.arguments;

  if (last?.tool !== ACTIVATE) throw Error("Activation must be last");
  const { target, applications } = await activationState(env, last.arguments);

  if ((owner !== undefined && owner !== target.ownerId) ||
      registration.tool !== "nathan_client_register" || a.clientType !== "confidential" || a.requirePasskeyApproval !== true ||
      a.app !== target.app || a.stage !== target.stage || (a.purpose !== undefined && a.purpose !== "sign-in") ||
      await thumbprint(PublicJwk.parse(a.sealTo)) !== target.keyThumbprint ||
      enable?.tool !== "nathan_app_set_enabled" || enable.arguments.id !== target.app || enable.arguments.enabled !== true ||
      steps.slice(1, -2).some(s => s.tool !== "nathan_role_grant" || s.arguments.app !== target.app))
    throw Error("Invalid onboarding sequence");

  const uris = z.array(z.string().url()).min(1).parse(a.redirectUris);
  const origin = "https://" + applications[0].hostname;

  if (target.childIssuer) {
    const { method } = clientAuth(a.clientType, a.tokenEndpointAuthMethod);
    const scopes = signInScopes(a.scopes);

    if (method !== "client_secret_basic" || !["openid", "profile", "email"].every(scope => scopes.includes(scope)))
      throw Error("Child issuer needs Basic authentication with openid, profile and email");
  }

  if (target.childIssuer
    ? uris.length !== 1 || uris[0] !== target.childIssuer + "/callback/nathan" ||
      target.childIssuer !== "https://id." + applications[0].hostname + "/api/auth"
    : uris.some(uri => new URL(uri).origin !== origin))
    throw Error("Wrong redirect destination");

  if (await env.DB.prepare("SELECT 1 FROM nathan_mcp_client_registrations WHERE registration_key=?")
    .bind(registrationKey(a.app, a.stage)).first()) throw Error("Onboarding requires a new registration");
}

export async function mayReview(env: AuthEnv, id: string, tier: string, owner: string | null, actor: string) {
  if (actor === owner) return true;

  if (tier !== "critical") return false;

  const prior = await env.DB.prepare("SELECT user_id FROM nathan_agent_decisions WHERE plan_id=? LIMIT 1")
    .bind(id).first<{ user_id: string }>();

  return !prior || prior.user_id === owner;
}
