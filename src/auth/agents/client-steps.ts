import type { AuthEnv } from "../env.ts";
import type { Json, JsonObject } from "./json.ts";
import { snapshotRows } from "./commit.ts";
import { PublicJwk } from "./proofs.ts";
import { clientAuth, clientName, importSealKey, registrationKey, validateRedirectUris } from "../../mcp/client-registration.mjs";
import { clientSnapshot, list, personReasons } from "../client-approval.ts";
import { matchesSignInPolicy, signInScopes } from "../sign-in-scopes.ts";

const registration = (env: AuthEnv, args: JsonObject) => env.DB.prepare(
  "SELECT registration_key,client_id,purpose,studio_enable_required FROM nathan_mcp_client_registrations WHERE registration_key=?"
).bind(registrationKey(args.app, args.stage)).first<{ registration_key: string; client_id: string | null; purpose: string; studio_enable_required: number }>();

const service = (env: AuthEnv, clientId: string) => env.DB.prepare(
  "SELECT kind,sealed FROM nathan_mcp_service_clients WHERE client_id=?"
).bind(clientId).first<{ kind: string; sealed: number }>();

export async function clientState(env: AuthEnv, clientId: Json | undefined): Promise<Json> {
  const id = String(clientId);
  // Capture the revision before reading the full client fingerprint. Both
  // the enable and redirect transactions recheck this exact query first.

  const control = await snapshotRows(env,
    "SELECT c.id,c.clientId,c.disabled,v.revision,l.id AS link_id,l.resourceId,s.kind,s.sealed," +
    "r.registration_key,r.purpose,r.studio_enable_required,r.studio_enable_reasons,p.principal_kind," +
    "b.app_id AS bound_app,b.kind AS binding_kind,b.bound_by,t.claim_name,t.tenants_field,t.admin_role," +
    "t.tenant_role_order,t.tenant_creation,t.account_invitations " +
    "FROM oauthClient c JOIN nathan_agent_client_revisions v ON v.client_id=c.clientId " +
    "LEFT JOIN oauthClientResource l ON l.clientId=c.clientId " +
    "LEFT JOIN nathan_mcp_service_clients s ON s.client_id=c.clientId " +
    "LEFT JOIN nathan_mcp_client_registrations r ON r.client_id=c.clientId " +
    "LEFT JOIN nathan_client_principals p ON p.client_id=c.clientId " +
    "LEFT JOIN nathan_client_apps b ON b.client_id=c.clientId " +
    "LEFT JOIN nathan_app_claim_profiles t ON t.app_id=b.app_id " +
    "WHERE c.clientId=? ORDER BY l.resourceId,l.id", id);

  const snapshot = await clientSnapshot(env, id);

  if (!snapshot) return null;

  if (!control.length) throw Error("The client changed while checking approval");

  return { fingerprint: snapshot.fingerprint, control, reasons: (await personReasons(env, id)).reasons };
}

export async function registrationState(env: AuthEnv, args: JsonObject): Promise<Json> {
  // A held claim has no linked client yet. Both reservation and handoff
  // recheck the linked row, then the handoff also checks its claim token.
  const [row] = await snapshotRows(env,
    "SELECT registration_key,client_id,purpose,studio_enable_required FROM nathan_mcp_client_registrations " +
    "WHERE registration_key=? AND client_id IS NOT NULL", registrationKey(args.app, args.stage));

  return row ? { ...row, client: await clientState(env, row.client_id) } : null;
}

export async function checkSealKey(args: JsonObject) {
  if (!PublicJwk.safeParse(args.sealTo).success) return "Provide only the public one-time sealTo key";
  await importSealKey(args.sealTo);

  return null;
}

export async function checkRegistration(env: AuthEnv, args: JsonObject) {
  if (args.purpose === "admin-mcp") return "Admin MCP clients require a separate critical approval";
  const { confidential, method } = clientAuth(args.clientType, args.tokenEndpointAuthMethod);
  const uris = validateRedirectUris(args.redirectUris, { issuerOrigin: new URL(env.NATHAN_ISSUER).origin, confidential });
  const scopes = signInScopes(args.scopes);
  const name = clientName(args.name);

  if (confidential) {
    const refusal = await checkSealKey(args);

    if (refusal) return refusal;
  } else if (args.sealTo !== undefined) return "Public clients have no secret";

  // Do not let an idempotent retry adopt an unrelated existing registration.
  const row = await registration(env, args);

  if (!row) return null;
  const current = row.client_id && await clientSnapshot(env, row.client_id);

  if (!current || row.purpose !== "sign-in" || current.client.name !== name || current.client.tokenEndpointAuthMethod !== method ||
    JSON.stringify(list(current.client.redirectUris)) !== JSON.stringify(uris) || current.resources.length ||
    !matchesSignInPolicy(current.client, scopes) || current.client.requirePKCE !== 1 ||
    (args.requirePasskeyApproval === true && !row.studio_enable_required))
    return "The existing registration has different settings. Reconcile it before retrying.";

  return null;
}

export async function checkClientChange(env: AuthEnv, args: JsonObject) {
  const id = String(args.clientId);
  const { reasons } = await personReasons(env, id);

  if (reasons.includes("admin_mcp")) return "Admin MCP clients require a separate critical approval";

  if (args.disabled === false && reasons.length && !(reasons.length === 1 && reasons[0] === "fleet_setup")) return "Only its own passkey approval link can enable this client";
  const current = await clientSnapshot(env, id);

  if (!current) return "Unknown OAuth client";
  const control = await service(env, id);

  if (control && args.disabled === false && !control.sealed) return "No sealed handoff was committed for this client";

  return null;
}

export async function describeClientChange(args: JsonObject, env: AuthEnv) {
  const id = String(args.clientId);
  const control = await service(env, id);
  const snapshot = await clientSnapshot(env, id);
  const kind = control?.kind ?? "OAuth";
  const effect = kind === "directory" ? " It can read the entire directory, including membership and roles." : "";
  const setup = (await personReasons(env, id)).reasons.includes("fleet_setup");

  const review = setup && snapshot ? " The operator requires administrator passkey approval. Redirect URIs: " +
    list(snapshot.client.redirectUris).join(", ") + ". Scopes: " + list(snapshot.client.scopes).join(" ") +
    ". Authentication: " + snapshot.client.tokenEndpointAuthMethod + "." : "";

  const resources = snapshot?.resources.length ? " Resources: " + snapshot.resources.join(", ") + "." : "";

  return (args.disabled ? "Disable " : "Enable ") + kind + " client “" + (snapshot?.client.name ?? id) + "” (" + id + ")." + resources + effect + review;
}
