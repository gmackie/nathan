/**
 * Studio API v1: applications as one page each (IAM suite, Phase 3).
 *
 * GET /applications lists them with search, paging and counts. GET /applications/detail gathers
 * what belongs to one application: its sign-in clients, an access summary, its token audiences,
 * its MCP servers and its SAML service providers.
 *
 * Roles, audiences, MCP servers and SAML service providers already carry the application's id.
 * Clients belong through the explicit link in nathan_application_clients (migration 0056), which an
 * administrator sets here. Nothing in this module compares a hostname or a redirect URI with an
 * application: a client without a link is not on any application's page, and is listed by
 * GET /clients?link=unlinked instead.
 *
 * The existing GET /apps, POST /apps and POST /apps/status (./clients.ts) are unchanged.
 */
import { isText } from "../../shared/security.mjs";
import { queryBatch } from "../query-batch.ts";
import type { AuthEnv } from "../env";
import { searchApplications, setApplicationName, ApplicationRefusal } from "../admin-service";
import { ClientRefusal, UnknownClient, searchClients, linkClientApplication, unlinkClientApplication } from "../client-lifecycle";
import type { StudioRoute } from "./router";
import { studioError } from "./http";
import { applicationListQuery, applicationQuery, applicationNameInput, clientApplicationInput } from "./schemas-applications";

export const APPLICATION_CHANGE_REFUSAL = "Application change rejected";
const number = (value?: string) => isText(value) ? Number(value) : undefined;

type ApplicationRows = [
  { id: string; hostname: string; enabled: number; accessMode: string; name: string | null; createdAt: number; updatedAt: number },
  { permissions: number; roles: number; userGrants: number; groupGrants: number },
  { key: string; description: string; permissions: number; grants: number },
  { identifier: string; accessTokenTtl: number | null; disabled: number },
  { identifier: string; id: string; name: string; application: string | null },
  { identifier: string; name: string; enabled: number; connections: number; clients: number },
  { id: string; name: string; entityId: string; enabled: number; nameIdFormat: string; requirePasskey: number; updatedAt: number },
  { n: number }
];

/** One application and everything that carries its id, or is explicitly linked to it. */
export async function applicationDetail(env: AuthEnv, id: string) {
  const [apps, access, roles, audiences, audienceClients, mcpServers, saml, unlinked] = await queryBatch<ApplicationRows>(env.DB, [
    env.DB.prepare("SELECT id, display_name AS name, hostname, enabled, access_mode AS accessMode, created_at AS createdAt, updated_at AS updatedAt " +
      "FROM nathan_applications WHERE id=?1").bind(id),
    env.DB.prepare("SELECT (SELECT count(*) FROM nathan_rbac_permissions WHERE app_id=?1) AS permissions, " +
      "(SELECT count(*) FROM nathan_rbac_roles WHERE app_id=?1) AS roles, " +
      "(SELECT count(*) FROM nathan_rbac_grants WHERE app_id=?1 AND principal_type='user') AS userGrants, " +
      "(SELECT count(*) FROM nathan_rbac_grants WHERE app_id=?1 AND principal_type='group') AS groupGrants").bind(id),
    env.DB.prepare("SELECT r.key, r.description, " +
      "(SELECT count(*) FROM nathan_rbac_role_permissions x WHERE x.app_id=r.app_id AND x.role_key=r.key) AS permissions, " +
      "(SELECT count(*) FROM nathan_rbac_grants g WHERE g.app_id=r.app_id AND g.role_key=r.key) AS grants " +
      "FROM nathan_rbac_roles r WHERE r.app_id=?1 ORDER BY r.key LIMIT 100").bind(id),
    // A remote MCP server's identifier is a Nathan audience row too; it is listed under mcpServers, not here.
    env.DB.prepare('SELECT a.identifier, r."accessTokenTtl" AS accessTokenTtl, r."disabled" AS disabled ' +
      'FROM nathan_token_audiences a LEFT JOIN "oauthResource" r ON r."identifier"=a.identifier ' +
      "WHERE a.app_id=?1 AND NOT EXISTS(SELECT 1 FROM nathan_mcp_resources m WHERE m.identifier=a.identifier) ORDER BY a.identifier LIMIT 200").bind(id),
    // The clients an administrator linked to each audience, and which application each one belongs to.
    env.DB.prepare('SELECT l."resourceId" AS identifier, l."clientId" AS id, c."name" AS name, x.app_id AS application ' +
      'FROM "oauthClientResource" l JOIN nathan_token_audiences a ON a.identifier=l."resourceId" AND a.app_id=?1 ' +
      'JOIN "oauthClient" c ON c."clientId"=l."clientId" LEFT JOIN nathan_application_clients x ON x.client_id=l."clientId" ' +
      'ORDER BY l."resourceId", l."clientId" LIMIT 1000').bind(id),
    env.DB.prepare("SELECT m.identifier, m.name, m.enabled, " +
      "(SELECT count(*) FROM nathan_mcp_grants g WHERE g.resource=m.identifier AND g.expires_at>unixepoch()) AS connections, " +
      "(SELECT count(DISTINCT g.client_id) FROM nathan_mcp_grants g WHERE g.resource=m.identifier AND g.expires_at>unixepoch()) AS clients " +
      "FROM nathan_mcp_resources m WHERE m.app_id=?1 ORDER BY m.identifier LIMIT 50").bind(id),
    env.DB.prepare("SELECT id, name, entity_id AS entityId, enabled, name_id_format AS nameIdFormat, require_passkey AS requirePasskey, " +
      "updated_at AS updatedAt FROM nathan_saml_service_providers WHERE app_id=?1 ORDER BY id LIMIT 100").bind(id),
    env.DB.prepare('SELECT count(*) AS n FROM "oauthClient" c WHERE NOT EXISTS(SELECT 1 FROM nathan_application_clients x WHERE x.client_id=c."clientId")')
  ]);

  const app = apps.results[0];

  if (!app) throw new ApplicationRefusal("Unknown application");
  const summary = access.results[0] ?? {};
  const links = audienceClients.results;
  // The application's clients are exactly its linked ones (CLIENT_PAGE_MAX at a time; `page` says if there are more).
  const linked = await searchClients(env, { app: id, limit: 100 });

  return {
    application: { ...app, enabled: app.enabled === 1 },
    clients: linked.clients, clientsPage: linked.page,
    access: {
      mode: app.accessMode, permissions: summary.permissions ?? 0, roles: summary.roles ?? 0,
      grants: { users: summary.userGrants ?? 0, groups: summary.groupGrants ?? 0 }, roleList: roles.results
    },
    audiences: audiences.results.map(a => ({
      identifier: a.identifier, accessTokenTtl: a.accessTokenTtl ?? null, disabled: a.disabled === 1,
      clients: links.filter(l => l.identifier === a.identifier).map(({ id: clientId, name, application }) => ({ id: clientId, name, application: application ?? null }))
    })),
    mcpServers: mcpServers.results.map(m => ({ ...m, enabled: m.enabled === 1 })),
    samlServiceProviders: saml.results.map(sp => ({ ...sp, enabled: sp.enabled === 1, requirePasskey: sp.requirePasskey === 1 })),
    // Clients on no application's page. They are listed by GET /clients?link=unlinked.
    unlinkedClients: Number(unlinked.results[0]?.n ?? 0)
  };
}

/** Applications with counts, plus how many clients are on no application's page. */
async function applicationList(env: AuthEnv, query: { q?: string; offset?: string; limit?: string }) {
  const [list, unlinked] = await Promise.all([
    searchApplications(env, { q: query.q, offset: number(query.offset), limit: number(query.limit) }),
    env.DB.prepare('SELECT count(*) AS n FROM "oauthClient" c WHERE NOT EXISTS(SELECT 1 FROM nathan_application_clients x WHERE x.client_id=c."clientId")').first<{ n: number }>()
  ]);

  return { ...list, unlinkedClients: unlinked?.n ?? 0 };
}

const notFound: NonNullable<StudioRoute["refusal"]> = error => error instanceof ApplicationRefusal
  ? studioError(404, "not_found", "Unknown application")
  : studioError(503, "unavailable", "Applications are unavailable");

/** Refusals keep their own safe message; anything else gets the generic one. */
const refusal: NonNullable<StudioRoute["refusal"]> = error =>
  error instanceof UnknownClient ? studioError(404, "not_found", "Unknown client")
    : error instanceof ClientRefusal || error instanceof ApplicationRefusal ? studioError(409, "operation_rejected", error.message)
      : studioError(409, "operation_rejected", APPLICATION_CHANGE_REFUSAL);

export const routes: StudioRoute[] = [
  { method: "GET", path: "/applications", action: "applications.read", input: applicationListQuery,
    refusal: () => studioError(503, "unavailable", "Applications are unavailable"), run: ({ env }, q) => applicationList(env, q) },
  { method: "GET", path: "/applications/detail", action: "applications.detail.read", input: applicationQuery, refusal: notFound,
    run: ({ env }, q) => applicationDetail(env, q.id) },
  { method: "POST", path: "/applications/name", action: "applications.name", input: applicationNameInput, maxBytes: 4096, refusal,
    run: ({ env, actor }, body) => setApplicationName(env, body, actor) },
  // The explicit client-to-application link. `op` is link or unlink; both are audited.
  { method: "POST", path: "/applications/clients", action: "applications.clients.apply", input: clientApplicationInput, maxBytes: 4096, refusal,
    run: ({ env, actor }, body) => body.op === "link" ? linkClientApplication(env, body, actor) : unlinkClientApplication(env, body, actor) }
];
