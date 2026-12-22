import type { JsonValue } from "../shared/json";
import type { AuthEnv } from "./env";
import { createAuth } from "./instance";
import { loadSocialCredentials } from "./provider-store";
import { CLIENT_MAY_USE_SQL, mcpGrantStatus } from "./mcp-oauth";
import { legacyMcpResource } from "./mcp-endpoints";
import { executeMemberTool } from "./member-mcp-tools";
import { MEMBER_TOOLS, isMemberWriteTool, memberTool } from "../mcp/member-tools.mjs";
import { textContent } from "../mcp/protocol.mjs";
import { nathanMcp } from "../sdk/mcp.mjs";
import { isAppId } from "../shared/policy.mjs";

type Gate = ReturnType<typeof nathanMcp>;

type Principal = Parameters<Parameters<Gate["handle"]>[1]>[0];

/** The mounted app adds these definitions and the dispatcher to its own MCP router. */
export type SiteMcpSession = {
  principal: Principal;
  memberTools: (typeof MEMBER_TOOLS)[number][];
  /** Only named member tools are accepted. The caller is taken from the live grant. */
  callMemberTool(name: string, args?: JsonValue): Promise<ReturnType<typeof textContent>>;
};

export function handleSiteMcp(
  request: Request, env: AuthEnv, applicationId: string, scopes: readonly string[] | undefined,
  dispatch: (session: SiteMcpSession) => Response | Promise<Response>
): Promise<Response> {
  const resource = legacyMcpResource(env);
  const origin = new URL(resource).origin;

  if (env.NATHAN_INSTALL_ACTIVE === "false" || new URL(request.url).origin !== origin || !isAppId(applicationId))
    return Promise.resolve(new Response(null, { status: 404 }));

  if (request.headers.has("Origin") && request.headers.get("Origin") !== origin)
    return Promise.resolve(new Response(null, { status: 403 }));

  const gate = nathanMcp({
    NATHAN_ISSUER: new URL("/api/auth", resource).href,
    NATHAN: {
      async mcpGrant(input: { token: string; resource: string; gate?: number; seen?: string[] }) {
        if (input.resource !== resource) return { active: false };
        const auth = createAuth(env, await loadSocialCredentials(env));

        return mcpGrantStatus(env, auth, input.token, resource, applicationId, { gate: input.gate, seen: input.seen });
      }
    }
  }, { resource, ...(scopes && { scopes: [...scopes] }) });

  return gate.handle(request, async principal => {
    if (!principal.sub) return gate.challenge();

    const allowed = (tool: (typeof MEMBER_TOOLS)[number]) =>
      (principal.tools.enforced ? principal.canCall(tool.name) : principal.can(tool.scope)) &&
      (!isMemberWriteTool(tool.name) || (env.NATHAN_MCP_WRITE_ENABLED === "true" && principal.can(tool.scope)));

    const userId = principal.sub;

    return dispatch({
      principal,
      memberTools: MEMBER_TOOLS.filter(allowed),
      async callMemberTool(name, args) {
        const tool = memberTool(name);

        if (!tool || !allowed(tool)) throw new Error("Member tool denied");

        if (!isMemberWriteTool(tool.name)) return textContent(await executeMemberTool(env, { userId }, tool.name, args));

        // The site token names a user and grant. The session that approved the write scope stays in D1.
        const grant = await env.DB.prepare("SELECT g.member_session_id AS sessionId FROM nathan_mcp_grants g " +
          "JOIN nathan_mcp_clients c ON c.client_id=g.client_id AND c.expires_at>unixepoch() " +
          "JOIN nathan_mcp_resources r ON r.identifier=g.resource AND r.enabled=1 AND r.app_id=? " +
          "WHERE g.id=? AND g.user_id=? AND g.client_id=? AND g.resource=? AND g.expires_at>unixepoch() " +
          "AND instr(' '||g.scope||' ', ' '||?||' ')>0 AND " + CLIENT_MAY_USE_SQL)
          .bind(applicationId, principal.grantId, userId, principal.clientId, resource, tool.scope)
          .first<{ sessionId: string | null }>();

        if (!grant?.sessionId) throw new Error("Group changes require a connection authorized with a recent passkey sign-in");

        return textContent(await executeMemberTool(env, { userId, sessionId: grant.sessionId }, tool.name, args));
      }
    });
  });
}
