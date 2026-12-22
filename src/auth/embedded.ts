import type { AuthEnv } from "./env";
import { ownsMobileAssociation } from "./agents/mobile-association";
import { APPROVAL_PATH } from "./client-approval";
import { hasManagementIngress } from "./management-ingress";
import { isMcpOAuthPath } from "./mcp-oauth";
import { ADMIN_MCP_PATH, MCP_METADATA_PATH, MCP_PATH, siteMcpEnabled } from "./mcp-endpoints";
import { handleSiteMcp, type SiteMcpSession } from "./site-mcp";
import { handleNathanRequest, resumeNathanSignIn, runNathanMaintenance, NathanService as StandaloneService } from "./worker";

export { getAppPrincipal, NathanVerifier, NathanScimDirectory, NathanFleetEnrollment } from "./worker";

export type { AppPrincipal } from "./worker";

export type { AuthEnv } from "./env";

export type { SiteMcpSession } from "./site-mcp";

const namespaces = [
  "/agents", "/approve/agent", "/approve/plan", "/approve/provision",
  "/api/auth", "/studio", "/security", "/sign-in", "/saml/idp", "/scim/v2", "/directory", "/apps/v1/entitlements", "/apps/v1/tenants", "/mcp-oauth", "/__nathan/ui"
];
const exactPaths = new Set([
  "/consent", MCP_PATH, ADMIN_MCP_PATH, MCP_PATH + "/server-card", ADMIN_MCP_PATH + "/server-card",
  "/mcp/handoff", "/oauth/agent-callback", "/__nathan/healthz", "/.well-known/oauth-authorization-server/api/auth",
  MCP_METADATA_PATH, MCP_METADATA_PATH + MCP_PATH, MCP_METADATA_PATH + ADMIN_MCP_PATH
]);

function ownsPath(path: string): boolean {
  return exactPaths.has(path) || isMcpOAuthPath(path) || path.startsWith(APPROVAL_PATH) ||
    namespaces.some(prefix => path === prefix || path.startsWith(prefix + "/"));
}

// Older standalone installations can omit these flags for legacy bootstrap. A new
// app installation defaults to verified owner enrollment and a recent passkey.
function mountedEnv(env: AuthEnv): AuthEnv {
  return {
    ...env,
    NATHAN_BOOTSTRAP_REQUIRED: env.NATHAN_BOOTSTRAP_REQUIRED === "false" ? "false" : "true",
    NATHAN_ADMIN_STEPUP_REQUIRED: env.NATHAN_ADMIN_STEPUP_REQUIRED === "false" ? "false" : "true"
  };
}

export class NathanService extends StandaloneService {
  constructor(ctx: ExecutionContext, env: AuthEnv) {
    super(ctx, mountedEnv(env));
  }
}

export default {
  fetch: (request: Request, env: AuthEnv, ctx: ExecutionContext) => handleNathanRequest(request, mountedEnv(env), ctx),
  scheduled: runNathanMaintenance
};

type AppWorker<E, Q, Cf, Props> = ExportedHandler<E, Q, Cf, Props> & Required<Pick<ExportedHandler<E, Q, Cf, Props>, "fetch">>;

type MountOptions<E, Q, Cf, Props> = {
  siteMcp?: {
    applicationId: string;
    scopes?: readonly string[];
    fetch(request: Parameters<AppWorker<E, Q, Cf, Props>["fetch"]>[0], env: E, ctx: ExecutionContext<Props>,
      session: SiteMcpSession): Response | Promise<Response>;
  };
};

/** Mount Nathan on its protocol and UI routes. The host owns other routes and its Worker events. */
export function withNathan<E extends AuthEnv, Q = unknown, Cf = unknown, Props = unknown>(
  app: AppWorker<E, Q, Cf, Props>, options: MountOptions<E, Q, Cf, Props> = {}
): AppWorker<E, Q, Cf, Props> {
  return {
    ...app,
    async fetch(request, env, ctx) {
      const { pathname, origin } = new URL(request.url);
      const shared = env.NATHAN_ADMIN_ORIGIN !== undefined;

      // Only the public issuer can dispatch to the embedded app in shared Access mode.
      const sharedPublic = shared && origin === env.NATHAN_ISSUER &&
        env.NATHAN_APP_ID === undefined && env.NATHAN_APP_ORIGIN === undefined;

      if (options.siteMcp && siteMcpEnabled(env) && (sharedPublic || !hasManagementIngress(env)) &&
          [MCP_PATH, MCP_METADATA_PATH, MCP_METADATA_PATH + MCP_PATH].includes(pathname)) {
        const site = options.siteMcp;

        return handleSiteMcp(request, mountedEnv(env), site.applicationId, site.scopes,
          session => site.fetch(request, env, ctx, session));
      }

      if (ownsPath(pathname) || ownsMobileAssociation(env, pathname) || (shared && !sharedPublic)) {
        return handleNathanRequest(request, mountedEnv(env), ctx);
      }
      if (pathname === "/" && request.method === "GET" && origin === env.NATHAN_ISSUER &&
          env.NATHAN_INSTALL_ACTIVE !== "false" && (sharedPublic || !hasManagementIngress(env))) {
        const pending = await resumeNathanSignIn(request, mountedEnv(env));
        if (pending) return pending;
      }
      return app.fetch(request, env, ctx);
    },
    scheduled(controller, env, ctx) {
      ctx.waitUntil(runNathanMaintenance(controller, env));
      return app.scheduled?.(controller, env, ctx);
    }
  };
}
