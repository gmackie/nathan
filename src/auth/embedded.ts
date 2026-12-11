import type { AuthEnv } from "./env";
import { hasManagementIngress } from "./management-ingress";
import { isMcpOAuthPath } from "./mcp-oauth";
import { handleNathanRequest, resumeNathanSignIn, runNathanMaintenance, NathanService as StandaloneService } from "./worker";

export { getAppPrincipal, NathanVerifier, NathanScimDirectory, NathanFleetEnrollment } from "./worker";
export type { AppPrincipal } from "./worker";
export type { AuthEnv } from "./env";

const namespaces = [
  "/api/auth", "/studio", "/security", "/sign-in", "/saml/idp", "/scim/v2", "/directory", "/apps/v1/entitlements", "/apps/v1/tenants", "/mcp-oauth", "/__nathan/ui"
];
const exactPaths = new Set([
  "/consent", "/mcp", "/mcp/handoff", "/oauth/agent-callback", "/__nathan/healthz", "/.well-known/oauth-authorization-server/api/auth",
  "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/mcp"
]);

function ownsPath(path: string): boolean {
  return exactPaths.has(path) || isMcpOAuthPath(path) || namespaces.some(prefix => path === prefix || path.startsWith(prefix + "/"));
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

/** Mount Nathan on its protocol and UI routes. The host owns other routes and its Worker events. */
export function withNathan<E extends AuthEnv, Q = unknown, Cf = unknown, Props = unknown>(
  app: AppWorker<E, Q, Cf, Props>
): AppWorker<E, Q, Cf, Props> {
  return {
    ...app,
    async fetch(request, env, ctx) {
      const { pathname, origin } = new URL(request.url);
      const shared = env.NATHAN_ADMIN_ORIGIN !== undefined;
      // Only the public issuer can dispatch to the embedded app in shared Access mode.
      const sharedPublic = shared && origin === env.NATHAN_ISSUER &&
        env.NATHAN_APP_ID === undefined && env.NATHAN_APP_ORIGIN === undefined;
      if (ownsPath(pathname) || (shared && !sharedPublic)) {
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
