import type { AuthEnv } from "./env";
import { ADMIN_MCP_PATH, MCP_PATH } from "./mcp-endpoints.ts";

const endpoint = "https://observe.gmac.io/otlp/v1/traces";

function routeGroup(path: string) {
  if (path === "/healthz" || path === "/__nathan/healthz") return "health";

  if (path === MCP_PATH || path === ADMIN_MCP_PATH) return "admin-mcp";

  if (path === "/studio" || path.startsWith("/studio/")) return "studio";

  if (path === "/sign-in" || path.startsWith("/sign-in/")) return "sign-in";

  if (path.startsWith("/api/auth/")) return "auth";

  return "other";
}

/** Construct the whole payload from fixed labels, timing and response status.
 * Never forward incoming headers, URL values, request bodies or exception objects. */
export async function sendDataflareRequest(
  project: string, key: string, group: string, status: number, started: number, ended: number
) {
  const id = () => crypto.randomUUID().replaceAll("-", "");
  const nanos = (ms: number) => String(BigInt(ms) * 1_000_000n);
  await fetch(endpoint, {
    method: "POST", redirect: "manual", signal: AbortSignal.timeout(2500),
    headers: {
      Authorization: "Bearer " + key,
      "Content-Type": "application/json",
      "X-Dataflare-Project": project
    },
    body: JSON.stringify({ resourceSpans: [{
      resource: { attributes: [{ key: "service.name", value: { stringValue: project } }] },
      scopeSpans: [{ scope: { name: "nathan" }, spans: [{
        traceId: id(), spanId: id().slice(0, 16), name: group, kind: 2,
        startTimeUnixNano: nanos(started), endTimeUnixNano: nanos(ended),
        status: { code: status >= 500 ? 2 : 0 },
        attributes: [{ key: "http.response.status_code", value: { intValue: String(status) } }]
      }] }]
    }] })
  });
}

export async function observeNathanRequest(
  request: Request, env: AuthEnv, ctx: ExecutionContext, handle: typeof import("./worker").handleNathanRequest
) {
  const { NATHAN_DATAFLARE_PROJECT: project, NATHAN_DATAFLARE_SERVER_KEY: key } = env;

  if (!project || !key) return handle(request, env, ctx);
  const url = new URL(request.url);

  if (url.origin !== env.NATHAN_ISSUER) return handle(request, env, ctx);
  const started = Date.now();
  let status = 500;

  try {
    const response = await handle(request, env, ctx);
    status = response.status;

    return response;
  } finally {
    try {
      ctx.waitUntil(sendDataflareRequest(project, key, routeGroup(url.pathname), status, started, Date.now())
        .catch(() => {}));
    } catch { /* Observability must never affect identity requests. */ }
  }
}
