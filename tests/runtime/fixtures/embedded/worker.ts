import { getAppPrincipal, withNathan, type AuthEnv } from "@nathan/worker";
export { NathanScimDirectory, NathanService, NathanVerifier } from "@nathan/worker";

export default withNathan<AuthEnv>({
  async fetch(request, env) {
    const { pathname } = new URL(request.url);
    if (pathname === "/me") return Response.json(await getAppPrincipal(request, env, "library"));
    if (pathname === "/" && request.method === "POST") return new Response(request.body);
    return new Response("library " + pathname);
  },
  async scheduled(_controller, env) {
    await env.DB.prepare("INSERT INTO host_events (name) VALUES ('library cron')").run();
  }
}, { siteMcp: {
  applicationId: "library",
  scopes: ["library:read", "groups:read"],
  async fetch(request, _env, _ctx, session) {
    if (request.method !== "POST") return new Response(null, { status: 405 });
    const message = await request.json<{ id: number; method: string; params?: { name?: string; arguments?: Parameters<typeof session.callMemberTool>[1] } }>();
    const result = (value: { tools: readonly { name: string; inputSchema?: { type: string } }[] } | { content: readonly { type: string; text: string }[] }) => Response.json({ jsonrpc: "2.0", id: message.id, result: value });

    if (message.method === "tools/list")
      return result({ tools: [{ name: "library_list", inputSchema: { type: "object" } }, ...session.memberTools] });

    if (message.method === "tools/call") {
      const name = message.params?.name;

      if (name === "library_list") return result({ content: [{ type: "text", text: "Library tools" }] });

      if (name && session.memberTools.some(tool => tool.name === name))
        return result(await session.callMemberTool(name, message.params?.arguments));
    }

    return Response.json({ jsonrpc: "2.0", id: message.id, error: { code: -32601, message: "Method or tool unavailable" } });
  }
} });
