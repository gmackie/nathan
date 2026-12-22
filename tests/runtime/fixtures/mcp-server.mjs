/**
 * Test-only remote MCP server Worker (NATH-14): the MCP TypeScript SDK's Web Standards transport in
 * stateless mode behind nathanMcp(). Every request builds a server bound to the caller. Never deployed.
 *
 * Two kinds of application, chosen by the Worker's MCP_APP_CHECKS variable:
 * - default: a careful application. A tool is listed and callable only while the caller's
 *   effective scopes allow it (`user.can`), as before the gate existed.
 * - "off": an application that checks nothing itself. It registers every tool for every caller, so
 *   whatever is hidden or refused there is the work of Nathan's gate in mcp.handle() alone.
 *
 * nathanMcp() is built once per isolate, so its grant-check cache is real (MCP_CACHE_SECONDS).
 * `X-Test-Sse: 1` makes the transport answer with an event stream instead of JSON. `/__test/calls`
 * (outside mcp.handle) reports how often the application's handler and each tool ran.
 */
import { isText } from "../../../src/shared/security.mjs";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { WebStandardStreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/webStandardStreamableHttp.js";
import { nathanMcp } from "../../../src/sdk/mcp.mjs";

const NOTES = [{ id: "n1", title: "Groceries" }, { id: "n2", title: "Plans" }];
let mcp;
const calls = { handled: 0, executed: [] };

export default {
  async fetch(request, env) {
    mcp ??= nathanMcp(env, {
      resource: env.MCP_RESOURCE, resourceName: "Notes",
      scopes: ["notes:read", "notes:write", "notes:share", "notes:export"],
      cacheSeconds: Number(env.MCP_CACHE_SECONDS ?? "30")
    });
    const url = new URL(request.url);

    if (url.pathname === "/__test/calls") {
      const snapshot = { handled: calls.handled, executed: [...calls.executed] };

      if (url.searchParams.has("reset")) { calls.handled = 0; calls.executed.length = 0; }

      return Response.json(snapshot);
    }
    if (url.pathname === "/whoami") {
      return mcp.handle(request, user => Response.json({ sub: user.sub, clientId: user.clientId, scopes: user.scopes, canWrite: user.can("notes:write"),
        tools: user.tools, canCallList: user.canCall("notes_list"), canCallExport: user.canCall("notes_export") }));
    }
    if (url.pathname === "/notes/write") {
      return mcp.handle(request, user => user.require("notes:write") ?? new Response("written"));
    }

    if (url.pathname !== "/mcp" && !mcp.isMetadataRequest(request)) return new Response("not found", { status: 404 });
    const open = env.MCP_APP_CHECKS === "off";

    return mcp.handle(request, async user => {
      calls.handled++;
      const server = new McpServer({ name: "notes", version: "1.0.0" });

      const tool = (name, description, result) => server.registerTool(name, { description }, async () => {
        calls.executed.push(name);

        return { content: [{ type: "text", text: isText(result) ? result : JSON.stringify(result) }] };
      });

      tool("whoami", "Who the token speaks for", { sub: user.sub, scopes: user.scopes });

      if (open || user.can("notes:read")) tool("notes_list", "List notes", NOTES);

      if (open || user.can("notes:write")) tool("notes_write", "Write a note", "written");

      if (open || user.can("notes:export")) tool("notes_export", "Export every note", NOTES);

      // Served by the careless application only, and never added to Nathan's catalog by the tests.
      if (open) tool("notes_purge", "Delete every note", "purged");
      const transport = new WebStandardStreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: request.headers.get("X-Test-Sse") !== "1" });
      await server.connect(transport);
      return transport.handleRequest(request);
    });
  }
};
