/**
 * Test-only Worker for the member MCP tools (src/auth/member-mcp-tools.ts). The tools have no route
 * in the identity Worker yet, so this bundle is how they run in workerd against real D1. Never
 * deployed, and it authenticates nobody: the test names the caller.
 *
 * /call runs one tool exactly as a transport would; /passkey is the step-up check a transport may
 * ask for; /seed/* set up fixtures through the real group and people services with the
 * administrator rights the tools themselves never have.
 */
import { executeMemberTool, recentPasskeyOnLiveSession, MemberToolRefusal, MEMBER_TOOLS } from "../../../src/auth/member-mcp-tools.ts";
import { applyGroupOperation } from "../../../src/auth/groups/service.ts";
import { evaluateGroup } from "../../../src/auth/groups/engine.ts";

export default {
  async fetch(request: Request, env: any): Promise<Response> {
    const { pathname } = new URL(request.url);
    const body: any = request.method === "POST" ? await request.json() : {};

    if (pathname === "/tools") return Response.json(MEMBER_TOOLS);

    if (pathname === "/call") {
      try { return Response.json({ ok: true, data: await executeMemberTool(env, body.caller, body.name, body.args) }); }
      catch (error) {
        if (error instanceof MemberToolRefusal) return Response.json({ ok: false, code: error.code, message: error.message, status: error.status });

        return Response.json({ ok: false, code: "thrown", message: String(error) }, { status: 500 });
      }
    }

    if (pathname === "/passkey") return Response.json(await recentPasskeyOnLiveSession(env, body.userId, body.sessionId));

    if (pathname === "/seed/group") return Response.json(await applyGroupOperation(env, { userId: body.actor, admin: true }, body.op));

    if (pathname === "/seed/evaluate") return Response.json(await evaluateGroup(env, body.group));

    return new Response("not found", { status: 404 });
  }
};
