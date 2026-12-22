import assert from "node:assert/strict";
import { resolve } from "node:path";
import test from "node:test";
import { build } from "esbuild";
import "../fixtures/ts-modules.mjs";
import { start } from "./helpers.mjs";

const { gateSnippet } = await import("../../src/ui/pages/studio/areas/mcp/model.ts");

test("the generated gate snippet protects the exact endpoint and serves metadata alongside existing routes", async t => {
  const registration = { identifier: "https://notes.example.test/projects/mcp", name: "Notes", app: "notes", scopes: [{ scope: "notes:read" }] };

  const contents = `${gateSnippet(registration)}
export default { fetch(request, env) {
  return handleNathanMcp(request, env, () => new Response("Application MCP handler")) ?? new Response("Existing route");
} };`;

  const { outputFiles } = await build({ stdin: { contents, resolveDir: process.cwd() }, write: false,
    bundle: true, platform: "browser", format: "esm", logLevel: "error",
    plugins: [{ name: "resolve-nathan-sdk", setup(bundler) {
      bundler.onResolve({ filter: /^\.\/nathan\/sdk\/mcp\.mjs$/ }, () => ({ path: resolve("src/sdk/mcp.mjs") }));
    } }] });

  const worker = await start({ script: outputFiles[0].text, bindings: { NATHAN_ISSUER: "https://login.example.test/api/auth" } });
  t.after(() => worker.dispose());
  const metadata = await worker.dispatchFetch("https://notes.example.test/.well-known/oauth-protected-resource/projects/mcp");
  assert.equal(metadata.status, 200);
  assert.deepEqual(await metadata.json(), { resource: registration.identifier, authorization_servers: ["https://login.example.test/mcp-oauth"],
    bearer_methods_supported: ["header"], scopes_supported: ["notes:read"], resource_name: "Notes" });
  assert.equal((await worker.dispatchFetch(registration.identifier)).status, 401);
  assert.equal(await (await worker.dispatchFetch("https://notes.example.test/projects")).text(), "Existing route");
});
