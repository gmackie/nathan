// Optional integration with a locally installed T3 Code source checkout. Run with
// --experimental-transform-types. Only test settings and in-memory grants are used.
import { createRequire } from "node:module";
import { join } from "node:path";
import assert from "node:assert/strict";

export async function t3Grant({ issuer, clientId, consent, route = fetch, scopes = ["nathan:admin"] }) {
  const base = join(process.env.T3_SERVER_DIR, "src");
  const require = createRequire(join(base, "index.js"));
  const load = (id) => import(require.resolve(id));

  const [Effect, Layer, Option, Stream, Queue, NodeServices, Remote, Pool, Secrets, Settings] = await Promise.all(
    [
      "effect/Effect",
      "effect/Layer",
      "effect/Option",
      "effect/Stream",
      "effect/Queue",
      "@effect/platform-node/NodeServices",
      "./mcp/McpRemoteAuth.ts",
      "./mcp/McpClientPool.ts",
      "./auth/ServerSecretStore.ts",
      "./serverSettings.ts"
    ].map(load)
  );

  const records = new Map();

  const store = Layer.succeed(Secrets.ServerSecretStore, {
    get: (key) => Effect.sync(() => Option.fromNullishOr(records.get(key))),
    set: (key, bytes) =>
      Effect.sync(() => {
        records.set(key, bytes);
      }),
    remove: (key) =>
      Effect.sync(() => {
        records.delete(key);
      })
  });

  const origin = new URL(issuer).origin,
    resource = origin + "/admin/mcp";

  const server = {
    name: "fixture",
    transport: { type: "http", url: resource, headers: [], auth: { type: "oauth", scopes, clientId } }
  };

  const auth = Layer.effect(Remote.McpRemoteAuth, Remote.make({ fetch: route, renewInBackground: false })).pipe(
    Layer.provide(store),
    Layer.provide(
      Settings.ServerSettingsService.layerTest({
        mcpServers: {
          fixture: {
            transport: server.transport,
            enabled: true
          }
        }
      })
    ),
    Layer.provide(NodeServices.layer)
  );

  const services = Pool.layer.pipe(Layer.provideMerge(auth));
  const previous = globalThis.fetch;
  // The pool's HTTP transport uses global fetch. Redirect only to the isolated Worker.
  globalThis.fetch = route;

  try {
    await Effect.runPromise(
      Effect.scoped(
        Effect.gen(function* () {
          const remote = yield* Remote.McpRemoteAuth;
          const pool = yield* Pool.McpClientPool;
          const events = yield* Queue.unbounded();
          yield* remote.signIn({ server: server.name, callbackOrigin: "http://127.0.0.1:3773" }).pipe(
            Stream.runForEach((event) => Queue.offer(events, event)),
            Effect.forkChild({ startImmediately: true })
          );
          const first = yield* Queue.take(events);
          const url = new URL(first.authorizationUrl);
          assert.ok(url.origin + url.pathname === issuer + "/oauth2/authorize");
          assert.equal(url.searchParams.get("resource"), resource);
          assert.equal(url.searchParams.get("code_challenge_method"), "S256");
          assert.equal(url.searchParams.get("scope"), scopes.join(" "));

          if (!consent) return;
          const result = yield* Effect.promise(() => consent(url.href, clientId));
          yield* remote.complete(result.searchParams);
          assert.equal((yield* Queue.take(events)).type, "connected");
          assert.ok((yield* pool.listTools(server)).some((tool) => tool.name === "nathan_client_register"));
          const status = yield* pool.callTool(server, { name: "nathan_status", arguments: {} });
          assert.equal(JSON.parse(status.content[0].text).resource, resource);
          yield* pool.closeServer(server.name);
        }).pipe(Effect.provide(services), Effect.timeout("20 seconds"))
      )
    );
  } catch {
    throw Error("T3 OAuth or client pool integration failed");
  } finally {
    globalThis.fetch = previous;
    records.clear();
  }
}
