import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import assert from "node:assert/strict";
import { test } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";
import { applicationDestination, configuration, runFleet } from "../scripts/lib/fleet-run.mjs";
import { manifestFor } from "../scripts/lib/child.mjs";
import { authorize } from "../scripts/lib/fleet-oauth.mjs";

const env = {
  CLOUDFLARE_ACCOUNT_ID: "1".repeat(32),
  NATHAN_FLEET_PARENT_ISSUER: "https://id.example.test/api/auth",
  NATHAN_FLEET_HOST: "id.app.example.test",
  NATHAN_FLEET_APP: "app",
  NATHAN_FLEET_STAGE: "beta",
  NATHAN_FLEET_OWNER_EMAIL: "owner@example.test",
  NATHAN_FLEET_FORGE_APP_ID: "11111111-2222-3333-4444-555555555555",
  NATHAN_FLEET_APP_DIR: "/opt/app",
  NATHAN_FLEET_BETTER_AUTH: "1.7"
};

test("stdio discovery works without credentials and a caller cannot opt into writes", async (t) => {
  const client = new Client({ name: "fixture", version: "1" });
  await client.connect(new StdioClientTransport({ command: process.execPath, args: ["scripts/fleet-mcp.mjs"], env }));
  t.after(() => client.close());
  const names = (await client.listTools()).tools.map((tool) => tool.name).sort();
  assert.deepEqual(names, [
    "fleet_abort",
    "fleet_activate",
    "fleet_plan",
    "fleet_prepare",
    "fleet_status",
    "fleet_verify"
  ]);

  const call = async (name, args = {}) =>
    JSON.parse((await client.callTool({ name, arguments: args })).content[0].text);

  assert.deepEqual(
    await call("fleet_prepare", {
      confirm: "CONFIRM SAME OWNER AND PREPARE app/beta id.app.example.test",
      writes: true
    }),
    { reason: "operator_confirmation_required" }
  );
  assert.deepEqual(await call("fleet_status"), { phase: "idle" });
  assert.deepEqual(await call("fleet_abort"), { stopping: false });
});

async function checkout(t, overrides = {}) {
  const cwd = await mkdtemp(join(tmpdir(), "fleet-test-"));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  const config = configuration({ ...env, NATHAN_FLEET_APP_DIR: cwd, ...overrides });
  await writeFile(join(cwd, ".forgegraph.yaml"), "app: app\nserver: " + config.forgeServer + "\n");

  return config;
}

test("Forge rechecks the project and immutable app before every write and on resume", async (t) => {
  assert.throws(() => configuration({ ...env, NATHAN_FLEET_FORGE_APP_ID: "" }), /forge_destination_required/);
  assert.throws(() => configuration({ ...env, NATHAN_FLEET_FORGE_SERVER: "http://example.test" }), /forge_destination_required/);
  const config = await checkout(t);
  const file = join(config.cwd, ".forgegraph.yaml");
  const original = await readFile(file, "utf8");
  let id = config.forgeAppId, writes = 0, lists = 0;

  const execute = async (_, args) => {
    if (args[0] === "app") return JSON.stringify({ slug: "app", id });

    if (args[1] === "list") {
      lists++;
      await writeFile(file, original.replace("app: app", "app: other"));

      return "[]";
    }

    writes++;
  };

  const dest = applicationDestination(config, execute);
  await dest.validate();
  await assert.rejects(dest.install([["NATHAN_ISSUER", "fixture"]], {}, async () => {}), /forge_project_mismatch/);
  assert.equal(writes, 0);
  await assert.rejects(dest.preflight({ installed: ["NATHAN_ISSUER"] }), /forge_project_mismatch/);
  await writeFile(file, original.replace("forgegraf.com", "other.example.test"));
  await assert.rejects(dest.present(), /forge_project_mismatch/);
  await writeFile(file, original);
  id = "99999999-2222-3333-4444-555555555555";
  await assert.rejects(dest.validate(), /forge_project_mismatch/);
  await assert.rejects(dest.present(), /forge_project_mismatch/);
  assert.equal(lists, 1);
  assert.notDeepEqual(dest.id, applicationDestination({ ...config, forgeAppId: id }).id);
  assert.notDeepEqual(dest.id, applicationDestination({ ...config, forgeServer: "https://other.example.test" }).id);
});

test("Forge inventory refuses existing keys and resumes only recorded writes over stdin", async (t) => {
  const config = await checkout(t);
  const names = new Set(["NATHAN_CLIENT_SECRET"]);
  const writes = [];

  const destination = applicationDestination(config, async (cmd, args, { cwd, input }) => {
    assert.equal(cmd, "forge");
    assert.notEqual(cwd, config.cwd);
    assert.deepEqual(JSON.parse(await readFile(join(cwd, ".forgegraph.yaml"), "utf8")), { app: "app", server: config.forgeServer });
    assert.deepEqual(args.slice(-2), ["--server", config.forgeServer]);

    if (args[0] === "app") return JSON.stringify({ id: config.forgeAppId, slug: "app" });
    assert.ok(!args.includes("fixture-value") && args.includes("beta"));

    if (args[1] === "list") return JSON.stringify([...names].map((key) => ({ key })));
    assert.equal(input, "fixture-value");
    assert.ok(args.includes("--stdin"));
    writes.push(args[2]);
    names.add(args[2]);
  });

  const data = {};
  await assert.rejects(destination.preflight(data), /existing_app_secrets/);
  names.clear();
  const entries = ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"].map((key) => [key, "fixture-value"]);
  await destination.install(entries.slice(0, 1), data, async () => {});
  await destination.preflight(data);
  await destination.install(entries, data, async () => {});
  assert.deepEqual(
    writes,
    entries.map(([key]) => key)
  );
  assert.ok(await destination.present());
});

test("loopback ignores wrong state, rejects a different issuer and aborts without token exchange", async () => {
  const issuer = env.NATHAN_FLEET_PARENT_ISSUER;
  const resource = new URL(issuer).origin + "/admin/mcp";

  const fetchImpl = async (url) => {
    assert.ok(url.includes("/.well-known/"));

    return Response.json({
      resource,
      authorization_servers: [issuer],
      scopes_supported: ["nathan:read", "nathan:admin"],
      issuer,
      authorization_endpoint: issuer + "/oauth2/authorize",
      token_endpoint: issuer + "/oauth2/token",
      jwks_uri: issuer + "/jwks",
      code_challenge_methods_supported: ["S256"],
      authorization_response_iss_parameter_supported: true
    });
  };

  for (const abort of [false, true]) {
    const controller = new AbortController();

    const open = async (entry) => {
      const response = await fetch(entry, { redirect: "manual" });
      const params = new URL(response.headers.get("Location")).searchParams;
      const callback = new URL(params.get("redirect_uri"));
      assert.equal((await fetch(entry, { redirect: "manual" })).status, 404);
      callback.search = new URLSearchParams({ state: "invalid", code: "synthetic", iss: "https://other.example.test" });
      assert.equal((await fetch(callback)).status, 404);

      if (abort) return controller.abort();
      callback.searchParams.set("state", params.get("state"));
      await fetch(callback);
    };

    await assert.rejects(
      authorize(issuer, { signal: controller.signal, open, fetchImpl }),
      abort ? /Authorization stopped/ : /OAuth validation failed/
    );
  }
});

test("an attached child resumes without re-provisioning, refuses the wrong owner, and cleans up an interrupted start", async (t) => {
  const config = await checkout(t, { NATHAN_FLEET_WRITE: "true" });
  const { plan } = config;

  const parent = "a".repeat(36),
    child = "b".repeat(36);

  const manifest = manifestFor(plan, child);

  let complete = true,
    wrong = false;

  const writes = [];

  const api = {
    zones: async () => [{ id: "zone", name: "example.test", status: "active" }],
    workers: async () => [{ id: plan.workerName }],
    workerDomains: async () => [
      { hostname: plan.parentHostname, service: "parent" },
      { hostname: plan.hostname, service: plan.workerName }
    ],
    workerSettings: async (name) => ({
      bindings: [
        {
          name: "NATHAN_ISSUER",
          type: "plain_text",
          text: name === "parent" ? new URL(plan.parentIssuer).origin : plan.origin
        },
        { name: "NATHAN_FLEET_PARENT_ISSUER", type: "plain_text", text: plan.parentIssuer },
        { name: "NATHAN_FLEET_OWNER_SETUP", type: "plain_text", text: "true" },
        { name: "DB", type: "d1", id: name === "parent" ? parent : child }
      ]
    }),
    databaseNamed: async () => ({ uuid: child }),
    zoneWorkerRoutes: async () => [],
    dnsRecords: async (_, name) => (name === plan.hostname ? [{ name }] : []),
    workerSecretNames: async () => ["NATHAN_PROVIDER_NATHAN"],
    queryDatabase: async (id, sql, params) => {
      if (id === parent) return [{ id: "parent" }];

      if (sql.startsWith("SELECT state"))
        return [{ state: complete ? "complete" : "pending", admin_user_id: complete ? "owner" : null }];

      if (sql.startsWith("SELECT 1")) return params[0] === "owner" ? [{}] : [];
      writes.push(sql.split(" ")[0]);

      return [];
    },
    batchDatabase: async (id, statements) => {
      if (id === child && statements[0].sql.includes("nathan_fleet_owner_start")) {
        writes.push(...statements.map(({ sql }) => sql.split(" ")[0]));

        return statements.map(() => []);
      }

      return statements.length === 1
        ? [[{}]]
        : [
            [],
            [],
            [
              Object.fromEntries(
                [
                  "child_issuer",
                  "parent_issuer",
                  "app",
                  "stage",
                  "hostname",
                  "ownership",
                  "account_id",
                  "worker_name",
                  "database_id"
                ].map((key, index) => [key, statements[0].params[index]])
              )
            ]
          ];
    }
  };

  const deps = {
    api,
    manifestFor: async () => manifest,
    discovery: async () => {},
    verify: async () => {},
    execute: async (_, args) => args[0] === "app" ? JSON.stringify({ id: config.forgeAppId, slug: "app" }) : "[]",
    signal: new AbortController().signal,
    report() {},
    login: async (issuer, { arm }) => {
      if (issuer === plan.parentIssuer) return { subject: "parent", close: async () => {} };

      if (arm) {
        await arm("0".repeat(64));
        throw Error("cancelled");
      }

      return { subject: wrong ? "other" : "owner", close: async () => {} };
    },
    connect: async () => ({ activate: async () => {}, status: async () => ({ enabled: false }) })
  };

  assert.equal((await runFleet(config, "prepare", deps)).phase, "awaiting_app_deployment");
  wrong = true;
  await assert.rejects(runFleet(config, "prepare", deps), /wrong_owner/);
  assert.deepEqual(writes, []);
  complete = false;
  await assert.rejects(runFleet(config, "prepare", deps), /cancelled/);
  assert.deepEqual(writes, ["DELETE", "INSERT", "INSERT", "DELETE", "INSERT", "UPDATE", "INSERT"]);
});
