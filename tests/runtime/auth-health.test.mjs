import assert from "node:assert/strict";
import test from "node:test";
import { discoverWrangler } from "../../scripts/lib/wrangler.mjs";
import { authWorker } from "./helpers.mjs";

const host = "issuer.example.test";
const version = "c5462cd6-dd20-490c-a371-5a6902c9d505";

test("hosted Nathan auth profiles bind Cloudflare version metadata for Runway", async () => {
  for (const stage of ["staging", "production"]) {
    const config = await discoverWrangler("deploy/" + stage + "/wrangler.auth.jsonc");

    assert.equal(config.version_metadata?.binding, "CF_VERSION_METADATA", stage);
  }
});

test("both auth health routes identify the serving Worker without exposing other metadata", async t => {
  const mf = await authWorker(host, {
    CF_VERSION_METADATA: { id: version, tag: "internal-tag", timestamp: "2026-12-21T00:00:00Z" }
  });

  t.after(() => mf.dispose());

  for (const path of ["/healthz", "/__nathan/healthz"]) {
    const response = await mf.dispatchFetch("https://" + host + path, { headers: { "x-runway-version": "from-client" } });

    assert.equal(response.status, 200);
    assert.equal(response.headers.get("x-runway-version"), version);
    assert.equal(response.headers.get("cache-control"), "no-store");
    assert.deepEqual(await response.json(), {
      ok: true, system: "nathan", active: true, detail: { socialProviders: { unavailableCount: 0 } }
    });
  }

  const discovery = await mf.dispatchFetch("https://" + host + "/api/auth/.well-known/openid-configuration");
  assert.equal(discovery.status, 200);
  assert.equal(discovery.headers.get("x-runway-version"), null);
  await discovery.body.cancel();
});

test("unversioned installations ignore a client-supplied version and preserve inactive health", async t => {
  const mf = await authWorker(host, { NATHAN_INSTALL_ACTIVE: "false" });
  t.after(() => mf.dispose());

  const response = await mf.dispatchFetch("https://" + host + "/healthz", { headers: { "x-runway-version": version } });

  assert.equal(response.status, 200);
  assert.equal(response.headers.get("x-runway-version"), null);
  assert.equal(response.headers.get("cache-control"), "no-store");
  assert.equal((await response.json()).active, false);
});
