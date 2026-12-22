import assert from "node:assert/strict";
import test from "node:test";
import { identityMigrationNames } from "../scripts/lib/identity-migrations.mjs";
import { loadRelease } from "../src/installer/release.ts";

const worker = { mainModule: "worker.js", compatibilityDate: "2026-10-27" };

const entry = (type, name, directory) => ({
  type, name, path: directory + "/" + name, sha256: "0".repeat(64), size: 1,
  contentType: type === "module" ? "application/javascript+module" : "text/plain",
});

const load = files => loadRelease({
  ASSETS: { fetch: () => Response.json({ version: 1, release: "test", worker, files }) },
});

test("the installer accepts a release with the full identity migration inventory", async () => {
  const names = await identityMigrationNames("migrations");

  const files = [
    entry("module", worker.mainModule, "modules"),
    ...names.map(name => entry("migration", name, "migrations")),
  ];

  assert.deepEqual((await load(files)).files, files);
});

test("the installer still bounds the number of release files", async () => {
  const files = [
    entry("module", worker.mainModule, "modules"),
    ...Array.from({ length: 128 }, (_, i) => entry("module", "chunk-" + i + ".js", "modules")),
  ];

  await assert.rejects(load(files), /Invalid release manifest/);
});
