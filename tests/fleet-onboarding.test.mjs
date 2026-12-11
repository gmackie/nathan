import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";

const row = { app: "example", stage: "beta", name: "Example beta", cwd: "/checkout/example",
  redirectUris: ["https://beta.example.com/api/auth/callback/nathan"] };

function preview(rows, environment) {
  const dir = mkdtempSync(join(tmpdir(), "nathan-fleet-preview-"));
  try {
    const path = join(dir, "manifest.json");
    writeFileSync(path, JSON.stringify(rows));
    return spawnSync(process.execPath, ["scripts/onboard-fleet.mjs", path, environment], { encoding: "utf8" });
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("fleet preview separates staging and production and requires production evidence", () => {
  const result = preview([row], "staging");
  assert.equal(result.status, 0, result.stderr);
  assert.equal(JSON.parse(result.stdout).issuer, "https://nathan-stg.gmac.io/api/auth");
  assert.notEqual(preview([row], "production").status, 0);
  assert.notEqual(preview([{ ...row, stage: "production" }], "production").status, 0);
  const production = preview([{ ...row, stage: "production", stagingEvidence: "EXAMPLE-12",
    redirectUris: ["https://example.com/api/auth/callback/nathan"] }], "production");
  assert.equal(production.status, 0, production.stderr);
  assert.equal(JSON.parse(production.stdout).issuer, "https://id.gmac.io/api/auth");
});

test("fleet preview refuses duplicate registrations and callbacks and unsafe redirects", () => {
  assert.notEqual(preview([row, row], "staging").status, 0);
  assert.notEqual(preview([row, { ...row, app: "other" }], "staging").status, 0);
  for (const uri of ["http://beta.example.com/callback", "https://*.example.com/callback",
    "https://beta.example.com/%2A", "https://beta.example.com/callback#fragment"]) {
    assert.notEqual(preview([{ ...row, redirectUris: [uri] }], "staging").status, 0);
  }
});
