#!/usr/bin/env node
/**
 * Runs test/gmacko.test.mjs against each supported Better Auth version, each installed into its
 * own temporary directory with the matching @better-auth/core. Needs network access to the npm
 * registry. Add builds with GMACKO_KIT_EXTRA="label=<better-auth spec>|<@better-auth/core spec>|<legacy|modern|unsupported>",
 * comma-separated. The pkg.pr.new preview several apps pin as "1.5.5" is 1.7.0-beta.2, which the
 * kit refuses at startup:
 *   GMACKO_KIT_EXTRA="pr-e9a2a6d=https://pkg.pr.new/better-auth/better-auth@e9a2a6d|https://pkg.pr.new/better-auth/better-auth/@better-auth/core@e9a2a6d|unsupported"
 *
 *   npm run test:gmacko-kit
 */
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const kit = join(dirname(fileURLToPath(import.meta.url)), "..");
const versions = (process.env.GMACKO_KIT_VERSIONS ?? "1.5.5,1.6.27,1.7.14,1.7.26").split(",").map(v => v.trim()).filter(Boolean)
  .map(version => ({ label: version, betterAuth: version, core: version, line: /^1\.7\./.test(version) ? "modern" : "legacy" }));
for (const entry of (process.env.GMACKO_KIT_EXTRA ?? "").split(",").filter(Boolean)) {
  const at = entry.indexOf("=");
  const [betterAuth, core, line] = entry.slice(at + 1).split("|");
  versions.push({ label: entry.slice(0, at), betterAuth, core: core ?? betterAuth, line: line ?? "legacy" });
}

const root = mkdtempSync(join(tmpdir(), "gmacko-kit-"));
const results = [];
try {
  for (const v of versions) {
    const dir = join(root, v.label.replace(/[^a-z0-9.-]/gi, "_"));
    mkdirSync(join(dir, "test"), { recursive: true });
    writeFileSync(join(dir, "package.json"), JSON.stringify({ private: true, type: "module",
      dependencies: { "better-auth": v.betterAuth, "@better-auth/core": v.core, jose: "6.2.3" } }, null, 2));
    cpSync(join(kit, "gmacko.ts"), join(dir, "gmacko.ts"));
    for (const file of ["gmacko.test.mjs", "stub-issuer.mjs"]) cpSync(join(kit, "test", file), join(dir, "test", file));
    const install = spawnSync("npm", ["install", "--no-audit", "--no-fund", "--loglevel=error"], { cwd: dir, stdio: "inherit" });
    if (install.status !== 0) { results.push([v.label, "INSTALL FAILED"]); continue; }
    const run = spawnSync(process.execPath, ["--experimental-strip-types", "--no-warnings", "--test", "test/gmacko.test.mjs"],
      { cwd: dir, stdio: "inherit", env: { ...process.env, NODE_ENV: "test", GMACKO_EXPECTED_LINE: v.line } });
    results.push([v.label, run.status === 0 ? "PASS" : "FAIL"]);
  }
} finally {
  if (!process.env.GMACKO_KIT_KEEP) rmSync(root, { recursive: true, force: true });
}
for (const [label, status] of results) console.log("better-auth " + label + ": " + status);
process.exitCode = results.every(([, status]) => status === "PASS") && results.length === versions.length ? 0 : 1;
