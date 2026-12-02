/** NATH-52: single-app email sign-in is only the Insure identity instances. */
import test from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

test("single-app sign-in is only Insure's identity instances (NATH-52)", () => {
  const vars = file => JSON.parse(readFileSync(file, "utf8").replace(/^\s*\/\/.*$/gm, "")).vars;
  for (const file of [
    "wrangler.auth.jsonc",
    "deploy/production/wrangler.auth.jsonc",
    "deploy/staging/wrangler.auth.jsonc",
    "deploy/classcheck-production/wrangler.auth.jsonc",
    "deploy/classcheck-staging/wrangler.auth.jsonc",
  ]) assert.equal(vars(file).AUTH_MODE, undefined, file);
  for (const file of ["deploy/insure-production/wrangler.auth.jsonc", "deploy/insure-staging/wrangler.auth.jsonc"]) {
    assert.equal(vars(file).AUTH_MODE, "single-app", file);
    assert.equal(vars(file).ENABLE_EMAIL_OTP, "true", file);
  }
  assert.equal(vars("deploy/production/wrangler.auth.jsonc").ENABLE_EMAIL_OTP, "false");
  assert.equal(vars("wrangler.auth.jsonc").ENABLE_EMAIL_OTP, "false");
});

test("Insure's identity instances have no hostname of their own (NATH-58)", () => {
  const config = file => JSON.parse(readFileSync(file, "utf8").replace(/^\s*\/\/.*$/gm, ""));
  for (const [file, issuer] of [
    ["deploy/insure-production/wrangler.auth.jsonc", "https://insure.gmac.io"],
    ["deploy/insure-staging/wrangler.auth.jsonc", "https://insure-stg.gmac.io"],
  ]) {
    const wrangler = config(file);
    // Insure's Worker serves Nathan's routes on its own origin over the NathanService binding (INSU-13).
    assert.equal(wrangler.vars.NATHAN_ISSUER, issuer, file);
    assert.equal(wrangler.routes, undefined, file + " attaches no route or custom domain");
    assert.equal(wrangler.workers_dev, false, file);
    assert.equal(wrangler.preview_urls, false, file);
  }
});
