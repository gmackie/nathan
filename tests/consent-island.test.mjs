// Run the built page modules against the browser APIs they use. The workerd
// tests cover real assertions, session rotation and PKCE redemption.
import assert from "node:assert/strict";
import test from "node:test";
import { buildSync } from "esbuild";
import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { setImmediate } from "node:timers/promises";

const manifest = JSON.parse(readFileSync("src/ui/generated/ui-manifest.json", "utf8"));

function run(name, root, fetch, location, credentials) {
  const code = buildSync({ entryPoints: [".nathan/ui-assets" + manifest.islands[name].src], bundle: true, write: false, format: "iife" }).outputFiles[0].text;
  runInNewContext(code, { document: { querySelector: () => root }, window: { PublicKeyCredential: true },
    navigator: { credentials }, fetch, location, URLSearchParams, atob, btoa });
}

const control = () => ({ disabled: true, classList: { remove() {} }, addEventListener(name, fn) { this[name] = fn; } });

const assertion = { id: "credential", rawId: new ArrayBuffer(1), getClientExtensionResults: () => ({}),
  response: { clientDataJSON: new ArrayBuffer(1), authenticatorData: new ArrayBuffer(1), signature: new ArrayBuffer(1) } };

const options = () => Response.json({ challenge: "YQ", allowCredentials: [{ id: "YQ", type: "public-key" }] });

test("cancelling can be retried, verification reloads the grant, only Allow follows the callback", async () => {
  const key = control(), status = { hidden: true, querySelector: () => null };

  const root = { dataset: { consentAccount: "a@example.test" }, closest: () => null,
    querySelector: s => s.includes("error") ? status : s.startsWith("button") ? key : null };

  const location = { search: "?state=s&sig=proof", reload() { this.reloads++; }, reloads: 0, assign(url) { this.url = url; } };
  const calls = [];

  const fetch = async (url, init) => {
    calls.push(url);
    assert.equal(init.credentials, "same-origin");

    if (url.endsWith("options")) return options();

    if (url.endsWith("verify-authentication")) return Response.json({ user: { email: "a@example.test" } });
    assert.deepEqual(JSON.parse(init.body), { accept: true, oauth_query: location.search.slice(1) });

    return Response.json({ url: "http://127.0.0.1:41771/callback?state=s&code=ok" });
  };

  let tries = 0;
  run("client-approval", root, fetch, location, { get: async () => ++tries === 1 ? null : assertion });
  key.click();
  await setImmediate();
  assert.equal(key.disabled, false);
  assert.equal(status.hidden, false);
  assert.equal(location.reloads, 0);
  key.click();
  await setImmediate();
  assert.equal(location.reloads, 1);
  assert.equal(location.url, undefined);
  assert.equal(calls.length, 3);
  const allow = { ...control(), dataset: { consent: "allow" } };
  run("oauth-consent", { querySelector: () => status, querySelectorAll: () => [allow] }, fetch, location);
  allow.click();
  await setImmediate();
  assert.equal(location.url, "http://127.0.0.1:41771/callback?state=s&code=ok");
});

test("only selecting the sensitive checkbox prompts, and verification keeps the selection", async () => {
  const key = control(), allow = { focus() {} }, ticket = { value: "before" };
  const choice = { ...control(), value: "groups:manage", checked: false };
  const form = { querySelectorAll: () => [choice], querySelector: s => s.includes("ticket") ? ticket : allow };
  const root = { dataset: { stepUpScope: choice.value }, closest: () => form, querySelector: s => s.startsWith("button") ? key : null };
  run("client-approval", root, async (path, init) => {
    if (path.endsWith("options")) return options();
    assert.equal(path, "/mcp-oauth/authorize");
    assert.equal(init.body.get("decision"), "verify");
    assert.equal(init.body.get("ticket"), "before");

    return Response.json({ ticket: "after" });
  }, {}, { get: async () => assertion });
  assert.ok(root.hidden && !allow.disabled);
  choice.checked = true;
  choice.change();
  assert.ok(!root.hidden && allow.disabled);
  key.click();
  await setImmediate();
  assert.equal(ticket.value, "after");
  assert.ok(root.hidden && !allow.disabled && choice.checked);
});

test("claim and passkey enrollment reload the signed request without consenting", async () => {
  const calls = [];
  const location = {search:"?state=s&sig=fixture",reloads:0,reload(){this.reloads++;}};
  const credential = {...assertion,response:{...assertion.response,attestationObject:new ArrayBuffer(1)}};

  for (const ownerAction of ["claim","register"]) {
    const button = {...control(),dataset:{ownerAction}};
    const root = {querySelector:s=>s.startsWith("button")?button:null,querySelectorAll:()=>[]};
    run("oauth-consent", root, async (path,init)=>{
      assert.equal(init.credentials,"same-origin");
      calls.push(path);

      if (path.endsWith("/claim")) assert.equal(JSON.parse(init.body).query,location.search.slice(1));

      if (path.endsWith("-options")) return Response.json({challenge:"YQ",user:{id:"YQ"}});

      return Response.json({});
    }, location, {create:async()=>credential});
    assert.equal(button.disabled,false);
    await button.click();
  }

  assert.equal(location.reloads,2);
  assert.deepEqual(calls,["/security/fleet/claim","/api/auth/passkey/generate-register-options",
    "/api/auth/passkey/verify-registration","/security/api/bootstrap/complete"]);
});
