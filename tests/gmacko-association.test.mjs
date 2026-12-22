import "./fixtures/ts-modules.mjs";
import assert from "node:assert/strict";
import test from "node:test";

const { mobileAssociation, ownsMobileAssociation } = await import("../src/auth/agents/mobile-association.ts");
const { mobileResource } = await import("../src/auth/agents/mobile-client.ts");
const prod = "https://id.gmac.io";
const staging = "https://nathan-stg.gmac.io";
const apple = "/.well-known/apple-app-site-association";
const android = "/.well-known/assetlinks.json";
const digest = Buffer.from(Array.from({ length: 32 }, (_, i) => i + 220));
const fingerprint = digest.toString("hex").toUpperCase().match(/../g).join(":");
const androidOrigin = "android:apk-key-hash:" + digest.toString("base64url");

function config(issuer, app) {
  return {
    NATHAN_ISSUER: issuer, NATHAN_AGENTS_ENABLED: "true", NATHAN_GMACKO_REDIRECT_URI: issuer + "/oidc/callback",
    NATHAN_GMACKO_IOS_APP_ID: "A123456789." + app, NATHAN_GMACKO_ANDROID_PACKAGE: app, NATHAN_GMACKO_ANDROID_ORIGIN: androidOrigin
  };
}

const request = (env, path, method = "GET", origin = env.NATHAN_ISSUER) =>
  mobileAssociation(new Request(origin + path, { method }), env);

test("gmacko publishes the exact native app and callback on the matching issuer", async () => {
  for (const [issuer, app] of [[prod, "io.gmac.gmacko"], [staging, "io.gmac.gmacko.staging"]]) {
    const env = config(issuer, app);
    const id = env.NATHAN_GMACKO_IOS_APP_ID;

    for (const path of [apple, android]) {
      assert.equal(ownsMobileAssociation(env, path), true);
      assert.equal(ownsMobileAssociation({}, path), false);
      assert.equal(ownsMobileAssociation(env, path + "/"), false);
      assert.equal(request(env, path).headers.get("Content-Type"), "application/json");
      assert.equal(request(env, path, "POST").status, 405);
      assert.equal(await request(env, path, "HEAD").text(), "");
    }

    assert.deepEqual(await request(env, apple).json(), {
      applinks: { details: [{ appIDs: [id], components: [{ "/": "/oidc/callback" }] }] },
      webcredentials: { apps: [id] }
    });
    assert.deepEqual(await request(env, android).json(), [{
      relation: ["delegate_permission/common.handle_all_urls", "delegate_permission/common.get_login_creds"],
      target: { namespace: "android_app", package_name: app, sha256_cert_fingerprints: [fingerprint] }
    }]);
  }
});

test("an absent or incorrect app binding never delegates a passkey domain", () => {
  const env = config(prod, "io.gmac.gmacko");

  for (const path of [apple, android]) {
    for (const wrong of [
      config(prod, "io.gmac.gmacko.staging"), config(staging, "io.gmac.gmacko"), config("https://other.example", "io.gmac.gmacko"),
      { ...env, NATHAN_AGENTS_ENABLED: "false" }, { ...env, NATHAN_GMACKO_REDIRECT_URI: staging + "/oidc/callback" },
      { ...env, NATHAN_GMACKO_REDIRECT_URI: prod + "/extra" }, { ...env, NATHAN_ADMIN_ORIGIN: "https://admin.gmac.io" },
      { ...env, NATHAN_APP_ID: "unrelated" }
    ]) assert.equal(request(wrong, path).status, 404);

    assert.equal(request(env, path, "GET", staging).status, 404);
  }

  for (const id of [undefined, "*.io.gmac.gmacko", "A123456789.io.gmac.gmacko.*"])
    assert.equal(request({ ...env, NATHAN_GMACKO_IOS_APP_ID: id }, apple).status, 404);

  for (const origin of [undefined, "android:apk-key-hash:", androidOrigin + "=", androidOrigin.slice(0, -1) + "Z"])
    assert.equal(request({ ...env, NATHAN_GMACKO_ANDROID_ORIGIN: origin }, android).status, 404);
});

test("only a configured canonical HTTPS link can enable mobile discovery", () => {
  const env = config(prod, "io.gmac.gmacko");

  for (const uri of [
    undefined, "gmacko://callback", "http://id.gmac.io/oidc/callback", "https://127.0.0.1/cb", "https://localhost/cb",
    "https://user@id.gmac.io/oidc/callback", prod + "/a/../b", prod + "/cb#", prod + "/cb?x", prod + "/cb/*", prod + "/cb%2F"
  ]) assert.equal(mobileResource({ ...env, NATHAN_GMACKO_REDIRECT_URI: uri }), null);
});
