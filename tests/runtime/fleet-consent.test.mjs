import assert from "node:assert/strict";
import test from "node:test";
import { readdirSync } from "node:fs";
import { exportJWK, generateKeyPair, SignJWT } from "jose";
import { bundle, COMPAT, enrollAdmin, insertSession, migrate, randomKey, start } from "./helpers.mjs";
import { passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";

test("an Access-protected parent and an enrolled child owner verify and withdraw scoped consent over a private binding", async () => {
  const parent = "https://parent.example.test", child = "https://child.example.test", admin = "https://admin.parent.example.test";
  const team = "fleet-test.cloudflareaccess.com", audience = "a".repeat(64);
  const base = { NATHAN_ADMIN_EMAILS: "admin@example.test", NATHAN_INSTALL_ACTIVE: "true", NATHAN_SECURITY_PROFILE: "business",
    ENABLE_PASSWORD: "false", ENTERPRISE_SSO: "false", NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_STEPUP_REQUIRED: "true" };
  const parentSecret = randomKey(), childSecret = randomKey();
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...await exportJWK(publicKey), kid: "access", alg: "RS256" };
  const access = await new SignJWT({ type: "app", email: base.NATHAN_ADMIN_EMAILS }).setIssuer("https://" + team)
    .setSubject("operator").setAudience(audience).setExpirationTime("5m").setProtectedHeader({ kid: jwk.kid, alg: "RS256" }).sign(privateKey);
  const identity = (name, origin, secret, vars) => ({ name, modules: true, ...COMPAT, scriptPath: bundle("auth"),
    bindings: { ...base, NATHAN_ISSUER: origin, BETTER_AUTH_SECRET: secret, NATHAN_CONFIG_KEY: randomKey(), ...vars },
    d1Databases: { DB: name }, durableObjects: { SCIM_DIRECTORY: { className: "NathanScimDirectory", useSQLite: true } } });
  const mf = await start({ workers: [
    { ...identity("parent", parent, parentSecret, { NATHAN_ADMIN_ORIGIN: admin, NATHAN_FLEET_PARENT: "true",
      NATHAN_ACCESS_TEAM_DOMAIN: team, NATHAN_ACCESS_AUD: audience }), routes: [parent + "/*", admin + "/*"],
      outboundService(request) { assert.equal(request.url, "https://" + team + "/cdn-cgi/access/certs"); return Response.json({ keys: [jwk] }); } },
    { ...identity("child", child, childSecret, { NATHAN_FLEET_PARENT_ISSUER: parent + "/api/auth" }), routes: [child + "/*"],
      serviceBindings: { NATHAN_FLEET_PARENT_SERVICE: { name: "parent", entrypoint: "NathanFleetEnrollment", props: { childIssuer: child + "/api/auth" } } } }
  ] });
  try {
    const parentDb = await mf.getD1Database("DB", "parent"), childDb = await mf.getD1Database("DB", "child");
    for (const database of [parentDb, childDb]) {
      for (const file of readdirSync("migrations").filter(f => f.endsWith(".sql")).sort()) await migrate(database, "migrations/" + file);
    }
    await enrollAdmin(parentDb, parentSecret);
    const owner = await enrollAdmin(childDb, childSecret);
    const key = softwarePasskey();
    await parentDb.prepare("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='admin-1'").bind(key.publicKey, key.credentialId).run();
    const parentWeb = { dispatchFetch(url, init) { return mf.dispatchFetch(url, { ...init, headers: { ...init?.headers, "Cf-Access-Jwt-Assertion": access } }); } };
    const operator = await passkeySignIn(parentWeb, admin, key, "admin-1");
    async function post(web, origin, route, cookie, body) {
      const r = await web.dispatchFetch(origin + "/studio/api/v1/fleet/" + route, {
        method: "POST", headers: { Cookie: cookie, Origin: origin, "Content-Type": "application/json" }, body: JSON.stringify(body)
      });
      return { status: r.status, body: await r.json() };
    }
    const parentPost = (route, body) => post(parentWeb, admin, route, operator.cookie, body);
    const childPost = (route, body, cookie = owner.cookie) => post(mf, child, "child/" + route, cookie, body);
    const target = { childIssuer: child + "/api/auth" };
    const issue = await parentPost("invitations", target);
    assert.equal(issue.status, 200, JSON.stringify(issue.body.error));
    const offer = issue.body.data;
    const stale = await insertSession(childDb, childSecret, "admin-1");
    assert.equal((await childPost("preview", offer, stale.cookie)).status, 403);
    for (const mismatch of [{ code: randomKey() }, { parentIssuer: "https://other.example.test/api/auth" },
      { childIssuer: parent + "/api/auth" }, { fingerprint: randomKey() }]) {
      assert.equal((await childPost("preview", { ...offer, ...mismatch })).status, 409);
    }
    const preview = await childPost("preview", offer);
    assert.equal(preview.status, 200, JSON.stringify(preview.body.error));
    assert.equal(preview.body.data.fingerprint, offer.fingerprint);
    assert.equal(preview.body.data.code, undefined);
    assert.equal((await childPost("consents", { offer, capabilities: [] })).status, 400);
    const consent = { offer, capabilities: ["fleet:read"] };
    const receipts = await Promise.all([childPost("consents", consent), childPost("consents", consent)]);
    for (const receipt of receipts) assert.equal(receipt.body.data?.state, "awaiting_parent_acknowledgment", JSON.stringify(receipt.body.error));
    assert.equal((await childPost("consents", { offer, capabilities: ["fleet:admin.roles"] })).status, 409);
    const rows = (await childDb.prepare("SELECT * FROM nathan_fleet_child_consents").all()).results;
    assert.equal(rows.length, 1);
    assert.deepEqual(JSON.parse(rows[0].capabilities), ["fleet:read"]);
    assert.ok(!JSON.stringify(rows).includes(offer.code));
    assert.equal((await childDb.prepare("SELECT count(*) AS n FROM oauthClient").first()).n, 0);
    assert.equal((await childPost("withdraw", { id: offer.id })).status, 200);
    assert.equal((await childPost("consents", consent)).status, 409);
    assert.equal((await parentPost("invitations/cancel", { id: offer.id, ...target })).status, 200);
    assert.equal((await childPost("preview", offer)).status, 409);
    const second = (await parentPost("invitations", target)).body.data;
    await parentDb.prepare("UPDATE nathan_fleet_invitations SET expires_at=unixepoch()-1 WHERE id=?").bind(second.id).run();
    assert.equal((await childPost("consents", { ...consent, offer: second })).status, 409);
    const audit = (await childDb.prepare("SELECT action,outcome,target FROM nathan_security_audit WHERE action LIKE 'fleet%'").all()).results;
    assert.equal(audit.filter(event => event.action === "fleet_child_consent" && event.outcome === "succeeded").length, 1);
    assert.ok(!JSON.stringify(audit).includes(offer.code));
    // The parent audits each proof it signs or refuses over the binding, attributed to the bound child.
    const proofs = (await parentDb.prepare("SELECT actor,target,outcome FROM nathan_security_audit WHERE action='fleet_invitation_proof'").all()).results;
    assert.ok(proofs.length > 0);
    assert.ok(proofs.every(row => row.actor === "fleet-child:" + child + "/api/auth"));
    assert.ok(proofs.some(row => row.target === offer.id && row.outcome === "succeeded"));
    assert.ok(proofs.some(row => row.outcome === "not_found"));
    assert.ok(!JSON.stringify(proofs).includes(offer.code));
  } finally { await mf.dispose(); }
});
