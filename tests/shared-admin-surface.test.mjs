/**
 * NATH-27 review fixes: shared-issuer Access mode keeps the admin MCP off the public issuer, and
 * fleet operator rights follow the deployment's administrator mode.
 */
import "./fixtures/ts-modules.mjs";
import test from "node:test";
import assert from "node:assert/strict";
import { d1, migratedDatabase } from "./fixtures/d1-sqlite.mjs";

const { managementEmail, mayUseAdminSurface, isFleetOperator } = await import("../src/auth/env.ts");
const { guardAdminMcpAuthorization } = await import("../src/auth/tokens.ts");
const { handleMcp } = await import("../src/auth/mcp.ts");

const ISSUER = "https://login.example.test";
const PROVIDER_SCOPES = ["openid", "profile", "email", "offline_access", "nathan:read", "nathan:admin", "nathan:directory.read", "nathan:api"];

function env(extra = {}) {
  const db = migratedDatabase();
  db.prepare('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","createdAt","scopes") VALUES (?,?,?,?,0,?,?)')
    .run("c1", "plain-app", "Plain", "[]", "0", JSON.stringify(["openid", "email"]));
  db.prepare('INSERT INTO "oauthClient"("id","clientId","name","redirectUris","disabled","createdAt") VALUES (?,?,?,?,0,?)')
    .run("c2", "default-app", "Defaults", "[]", "0");
  return { DB: d1(db), NATHAN_ISSUER: ISSUER, NATHAN_ADMIN_EMAILS: "admin@example.test", ...extra };
}
const shared = () => env({ NATHAN_ADMIN_ORIGIN: "https://admin.login.example.test" });
const get = (path, query) => ({ path, method: "GET", query });
const post = (path, body) => ({ path, method: "POST", body });
async function refused(e, ctx) {
  await assert.rejects(guardAdminMcpAuthorization(e, ctx, PROVIDER_SCOPES),
    error => error?.body?.error === "invalid_scope", JSON.stringify({ path: ctx.path, query: ctx.query, body: ctx.body }));
}
async function allowed(e, ctx) {
  await guardAdminMcpAuthorization(e, ctx, PROVIDER_SCOPES);
}

test("admin surfaces need the verified Access marker only in shared Access mode", () => {
  assert.equal(mayUseAdminSurface({}), true);
  assert.equal(mayUseAdminSurface({ NATHAN_ADMIN_ORIGIN: "https://admin.x" }), false);
  assert.equal(mayUseAdminSurface({ NATHAN_ADMIN_ORIGIN: "https://admin.x", [managementEmail]: "admin@example.test" }), true);
});

test("shared Access mode refuses admin MCP scopes and the MCP resource on the public issuer", async () => {
  const e = shared();
  const authorize = "/oauth2/authorize";
  for (const scope of ["openid nathan:admin", "nathan:read", "openid email nathan:read nathan:admin"]) {
    await refused(e, get(authorize, { client_id: "plain-app", scope }));
    await refused(e, post(authorize, { client_id: "plain-app", scope }));
    await refused(e, post("/oauth2/consent", { accept: true, oauth_query: new URLSearchParams({ client_id: "plain-app", scope }).toString() }));
    await refused(e, post("/oauth2/consent", { accept: true, scope, oauth_query: "client_id=plain-app&scope=openid" }));
    await refused(e, post("/oauth2/continue", { oauth_query: new URLSearchParams({ client_id: "plain-app", scope }).toString() }));
    await refused(e, post("/oauth2/token", { grant_type: "refresh_token", refresh_token: "x", scope }));
  }
  await refused(e, post("/oauth2/update-consent", { id: "consent", update: { scopes: ["openid", "nathan:admin"] } }));
  // An omitted scope means the client's defaults, or every provider scope when it has none.
  await refused(e, get(authorize, { client_id: "default-app" }));
  await allowed(e, get(authorize, { client_id: "plain-app" }));
  // Naming the admin MCP resource is refused whatever the scope.
  await refused(e, get(authorize, { client_id: "plain-app", scope: "openid", resource: ISSUER + "/mcp" }));
  await refused(e, post("/oauth2/token", { grant_type: "authorization_code", code: "x", resource: [ISSUER + "/directory", ISSUER + "/mcp"] }));
  await refused(e, post("/oauth2/consent", { accept: true, oauth_query: "client_id=plain-app&scope=openid&resource=" + encodeURIComponent(ISSUER + "/mcp") }));
  // Ordinary OIDC on the public issuer is unaffected.
  await allowed(e, get(authorize, { client_id: "plain-app", scope: "openid email profile" }));
  await allowed(e, post("/oauth2/consent", { accept: true, oauth_query: "client_id=plain-app&scope=openid%20email" }));
  await allowed(e, post("/oauth2/token", { grant_type: "refresh_token", refresh_token: "x" }));
  await allowed(e, get("/oauth2/userinfo", { scope: "nathan:admin" }));
});

test("shared Access mode refuses a refresh grant that would reissue a stored admin MCP scope or resource", async () => {
  const { createHash } = await import("node:crypto");
  const hashed = token => createHash("sha256").update(token).digest("base64url");
  const store = (e, token, scopes, resources = null) => e.DB.prepare('INSERT INTO "oauthRefreshToken"("id","token","clientId","userId","expiresAt","createdAt","scopes","resources") VALUES (?,?,?,?,?,?,?,?)')
    .bind("rt-" + token, hashed(token), "plain-app", "u1", "2999-01-01T00:00:00.000Z", "2026-01-01T00:00:00.000Z", JSON.stringify(scopes), resources && JSON.stringify(resources)).run();
  const seed = async e => {
    await e.DB.prepare('INSERT INTO "user"("id","name","email","emailVerified","createdAt","updatedAt") VALUES (?,?,?,?,?,?)')
      .bind("u1", "U", "u1@example.test", 1, "2026-01-01", "2026-01-01").run();
    await store(e, "admin-token", ["openid", "offline_access", "nathan:admin"]);
    await store(e, "read-token", ["nathan:read"]);
    await store(e, "mcp-resource-token", ["openid", "offline_access"], [ISSUER + "/mcp"]);
    await store(e, "plain-token", ["openid", "email", "offline_access"], [ISSUER + "/directory"]);
    return e;
  };
  const e = await seed(shared());
  const refresh = (refresh_token, extra = {}) => post("/oauth2/token", { grant_type: "refresh_token", refresh_token, client_id: "plain-app", ...extra });
  // No scope or resource: Better Auth would reissue the stored ones, so they are checked.
  await refused(e, refresh("admin-token"));
  await refused(e, refresh("read-token"));
  await refused(e, refresh("mcp-resource-token"));
  // Narrowing the request does not launder an admin MCP refresh token; nor does a mislabelled grant_type.
  await refused(e, refresh("admin-token", { scope: "openid" }));
  await refused(e, refresh("admin-token", { grant_type: " refresh_token" }));
  // Ordinary refresh tokens and unknown tokens are left to Better Auth.
  await allowed(e, refresh("plain-token"));
  await allowed(e, refresh("unknown-token"));
  // With the verified Access marker, or in Nathan-admin-only mode, nothing changes.
  for (const other of [{ ...(await seed(shared())), [managementEmail]: "admin@example.test" }, await seed(env())])
    await allowed(other, refresh("admin-token"));
});

test("the verified Access marker, or Nathan-admin-only mode, leaves admin MCP authorization unchanged", async () => {
  const marked = { ...shared(), [managementEmail]: "admin@example.test" };
  const plain = env();
  for (const e of [marked, plain]) {
    await allowed(e, get("/oauth2/authorize", { client_id: "plain-app", scope: "openid nathan:admin", resource: ISSUER + "/mcp" }));
    await allowed(e, get("/oauth2/authorize", { client_id: "default-app" }));
    await allowed(e, post("/oauth2/consent", { accept: true, oauth_query: "client_id=plain-app&scope=nathan:admin" }));
  }
});

test("shared Access mode refuses the admin MCP endpoint itself before authenticating the token", async () => {
  let touched = false;
  const auth = { api: { getJwks: async () => { touched = true; return { keys: [] }; } } };
  const call = e => handleMcp(new Request(ISSUER + "/mcp", { method: "POST", headers: { Authorization: "Bearer " + "a".repeat(40) } }), e, auth);
  const response = await call(shared());
  assert.equal(response.status, 403);
  assert.equal(touched, false);
  // Nathan-admin-only mode still authenticates as before (here: an unusable token is a 401).
  assert.equal((await call(env())).status, 401);
  assert.equal(touched, true);
});

test("fleet operator rights follow the administrator mode and fail closed", () => {
  const admin = "admin@example.test";
  // Not a parent: never.
  assert.equal(isFleetOperator({ NATHAN_ADMIN_EMAILS: admin }, admin), false);
  // Nathan-admin-only parent: an allowlisted email (the Studio API adds admin and forced step-up).
  const parent = { NATHAN_FLEET_PARENT: "true", NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_EMAILS: "other@example.test, Admin@Example.test" };
  assert.equal(isFleetOperator(parent, admin), true);
  // A legacy manual installation (no bootstrap enrollment) gets no Nathan-admin-only fleet rights.
  assert.equal(isFleetOperator({ ...parent, NATHAN_BOOTSTRAP_REQUIRED: "false" }, admin), false);
  assert.equal(isFleetOperator({ ...parent, NATHAN_BOOTSTRAP_REQUIRED: undefined }, admin), false);
  assert.equal(isFleetOperator(parent, " ADMIN@example.test "), true);
  assert.equal(isFleetOperator(parent, "granted@example.test"), false);
  assert.equal(isFleetOperator(parent, ""), false);
  assert.equal(isFleetOperator(parent, undefined), false);
  assert.equal(isFleetOperator({ NATHAN_FLEET_PARENT: "true" }, admin), false);
  assert.equal(isFleetOperator({ ...parent, NATHAN_FLEET_PARENT: "TRUE" }, admin), false);
  assert.equal(isFleetOperator({ ...parent, [managementEmail]: "other@example.test" }, admin), false);
  // Shared Access mode and dedicated installations: only the verified Access marker.
  for (const mode of [{ NATHAN_ADMIN_ORIGIN: "https://admin.x" }, { NATHAN_APP_ID: "app" }, { NATHAN_APP_ORIGIN: "https://app.x" }]) {
    assert.equal(isFleetOperator({ ...parent, ...mode }, admin), false, JSON.stringify(mode));
    assert.equal(isFleetOperator({ ...parent, ...mode, [managementEmail]: admin }, admin), true, JSON.stringify(mode));
    assert.equal(isFleetOperator({ ...parent, ...mode, [managementEmail]: "other@example.test" }, admin), false, JSON.stringify(mode));
  }
});
