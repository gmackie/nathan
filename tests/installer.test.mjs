import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync } from "node:fs";
import { stripJsonc } from "../scripts/lib/wrangler.mjs";
import { validateAccountId, validateHostname, validateInstallPlan, validateWorkerName, isAllowedOrigin } from "../src/installer/validation.mjs";

test("installer OAuth defaults can inspect DNS and provision Workers and D1", () => {
  const { vars } = JSON.parse(stripJsonc(readFileSync("wrangler.installer.jsonc", "utf8")));
  const scopes = new Set(vars.CF_OAUTH_SCOPES.split(/\s+/));

  for (const scope of ["user-details.read", "account-settings.read", "zone.read", "dns.read", "workers-scripts.admin", "workers-routes.write", "d1.write"])
    assert.ok(scopes.has(scope), "missing " + scope);
});

test("installer rejects malicious account names and origins",()=>{
  assert.equal(validateAccountId("a".repeat(32)),"a".repeat(32));
  assert.throws(()=>validateAccountId("a".repeat(31)));
  assert.throws(()=>validateHostname("auth.example.com.attacker."));
  assert.throws(()=>validateHostname("Auth.EXAMPLE.com"));
  assert.throws(()=>validateWorkerName("../../a"));
  assert.equal(isAllowedOrigin("https://install.example.com","https://install.example.com"),true);
  assert.equal(isAllowedOrigin("https://evil.example.com","https://install.example.com"),false);
});
test("installer validates hostname, profile and account",()=>{
  const data=validateInstallPlan({accountId:"a".repeat(32),hostname:"auth.example.com",name:"nathan-auth",securityProfile:"business"});
  assert.equal(data.name,"nathan-auth");
  assert.equal(data.securityProfile,"business");
  assert.equal(validateInstallPlan({...data,securityProfile:undefined}).securityProfile,"standard");
  assert.throws(()=>validateInstallPlan({...data,hostname:"//evil.com"}));
  assert.throws(()=>validateInstallPlan({...data,securityProfile:"insecure"}));
});
test("installer state and sessions have appropriate database columns",()=>{
  const db=new DatabaseSync(":memory:");
  db.exec(readFileSync("migrations/installer/0001_sessions.sql","utf8"));
  const table=db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all().map(x=>x.name);
  assert.ok(table.includes("nathan_installer_state"));
  assert.ok(table.includes("nathan_installer_sessions"));
  const columns=db.prepare("PRAGMA table_info(nathan_installer_state)").all().map(x=>x.name);
  assert.ok(columns.includes("consumed_at"));
  db.close();
});

test("hosted wizard accepts login.<domain> for apex and subdomain coverage",()=>{
  const input={accountId:"a".repeat(32),hostname:"login.example.com",name:"nathan-auth",realmEnabled:true};
  assert.equal(validateInstallPlan(input).realmApex,"example.com");
  assert.throws(()=>validateInstallPlan({...input,realmApex:"other.example.com"}),/Realm/);
  assert.throws(()=>validateInstallPlan({...input,hostname:"auth.example.com"}),/login/);
  assert.equal(validateInstallPlan({...input,hostname:"auth.example.com",realmEnabled:false}).realmApex,null);
});

test("wizard validates optional SCIM connection and stable domain",()=>{
  const base={accountId:"a".repeat(32),hostname:"login.example.com",name:"nathan-auth"};
  assert.equal(validateInstallPlan(base).scim,null);
  assert.deepEqual(validateInstallPlan({...base,scimEnabled:true,
    scimConnectionId:"acme-hr",scimDomain:"acme.example"}).scim,
    {id:"acme-hr",domain:"acme.example",organizationId:null});
  assert.throws(()=>validateInstallPlan({...base,scimEnabled:true,scimConnectionId:"bad",scimDomain:"oops"}));
});

test("the installer accepts all identity migrations plus the Worker and rejects oversized manifests", async () => {
  const { loadRelease } = await import("../src/installer/release.ts");
  const { identityMigrationNames } = await import("../scripts/lib/identity-migrations.mjs");
  const names = await identityMigrationNames("migrations");
  const file = (type, name) => ({ type, name, path: type + "s/" + name, sha256: "0".repeat(64), size: 1 });
  const files = [file("module", "worker.js"), ...names.map(name => file("migration", name))];
  const manifest = { version: 1, release: "test", worker: { mainModule: "worker.js", compatibilityDate: "2026-01-01" }, files };
  const env = { ASSETS: { fetch: async () => Response.json(manifest) } };

  assert.equal((await loadRelease(env)).files.length, files.length);
  files.push(...Array(100).fill(files[0]));
  await assert.rejects(loadRelease(env), /Invalid release manifest/);
});
