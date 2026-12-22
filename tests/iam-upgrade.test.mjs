import { test } from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { readFileSync, readdirSync } from "node:fs";

// NATH-80. Rehearse the managed staging upgrade with synthetic clients only.
// Local operator runs may substitute a schema-only snapshot for the pristine prefix.
test("0055 → 0062 preserves client state and grants only existing MCP links the admin audience", () => {
  const db = new DatabaseSync(":memory:");
  const files = readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f) && Number(f.slice(0, 4)) <= 62).sort();
  const prefix = files.filter(f => Number(f.slice(0, 4)) <= 55);
  const apply = file => db.exec(readFileSync("migrations/" + file, "utf8"));

  try {
    db.exec("PRAGMA foreign_keys=ON");

    if (process.env.NATHAN_TEST_SCHEMA_FIXTURE) {
      const { ledger, schema } = JSON.parse(readFileSync(process.env.NATHAN_TEST_SCHEMA_FIXTURE, "utf8"));
      assert.deepEqual(ledger.map(r => r.name), prefix);

      for (const row of schema) db.exec(row.sql);
    } else prefix.forEach(apply);
    const mcp = "https://issuer.example.test/mcp";
    const scopes = JSON.stringify(["nathan:read", "nathan:admin", "offline_access"]);
    db.prepare('INSERT INTO oauthResource(id,identifier,name,allowedScopes) VALUES (?,?,?,?)').run("resource", mcp, "MCP", scopes);

    for (const [id, disabled] of [["existing", 0], ["pending", 1]]) {
      db.prepare('INSERT INTO oauthClient(id,clientId,disabled,redirectUris,requirePKCE) VALUES (?,?,?,?,1)')
        .run(id, id, disabled, JSON.stringify(["https://app.example.test/" + id]));
    }

    db.prepare("INSERT INTO oauthClientResource(id,clientId,resourceId) VALUES ('link','existing',?)").run(mcp);
    const clients = () => db.prepare("SELECT * FROM oauthClient ORDER BY id").all();
    const before = clients();
    const upgrade = () => files.slice(prefix.length).forEach(apply);
    db.exec("SAVEPOINT rehearsal");
    upgrade();
    db.exec("ROLLBACK TO rehearsal; RELEASE rehearsal");
    assert.deepEqual(clients(), before);
    assert.equal(db.prepare("SELECT count(*) AS n FROM oauthResource").get().n, 1);
    assert.equal(db.prepare("SELECT count(*) AS n FROM sqlite_master WHERE name='nathan_mcp_tools'").get().n, 0);
    upgrade();
    assert.deepEqual(clients(), before);
    assert.deepEqual(db.prepare("SELECT clientId,resourceId FROM oauthClientResource ORDER BY resourceId").all().map(r => [r.clientId,r.resourceId]),
      [["existing", "https://issuer.example.test/admin/mcp"], ["existing", mcp]]);
    assert.equal(db.prepare("SELECT allowedScopes FROM oauthResource WHERE identifier=?").get("https://issuer.example.test/admin/mcp").allowedScopes, scopes);
    assert.equal(db.prepare("SELECT count(*) AS n FROM nathan_application_clients").get().n, 0);
    assert.deepEqual(db.prepare("PRAGMA foreign_key_check").all(), []);
    assert.equal(db.prepare("PRAGMA integrity_check").get().integrity_check, "ok");
  } finally { db.close(); }
});
