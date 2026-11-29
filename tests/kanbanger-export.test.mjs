import test from "node:test";
import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { exportInvitations } from "../scripts/kanbanger-invitations.mjs";

test("the export pages verified Kanbanger accounts, normalizes and deduplicates addresses", async () => {
  const source = new DatabaseSync(":memory:");
  source.exec('CREATE TABLE "user" (id TEXT PRIMARY KEY, email TEXT, email_verified INTEGER)');
  const insert = source.prepare('INSERT INTO "user" VALUES (?,?,?)');
  for (let i = 0; i < 251; i++) insert.run(String(i).padStart(3, "0"), `user${i}@example.test`, 1);
  insert.run("extra", "USER1@example.test", 1);
  insert.run("unverified", "absent@example.test", 0);
  const client = { queryDatabase: async (_id, sql, args) => source.prepare(sql).all(...args) };
  const data = await exportInvitations(client, "4a2c6b1c-2d40-439a-b2b5-8a79676da560", "https://issuer.example.test/api/auth");
  assert.equal(data.emails.length, 251);
  assert.ok(data.emails.includes("user250@example.test"));
  assert.ok(!data.emails.includes("absent@example.test"));
  source.close();
});

test("choosing the wrong Studio discloses no addresses, including for an empty export", async t => {
  await import("./fixtures/ts-modules.mjs");
  const { previewFile } = await import("../src/ui/pages/studio/kanbanger-invitations.ts");
  const requests = [];
  t.mock.method(globalThis, "fetch", async (path, options) => {
    requests.push({ path, body: options?.body });
    return Response.json({ ok: true, data: { issuer: "https://staging.example.test/api/auth" } });
  });
  for (const emails of [[], ["user@example.test"]]) {
    const data = { source: "kanbanger", database: "4a2c6b1c-2d40-439a-b2b5-8a79676da560", issuer: "https://login.example.test/api/auth", emails };
    await assert.rejects(previewFile(new File([JSON.stringify(data)], "export.json")), /different Nathan issuer/);
  }
  assert.deepEqual(requests, Array.from({ length: 2 }, () => ({ path: "/studio/api/v1/status", body: undefined })));
});
