import test from "node:test";
import assert from "node:assert/strict";
import { authWorker, insertSession, randomKey } from "./helpers.mjs";

test("the public Worker refuses raw organization routes for a signed-in user", async t => {
  const host = "login.example.test", origin = "https://" + host;
  const secret = randomKey() + randomKey();
  const worker = await authWorker(host, { BETTER_AUTH_SECRET: secret });
  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  const now = new Date().toISOString();
  await db.prepare('INSERT INTO "user" ("id","email","name","emailVerified","role","createdAt","updatedAt") VALUES (?,?,?,?,?,?,?)')
    .bind("member", "member@example.test", "Member", 1, "user", now, now).run();
  const session = await insertSession(db, secret, "member");
  const headers = { Cookie: session.cookie, Origin: origin, "Content-Type": "application/json" };
  const signedIn = await worker.dispatchFetch(origin + "/api/auth/get-session", { headers });
  assert.equal((await signedIn.json()).user.id, "member");

  for (const [route, method] of [["create", "POST"], ["list", "GET"], ["invite-member", "POST"]]) {
    const response = await worker.dispatchFetch(origin + "/api/auth/organization/" + route, {
      method, headers, ...(method === "POST" ? { body: "{}" } : {})
    });
    assert.equal(response.status, 404, route);
    assert.match(await response.text(), /Management route unavailable/);
  }
});
