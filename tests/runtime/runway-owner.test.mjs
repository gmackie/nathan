import test from "node:test";
import assert from "node:assert/strict";
import { readdirSync } from "node:fs";
import { build } from "esbuild";
import { COMPAT, migrate, start } from "./helpers.mjs";

test("isolated Worker exposes only the private named RPC and rejects wrong or unpinned bindings", async t => {
  const { outputFiles, metafile } = await build({
    entryPoints: ["src/runway-owner.ts"], bundle: true, write: false, metafile: true,
    external: ["cloudflare:workers"], format: "esm", platform: "neutral"
  });

  assert.deepEqual(Object.values(metafile.outputs)[0].exports, ["NathanRunwayOwner"]);

  const issuer = "https://nathan-stg.gmac.io/api/auth";
  const props = { authority: "openapproval", stage: "staging", issuer, subject: "owner" };
  const input = { issuer, subject: "owner", challenge: "ca".repeat(32) };

  const probe = (name, pins) => ({
    name, modules: true, ...COMPAT,
    script: `export default { async fetch(request, env) {
      const args = await request.json();
      try { return Response.json(await env.OWNER.checkRunwayOwner(...args)); }
      catch (error) { return Response.json({ error: error.message }); }
    } }`,
    serviceBindings: { OWNER: { name: "private", entrypoint: "NathanRunwayOwner", props: pins } }
  });

  const mf = await start({ workers: [
    probe("allowed", props), probe("wrong", { ...props, authority: "another" }), probe("missing", {}),
    {
      name: "private", modules: true, ...COMPAT, script: outputFiles[0].text,
      d1Databases: { DB: "owner-test" },
      bindings: {
        NATHAN_ISSUER: "https://nathan-stg.gmac.io", NATHAN_INSTALL_ACTIVE: "true",
        NATHAN_BOOTSTRAP_REQUIRED: "true", NATHAN_ADMIN_EMAILS: "owner@example.test",
        NATHAN_RUNWAY_OWNER_STAGE: "staging", NATHAN_RUNWAY_OWNER_ISSUER: issuer, NATHAN_RUNWAY_OWNER_SUBJECT: "owner"
      }
    }
  ] });

  t.after(() => mf.dispose());
  const db = await mf.getD1Database("DB", "private");

  for (const file of readdirSync("migrations").filter(f => /^\d{4}_.*\.sql$/.test(f)).sort())
    await migrate(db, "migrations/" + file);

  const call = async (name, ...args) => {
    const caller = await mf.getWorker(name);
    const response = await caller.fetch("https://probe.test", { method: "POST", body: JSON.stringify(args) });

    return response.json();
  };

  const denial = { error: "Runway owner check unavailable" };

  await db.prepare(`INSERT INTO user(id,name,email,emailVerified,role,createdAt,updatedAt)
    VALUES ('owner','Private','owner@example.test',1,'admin',0,0)`).run();
  await db.prepare(`INSERT INTO nathan_bootstrap_status(cloudflare_user_id,admin_email,admin_user_id,state,completed_at)
    VALUES ('operator','owner@example.test','owner','complete',unixepoch())`).run();
  const result = await call("allowed", input);
  assert.deepEqual(result, { ...input, eligible: true, revision: result.revision });
  assert.ok(result.revision);

  // A join and departure between primary reads must invalidate the old approval.
  await db.batch([
    db.prepare(`INSERT INTO user(id,name,email,emailVerified,role,createdAt,updatedAt)
      VALUES ('other','Other','other@example.test',0,'user',0,0)`),
    db.prepare("DELETE FROM user WHERE id='other'")
  ]);

  const restored = await call("allowed", input);
  assert.equal(restored.eligible, true);
  assert.ok(restored.revision);
  assert.notEqual(restored.revision, result.revision);

  assert.deepEqual(await call("wrong", input), denial);
  assert.deepEqual(await call("missing", input), denial);
  assert.deepEqual(await call("allowed", input, {}), denial);
  await db.prepare("UPDATE user SET emailVerified=0").run();
  assert.equal((await call("allowed", { ...input, challenge: "12".repeat(32) })).eligible, false);

  await db.prepare("UPDATE user SET emailVerified=1").run();
  assert.equal((await call("allowed", input)).eligible, true);
  await db.prepare("DROP TRIGGER nathan_app_revision_user_delete").run();
  assert.deepEqual(await call("allowed", input), denial);
});
