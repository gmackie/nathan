import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { readStage } from "../deploy/classcheck-id/bootstrap.mjs";
import { nativeClients } from "../deploy/classcheck-id/native-clients.mjs";
import { codePath, main, parseArgs, refuseOperator } from "../deploy/classcheck-id/review-logins.mjs";
import { REVIEW_CODE, reviewCodeHash } from "../src/shared/review-login.mjs";
import { applyBatch, freshInstallation } from "./fixtures/classcheck-install.mjs";

const ADMIN_EMAILS = "operator@example.test,listed@example.test";

async function installation(stage = "staging") {
  const spec = await readStage(stage);
  const db = freshInstallation(spec);
  applyBatch(db, nativeClients(spec));
  const calls = [];
  const api = {
    async databaseNamed(name) { calls.push("databaseNamed"); return name === spec.name ? { uuid: spec.db.database_id } : null; },
    async queryDatabase(id, sql, params) { calls.push("query"); assert.equal(id, spec.db.database_id); return db.prepare(sql).all(...params); },
    async batchDatabase(id, batch) { calls.push("batch"); assert.equal(id, spec.db.database_id); applyBatch(db, batch); }
  };
  const home = await mkdtemp(join(tmpdir(), "nathan-review-"));
  const logs = [];
  const run = (...argv) => main([stage, ...argv], { api, home, env: { NATHAN_ADMIN_EMAILS: ADMIN_EMAILS }, log: line => logs.push(line) });
  return { spec, db, api, calls, home, logs, run, close: async () => { db.close(); await rm(home, { recursive: true, force: true }); } };
}

/** A verified ClassCheck account with an active app provision and membership. */
function reviewer(db, email, { role = "user", banned = 0, verified = 1, provisioned = true } = {}) {
  const id = "u-" + crypto.randomUUID(), now = new Date().toISOString();
  db.prepare('INSERT INTO "user"(id,name,email,emailVerified,createdAt,updatedAt,role,banned) VALUES (?,?,?,?,?,?,?,?)')
    .run(id, "Reviewer", email, verified, now, now, role, banned);
  if (provisioned) {
    db.prepare("INSERT INTO nathan_app_provisions(app_id,external_id_hash,subject_hash,user_id,email) VALUES ('classcheck',?,?,?,?)").run("x" + id, "s" + id, id, email);
    db.prepare("INSERT INTO nathan_rbac_grants(id,app_id,role_key,principal_type,principal_id,created_by) VALUES (?,'classcheck','member','user',?,'test')").run("g" + id, id);
  }
  return id;
}

test("arguments accept only this stage's ClassCheck native clients, plain addresses and bounded expiry", () => {
  const ok = parseArgs(["staging", "add", "--client", "classcheck-parent-staging", "--email", "Review@Example.test"]);
  assert.deepEqual(ok, { stage: "staging", command: "add", client: "classcheck-parent-staging", email: "review@example.test", days: 90, apply: false, llavero: true });
  assert.equal(parseArgs(["production", "rotate", "--client", "classcheck-driver-production", "--email", "a@example.test", "--days", "30", "--apply"]).days, 30);
  for (const client of ["classcheck-web-staging", "classcheck-parent-production", "classcheck-parent-staging-x", "other", "classcheck-admin-staging"])
    assert.throws(() => parseArgs(["staging", "add", "--client", client, "--email", "a@example.test"]), /limited to/, client);
  for (const email of ["../x@example.test", "a/b@example.test", ".a@example.test", "a..b@example.test", "not-an-address", "a@example.test, b@example.test"])
    assert.throws(() => parseArgs(["staging", "add", "--client", "classcheck-parent-staging", "--email", email]), undefined, email);
  for (const days of ["0", "366", "1.5", "x"])
    assert.throws(() => parseArgs(["staging", "add", "--client", "classcheck-parent-staging", "--email", "a@example.test", "--days", days]), /--days/);
  assert.throws(() => parseArgs(["staging", "add", "--email", "a@example.test"]), /needs --client/);
  assert.throws(() => parseArgs(["staging", "list", "--apply"]), /read-only/);
  assert.throws(() => parseArgs(["qa", "list"]), /staging or production/);
  assert.throws(() => parseArgs(["staging", "delete"]), /Expected/);
  assert.throws(() => refuseOperator("listed@example.test", ADMIN_EMAILS), /operator/);
  assert.throws(() => refuseOperator("a@example.test", ""), /NATHAN_ADMIN_EMAILS/);
  refuseOperator("a@example.test", ADMIN_EMAILS);
});

test("add, rotate, list and revoke: the code reaches only a private file, its digest only D1, and every change is audited", async () => {
  const t = await installation();
  try {
    const email = "appreview@example.test", client = "classcheck-parent-staging", user = reviewer(t.db, email);
    const path = codePath(t.home, { stage: "staging", client, email });
    await t.run("add", "--client", client, "--email", email);
    assert.deepEqual(t.calls, [], "a dry run makes no remote call");
    await assert.rejects(stat(path));
    assert.match(t.logs.pop(), /^Dry run/);

    await t.run("add", "--client", client, "--email", email, "--apply");
    const code = (await readFile(path, "utf8")).trim();
    assert.match(code, REVIEW_CODE);
    assert.equal((await stat(path)).mode & 0o777, 0o600);
    for (const dir of [join(path, ".."), join(path, "..", ".."), join(path, "..", "..", "..")]) assert.equal((await stat(dir)).mode & 0o777, 0o700);
    assert.deepEqual(t.logs, ["Wrote the review code to " + path]);
    const row = t.db.prepare("SELECT * FROM nathan_review_logins WHERE client_id=? AND email=?").get(client, email);
    assert.equal(row.code_hash, await reviewCodeHash(client, email, code));
    assert.equal(row.expires_at - row.created_at, 90 * 86400);
    assert.equal(row.created_by, "cli:" + t.spec.worker.account_id);
    const audit = t.db.prepare("SELECT * FROM nathan_security_audit WHERE action='review_login_add'").all();
    assert.equal(audit.length, 1);
    assert.equal(audit[0].target, client + ":" + user);
    assert.equal(audit[0].outcome, "succeeded");

    // A second add for an active login is refused and changes nothing.
    await assert.rejects(t.run("add", "--client", client, "--email", email, "--apply"), /use rotate/);
    assert.equal((await readFile(path, "utf8")).trim(), code);

    // Rotation ends the sessions the previous code created, like revocation.
    const at = new Date().toISOString(), until = new Date(Date.now() + 3600_000).toISOString();
    t.db.prepare('INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES (?,?,?,?,?,?)').run("old-code-session", until, "t0", at, at, user);
    t.db.prepare("INSERT INTO nathan_email_otp_sessions(session_id,user_id,hosted,method,review_client_id) VALUES ('old-code-session',?,1,'review_code',?)").run(user, client);
    t.db.prepare("INSERT INTO oauthRefreshToken(id,token,clientId,sessionId,userId,expiresAt,createdAt,scopes) VALUES ('rt0','rt0',?,'old-code-session',?,?,?,'openid')").run(client, user, until, at);
    await t.run("rotate", "--client", client, "--email", email, "--days", "7", "--apply");
    assert.equal(t.db.prepare("SELECT 1 FROM session WHERE id='old-code-session'").get(), undefined);
    assert.ok(t.db.prepare("SELECT revoked FROM oauthRefreshToken WHERE id='rt0'").get().revoked);
    const rotated = (await readFile(path, "utf8")).trim();
    assert.notEqual(rotated, code);
    const after = t.db.prepare("SELECT * FROM nathan_review_logins WHERE client_id=? AND email=?").get(client, email);
    assert.equal(after.code_hash, await reviewCodeHash(client, email, rotated));
    assert.ok(after.rotated_at > 0 && after.expires_at - after.rotated_at === 7 * 86400);

    t.logs.length = 0;
    await t.run("list");
    assert.equal(t.logs.length, 1);
    assert.match(t.logs[0], /^classcheck-parent-staging {2}appreview@example\.test {2}created /);
    assert.ok(!t.logs[0].includes(after.code_hash));

    // Revocation ends the sessions and tokens that review login created, and removes the local file.
    const now = new Date().toISOString(), later = new Date(Date.now() + 3600_000).toISOString();
    t.db.prepare('INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES (?,?,?,?,?,?)').run("review-session", later, "t1", now, now, user);
    t.db.prepare('INSERT INTO session(id,expiresAt,token,createdAt,updatedAt,userId) VALUES (?,?,?,?,?,?)').run("email-session", later, "t2", now, now, user);
    t.db.prepare("INSERT INTO nathan_email_otp_sessions(session_id,user_id,hosted,method,review_client_id) VALUES ('review-session',?,1,'review_code',?)").run(user, client);
    t.db.prepare("INSERT INTO nathan_email_otp_sessions(session_id,user_id,hosted) VALUES ('email-session',?,1)").run(user);
    t.db.prepare("INSERT INTO oauthRefreshToken(id,token,clientId,sessionId,userId,expiresAt,createdAt,scopes) VALUES ('rt','rt',?,'review-session',?,?,?,'openid')").run(client, user, later, now);
    await t.run("revoke", "--client", client, "--email", email, "--apply");
    await assert.rejects(stat(path));
    assert.ok(t.db.prepare("SELECT revoked_at FROM nathan_review_logins WHERE client_id=? AND email=?").get(client, email).revoked_at > 0);
    assert.equal(t.db.prepare("SELECT 1 FROM session WHERE id='review-session'").get(), undefined);
    assert.ok(t.db.prepare("SELECT 1 FROM session WHERE id='email-session'").get());
    assert.ok(t.db.prepare("SELECT revoked FROM oauthRefreshToken WHERE id='rt'").get().revoked);
    await assert.rejects(t.run("revoke", "--client", client, "--email", email, "--apply"), /no unrevoked/);
    await assert.rejects(t.run("rotate", "--client", client, "--email", email, "--apply"), /use add/);

    // A revoked login can be re-added with a fresh code and counters.
    await t.run("add", "--client", client, "--email", email, "--apply");
    const fresh = t.db.prepare("SELECT * FROM nathan_review_logins WHERE client_id=? AND email=?").get(client, email);
    assert.equal(fresh.revoked_at, null);
    assert.equal(fresh.use_count, 0);
    for (const action of ["review_login_add", "review_login_rotate", "review_login_revoke"])
      assert.ok(t.db.prepare("SELECT 1 FROM nathan_security_audit WHERE action=? AND outcome='succeeded'").get(action), action);
    const everything = JSON.stringify(t.db.prepare("SELECT * FROM nathan_security_audit").all());
    assert.ok(!everything.includes(email) && !everything.includes(code) && !everything.includes(rotated));
    for (const line of t.logs) assert.ok(!line.includes(code) && !line.includes(rotated));
  } finally { await t.close(); }
});

test("operator, owner, administrator, unverified, banned, unprovisioned, second-factor, passkey and unknown accounts are refused", async () => {
  const t = await installation();
  try {
    const client = "classcheck-driver-staging";
    const cases = {
      "listed@example.test": () => reviewer(t.db, "listed@example.test"),
      // The fixture's bootstrap owner is operator@example.test. Remove it from the env list to prove D1 refuses it too.
      "operator@example.test": () => reviewer(t.db, "operator@example.test"),
      "admin@example.test": () => reviewer(t.db, "admin@example.test", { role: "admin" }),
      "granted@example.test": () => {
        const id = reviewer(t.db, "granted@example.test");
        t.db.prepare("INSERT INTO nathan_admin_grants(user_id,email,granted_by,enabled) VALUES (?,?,'test',1)").run(id, "granted@example.test");
      },
      "unverified@example.test": () => reviewer(t.db, "unverified@example.test", { verified: 0 }),
      "banned@example.test": () => reviewer(t.db, "banned@example.test", { banned: 1 }),
      "unprovisioned@example.test": () => reviewer(t.db, "unprovisioned@example.test", { provisioned: false }),
      "totp@example.test": () => {
        const id = reviewer(t.db, "totp@example.test");
        t.db.prepare('INSERT INTO twoFactor(id,secret,backupCodes,userId,verified) VALUES (?,?,?,?,1)').run("tf" + id, "x", "x", id);
      },
      "passkey@example.test": () => {
        const id = reviewer(t.db, "passkey@example.test");
        t.db.prepare("INSERT INTO passkey(id,publicKey,userId,credentialID,counter,deviceType,backedUp) VALUES (?,?,?,?,0,'singleDevice',0)").run("pk" + id, "key", id, "cred" + id);
      },
      "unknown@example.test": () => {}
    };
    for (const [email, setup] of Object.entries(cases)) {
      setup();
      const env = { NATHAN_ADMIN_EMAILS: email === "listed@example.test" ? ADMIN_EMAILS : "someone@example.test" };
      await assert.rejects(main(["staging", "add", "--client", client, "--email", email, "--apply"], { api: t.api, home: t.home, env, log: () => {} }), /Refus/, email);
      await assert.rejects(stat(codePath(t.home, { stage: "staging", client, email })), undefined, email);
    }
    assert.equal(t.db.prepare("SELECT COUNT(*) AS n FROM nathan_review_logins").get().n, 0);
    assert.equal(t.db.prepare("SELECT COUNT(*) AS n FROM nathan_security_audit WHERE action LIKE 'review_login%'").get().n, 0);
    // The web client is not a native public registration, even if its id were allowed.
    reviewer(t.db, "web@example.test");
    t.db.exec("UPDATE oauthClient SET disabled=1 WHERE clientId='classcheck-parent-staging'");
    await assert.rejects(t.run("add", "--client", "classcheck-parent-staging", "--email", "web@example.test", "--apply"), /Refused/);
  } finally { await t.close(); }
});

test("a stage database identity mismatch stops before any change or code file", async () => {
  const t = await installation();
  try {
    reviewer(t.db, "appreview@example.test");
    const api = { ...t.api, databaseNamed: async () => ({ uuid: "00000000-0000-0000-0000-000000000000" }) };
    await assert.rejects(main(["staging", "add", "--client", "classcheck-parent-staging", "--email", "appreview@example.test", "--apply"],
      { api, home: t.home, env: { NATHAN_ADMIN_EMAILS: ADMIN_EMAILS }, log: () => {} }), /identity mismatch/);
    assert.equal(t.db.prepare("SELECT COUNT(*) AS n FROM nathan_review_logins").get().n, 0);
    await assert.rejects(stat(join(t.home, ".config", "nathan-review-codes")));
  } finally { await t.close(); }
});

test("production add and rotate store the new code in its Llavero reference; staging, --no-llavero and failures don't block", async () => {
  const { llaveroRef } = await import("../deploy/classcheck-id/llavero.mjs");
  assert.equal(llaveroRef("production", "classcheck-parent-production"), "classcheck-review-code-parent-production");
  assert.equal(llaveroRef("production", "classcheck-driver-production"), "classcheck-review-code-driver-production");
  assert.equal(llaveroRef("staging", "classcheck-parent-staging"), null);
  const t = await installation("production");
  const email = "appreview@example.test", client = "classcheck-parent-production";
  const stored = [];
  const vault = async (ref, file) => { stored.push([ref, file, (await readFile(file, "utf8")).trim()]); return { id: "ver_" + stored.length, fingerprint: "f" + stored.length }; };
  const logs = [];
  const run = (argv, deps = {}) => main(["production", ...argv], { api: t.api, home: t.home, env: { NATHAN_ADMIN_EMAILS: ADMIN_EMAILS }, log: line => logs.push(line), vault, ...deps });
  const file = codePath(t.home, { stage: "production", client, email });
  try {
    reviewer(t.db, email);
    await run(["add", "--client", client, "--email", email, "--apply"]);
    await run(["rotate", "--client", client, "--email", email, "--apply"]);
    assert.deepEqual(stored.map(([ref, path]) => [ref, path]), [["classcheck-review-code-parent-production", file], ["classcheck-review-code-parent-production", file]]);
    assert.notEqual(stored[0][2], stored[1][2], "rotate stores the new code");
    assert.equal(stored[1][2], (await readFile(file, "utf8")).trim(), "Llavero gets exactly the code in the file");
    for (const [, , code] of stored) assert.ok(!logs.join("\n").includes(code), "the code never reaches the log");

    await run(["rotate", "--client", client, "--email", email, "--apply", "--no-llavero"]);
    assert.equal(stored.length, 2);

    // Llavero down: the committed rotation stands, the run fails loudly and names the recovery command.
    const before = t.db.prepare("SELECT code_hash FROM nathan_review_logins").get().code_hash;
    await run(["rotate", "--client", client, "--email", email, "--apply"], { vault: async () => { throw Error("HTTP 503"); } });
    assert.equal(process.exitCode, 1);
    process.exitCode = 0;
    assert.notEqual(t.db.prepare("SELECT code_hash FROM nathan_review_logins").get().code_hash, before);
    assert.match(logs.at(-1), /still holds the previous code: HTTP 503.*production store --client classcheck-parent-production/);

    // store re-sends the current file without touching D1.
    const batches = t.calls.filter(c => c === "batch").length;
    await run(["store", "--client", client, "--email", email]);
    assert.equal(stored.at(-1)[2], (await readFile(file, "utf8")).trim());
    assert.equal(t.calls.filter(c => c === "batch").length, batches);
    assert.throws(() => parseArgs(["production", "store", "--client", client, "--email", email, "--apply"]), /store only/);
    await assert.rejects(main(["staging", "store", "--client", "classcheck-parent-staging", "--email", email], { vault, home: t.home, log: () => {} }), /Only production/);
  } finally { await t.close(); }
});

test("the Llavero client posts only the file's code, with the agent and Access credentials, and returns metadata", async () => {
  const { storeVersion } = await import("../deploy/classcheck-id/llavero.mjs");
  const dir = await mkdtemp(join(tmpdir(), "nathan-llavero-"));
  const file = join(dir, "code");
  const { writeFile } = await import("node:fs/promises");
  await writeFile(file, "A".repeat(43) + "\n", { mode: 0o600 });
  let seen;
  const fetchImpl = async (url, init) => { seen = { url, init }; return Response.json({ version: { id: "ver_1", length: 43, fingerprint: "abc", credential: "x" } }, { status: 201 }); };
  try {
    const headers = new Headers({ Authorization: "Bearer t" });
    assert.deepEqual(await storeVersion("classcheck-review-code-parent-production", file, { fetchImpl, headers }), { id: "ver_1", length: 43, fingerprint: "abc" });
    assert.equal(seen.url, "https://keys.gmac.io/api/llavero/agent/credentials/classcheck-review-code-parent-production/versions");
    assert.equal(seen.init.method, "POST");
    assert.equal(seen.init.redirect, "manual");
    assert.deepEqual(JSON.parse(seen.init.body), { value: "A".repeat(43) });
    await assert.rejects(storeVersion("x", file, { fetchImpl: async () => new Response("no", { status: 403 }), headers }), /refused.*HTTP 403/);
  } finally { await rm(dir, { recursive: true, force: true }); }
});

test("a malformed Llavero Access pair is reported without quoting any of it", async () => {
  const { agentHeaders } = await import("../deploy/classcheck-id/llavero.mjs");
  const { mkdtemp: tmp, writeFile, chmod } = await import("node:fs/promises");
  const dir = await tmp(join(tmpdir(), "nathan-fg-"));
  const forge = join(dir, "fg");
  // A fake fg: the token is fine, the Access pair is "id:secret" instead of JSON.
  await writeFile(forge, '#!/bin/sh\ncase "$3" in LLAVERO_AGENT_TOKEN) echo tok;; *) echo "cid-123:supersecret";; esac\n');
  await chmod(forge, 0o755);
  try {
    assert.throws(() => agentHeaders({}, forge), error => {
      assert.match(error.message, /LLAVERO_T3_ACCESS .* not valid JSON/);
      assert.ok(!error.message.includes("cid-123") && !error.message.includes("supersecret"));
      return true;
    });
  } finally { await rm(dir, { recursive: true, force: true }); }
});
