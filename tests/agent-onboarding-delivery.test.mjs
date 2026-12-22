import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtemp, rm, writeFile, readFile, stat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { compactVerify, exportJWK, generateKeyPair } from "jose";
import { deliver, makeKey } from "../scripts/lib/client-command.mjs";
import { HANDOFF_TTL_SECONDS, importSealKey, newClientSecret, newHandoffId, sealPayload } from "../src/mcp/client-registration.mjs";

const origin = "https://id.example.test";
const issuer = origin + "/api/auth";
const childIssuer = "https://id.commons.example.test/api/auth";
const destination = "gmackie/commons-ai";
const remote = "https://git.forgegraf.com/" + destination + ".git";
const clientId = "generated-client-id";

async function fixture(t, overrides = {}) {
  const cwd = await mkdtemp(join(tmpdir(), "nathan-destination-"));
  t.after(() => rm(cwd, { recursive: true, force: true }));
  const git = (...args) => execFileSync("git", args, { cwd });
  git("init", "-q", "--template=");
  git("remote", "add", "forgejo", remote);
  const keyDir = join(cwd, "keys");
  const { sealTo, keyThumbprint } = await makeKey({ keyDir });
  const { key } = await importSealKey(sealTo);
  const { publicKey, privateKey } = await generateKeyPair("ES256", { extractable: true });
  const agentId = "agt_0123456789abcdef";
  const localAgent = { origin, agentId, privateJwk: await exportJWK(privateKey) };
  await writeFile(join(keyDir, "id.example.test.json"), JSON.stringify(localAgent), { mode: 0o600 });
  const token = "nat_" + "z".repeat(43);
  const handoff = newHandoffId();
  const now = Math.floor(Date.now() / 1000);
  const secret = newClientSecret();

  const sealed = await sealPayload(key, keyThumbprint, {
    v: 1, issuer, registration: "commons-ai/staging", client_id: clientId, client_secret: secret, handoff,
    iat: now, exp: now + HANDOFF_TTL_SECONDS, onboarding: { destination }, ...overrides
  });

  const values = {
    cwd, destination, issuer, app: "commons-ai", stage: "staging", handoff, apply: true,
    "agent-dir": keyDir, "child-issuer": overrides.onboarding?.childIssuer,
    "key-dir": keyDir, "client-id": clientId, "key-thumbprint": keyThumbprint
  };

  const writes = [], pickups = [], checks = [];
  const current = { clientId, keyThumbprint, registration: "commons-ai/staging", destination, childIssuer: values["child-issuer"] };

  const options = {
    async fetchImpl(url, init) {
      if (url === issuer + "/.well-known/openid-configuration") return Response.json({ issuer });
      assert.equal(init.redirect, "error");
      assert.equal(init.method, "POST");
      assert.equal(init.headers.Cookie, undefined);

      if (url === origin + "/agents/token") {
        const { payload } = await compactVerify(JSON.parse(init.body).assertion, publicKey);
        const proof = JSON.parse(new TextDecoder().decode(payload));
        assert.equal(proof.iss, agentId);
        assert.equal(proof.resource, origin + "/agents");

        return Response.json({ principal_kind: "agent", sub: agentId, resource: proof.resource, token_type: "DPoP", access_token: token });
      }

      assert.equal(url, origin + "/agents/handoff");
      assert.equal(init.headers.Authorization, "DPoP " + token);
      const { payload } = await compactVerify(init.headers.DPoP, publicKey);
      assert.equal(JSON.parse(new TextDecoder().decode(payload)).htu, url);
      const request = JSON.parse(init.body);

      if (request.checkOnly === true) {
        assert.deepEqual(request, { handoff, checkOnly: true });
        checks.push(url);

        return current.revoked ? new Response(null, { status: 404 }) : Response.json(current);
      }

      assert.deepEqual(request, { handoff });
      pickups.push(url);

      return Response.json({ clientId, keyThumbprint, sealed });
    },
    async install(entries) { writes.push(entries); }
  };

  return { values, options, secret, writes, pickups, checks, current, git };
}

test("onboarding binds a fresh receipt to the local Forgejo remote before a one-time pickup", async t => {
  const { values, options, secret, writes, pickups, git } = await fixture(t);

  for (const url of [remote + "/other", "https://git.forgegraf.com.attacker.test/" + destination,
    "https://git.forgegraf.com/gmackie/other.git", "https://github.com/" + destination]) {
    git("remote", "set-url", "forgejo", url);
    await assert.rejects(deliver(values, options), /destination|forgejo/i);
  }

  assert.equal(pickups.length, 0);
  assert.equal(writes.length, 0);

  git("remote", "set-url", "forgejo", "git@git.forgegraf.com:" + destination + ".git");
  const receipt = await deliver(values, options);
  assert.equal(receipt.stage, "staging");
  assert.deepEqual(writes, [[["NATHAN_ISSUER", issuer], ["NATHAN_CLIENT_ID", clientId], ["NATHAN_CLIENT_SECRET", secret]]]);
  assert.ok(!JSON.stringify(receipt).includes(secret));
  assert.doesNotMatch(receipt.note, /nathan_client_set_disabled/);
});

test("same-owner upstream delivery installs the validated parent provider bundle alone", async t => {
  const { values, options, secret, writes } = await fixture(t, { onboarding: { destination, childIssuer } });
  await assert.rejects(deliver({ ...values, "child-issuer": undefined }, options));
  await assert.rejects(deliver({ ...values, "child-issuer": "https://id.other.example.test/api/auth" }, options));
  const receipt = await deliver(values, options);
  assert.deepEqual(receipt.delivered, ["NATHAN_PROVIDER_NATHAN"]);
  assert.equal(writes.length, 1);
  assert.equal(writes[0].length, 1);
  assert.equal(writes[0][0][0], "NATHAN_PROVIDER_NATHAN");
  assert.deepEqual(JSON.parse(writes[0][0][1]), { issuer, clientId, clientSecret: secret, trustEmailVerified: "true", displayName: "gmacko" });
  assert.ok(!JSON.stringify(receipt).includes(secret));
});

test("onboarding rejects secret overrides and missing pins before pickup", async t => {
  const { values, options, writes, pickups } = await fixture(t);

  for (const patch of [{ "skip-issuer": true }, { "issuer-key": "OTHER" }, { "client-id-key": "OTHER" },
    { "agent-dir": undefined }, { "child-issuer": issuer }, { "client-secret-key": "OTHER" }, { "key-thumbprint": undefined }, { "client-id": undefined },
    { "key-thumbprint": "z".repeat(43) }, { destination: "gmackie/commons-ai/../other" }]) {
    await assert.rejects(deliver({ ...values, ...patch }, options));
  }

  assert.equal(pickups.length, 0);
  assert.equal(writes.length, 0);
});

test("sealed claims cannot be downgraded, substituted, expired or used for another stage", async t => {
  const expired = Math.floor(Date.now() / 1000) - 15;

  for (const patch of [{ onboarding: { destination: "gmackie/other" } }, { onboarding: { destination, childIssuer: issuer } },
    { onboarding: { destination, childIssuer: "http://id.commons.example.test/api/auth" } }, { onboarding: undefined },
    { registration: "commons-ai/production" }, { client_id: "other-client" }, { handoff: newHandoffId() },
    { issuer: childIssuer }, { iat: expired - HANDOFF_TTL_SECONDS, exp: expired }]) {
    const { values, options, writes } = await fixture(t, patch);
    await assert.rejects(deliver(values, options));
    assert.equal(writes.length, 0);
  }

  const { values, options, writes } = await fixture(t);
  await assert.rejects(deliver({ ...values, destination: undefined }, options));
  assert.equal(writes.length, 0);
});

test("a failed install rechecks the repository and uses only the original cached envelope", async t => {
  const { values, options, writes, pickups, git } = await fixture(t);
  await assert.rejects(deliver(values, { ...options, install: async () => { throw Error("offline"); } }));
  git("remote", "set-url", "forgejo", "https://git.forgegraf.com/gmackie/other.git");
  await assert.rejects(deliver(values, options));
  assert.equal(writes.length, 0);
  git("remote", "set-url", "forgejo", remote);
  await deliver(values, options);
  assert.equal(pickups.length, 1);
  assert.equal(writes.length, 1);
});

async function fakeForge(values, name = "commons-ai") {
  const bin = join(values.cwd, "fixture-forge");
  await writeFile(bin, `#!/bin/sh
set -eu
test "$FG_APP" = "commons-ai"
test "$FG_SERVER" = "https://forgegraf.com"
case "$1 $2" in
  "app list") echo '[{"slug":"commons-ai","repositoryId":"linked","repositoryOwner":"gmackie","repositoryName":"${name}"}]' ;;
  "secret list")
    test "$3 $4" = "--stage staging"
    echo '['
    delim=""
    for f in *.version; do
      if test -f "$f"; then
        printf '%s{"key":"%s","id":"%s","updatedAt":"%s"}' "$delim" "\${f%.version}" "$f" "$(cat "$f")"
        delim=","
      fi
    done
    echo ']'
    ;;
  "secret set")
    test "$4 $5 $6" = "--stage staging --stdin"
    cat >/dev/null
    if test -f "$3.fail"; then exit 1; fi
    echo "$3" >> calls
    echo created > "$3.version"
    if test -f "$3.lost"; then exit 1; fi
    printf '{"key":"%s","id":"%s.version","createdAt":"created"}' "$3" "$3"
    ;;
  *) exit 4 ;;
esac
`, { mode: 0o700 });

  return bin;
}

test("the live ForgeGraph app must resolve to the approved repository before pickup and at installation", async t => {
  const { values, options, writes, pickups } = await fixture(t);
  const writeForge = name => fakeForge(values, name);
  const bin = await writeForge("other");
  const forge = { bin, cwd: "/unapproved", stage: "production" };

  const fetchImpl = async (...args) => {
    const response = await options.fetchImpl(...args);

    if (pickups.length) await writeForge("changed");

    return response;
  };

  await assert.rejects(deliver(values, { fetchImpl, forge }), /destination|repository/i);
  assert.equal(pickups.length, 0);
  await writeForge("commons-ai");
  await assert.rejects(deliver(values, { fetchImpl, forge }), /destination|repository/i);
  assert.equal(pickups.length, 1);
  await writeForge("commons-ai");
  const result = await deliver(values, { fetchImpl: options.fetchImpl, forge });
  assert.deepEqual(result.delivered, ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"]);
  assert.equal(pickups.length, 1);
  assert.equal(writes.length, 0);
});

test("retry uses acknowledged ForgeGraph versions and stops if an earlier write has changed", async t => {
  const { values, options, secret, pickups } = await fixture(t);
  const forge = { bin: await fakeForge(values) };
  const run = () => deliver(values, { forge, fetchImpl: options.fetchImpl });
  const file = path => join(values.cwd, path);
  const checkpoint = join(values["key-dir"], values.handoff + ".jwe");

  await writeFile(file("NATHAN_CLIENT_ID.fail"), "");
  await assert.rejects(run(), /ForgeGraph/);
  assert.equal(await readFile(file("calls"), "utf8"), "NATHAN_ISSUER\n");
  assert.ok(!(await readFile(checkpoint, "utf8")).includes(secret));
  assert.equal((await stat(checkpoint)).mode & 0o777, 0o600);

  await rm(file("NATHAN_CLIENT_ID.fail"));
  await writeFile(file("NATHAN_ISSUER.version"), "replaced");
  await assert.rejects(run(), /changed|conflict/);
  assert.equal(await readFile(file("calls"), "utf8"), "NATHAN_ISSUER\n");

  await writeFile(file("NATHAN_ISSUER.version"), "created");
  await run();
  assert.equal(await readFile(file("calls"), "utf8"), "NATHAN_ISSUER\nNATHAN_CLIENT_ID\nNATHAN_CLIENT_SECRET\n");
  assert.equal(pickups.length, 1);
  await assert.rejects(stat(checkpoint), { code: "ENOENT" });
});

test("an unacknowledged commit cannot be replayed on a fresh invocation", async t => {
  const { values, options, pickups } = await fixture(t);
  const forge = { bin: await fakeForge(values) };
  const run = () => deliver(values, { forge, fetchImpl: options.fetchImpl });

  await writeFile(join(values.cwd, "NATHAN_ISSUER.lost"), "");
  await assert.rejects(run(), /ForgeGraph/);
  await assert.rejects(run(), /changed|conflict/);
  assert.equal(await readFile(join(values.cwd, "calls"), "utf8"), "NATHAN_ISSUER\n");
  assert.equal(pickups.length, 1);
});

test("existing target secrets block the one-time pickup for both stage and upstream credentials", async t => {
  for (const [name, claims] of [["NATHAN_CLIENT_SECRET", {}], ["NATHAN_PROVIDER_NATHAN", { onboarding: { destination, childIssuer } }]]) {
    const { values, options, pickups } = await fixture(t, claims);
    const forge = { bin: await fakeForge(values) };
    await writeFile(join(values.cwd, name + ".version"), "already-installed");
    await assert.rejects(deliver(values, { fetchImpl: options.fetchImpl, forge }), /conflict/);
    assert.equal(pickups.length, 0);
    await assert.rejects(stat(join(values.cwd, "calls")), { code: "ENOENT" });
  }
});

test("fresh and cached envelopes require live proof of the reviewed registration and still-active agent", async t => {
  const { values, options, pickups, checks, current, writes } = await fixture(t);
  current.registration = "commons-ai/production";
  await assert.rejects(deliver(values, options), /authorization/);
  assert.equal(pickups.length, 0);

  current.registration = "commons-ai/staging";

  const fetchImpl = async (...args) => {
    const reply = await options.fetchImpl(...args);

    if (pickups.length > 0) current.revoked = true;

    return reply;
  };

  await assert.rejects(deliver(values, { ...options, fetchImpl }), /authorization/);
  await assert.rejects(deliver(values, options), /authorization/);
  assert.equal(checks.length, 4);
  assert.equal(pickups.length, 1);
  assert.equal(writes.length, 0);
});

test("readback after the last key requires a live agent and never rewrites completed keys", async t => {
  const { values, options, current, pickups } = await fixture(t);
  const forge = { bin: await fakeForge(values) };
  const calls = join(values.cwd, "calls");

  const fetchImpl = async (...args) => {
    if (await stat(join(values.cwd, "NATHAN_CLIENT_SECRET.version")).catch(() => null)) current.revoked = true;

    return options.fetchImpl(...args);
  };

  await assert.rejects(deliver(values, { fetchImpl, forge }), /authorization/);
  await assert.rejects(deliver(values, { fetchImpl, forge }), /authorization/);
  assert.equal(pickups.length, 1);
  assert.equal(await readFile(calls, "utf8"), "NATHAN_ISSUER\nNATHAN_CLIENT_ID\nNATHAN_CLIENT_SECRET\n");
});
