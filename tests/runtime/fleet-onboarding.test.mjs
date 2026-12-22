import test from "node:test";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { armOwnerStart, cancelOwnerStart, recentExchange } from "../../scripts/lib/fleet-run.mjs";
import { prepareClient } from "../../scripts/lib/fleet-client.mjs";
import assert from "node:assert/strict";
import { betterAuth } from "better-auth";
import { memoryAdapter } from "better-auth/adapters/memory";
import { genericOAuth } from "better-auth/plugins/generic-oauth";
import { gmackoSignIn, withGmacko } from "../../kit/better-auth-gmacko/gmacko.ts";
import { upstreamBundle } from "../../scripts/lib/child-upstream.mjs";
import { authorize } from "../../scripts/lib/fleet-oauth.mjs";
import { authWorker, enrollAdmin, insertSession, randomKey, cookiesOf, studioPost } from "./helpers.mjs";
import { passkeyRegister, passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";

const host = "id.app.example.test",
  origin = "https://" + host,
  issuer = origin + "/api/auth";

const parent = "https://id.example.test/api/auth";
const secret = randomKey() + randomKey();

const cookieJar = (response) =>
  Object.entries(cookiesOf(response))
    .filter(([, item]) => item.value)
    .map(([name, item]) => name + "=" + item.value)
    .join("; ");

const target = async (response, base) => new URL(response.headers.get("Location") ?? (await response.json()).url, base);

async function approveAt(worker, base, key, userId, entry, redirect) {
  const approval = (await fetch(entry, { redirect: "manual" })).headers.get("Location");
  const { cookie } = await passkeySignIn(worker, base, key, userId);
  const html = await (await worker.dispatchFetch(approval, { headers: { Cookie: cookie } })).text();
  const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
  assert.ok(csrf && html.includes(redirect));

  const approved = await worker.dispatchFetch(approval, {
    method: "POST",
    headers: {
      Origin: base,
      Cookie: cookie,
      "Content-Type": "application/x-www-form-urlencoded",
      "Sec-Fetch-Site": "same-origin"
    },
    body: new URLSearchParams({ decision: "approve", csrf }).toString()
  });

  assert.equal(approved.status, 200);

  return cookie;
}

async function parentFixture(t, keyDir) {
  const { origin: base, hostname } = new URL(parent);
  const secret = randomKey() + randomKey();
  const worker = await authWorker(hostname, { BETTER_AUTH_SECRET: secret, NATHAN_MCP_WRITE_ENABLED: "true" });
  t.after(() => worker.dispose());
  const db = await worker.getD1Database("DB");
  let { cookie } = await enrollAdmin(db, secret, { id: "parent-sub" });
  const key = softwarePasskey();
  await db
    .prepare("UPDATE passkey SET publicKey=?,credentialID=? WHERE userId='parent-sub'")
    .bind(key.publicKey, key.credentialId)
    .run();

  const route = (url, init = {}) => {
    assert.equal(new URL(url).origin, base);

    return worker.dispatchFetch(url.toString(), { ...init, redirect: "manual" });
  };

  const consent = async (url) => {
    const page = await target(await route(url, { headers: { Cookie: cookie } }), base);
    assert.equal(page.pathname, "/consent");
    await (await route(page, { headers: { Cookie: cookie } })).text();

    const accepted = await studioPost(
      { fetch: route },
      base,
      "/api/auth/oauth2/consent",
      { accept: true, oauth_query: page.search.slice(1) },
      cookie
    );

    assert.equal(accepted.status, 200);

    return new URL((await accepted.json()).url);
  };

  const admin = await authorize(parent, {
    fetchImpl: route,
    open: async (entry) => {
      const hop = await fetch(entry, { redirect: "manual" });
      const callback = await consent(hop.headers.get("Location"));
      assert.equal(callback.origin, new URL(entry).origin);
      assert.equal((await fetch(callback)).status, 200);
    }
  });

  let bundle;
  const redirectUri = issuer + "/callback/nathan";

  try {
    const registration = await prepareClient(
      admin,
      { issuer: parent, app: "child-example", stage: "test", name: "Example", redirectUri },
      {
        id: "child-fixture",
        present: async () => Boolean(bundle),
        install: async (entries) => {
          bundle = upstreamBundle(
            { issuer, parentIssuer: parent },
            { clientId: entries[1][1], clientSecret: entries[2][1], sameOwner: true }
          );
        }
      },
      { fetchImpl: route, keyDir }
    );

    await registration.activate({
      open: async (entry) => {
        cookie = await approveAt(worker, base, key, "parent-sub", entry, redirectUri);
      }
    });
  } finally {
    await admin.close();
  }

  const outboundService = async (request) => {
    const result = await route(request.url, {
      method: request.method,
      headers: Object.fromEntries(request.headers),
      body: request.method === "GET" ? undefined : await request.arrayBuffer()
    });

    return new Response(await result.arrayBuffer(), { status: result.status, headers: result.headers });
  };

  return { bundle, consent, outboundService };
}

// Finish at the actual application kit with its own local session. Keep all OIDC
// traffic inside this test and never include redirect locations in diagnostics.
async function verifyApp(config, route, cookie, owner) {
  const app = "https://app.example.test";
  const previous = globalThis.fetch;
  globalThis.fetch = async (input, init) => {
    const request = new Request(input, init);

    if (request.method === "POST") assert.ok(request.headers.get("Authorization")?.startsWith("Basic "));

    const response = await route(request.url, {
      method: request.method,
      headers: Object.fromEntries(request.headers),
      body: request.method === "GET" ? undefined : await request.arrayBuffer()
    });

    return new Response(await response.arrayBuffer(), { status: response.status, headers: response.headers });
  };

  try {
    const kit = gmackoSignIn(config);
    const storage = { user: [], account: [], session: [], verification: [] };

    const auth = betterAuth(
      withGmacko(
        {
          baseURL: app,
          secret: randomKey() + randomKey(),
          database: memoryAdapter(storage),
          logger: { disabled: true },
          plugins: [genericOAuth({ config: [kit.provider] })]
        },
        kit
      )
    );

    const start = await auth.handler(
      new Request(app + "/api/auth/sign-in/social", {
        method: "POST",
        headers: { Origin: app, "Content-Type": "application/json" },
        body: JSON.stringify({ provider: "nathan", callbackURL: "/done" })
      })
    );

    assert.equal(start.status, 200);
    const request = new URL((await start.json()).url);
    assert.equal(request.searchParams.get("code_challenge_method"), "S256");
    assert.ok(request.searchParams.get("nonce"));
    const consent = await target(await route(request, { headers: { Cookie: cookie } }), origin);
    assert.equal(consent.pathname, "/consent");

    const accepted = await studioPost(
      { fetch: route },
      origin,
      "/api/auth/oauth2/consent",
      { accept: true, oauth_query: consent.search.slice(1) },
      cookie
    );

    const callback = new URL((await accepted.json()).url);
    assert.equal(callback.origin + callback.pathname, app + "/api/auth/callback/nathan");
    const result = await auth.handler(new Request(callback, { headers: { Cookie: cookieJar(start) } }));
    const destination = new URL(result.headers.get("Location"), app);
    assert.equal(destination.pathname, "/done");
    const session = await auth.api.getSession({ headers: new Headers({ Cookie: cookieJar(result) }) });
    assert.ok(session?.user?.emailVerified && session.user.email === "admin@example.test");
    assert.ok(storage.account.some((row) => row.userId === session.user.id && row.accountId === issuer + "#" + owner));
  } finally {
    globalThis.fetch = previous;
  }
}

test("the operator starts a fresh owner on hosted consent, then the SDK reconnects without another claim", async (t) => {
  const keyDir = await mkdtemp(join(tmpdir(), "nathan-fleet-"));
  t.after(() => rm(keyDir, { recursive: true, force: true }));
  const upstream = await parentFixture(t, keyDir);

  const mf = await authWorker(
    host,
    {
      BETTER_AUTH_SECRET: secret,
      NATHAN_MCP_WRITE_ENABLED: "true",
      NATHAN_SECURITY_PROFILE: "standard",
      NATHAN_FLEET_PARENT_ISSUER: parent,
      NATHAN_FLEET_OWNER_SETUP: "true",
      NATHAN_PROVIDER_NATHAN: JSON.stringify(upstream.bundle)
    },
    { outboundService: upstream.outboundService }
  );

  t.after(() => mf.dispose());
  const db = await mf.getD1Database("DB");

  const run = (sql, ...values) =>
    db
      .prepare(sql)
      .bind(...values)
      .run();

  await run(
    "INSERT INTO nathan_bootstrap_status(id,cloudflare_user_id,admin_email,state) VALUES ('primary','cli:test','admin@example.test','pending')"
  );
  const key = softwarePasskey();

  let cookie = "",
    owner,
    signedIn;

  const route = (input, init = {}) => {
    const url = new URL(input instanceof Request ? input.url : input);
    assert.equal(url.origin, origin);

    return mf.dispatchFetch(url.href, { ...init, redirect: "manual" });
  };

  const post = (path, body, session = cookie) => studioPost({ fetch: route }, origin, path, body, session);
  let armed;
  const batch = (statements) => db.batch(statements.map(({ sql, params }) => db.prepare(sql).bind(...params)));

  const arm = (digest) => {
    armed = digest;

    return batch(armOwnerStart({ digest, issuer, parentIssuer: parent, subject: "parent-sub",
      ownerEmail: "admin@example.test", seed: "cli:test" }));
  };

  const cancel = (digest) => batch(cancelOwnerStart(digest, issuer, "cli:test"));

  const outcomes = async () => (await db.prepare(
    "SELECT outcome FROM nathan_security_audit WHERE action IN ('fleet_owner_start','fleet_owner_claim') AND actor='cli:test' ORDER BY rowid"
  ).all()).results.map(row => row.outcome);

  const old = "a".repeat(64), replacement = "b".repeat(64);
  await arm(old);
  await arm(replacement);
  await cancel(old);
  assert.deepEqual(await outcomes(), ["armed", "superseded", "armed"]);
  await cancel(replacement);
  await cancel(replacement);
  assert.deepEqual(await outcomes(), ["armed", "superseded", "armed", "disarmed"]);

  const open = async (url) => {
    const hop = await fetch(url, { redirect: "manual" });
    let authorization = hop.headers.get("Location");

    if (hop.status === 200) {
      const form = await hop.text();
      const proof = /name="proof" value="([^"]+)"/.exec(form)[1];
      const query = /name="query" value="([^"]+)"/.exec(form)[1].replaceAll("&amp;", "&");

      const start = (value) =>
        route(origin + "/security/fleet/start", {
          method: "POST",
          headers: {
            "Content-Type": "application/x-www-form-urlencoded",
            Origin: new URL(url).origin
          },
          body: new URLSearchParams({ proof: value, query }).toString()
        });

      assert.equal((await start(randomKey())).status, 403);
      const started = await start(proof);
      assert.equal(started.status, 303);
      authorization = started.headers.get("Location");
      assert.ok(!authorization.includes(proof));
      cookie += "; __Host-nathan-fleet-start=" + cookiesOf(started)["__Host-nathan-fleet-start"].value;
    }

    const response = await route(authorization, { headers: { Cookie: cookie } });
    let consent = await target(response, origin);

    if (hop.status === 200) {
      assert.equal(consent.pathname, "/sign-in");

      const social = await post("/api/auth/sign-in/social", {
        provider: "nathan",
        callbackURL: "/",
        errorCallbackURL: "/sign-in",
        oauth_query: consent.search.slice(1)
      });

      assert.equal(social.status, 200);
      const back = await upstream.consent((await social.json()).url);
      assert.equal(back.origin + back.pathname, issuer + "/callback/nathan");
      const resumed = await route(back, { headers: { Cookie: cookie + "; " + cookieJar(social) } });
      signedIn = cookieJar(resumed);
      cookie += "; " + signedIn;
      consent = await target(resumed, origin);
      owner = (await db.prepare("SELECT id FROM user WHERE email='admin@example.test'").first()).id;
      assert.equal((await passkeyRegister(mf, origin, key, cookie)).options.status, 403);
    }

    assert.equal(consent.pathname, "/consent");
    const page = async () => (await route(consent, { headers: { Cookie: cookie } })).text();
    const query = consent.search.slice(1);
    const decision = () => post("/api/auth/oauth2/consent", { accept: true, oauth_query: query });

    if (hop.status === 200) {
      assert.ok((await page()).includes('data-owner-action="claim"'));
      assert.equal((await decision()).status, 403);
      const claim = (session = cookie) => post("/security/fleet/claim", { query }, session);
      assert.equal((await claim(signedIn)).status, 403);
      await run("UPDATE nathan_fleet_owner_start SET expires_at=unixepoch()-1,created_at=unixepoch()-601");
      assert.equal((await claim()).status, 403);
      await run("UPDATE nathan_fleet_owner_start SET expires_at=unixepoch()+600,created_at=unixepoch()");
      await run("UPDATE nathan_fleet_owner_start SET parent_subject='other-sub'");
      assert.equal((await claim()).status, 403);
      await run("UPDATE nathan_fleet_owner_start SET parent_subject='parent-sub'");
      assert.equal((await claim()).status, 200);
      assert.equal((await claim()).status, 403);
      assert.ok((await page()).includes('data-owner-action="register"'));
      // A cancelled run leaves no usable grant. Re-arm as the same operator.
      await cancel(old);
      await cancel(armed);
      await cancel(armed);
      assert.deepEqual((await outcomes()).slice(4), ["armed", "revoked"]);
      assert.equal((await passkeyRegister(mf, origin, key, cookie)).options.status, 403);
      await arm(armed);
      assert.equal((await claim()).status, 200);
      await run("UPDATE nathan_enrollment_codes SET expires_at=unixepoch()-1,created_at=unixepoch()-601");
      assert.equal((await passkeyRegister(mf, origin, key, cookie)).options.status, 403);
      await run("UPDATE nathan_enrollment_codes SET expires_at=unixepoch()+600,created_at=unixepoch()");
      const other = await insertSession(db, secret, owner);
      assert.equal((await passkeyRegister(mf, origin, key, other.cookie)).options.status, 403);
      const registered = await passkeyRegister(mf, origin, key, cookie);
      assert.equal(registered.verify?.status, 200);
      await cancel(armed);
      assert.deepEqual((await outcomes()).slice(4), ["armed", "revoked", "armed"], "consumed grants are not revoked");
      assert.equal((await post("/security/api/bootstrap/complete", {})).status, 200);
      assert.equal((await decision()).status, 403);
      assert.ok((await page()).includes("data-passkey-step-up"));
      cookie = (await passkeySignIn(mf, origin, key, owner)).cookie;
    }

    const html = await page();
    assert.ok(!html.includes("data-owner-action") && html.includes('data-consent="allow"'));
    const accepted = await decision();
    assert.equal(accepted.status, 200);
    const callback = new URL((await accepted.json()).url);
    assert.equal(callback.origin, new URL(url).origin);
    assert.equal((await fetch(callback)).status, 200);
  };

  let installed,
    attempts = 0,
    deliveries = 0;

  const destination = {
    id: "app-fixture",
    present: async () => installed,
    async install(entries) {
      if (!attempts++) throw Error("interrupted");
      assert.equal(entries[0][1], issuer);
      assert.ok(entries[2][1].length >= 16);
      installed = { issuer, clientId: entries[1][1], clientSecret: entries[2][1] };
      deliveries++;
    }
  };

  const spec = {
    issuer,
    app: "example",
    stage: "test",
    name: "Example",
    redirectUri: "https://app.example.test/api/auth/callback/nathan"
  };

  const options = { keyDir, fetchImpl: route };

  const approve = async (entry) => {
    cookie = await approveAt(mf, origin, key, owner, entry, spec.redirectUri);
  };

  for (const prepare of [arm, undefined]) {
    const admin = await authorize(issuer, { fetchImpl: route, arm: prepare, open });

    try {
      assert.ok(admin.tools.includes("nathan_client_register"));
      assert.equal((await admin.call("nathan_status")).resource, origin + "/admin/mcp");

      if (prepare) {
        // Lose the registration response. Only the same recipient may resume pickup.
        const disconnected = {
          ...admin,
          call: async (name, args) => {
            await admin.call(name, args);
            throw Error("reply lost");
          }
        };

        await assert.rejects(prepareClient(disconnected, spec, destination, options), /reply lost/);
        assert.equal((await db.prepare("SELECT count(*) n FROM nathan_mcp_secret_handoffs").first()).n, 1);
        // The app loses a delivery attempt after picking up the envelope.
        await assert.rejects(prepareClient(admin, spec, destination, options), /interrupted/);
        assert.equal((await db.prepare("SELECT count(*) n FROM nathan_mcp_secret_handoffs").first()).n, 0);
      } else {
        const resumed = await prepareClient(admin, spec, destination, options);
        assert.equal((await resumed.status()).enabled, false);
        await resumed.activate({ open: approve, pollMs: 1 });
        const again = await prepareClient(admin, spec, destination, options);
        assert.equal(again.clientId, resumed.clientId);
        assert.equal((await again.status()).enabled, true);
        assert.equal(deliveries, 1);
        await verifyApp(installed, route, cookie, owner);

        const lookup = async (sql, params) =>
          (
            await db
              .prepare(sql)
              .bind(...params)
              .all()
          ).results;

        assert.ok(await recentExchange(lookup, installed.clientId, owner, spec.redirectUri));
        assert.ok(!(await recentExchange(lookup, installed.clientId, "another-account", spec.redirectUri)));
        assert.equal((await db.prepare("SELECT COUNT(*) n FROM nathan_mcp_client_registrations").first()).n, 1);

        const desktop = {
          issuer,
          app: "t3",
          stage: "desktop",
          name: "T3 Code",
          t3: true,
          redirectUri: "http://127.0.0.1:3773/oauth/mcp-client/callback"
        };

        const publicClient = await prepareClient(admin, desktop, null, options);
        await publicClient.activate({
          pollMs: 1,
          open: async (entry) => {
            cookie = await approveAt(mf, origin, key, owner, entry, desktop.redirectUri);
          }
        });
        assert.ok((await publicClient.status()).enabled);

        if (process.env.T3_SERVER_DIR) {
          const { t3Grant } = await import("./fixtures/t3.mjs");
          await t3Grant({
            issuer,
            clientId: publicClient.clientId,
            route: async (input, init = {}) => {
              return route(input, { ...init, body: init.body === undefined ? undefined : String(init.body) });
            },
            consent: async (url) => {
              const follow = async (request) => target(await route(request, { headers: { Cookie: cookie } }), origin);
              let page = await follow(url);

              if (page.pathname === "/api/auth/oauth2/authorize") {
                assert.equal(page.searchParams.get("prompt"), "consent");
                page = await follow(page);
              }

              assert.equal(page.pathname, "/consent");
              assert.ok(page.searchParams.get("client_id") === publicClient.clientId);
              await (await route(page, { headers: { Cookie: cookie } })).text();

              const result = await post("/api/auth/oauth2/consent", {
                accept: true,
                oauth_query: page.search.slice(1)
              });

              const back = new URL((await result.json()).url);
              assert.ok(back.origin + back.pathname === desktop.redirectUri);

              return back;
            }
          });
        }
      }
    } finally {
      await admin.close();
    }
  }

  assert.equal((await db.prepare("SELECT COUNT(*) n FROM passkey").first()).n, 1);
  assert.equal(
    (
      await db
        .prepare("SELECT COUNT(*) n FROM nathan_security_audit WHERE action='fleet_owner_claim' AND outcome='granted'")
        .first()
    ).n,
    2
  );
});
