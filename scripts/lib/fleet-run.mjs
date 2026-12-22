import { isText } from "../../src/shared/security.mjs";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { isAbsolute, join } from "node:path";
import { parse } from "yaml";
import { CloudflareClient } from "./cloudflare.mjs";
import {
  childPlan,
  assessInventory,
  loadManifest,
  locateParent,
  readInventory,
  provisionChild,
  registerChild,
  verifyChild
} from "./child.mjs";
import { gmackoRedirectUri, checkChildHost } from "./child-client.mjs";
import { upstreamBundle, upstreamProposal, UPSTREAM_SECRET } from "./child-upstream.mjs";
import { authorize, discoverAdmin } from "./fleet-oauth.mjs";
import { prepareClient, deliveredClient, check } from "./fleet-client.mjs";

// No CLI text on the MCP wire, including diagnostics from a failed secret install.
function run(command, args, { input, cwd, capture = false } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, { cwd, shell: false, stdio: ["pipe", capture ? "pipe" : "ignore", "ignore"] });
    let output = "";
    child.stdout?.on("data", (part) => {
      if (output.length < 1000000) output += part;
    });
    child.on("error", reject);
    child.stdin.on("error", reject);
    child.stdin.end(input === undefined ? "" : input + "\n");
    child.on("close", (code) => (code === 0 ? resolve(output) : reject(Error("Installation failed"))));
  });
}

export function configuration(env) {
  const plan = childPlan({
    app: env.NATHAN_FLEET_APP,
    stage: env.NATHAN_FLEET_STAGE,
    hostname: env.NATHAN_FLEET_HOST,
    parentIssuer: env.NATHAN_FLEET_PARENT_ISSUER,
    accountId: env.CLOUDFLARE_ACCOUNT_ID
  });

  const cwd = env.NATHAN_FLEET_APP_DIR;
  const forgeServer = env.NATHAN_FLEET_FORGE_SERVER ?? "https://forgegraf.com";
  const forgeAppId = env.NATHAN_FLEET_FORGE_APP_ID;
  check(
    forgeServer.startsWith("https://") && URL.parse(forgeServer)?.origin === forgeServer &&
      /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(forgeAppId ?? ""),
    "forge_destination_required"
  );
  const ownerEmail = env.NATHAN_FLEET_OWNER_EMAIL?.trim().toLowerCase();
  check(
    plan.accountId &&
      env.NATHAN_FLEET_PARENT_ISSUER &&
      isAbsolute(cwd ?? "") &&
      /^[^@\s,]+@[^@\s,]+$/.test(ownerEmail ?? ""),
    "operator_configuration_required"
  );

  const redirectUri = gmackoRedirectUri({
    appUrl: "https://" + plan.appHost,
    betterAuth: env.NATHAN_FLEET_BETTER_AUTH
  });

  return {
    plan,
    cwd,
    forgeServer,
    forgeAppId,
    ownerEmail,
    redirectUri,
    provision: env.NATHAN_FLEET_PROVISION === "true",
    writes: env.NATHAN_FLEET_WRITE === "true",
    t3: env.NATHAN_FLEET_T3 === "true"
  };
}

export function applicationDestination({ cwd, plan, forgeServer, forgeAppId }, execute = run, signal) {
  // Never run secret commands in a mutable checkout. Only a minimal, private
  // project file and the operator's explicit server select the CLI destination.
  const verified = async (args, options) => {
    const project = parse(await readFile(join(cwd, ".forgegraph.yaml"), "utf8"), { maxAliasCount: 0 });
    check(project?.app === plan.app && project.server === forgeServer, "forge_project_mismatch");
    const dir = await mkdtemp(join(tmpdir(), "nathan-forge-"));

    try {
      await writeFile(join(dir, ".forgegraph.yaml"), JSON.stringify({ app: plan.app, server: forgeServer }), {
        mode: 0o600, flag: "wx"
      });
      const command = (args, opts) => execute("forge", [...args, "--server", forgeServer], { ...opts, cwd: dir });
      const app = JSON.parse(await command(["app", "show", plan.app, "--json"], { capture: true }));
      check(app.slug === plan.app && app.id === forgeAppId, "forge_project_mismatch");
      signal?.throwIfAborted();

      if (args) return await command(args, options);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  };

  const keys = ["NATHAN_ISSUER", "NATHAN_CLIENT_ID", "NATHAN_CLIENT_SECRET"];

  const inventory = async () => {
    const rows = JSON.parse(
      await verified(["secret", "list", "--stage", plan.stage, "--json"], { capture: true })
    );

    check(Array.isArray(rows) && rows.every((row) => isText(row.key)), "secret_inventory_unavailable");

    return new Set(rows.map((row) => row.key));
  };

  return {
    id: [forgeServer, forgeAppId, plan.app, plan.stage, cwd],
    validate: () => verified(),
    async preflight(data) {
      const names = await inventory();
      check(
        keys.every((k) => !names.has(k) || data.installed?.includes(k)),
        "existing_app_secrets"
      );
    },
    present: async () => {
      const names = await inventory();

      return keys.every((key) => names.has(key));
    },
    async install(entries, data, save) {
      data.installed ??= [];

      for (const [key, value] of entries) {
        const names = await inventory();
        check(
          keys.every((k) => !names.has(k) || data.installed.includes(k)),
          "existing_app_secrets"
        );

        if (names.has(key)) continue;
        check(isText(value) && value.length && !/[\r\n]/.test(value), "invalid_credential");
        signal?.throwIfAborted();
        await verified(["secret", "set", key, "--stage", plan.stage, "--stdin"], { input: value });
        data.installed.push(key);
        await save();
      }
    }
  };
}

export async function runFleet(
  config,
  action,
  {
    report,
    signal,
    retry = false,
    api,
    login = authorize,
    execute = run,
    connect = prepareClient,
    verify = verifyChild,
    discovery = discoverAdmin,
    manifestFor = loadManifest
  } = {}
) {
  const { plan, ownerEmail, redirectUri } = config;
  const { app, stage, issuer, parentIssuer, hostname, workerName, accountId, instanceName } = plan;
  api ??= new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, accountId);

  const step = (phase) => {
    signal.throwIfAborted();
    report(phase);
  };

  step("inventory");
  const destination = applicationDestination(config, execute, signal);
  await destination.validate();
  let manifest = await manifestFor(plan);

  const inspect = async () => {
    const snapshot = await readInventory(api, plan, manifest);
    const state = assessInventory(plan, snapshot);
    check(!state.conflicts.length, "inventory_conflict");

    return { ...state, settings: snapshot.workerSettings };
  };

  const state = await inspect();
  const parent = await locateParent(api, parentIssuer);
  await discovery(parentIssuer);

  const [parentOwner] = await api.queryDatabase(
    parent.databaseId,
    "SELECT u.id FROM nathan_bootstrap_status b JOIN user u ON u.id=b.admin_user_id " +
      "WHERE b.id='primary' AND b.state='complete' AND b.admin_email=? AND lower(u.email)=b.admin_email " +
      "AND u.emailVerified=1 AND u.role='admin' AND COALESCE(u.banned,0)=0",
    [ownerEmail]
  );

  check(parentOwner?.id, "parent_owner_mismatch");
  const appSpec = { issuer, app, stage, name: instanceName, redirectUri };

  if (action === "plan")
    return {
      phase: "planned",
      forgeServer: config.forgeServer,
      forgeAppId: config.forgeAppId,
      child: state.attached ? "attached" : "provisioning_required",
      issuer,
      parentIssuer,
      stage,
      writes: config.writes,
      provision: config.provision,
      t3: config.t3,
      scopes: ["nathan:read", "nathan:admin"]
    };

  if (action !== "verify") check(config.writes, "operator_writes_disabled");

  if (!state.attached) {
    check(config.provision && action === "prepare", "provisioning_required");
    await destination.preflight({});
    step("provisioning");
    ({ manifest } = await provisionChild(plan, {
      api,
      ownerEmail,
      fleetOwnerSetup: true,
      enableMcpWrites: true,
      log() {},
      confirm: async () => true,
      run: (...args) => {
        signal.throwIfAborted();

        return execute(...args);
      }
    }));
  }

  const owned = async () => {
    const child = await inspect();
    check(
      manifest &&
        child.attached &&
        child.workerOwned &&
        manifest.databaseId === child.databaseId &&
        child.settings.bindings.some((b) => b.name === "NATHAN_FLEET_PARENT_ISSUER" && b.text === parentIssuer),
      "ownership_mismatch"
    );
    await checkChildHost(api, hostname, { workerName });
  };

  await owned();
  await verify(plan);
  await discovery(issuer);
  const db = (sql, params = []) => api.queryDatabase(manifest.databaseId, sql, params);
  const seed = "cli:" + accountId;

  const [owner] = await db(
    "SELECT state,admin_user_id FROM nathan_bootstrap_status WHERE id='primary' AND admin_email=? AND cloudflare_user_id=?",
    [ownerEmail, seed]
  );

  check(owner, "owner_reservation_mismatch");

  if (action === "verify") {
    check(owner.state === "complete" && owner.admin_user_id, "owner_incomplete");
    const id = await deliveredClient(appSpec, owner.admin_user_id, destination);
    check(await destination.present(), "delivery_unverified");
    const exchanged = await recentExchange(db, id, owner.admin_user_id, redirectUri);

    return { phase: exchanged ? "owner_code_exchanged" : "awaiting_owner_app_sign_in", appSessionVerified: false };
  }

  if (owner.state !== "complete") {
    check(action === "prepare", "prepare_before_activation");
    check(
      (await inspect()).settings.bindings.some((b) => b.name === "NATHAN_FLEET_OWNER_SETUP" && b.text === "true"),
      "owner_setup_disabled"
    );
    await destination.preflight({});
  }

  const upstream = {
    id: [accountId, workerName, manifest.databaseId],
    present: async () => (await api.workerSecretNames(workerName)).includes(UPSTREAM_SECRET),
    async preflight() {
      check(!(await this.present()), "existing_upstream");
    },
    async install(entries) {
      await owned();
      check(!(await this.present()), "existing_upstream");

      const bundle = upstreamBundle(manifest, {
        clientId: entries[1][1],
        clientSecret: entries[2][1],
        sameOwner: true
      });

      signal.throwIfAborted();
      await api.request("/accounts/" + accountId + "/workers/scripts/" + workerName + "/secrets", {
        method: "PUT",
        body: { name: UPSTREAM_SECRET, type: "secret_text", text: JSON.stringify(bundle) }
      });
    }
  };

  if (action === "prepare") {
    if (!(await upstream.present()) || owner.state !== "complete") {
      step("parent_consent");
      const admin = await login(parentIssuer, { signal });

      try {
        check(admin.subject === parentOwner.id, "wrong_parent_owner");
        step("parent_registration");

        const registration = await connect(
          admin,
          {
            issuer: parentIssuer,
            app: "child-" + app,
            stage,
            name: instanceName + " child",
            redirectUri: upstreamProposal(manifest).registerOnParent.redirectUri
          },
          upstream,
          { signal }
        );

        step("parent_approval");
        await registration.activate({ retry });
      } finally {
        await admin.close();
      }
    }

    step("registry");
    await owned();
    signal.throwIfAborted();
    await registerChild(api, manifest);
  }

  check(await upstream.present(), "upstream_required");
  let armed;

  const arm =
    owner.state === "complete"
      ? undefined
      : async (digest) => {
          await owned();
          signal.throwIfAborted();
          await api.batchDatabase(manifest.databaseId,
            armOwnerStart({ digest, issuer, parentIssuer, subject: parentOwner.id, ownerEmail, seed }));
          armed = digest;
        };

  let admin;

  try {
    step("child_consent");
    admin = await login(issuer, { signal, arm });
    check(
      (
        await db(
          "SELECT 1 FROM nathan_bootstrap_status WHERE id='primary' AND state='complete' AND admin_user_id=? AND admin_email=?",
          [admin.subject, ownerEmail]
        )
      ).length === 1,
      "wrong_owner"
    );
    await owned();
    step("app_registration");
    const registration = await connect(admin, appSpec, destination, { signal, resumeOnly: action === "activate" });

    if (action === "prepare" && !(await registration.status()).enabled) return { phase: "awaiting_app_deployment" };
    step("app_approval");
    await registration.activate({ retry });
    let t3;

    if (config.t3) {
      step("t3_approval");

      const desktop = await connect(
        admin,
        {
          issuer,
          app: "t3",
          stage: "desktop",
          name: "T3 Code",
          t3: true,
          redirectUri: "http://127.0.0.1:3773/oauth/mcp-client/callback"
        },
        null,
        { signal }
      );

      await desktop.activate({ retry });
      t3 = { url: plan.origin + "/admin/mcp", oauth: { clientId: desktop.clientId } };
    }

    step("verification");
    await verify(plan);
    check((await registration.status()).enabled, "activation_unverified");

    return { phase: "clients_enabled", issuer, t3, appSignInVerified: false };
  } finally {
    await admin?.close().catch(() => {});

    if (armed) {
      await api.batchDatabase(manifest.databaseId, cancelOwnerStart(armed, issuer, seed));
    }
  }
}

// Each change and its conditional audit run in the same D1 batch. Migration
// 0063 audits insertion, and 0041 removes the grant when the first factor lands.
function auditChange(seed, issuer, action, outcome) {
  return {
    sql: "INSERT INTO nathan_security_audit(id,actor,action,target,outcome) " +
      "SELECT lower(hex(randomblob(16))),?,?,?,? WHERE changes()=1",
    params: [seed, action, issuer, outcome]
  };
}

export function armOwnerStart({ digest, issuer, parentIssuer, subject, ownerEmail, seed }) {
  return [
    { sql: "DELETE FROM nathan_fleet_owner_start WHERE id='primary' AND issuer=? AND seed=?", params: [issuer, seed] },
    auditChange(seed, issuer, "fleet_owner_start", "superseded"),
    {
      sql: "INSERT INTO nathan_fleet_owner_start(id,digest,issuer,parent,parent_subject,owner,seed,expires_at) " +
        "VALUES('primary',?,?,?,?,?,?,unixepoch()+600)",
      params: [digest, issuer, parentIssuer, subject, ownerEmail, seed]
    }
  ];
}

export function cancelOwnerStart(digest, issuer, seed) {
  return [
    { sql: "DELETE FROM nathan_fleet_owner_start WHERE digest=? AND issuer=? AND seed=?", params: [digest, issuer, seed] },
    auditChange(seed, issuer, "fleet_owner_start", "disarmed"),
    {
      sql: "UPDATE nathan_enrollment_codes SET used_at=NULL,session_id=NULL " +
        "WHERE issued_by='fleet-owner' AND code_digest=? AND used_at IS NOT NULL",
      params: [digest]
    },
    auditChange(seed, issuer, "fleet_owner_claim", "revoked")
  ];
}

// This observes a recent authorization-code exchange by the pinned app and owner.
// Only the app can confirm that its local session and linking policy succeeded.
export async function recentExchange(db, id, owner, redirect) {
  const rows = await db(
    `SELECT 1 FROM oauthAccessToken a JOIN oauthClient c ON c.clientId=a.clientId
    JOIN session s ON s.id=a.sessionId AND s.userId=a.userId
    WHERE a.clientId=? AND a.userId=? AND a.revoked IS NULL AND a.authorizationCodeId IS NOT NULL
    AND c.disabled=0 AND c.tokenEndpointAuthMethod='client_secret_basic'
    AND json_array_length(c.redirectUris)=1 AND json_extract(c.redirectUris,'$[0]')=?
    AND unixepoch(a.createdAt,'auto') BETWEEN unixepoch()-900 AND unixepoch()
    AND unixepoch(a.expiresAt,'auto')>unixepoch() AND unixepoch(s.expiresAt,'auto')>unixepoch() LIMIT 1`,
    [id, owner, redirect]
  );

  return rows.length === 1;
}
