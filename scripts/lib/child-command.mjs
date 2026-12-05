/**
 * NATH-23: `node scripts/nathan.mjs child <command>`. See docs/child-provisioning.md.
 *
 *   child plan      --app <slug> --stage <stage> --hostname id.<app host>     read-only proposal + inventory
 *   child provision --app ... --stage ... --hostname ... [--owner-email ...] [--bind-parent] --apply
 *   child verify    --app ... --stage ... --hostname ...                       live discovery, JWKS and Studio checks
 *   child promote   --app ... --stage ... --hostname ... --apply               bind the reserved owner after their first sign-in,
 *                                                                              wipe its factors and print a one-time enrollment code
 *   child register  --app ... --stage ... --hostname ... --apply               add the child to the parent registry
 *   child upstream  --app ... --stage ... --hostname ... [--apply]            give the child its parent as sign-in (NATH-51)
 *   child client    --app ... --stage ... --hostname ... --app-url https://<app host> [--better-auth 1.5|1.6|1.7]
 *   child deliver   --stage <ForgeGraph stage> --issuer <child issuer> [--legacy-host <host>] [--cwd <app repo>] --apply
 *
 * Secrets are generated or read from masked prompts and piped to wrangler / forge on stdin.
 * None is accepted as an argument or printed.
 */
import { readdir, readFile } from "node:fs/promises";
import { parseArgs } from "node:util";
import { CloudflareClient } from "./cloudflare.mjs";
import { ask, secretPrompt, yesNo } from "./prompts.mjs";
import { runCli } from "./wrangler.mjs";
import {
  assessInventory, childPlan, ownerPromotionStatements, promotionReview, configPath, loadManifest, locateParent, manifestPath, provisionChild, readInventory,
  registerChild, verifyChild
} from "./child.mjs";
import { ENROLLMENT_CODE_SECONDS, enrollmentCodeDigest, newEnrollmentCode } from "../../src/shared/enrollment-code.mjs";
import { checkChildHost, checkDiscoveryIssuer, deliveryIssuer, gmackoRedirectUri, manifestForIssuer } from "./child-client.mjs";
import { DEFAULT_BUTTON_NAME, UPSTREAM_SECRET, upstreamBundle, upstreamProposal } from "./child-upstream.mjs";

const OPTIONS = {
  app: { type: "string" }, stage: { type: "string" }, hostname: { type: "string" }, account: { type: "string" },
  "parent-issuer": { type: "string" }, name: { type: "string" }, "owner-email": { type: "string" },
  "bind-parent": { type: "boolean" }, apply: { type: "boolean" }, "app-url": { type: "string" },
  "better-auth": { type: "string" }, "auth-path": { type: "string" }, issuer: { type: "string" }, cwd: { type: "string" },
  "legacy-host": { type: "string" }, "client-id-key": { type: "string" }, "client-secret-key": { type: "string" }, "issuer-key": { type: "string" }
};

function out(value) { console.log(JSON.stringify(value, null, 2)); }

function planFrom(values) {
  return childPlan({ app: values.app, stage: values.stage, hostname: values.hostname, parentIssuer: values["parent-issuer"],
    accountId: values.account ?? process.env.CLOUDFLARE_ACCOUNT_ID, instanceName: values.name });
}

function client(plan) {
  if (!plan.accountId) throw Error("--account (or CLOUDFLARE_ACCOUNT_ID) is required");
  return new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, plan.accountId);
}

export async function childCommand(argv) {
  const [command, ...rest] = argv;
  const { values } = parseArgs({ args: rest, options: OPTIONS, allowPositionals: false, strict: true });
  if (command === "plan") {
    const plan = planFrom(values);
    const manifest = await loadManifest(plan);
    const result = { proposalOnly: true, plan, manifest: manifest ? manifestPath(plan) : null, config: configPath(plan),
      steps: ["create or prove D1 " + plan.databaseName, "apply migrations", "reserve the local owner", "deploy " + plan.workerName + " privately",
        "install " + ["BETTER_AUTH_SECRET", "NATHAN_CONFIG_KEY", "NATHAN_ADMIN_EMAILS"].join(", ") + " by name", "disable workers.dev and previews",
        "attach exactly " + plan.hostname, "verify discovery, JWKS and anonymous Studio denial", "register in " + plan.parentIssuer] };
    if (process.env.CLOUDFLARE_API_TOKEN && plan.accountId) {
      const state = assessInventory(plan, await readInventory(client(plan), plan, manifest));
      result.inventory = { zone: state.zone?.name ?? null, worker: state.workerExists ? (state.workerOwned ? "this child" : "unrelated") : "absent",
        database: state.databaseState, attached: state.attached, conflicts: state.conflicts };
    } else result.inventory = "Set CLOUDFLARE_API_TOKEN and --account for the read-only inventory check";
    return out(result);
  }
  if (command === "provision") {
    const plan = planFrom(values);
    if (!values.apply) throw Error("Explicit --apply required. Run `child plan` first.");
    const api = client(plan);
    const parentWorker = values["bind-parent"] ? (await locateParent(api, plan.parentIssuer)).workerName : undefined;
    const ownerEmail = values["owner-email"] ?? await ask("Child owner's email (they prove it at first sign-in)");
    const { manifest, report } = await provisionChild(plan, {
      api, ownerEmail, parentWorker, log: message => console.log(message),
      confirm: question => yesNo(question), run: (cmd, args, options) => runCli(cmd, args, options)
    });
    out({ provisioned: manifest.issuer, manifest: manifestPath(plan), config: configPath(plan), report,
      next: ["Commit " + plan.dir, "node scripts/nathan.mjs child upstream ... (register the printed client on the parent, then --apply)",
        "Owner signs in at " + plan.origin + "/sign-in, then node scripts/nathan.mjs child promote ... --apply (prints a one-time enrollment code for the owner's first factor)",
        "node scripts/nathan.mjs child register ... --apply"] });
    return;
  }
  if (command === "verify") {
    const plan = planFrom(values);
    return out({ issuer: plan.issuer, ...(await verifyChild(plan)) });
  }
  if (command === "promote") {
    const plan = planFrom(values);
    const manifest = await loadManifest(plan);
    if (!manifest) throw Error("No " + manifestPath(plan) + ". Provision the child first.");
    if (!values.apply) throw Error("Owner promotion requires explicit --apply");
    const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, manifest.accountId);
    const email = (values["owner-email"] ?? await ask("Reserved owner's verified email")).trim().toLowerCase();
    const rows = await api.queryDatabase(manifest.databaseId,
      'SELECT "id","emailVerified" FROM "user" WHERE lower("email")=lower(?) LIMIT 2', [email]);
    if (rows.length !== 1 || rows[0].emailVerified !== 1)
      throw Error("No single verified user with that email. The owner signs in at " + plan.origin + "/sign-in first.");
    const userId = rows[0].id;
    const query = sql => api.queryDatabase(manifest.databaseId, sql, [userId]);
    // NATH-51: promotion needs migrations 0040 (enrollment codes) and 0041 (the database refuses a factor
    // while the code is outstanding, review S1); 0039 lets the listing mark parent sessions.
    const tables = new Set((await api.queryDatabase(manifest.databaseId,
      "SELECT name FROM sqlite_master WHERE (type='table' AND name IN ('nathan_enrollment_codes','nathan_upstream_sessions')) " +
      "OR (type='trigger' AND name='nathan_enrollment_code_guard_passkey')", [])).map(r => r.name));
    if (!tables.has("nathan_enrollment_codes") || !tables.has("nathan_enrollment_code_guard_passkey"))
      throw Error("The child's database is missing the enrollment-code migrations. Apply its D1 migrations (0040 and 0041) before promoting.");
    const sessionOrigins = tables.has("nathan_upstream_sessions");
    const review = promotionReview({
      email, sessionOrigins,
      accounts: await query('SELECT "providerId","createdAt" FROM "account" WHERE "userId"=? ORDER BY "createdAt" LIMIT 50'),
      passkeys: await query('SELECT "name","createdAt","aaguid","deviceType","backedUp" FROM "passkey" WHERE "userId"=? ORDER BY "createdAt" LIMIT 50'),
      totp: await query('SELECT "id" FROM "twoFactor" WHERE "userId"=? AND "verified"=1 LIMIT 50'),
      sessions: await query('SELECT s."createdAt",s."expiresAt",s."ipAddress",s."userAgent",s."impersonatedBy"' +
        (sessionOrigins ? ",EXISTS(SELECT 1 FROM nathan_upstream_sessions u WHERE u.session_id=s.id) AS upstream" : "") +
        ` FROM "session" s WHERE s."userId"=? AND julianday(s."expiresAt")>julianday('now') ORDER BY s."createdAt" LIMIT 50`)
    });
    console.log(review.lines.join("\n"));
    if (review.refuse) throw Error(review.refuse);
    if (review.typed) {
      console.log("The parent (" + manifest.parentIssuer + ") can sign in to this account. A parent session listed above that you don't recognise " +
        "means the parent may be compromised: stop and investigate. Promotion deletes every factor listed above either way.");
      if ((await ask("Type " + review.typed + " to continue")).trim() !== review.typed) throw Error("Cancelled");
    }
    if (!(await yesNo("Bind " + email + " as the owner of " + plan.issuer + ", delete its passkeys and authenticator apps and sign out all of its sessions?"))) throw Error("Cancelled");
    // One batch: revoke every session, token and factor, the 0030 trigger binds and audits the owner, revoke again,
    // issue the one-time enrollment code (digest only) and audit it all. The code is shown here once and nowhere else.
    const code = newEnrollmentCode();
    await api.batchDatabase(manifest.databaseId, ownerPromotionStatements({ userId, email, seed: "cli:" + manifest.accountId, codeDigest: await enrollmentCodeDigest(code) }));
    console.log([
      "",
      "One-time owner enrollment code (valid " + ENROLLMENT_CODE_SECONDS / 60 + " minutes, single use; not stored, logged or shown again):",
      "",
      "    " + code,
      "",
      "Give it to the owner over a channel the parent doesn't control (in person, or read it out). The owner signs in at",
      plan.origin + "/sign-in, opens " + plan.origin + "/security, enters the code, then enrolls a passkey or authenticator app",
      "in the same session. Without the code no session, the parent's included, can enroll the owner's first factor.",
      "If the code expires, run child promote again to issue a new one.",
      ""
    ].join("\n"));
    return out({ promoted: plan.issuer, sessionsRevoked: true, factorsCleared: true, enrollmentCodeExpiresInMinutes: ENROLLMENT_CODE_SECONDS / 60,
      next: "The owner signs in again at " + plan.origin + "/sign-in, enters the enrollment code on /security, enrolls their first factor, " +
        "completes /security, then verifies for Studio." });
  }
  if (command === "register") {
    const plan = planFrom(values);
    const manifest = await loadManifest(plan);
    if (!manifest) throw Error("No " + manifestPath(plan) + ". Provision the child first.");
    if (!values.apply) return out({ proposalOnly: true, registry: plan.parentIssuer, child: manifest.issuer, ownership: "owned" });
    const api = new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, manifest.accountId);
    await verifyChild(plan);
    if (!(await yesNo("Record " + manifest.issuer + " as an owned child in the registry of " + manifest.parentIssuer + "?"))) throw Error("Cancelled");
    const { parent, registered } = await registerChild(api, manifest);
    return out({ registered: registered.child_issuer, parentWorker: parent.workerName, note: "The registry row grants no access to the child." });
  }
  if (command === "client") {
    const plan = planFrom(values);
    const redirectUri = gmackoRedirectUri({ appUrl: values["app-url"], authPath: values["auth-path"], betterAuth: values["better-auth"] });
    return out({
      child: plan.issuer, redirectUri,
      studio: plan.origin + "/studio → Applications → Register OIDC client (External web app, Start disabled checked)",
      studioApi: { method: "POST", url: plan.origin + "/studio/api/v1/clients",
        body: { name: plan.instanceName, kind: "external", redirectUri, startDisabled: true } },
      deliver: "node scripts/nathan.mjs child deliver --stage <ForgeGraph stage> --issuer " + plan.issuer + " --cwd <app repo> --apply",
      enable: "After the app deploys with the provider configured: Studio → Applications → Re-enable (POST /clients/status {clientId, disabled:false})"
    });
  }
  if (command === "upstream") {
    const plan = planFrom(values);
    const manifest = await loadManifest(plan);
    if (!manifest) throw Error("No " + manifestPath(plan) + ". Provision the child first.");
    const proposal = upstreamProposal(manifest);
    if (!values.apply) return out({ proposalOnly: true, ...proposal,
      next: "Register the client on the parent, then run this command again with --apply to install it on the child." });
    // The secret must reach this child's own Worker, at its own hostname, and the parent must be the issuer it claims.
    if (!process.env.CLOUDFLARE_API_TOKEN) throw Error("child upstream checks the Cloudflare inventory: set CLOUDFLARE_API_TOKEN");
    await checkChildHost(new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, manifest.accountId), manifest.hostname,
      { workerName: manifest.workerName });
    await checkDiscoveryIssuer(manifest.parentIssuer);
    out(proposal.registerOnParent);
    const clientId = (await ask("Client ID the parent's Studio showed")).trim();
    const clientSecret = await secretPrompt("Client secret (input hidden)");
    const displayName = (await ask("Button name (Enter for " + DEFAULT_BUTTON_NAME + ")")).trim() || DEFAULT_BUTTON_NAME;
    const sameOwner = await yesNo("Is " + manifest.parentIssuer + " operated by the same owner as this child? Its verified emails will create and link accounts here");
    const bundle = upstreamBundle(manifest, { clientId, clientSecret, displayName, sameOwner });
    if (!(await yesNo("Store the parent sign-in as Worker secret " + UPSTREAM_SECRET + " on " + manifest.workerName + "?"))) throw Error("Cancelled");
    await runCli("npx", ["wrangler", "secret", "put", UPSTREAM_SECRET, "--config", configPath(plan)], { input: JSON.stringify(bundle) });
    return out({ installed: UPSTREAM_SECRET, worker: manifest.workerName, button: "Sign in with " + displayName,
      next: ["The owner signs in at " + plan.origin + "/sign-in with " + displayName,
        "node scripts/nathan.mjs child promote ... --apply (lists factors and sessions, asks for PROMOTE <email>, deletes every factor, signs every session out, prints a one-time enrollment code)",
        "The owner signs in again, enters the code at " + plan.origin + "/security and enrolls the first passkey or authenticator app, then completes Studio verification",
        "Later, as the child's administrator: Studio → Social login providers → Nathan upstream → Test sign-in"] });
  }
  if (command === "deliver") return deliverClient(values);
  console.log("Usage: node scripts/nathan.mjs child plan|provision|upstream|verify|promote|register|client|deliver [options] (see docs/child-provisioning.md)");
}

/** Pipes the one-time client secret from a masked prompt to `forge secret set --stdin`. Prints no value. */
async function deliverClient(values) {
  const stage = values.stage;
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(stage ?? "")) throw Error("--stage must be the app's ForgeGraph stage");
  const { issuer, legacy, hostname } = deliveryIssuer(values.issuer, values["legacy-host"]);
  // Whatever answers at the hostname must be the child's own Worker: a wildcard record or route must not.
  const manifest = legacy ? null : await manifestForIssuer(issuer, { readdir, readFile });
  const accountId = manifest?.accountId ?? values.account ?? process.env.CLOUDFLARE_ACCOUNT_ID;
  if (manifest && values.account && values.account !== manifest.accountId) throw Error("--account differs from the child manifest's account");
  if (!process.env.CLOUDFLARE_API_TOKEN || !accountId)
    throw Error("child deliver checks the Cloudflare inventory: set CLOUDFLARE_API_TOKEN" + (manifest ? "" : " and --account (the account that owns the zone)"));
  const { worker } = await checkChildHost(new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, accountId), hostname,
    { workerName: manifest?.workerName });
  console.log(hostname + " is Worker " + worker + "'s Custom Domain with its own DNS record" + (manifest ? ", as the child manifest records." : "."));
  await checkDiscoveryIssuer(issuer);
  const keys = { issuer: values["issuer-key"] ?? "NATHAN_ISSUER", id: values["client-id-key"] ?? "NATHAN_CLIENT_ID",
    secret: values["client-secret-key"] ?? "NATHAN_CLIENT_SECRET" };
  for (const key of Object.values(keys)) if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(key)) throw Error("Invalid secret key name " + key);
  const clientId = await ask("Client ID shown by the child's Studio");
  if (!/^[A-Za-z0-9._-]{1,200}$/.test(clientId)) throw Error("Invalid client ID");
  const secret = await secretPrompt("Client secret (input hidden)");
  if (secret.length < 16 || /\s/.test(secret)) throw Error("That does not look like a client secret");
  if (!values.apply) throw Error("Explicit --apply required");
  if (!(await yesNo("Set " + Object.values(keys).join(", ") + " for ForgeGraph stage " + stage + (values.cwd ? " in " + values.cwd : "") +
    " to the child served by Worker " + worker + " at " + hostname + "?")))
    throw Error("Cancelled");
  for (const [key, value] of [[keys.issuer, issuer], [keys.id, clientId], [keys.secret, secret]])
    await runCli("forge", ["secret", "set", key, "--stage", stage, "--stdin"], { input: value, cwd: values.cwd });
  console.log("Delivered " + Object.values(keys).join(", ") + " to stage " + stage + ". No value was printed. Enable the client in the child's Studio after the app deploys.");
}
