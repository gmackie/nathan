/**
 * NATH-23: `node scripts/nathan.mjs child <command>`. See docs/child-provisioning.md.
 *
 *   child plan      --app <slug> --stage <stage> --hostname id.<app host>     read-only proposal + inventory
 *   child provision --app ... --stage ... --hostname ... [--owner-email ...] [--bind-parent] --apply
 *   child verify    --app ... --stage ... --hostname ...                       live discovery, JWKS and Studio checks
 *   child promote   --app ... --stage ... --hostname ... --apply               bind the reserved owner after their first sign-in
 *   child register  --app ... --stage ... --hostname ... --apply               add the child to the parent registry
 *   child client    --app ... --stage ... --hostname ... --app-url https://<app host> [--better-auth 1.5|1.6|1.7]
 *   child deliver   --stage <ForgeGraph stage> --issuer <child issuer> [--legacy-host <host>] [--cwd <app repo>] --apply
 *
 * Secrets are generated or read from masked prompts and piped to wrangler / forge on stdin.
 * None is accepted as an argument or printed.
 */
import { parseArgs } from "node:util";
import { CloudflareClient } from "./cloudflare.mjs";
import { ask, secretPrompt, yesNo } from "./prompts.mjs";
import { runCli } from "./wrangler.mjs";
import { promoteBootstrapOwner } from "./admin-wizard.mjs";
import {
  assessInventory, childPlan, configPath, loadManifest, locateParent, manifestPath, provisionChild, readInventory,
  registerChild, verifyChild
} from "./child.mjs";
import { checkDiscoveryIssuer, checkLegacyHost, deliveryIssuer, gmackoRedirectUri } from "./child-client.mjs";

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
      next: ["Commit " + plan.dir, "Owner signs in at " + plan.origin + "/sign-in, then node scripts/nathan.mjs child promote ... --apply",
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
    if (!(await yesNo("Bind " + email + " as the owner of " + plan.issuer + "?"))) throw Error("Cancelled");
    // The 0030 trigger checks the reservation (cli:<account>), applies the grant and audits it in one statement.
    await promoteBootstrapOwner(api, manifest.databaseId, manifest.accountId, email, rows[0].id);
    return out({ promoted: plan.issuer, next: "The owner enrolls a passkey or TOTP at " + plan.origin + "/security, then verifies for Studio." });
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
  if (command === "deliver") return deliverClient(values);
  console.log("Usage: node scripts/nathan.mjs child plan|provision|verify|promote|register|client|deliver [options] (see docs/child-provisioning.md)");
}

/** Pipes the one-time client secret from a masked prompt to `forge secret set --stdin`. Prints no value. */
async function deliverClient(values) {
  const stage = values.stage;
  if (!/^[a-z][a-z0-9-]{0,31}$/.test(stage ?? "")) throw Error("--stage must be the app's ForgeGraph stage");
  const { issuer, legacy, hostname } = deliveryIssuer(values.issuer, values["legacy-host"]);
  if (legacy) {
    const accountId = values.account ?? process.env.CLOUDFLARE_ACCOUNT_ID;
    if (!process.env.CLOUDFLARE_API_TOKEN || !accountId)
      throw Error("--legacy-host checks the Cloudflare inventory: set CLOUDFLARE_API_TOKEN and --account (the account that owns the zone)");
    const { worker } = await checkLegacyHost(new CloudflareClient(process.env.CLOUDFLARE_API_TOKEN, accountId), hostname);
    console.log(hostname + " is Worker " + worker + "'s Custom Domain with its own DNS record.");
  }
  await checkDiscoveryIssuer(issuer);
  const keys = { issuer: values["issuer-key"] ?? "NATHAN_ISSUER", id: values["client-id-key"] ?? "NATHAN_CLIENT_ID",
    secret: values["client-secret-key"] ?? "NATHAN_CLIENT_SECRET" };
  for (const key of Object.values(keys)) if (!/^[A-Z][A-Z0-9_]{1,63}$/.test(key)) throw Error("Invalid secret key name " + key);
  const clientId = await ask("Client ID shown by the child's Studio");
  if (!/^[A-Za-z0-9._-]{1,200}$/.test(clientId)) throw Error("Invalid client ID");
  const secret = await secretPrompt("Client secret (input hidden)");
  if (secret.length < 16 || /\s/.test(secret)) throw Error("That does not look like a client secret");
  if (!values.apply) throw Error("Explicit --apply required");
  if (!(await yesNo("Set " + Object.values(keys).join(", ") + " for ForgeGraph stage " + stage + (values.cwd ? " in " + values.cwd : "") + "?")))
    throw Error("Cancelled");
  for (const [key, value] of [[keys.issuer, issuer], [keys.id, clientId], [keys.secret, secret]])
    await runCli("forge", ["secret", "set", key, "--stage", stage, "--stdin"], { input: value, cwd: values.cwd });
  console.log("Delivered " + Object.values(keys).join(", ") + " to stage " + stage + ". No value was printed. Enable the client in the child's Studio after the app deploys.");
}
