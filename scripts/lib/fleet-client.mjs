import { createHash, randomUUID } from "node:crypto";
import { readFile, writeFile, rename } from "node:fs/promises";
import { join } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { requiredConfirm } from "../../src/mcp/protocol.mjs";
import { defaultKeyDir, deliver, makeKey, secureKeyDir } from "./client-command.mjs";
import { openApproval } from "./fleet-oauth.mjs";

export class FleetStop extends Error {}

export function check(condition, reason) {
  if (!condition) throw new FleetStop(reason);
}

async function receipt(keyDir, binding) {
  await secureKeyDir(keyDir);
  const path = join(keyDir, createHash("sha256").update(JSON.stringify(binding)).digest("hex") + ".json");

  const data = await readFile(path, "utf8")
    .then(JSON.parse)
    .catch((error) => {
      if (error.code !== "ENOENT") throw error;

      return {};
    });

  const save = async () => {
    const temp = path + "." + randomUUID();
    await writeFile(temp, JSON.stringify(data), { mode: 0o600, flag: "wx" });
    await rename(temp, path);
  };

  return { data, save };
}

export async function deliveredClient(spec, subject, destination, keyDir = defaultKeyDir()) {
  const { data } = await receipt(keyDir, [spec, subject, destination.id]);
  check(data.delivered && data.clientId, "prepare_before_verification");

  return data.clientId;
}

// A durable receipt never contains a credential, callback, operator proof or approval link.
// The existing client kit holds the local key and encrypted envelope until delivery succeeds.
export async function prepareClient(
  admin,
  spec,
  destination,
  { keyDir = defaultKeyDir(), fetchImpl = fetch, signal, resumeOnly = false } = {}
) {
  const { issuer, app, stage, redirectUri, name, t3 = false } = spec;
  const { data, save } = await receipt(keyDir, [spec, admin.subject, destination?.id]);
  check(!resumeOnly || data.delivered, "prepare_before_activation");

  if (!t3 && !data.delivered) await destination.preflight?.(data);

  const write = async (tool, args) => {
    signal?.throwIfAborted();

    return admin.call(tool, { ...args, confirm: requiredConfirm(tool, args) });
  };

  check(
    ["nathan_client_register", "nathan_client_set_disabled", "nathan_client_approval_status"].every((tool) =>
      admin.tools.includes(tool)
    ),
    "write_permissions_required"
  );

  if (!t3 && !data.sealTo) {
    const { sealTo, keyThumbprint } = await makeKey({ keyDir });
    Object.assign(data, { sealTo, keyThumbprint });
    await save();
  }

  const args = {
    app,
    stage,
    name,
    redirectUris: [redirectUri],
    requirePasskeyApproval: true,
    ...(t3 ? { purpose: "admin-mcp" } : { sealTo: data.sealTo })
  };

  const status = async () => {
    const current = await admin.call("nathan_client_approval_status", { clientId: data.clientId });
    check(
      current.clientId === data.clientId &&
        current.redirectUris?.length === 1 &&
        current.redirectUris[0] === redirectUri &&
        current.tokenEndpointAuthMethod === (t3 ? "none" : "client_secret_basic"),
      "registration_conflict"
    );

    return current;
  };

  if (data.clientId) await status();

  if (!data.delivered) {
    const client = await write("nathan_client_register", args);
    check(
      client.issuer === issuer &&
        client.registration === app + "/" + stage &&
        client.redirectUris?.length === 1 &&
        client.redirectUris[0] === redirectUri &&
        client.tokenEndpointAuthMethod === (t3 ? "none" : "client_secret_basic") &&
        (!data.clientId || data.clientId === client.clientId),
      "registration_conflict"
    );
    const clientId = client.clientId;

    if (t3) {
      Object.assign(data, { clientId, delivered: true });
      await save();
    } else {
      check(
        client.disabled && (data.handoff || client.handoff?.keyThumbprint === data.keyThumbprint),
        "existing_credentials_or_expired_handoff"
      );
      data.clientId = clientId;
      data.handoff ??= client.handoff.id;
      await save();
      check((await status()).needsPerson, "passkey_approval_unavailable");
      await deliver(
        {
          issuer,
          app,
          stage,
          clientId,
          handoff: data.handoff,
          keyThumbprint: data.keyThumbprint,
          "key-dir": keyDir,
          apply: true
        },
        {
          fetchImpl,
          install: async (entries) => {
            signal?.throwIfAborted();
            await destination.install(entries, data, save);
            data.delivered = true;
            delete data.handoff;
            await save();
          }
        }
      );
    }
  }

  const clientId = data.clientId;

  if (!t3) check(await destination.present(), "delivery_unverified");

  const activate = async ({ open, retry = false, pollMs = 2000 } = {}) => {
    let current = await status();

    if (current.enabled) return;
    check(current.needsPerson, "passkey_approval_unavailable");

    if (current.state !== "pending" || retry) {
      check(retry || current.lastDecision?.outcome !== "denied", "approval_denied");
      const result = await write("nathan_client_set_disabled", { clientId, disabled: false });
      check(result.approvalRequired === true, "passkey_approval_unavailable");
      await openApproval(issuer, result.approvalUrl, open, signal);
    }

    for (;;) {
      signal?.throwIfAborted();
      current = await status();

      if (current.enabled) break;
      check(
        current.state === "pending",
        current.lastDecision?.outcome === "denied" ? "approval_denied" : "approval_expired_or_changed"
      );
      check(admin.expires > Date.now() / 1000 + 5, "sign_in_again");
      await delay(pollMs, undefined, { signal });
    }
  };

  return { clientId, activate, status };
}
