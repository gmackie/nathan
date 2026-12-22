/**
 * Sign-in: social providers, enterprise SAML connections and SCIM directories.
 *
 * Add this area's new confirmations here. confirmations.ts re-exports every name in this file, so
 * nothing else needs to change.
 */
import type { Confirmation } from "./types.ts";

const NL = "\n\n";

export const providers = {
  save: (name: string): Confirmation => ({
    title: "Store credentials", confirmLabel: "Store",
    question: "Store these " + name + " credentials encrypted in Nathan? This enables " + name + " and clears its last test result."
  }),
  status: (id: string, name: string, enabled: boolean): Confirmation => ({
    title: enabled ? "Enable provider" : "Disable provider", phrase: "CONFIRM " + (enabled ? "ENABLE " : "DISABLE ") + id,
    destructive: !enabled, question: "Change " + name + " sign-in to " + (enabled ? "enabled" : "disabled") + "?"
  }),
  test: (name: string): Confirmation => ({
    title: "Test sign-in", confirmLabel: "Sign in now",
    question: "Sign in with " + name + " now, ideally with a test account? You will be signed in as that account; sign back in as an administrator afterwards."
  })
};

export const saml = {
  create: (id: string, domain: string): Confirmation => ({
    title: "Create SAML connection", confirmLabel: "Create",
    question: "Create SAML connection " + id + " for " + domain + "? It starts disabled."
  }),
  status: (id: string, enabled: boolean): Confirmation => ({
    title: enabled ? "Enable SAML connection" : "Disable SAML connection", typed: true, destructive: !enabled,
    phrase: (enabled ? "CONFIRM ENABLE SAML " : "CONFIRM DISABLE SAML ") + id,
    question: enabled ? "People in the verified domain can sign in through this connection." : "Sign-in through this connection stops immediately."
  }),
  provisioning: (id: string, mode: string): Confirmation => ({
    title: "Apply provisioning mode", typed: true, phrase: "CONFIRM PROVISIONING " + mode + " " + id,
    question: "Change how accounts are provisioned for connection " + id + "."
  }),
  retire: (id: string): Confirmation => ({
    title: "Retire certificate", typed: true, destructive: true, phrase: "CONFIRM RETIRE CERTIFICATE " + id,
    question: "Stop trusting this certificate. Assertions signed with it are refused."
  })
};

export const scim = {
  create: (): Confirmation => ({
    title: "Create SCIM connection", confirmLabel: "Create",
    question: "Create a disabled SCIM connection and issue a one-time bearer credential?"
  }),
  manage: (id: string, action: "enable" | "disable" | "rotate"): Confirmation => ({
    title: action === "rotate" ? "Rotate bearer token" : action === "enable" ? "Enable connection" : "Disable connection",
    phrase: action === "rotate" ? "CONFIRM ROTATE " + id : "CONFIRM " + (action === "enable" ? "ENABLE " : "DISABLE ") + id,
    destructive: action !== "enable",
    question: "Apply " + action + " to SCIM directory connection " + id + "?" +
      (action === "rotate" ? NL + "The current bearer token stops working; update your directory provider with the new one." : "")
  }),
  settings: (id: string, linking: boolean, jit: boolean): Confirmation => ({
    title: "Save lifecycle settings", phrase: "CONFIRM SCIM SETTINGS " + id, destructive: true, confirmLabel: "Save",
    question: "Set linking " + (linking ? "ON" : "OFF") + " and just-in-time creation " + (jit ? "ON" : "OFF") + " for " + id + "?" + NL +
      "Every staged directory user is re-applied now: matching users are linked, and linked users the directory deactivated or deleted are blocked and lose every session and token (administrators wait for review)."
  }),
  map: (id: string, ref: string, group: string): Confirmation => ({
    title: "Map group", phrase: "CONFIRM MAP " + id + "/" + ref + " TO " + group, confirmLabel: "Map",
    question: "Let the directory maintain the members of " + group + " from SCIM group " + ref + "?" + NL +
      "From now on only the directory adds and removes its members, and members gain whatever roles " + group + " is granted."
  }),
  unmap: (group: string): Confirmation => ({
    title: "Remove mapping", phrase: "CONFIRM UNMAP " + group, destructive: true,
    question: "Remove the mapping of " + group + " and every member the directory added?" + NL +
      "Those members lose the roles granted to " + group + " now."
  }),
  approve: (review: { action: string; email: string; userName?: string }): Confirmation => ({
    title: "Approve review", phrase: "CONFIRM APPROVE " + review.action.toUpperCase() + " " + review.email, destructive: review.action !== "link",
    confirmLabel: "Approve",
    question: review.action === "link"
      ? "Link directory user " + review.userName + " to Nathan administrator " + review.email + "? The directory can then request this account's deprovisioning (each request is reviewed again)."
      : "Deprovision administrator " + review.email + "? This blocks the account, ends every Nathan session, revokes every token and sends back-channel logout."
  }),
  dismiss: (review: { action: string; email: string }): Confirmation => ({
    title: "Dismiss review", phrase: "CONFIRM DISMISS " + review.action.toUpperCase() + " " + review.email, confirmLabel: "Dismiss",
    question: "Dismiss: " + review.email + " stays as it is. " + (review.action === "link"
      ? "This directory user is not linked automatically again."
      : "The directory's deactivation is ignored until it sends a new one.")
  }),
  keepActive: (user: { email: string }): Confirmation => ({
    title: "Keep active", phrase: "CONFIRM KEEP ACTIVE " + user.email, confirmLabel: "Unblock",
    question: "Unblock " + user.email + " although the directory deprovisioned it?" + NL +
      "Sessions and tokens revoked earlier are not restored. Replays and resyncs keep your decision; a new deactivation or deletion from the directory blocks the account again."
  }),
  unlink: (user: { email: string; userName?: string }): Confirmation => ({
    title: "Unlink directory user", phrase: "CONFIRM UNLINK " + user.email, destructive: true, confirmLabel: "Unlink",
    question: "Unlink " + user.email + " from directory user " + user.userName + "?" + NL +
      "Its directory-maintained group memberships (and the roles they carry) are removed, the directory no longer controls the account, and it is not linked again automatically. A block the directory caused stays."
  }),
  skip: (head: { kind: string; resourceId: string; attempts?: number; lastError?: string | null; resource?: any }): Confirmation => {
    const what = head.kind + " " + ((head.resource && (head.resource.userName || head.resource.displayName)) || head.resourceId);

    return {
      title: "Skip outbox entry", phrase: "CONFIRM SKIP " + head.kind.toUpperCase() + " " + head.resourceId, destructive: true, confirmLabel: "Skip",
      question: "Skip the change to " + what + " (failed " + head.attempts + " times: " + (head.lastError || "unknown error") + ")?" + NL +
        "Nathan will NOT apply it. If it deactivates or deletes a user, that user is NOT blocked: block them yourself in Users. It is applied again when the resource changes in the directory or on a resync."
    };
  }
};
