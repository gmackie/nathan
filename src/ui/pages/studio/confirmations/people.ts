/**
 * People: admission and invitations (NATH-16), groups (NATH-62..65). The group confirmations are shared with the owners' page
 * (/groups); src/auth/groups/service.ts checks each phrase.
 *
 * Add this area's new confirmations here. confirmations.ts re-exports every name in this file, so
 * nothing else needs to change.
 */
import type { Confirmation } from "./types.ts";

const NL = "\n\n";
const people = (n: number) => n + (n === 1 ? " person" : " people");

// The account service compares phrases with SQLite lower(email), which lowercases ASCII only.
const accountEmail = (email: string) => email.replace(/[A-Z]/g, letter => letter.toLowerCase());

export const account = {
  endSession: (id: string, email: string, current: boolean): Confirmation => ({
    title: "End session", phrase: "CONFIRM END SESSION " + id, destructive: true, confirmLabel: "End session",
    question: current ? "End the session you are using in Studio and revoke the OIDC tokens issued through it? You will be signed out."
      : "End this session for " + email + " and revoke the OIDC tokens issued through it?"
  }),
  signOutEverywhere: (email: string): Confirmation => ({
    title: "Sign out everywhere", phrase: "CONFIRM SIGN OUT EVERYWHERE " + accountEmail(email), typed: true,
    destructive: true, confirmLabel: "Sign out everywhere",
    question: "End all Nathan sessions and revoke OIDC tokens for " + email + "? Revoke remote MCP connections separately under Connected apps."
  }),
  revokeConsent: (id: string, name: string, email: string): Confirmation => ({
    title: "Revoke OIDC access", phrase: "CONFIRM REVOKE CONSENT " + id + " " + accountEmail(email), destructive: true,
    confirmLabel: "Revoke access", question: "Remove consent for " + name + " and revoke its OIDC tokens for " + email + "?"
  }),
  revokeMcpConnection: (id: string, client: string, server: string): Confirmation => ({
    title: "Revoke MCP connection", phrase: "CONFIRM REVOKE CONNECTION " + id, destructive: true,
    confirmLabel: "Revoke connection", question: "Revoke this connection from " + client + " to " + server + "?"
  }),
  block: (email: string): Confirmation => ({
    title: "Block account", phrase: "CONFIRM BLOCK " + accountEmail(email), typed: true, destructive: true, confirmLabel: "Block account",
    question: "Block sign-in for " + email + ", end all Nathan sessions and revoke its OIDC tokens? An administrator can unblock the account."
  }),
  unblock: (email: string): Confirmation => ({
    title: "Unblock account", phrase: "CONFIRM UNBLOCK " + accountEmail(email), confirmLabel: "Unblock account",
    question: "Allow " + email + " to sign in again? They will need a new session."
  }),
  unblockOverride: (email: string, connection: string): Confirmation => ({
    title: "Override directory and unblock", phrase: "CONFIRM UNBLOCK " + accountEmail(email) + " OVERRIDE DIRECTORY " + connection,
    typed: true, confirmLabel: "Override and unblock",
    question: "Allow " + email + " to sign in even though " + connection + " deprovisioned the account? Nathan records a directory override. A new deprovisioning change can block the account again."
  })
};

export const admission = {
  mode: (mode: "invitation-only" | "self-service"): Confirmation => ({
    title: "Change admission mode", phrase: "CONFIRM ADMISSION " + mode,
    question: mode === "self-service"
      ? "Let anyone who can sign in through an enabled method create an account?"
      : "Require an invitation for every new account? Existing accounts keep working."
  }),
  reissue: (email: string): Confirmation => ({
    title: "Reissue invitation", phrase: "CONFIRM REISSUE INVITATION " + email, destructive: true,
    question: "Remove the unverified account for " + email + " (if any) and invite it again?"
  }),
  revoke: (id: string): Confirmation => ({
    title: "Revoke invitation", phrase: "CONFIRM REVOKE INVITATION " + id, destructive: true, question: "Revoke invitation " + id + "?"
  })
};

export const groups = {
  unfreeze: (id: string, adds: number, removes: number): Confirmation => ({
    title: "Approve the held change", phrase: "CONFIRM UNFREEZE " + id, confirmLabel: "Approve and unfreeze",
    question: "Unfreeze " + id + " and apply the change its rule computed: add " + people(adds) + " and remove " + people(removes) + "?" + NL +
      "Nathan recomputes the change from current data when it applies it. The group's grants then follow its new membership."
  }),
  transfer: (id: string, email: string): Confirmation => ({
    title: "Transfer primary ownership", phrase: "CONFIRM TRANSFER " + id + " TO " + email.toLowerCase(), confirmLabel: "Transfer",
    question: "Make " + email + " the primary owner of " + id + "?" + NL +
      "The current primary owner stays on as a secondary owner. Only the primary owner manages owners, approves frozen changes, attests and deletes the group."
  }),
  removeOwner: (id: string, email: string): Confirmation => ({
    title: "Remove owner", phrase: "CONFIRM REMOVE OWNER " + id + " " + email.toLowerCase(), destructive: true, confirmLabel: "Remove owner",
    question: "Remove " + email + " as an owner of " + id + "? They can no longer see or change this group."
  }),
  delete: (id: string, grants: number): Confirmation => ({
    title: "Delete group", phrase: "CONFIRM DELETE GROUP " + id, destructive: true, confirmLabel: "Delete group",
    question: "Delete " + id + " with its memberships, owners and overrides?" +
      (grants ? NL + "It has " + grants + (grants === 1 ? " grant" : " grants") + ": everyone who gets access only through this group loses it." : "")
  }),
  attest: (id: string, members: number): Confirmation => ({
    title: "Attest membership", confirmLabel: "Attest",
    question: "Confirm that the " + people(members) + " in " + id + " should be there, and that its owners and grants are right?" + NL +
      "Nathan records who attested, when, and a fingerprint of today's members. The next attestation is due in 90 days."
  }),
  convert: (id: string): Confirmation => ({
    title: "Turn into a rule group", confirmLabel: "Use the rule",
    question: "Let a rule decide who is in " + id + "? Its current members become the rule's; anyone the rule doesn't match leaves." + NL +
      "A change of more than 25% of members (and at least 5 people) is held for the primary owner instead of applied."
  }),
  deleteGenerator: (id: string, groups: number): Confirmation => ({
    title: "Delete generator", phrase: "CONFIRM DELETE GENERATOR " + id, destructive: true, confirmLabel: "Delete generator",
    question: "Delete generator " + id + "? Its " + groups + (groups === 1 ? " group stays" : " groups stay") +
      " with their grants, as ordinary rule groups with their last rule."
  })
};
