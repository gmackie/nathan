/**
 * Settings: administrators, the security policy, the level ladder (NATH-61) and the employee directory (NATH-67).
 *
 * Add this area's new confirmations here. confirmations.ts re-exports every name in this file, so
 * nothing else needs to change.
 */
import type { Confirmation } from "./types.ts";

const NL = "\n\n";

export const admins = {
  grant: (email: string, classCheck = false): Confirmation => ({
    title: "Grant administrator", phrase: "CONFIRM GRANT ADMIN " + email, confirmLabel: "Grant administrator",
    question: "Grant administrator rights to verified Nathan account " + email + "?" +
      (classCheck ? " This address will be reserved for Studio and its ClassCheck customer sign-in will stop." : "")
  }),
  revoke: (id: string): Confirmation => ({
    title: "Revoke administrator", phrase: "CONFIRM REVOKE ADMIN " + id, destructive: true, confirmLabel: "Revoke",
    question: "Revoke privileges and sessions for user " + id + "? This cannot be undone without a new grant."
  })
};

export const policy = {
  tighten: (setting: "both-authenticators" | "recent-passkey"): Confirmation => ({
    title: "Increase admin security", phrase: "CONFIRM REQUIRE " + setting, confirmLabel: "Require it",
    question: "Increase Nathan admin security to REQUIRE " + setting + "? This cannot be weakened from the UI."
  })
};

export const directory = {
  ladder: (levels: string[]): Confirmation => ({
    title: "Replace level ladder", phrase: "CONFIRM LEVEL LADDER", confirmLabel: "Replace ladder",
    question: "Order levels from lowest to highest as: " + (levels.join(" < ") || "(empty)") + "?" + NL +
      "Range rules (for example level at least IC5) use this order. Levels not on the ladder have no rank and match no range."
  })
};

export const peopleDirectory = {
  settings: (enabled: boolean, population: string, visible: string[]): Confirmation => ({
    title: "Save people directory settings", phrase: "CONFIRM PEOPLE SETTINGS", confirmLabel: "Save",
    destructive: population === "everyone" || visible.includes("email") || visible.includes("phone"),
    question: (enabled ? "Turn the people directory ON for " + (population === "everyone" ? "EVERY active account" : "people with HR directory data") : "Turn the people directory OFF") +
      "?" + NL + "Members will see: " + (visible.join(", ") || "only name, title, department and reporting line") + "."
  })
};
