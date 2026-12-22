/**
 * NATH-39: every Identity Studio confirmation, in pure modules (no React, no DOM) so tests can
 * check the exact text.
 *
 * As in the string-built Studio this replaces, the confirmation dialog is the human check, and the
 * exact `confirm` phrase the service requires is built here after the administrator agrees. So each
 * question states the consequence of the change. A `typed` confirmation (SAML connections and the
 * SAML IdP, as before) makes the administrator type the phrase; what they type is what is sent, and
 * the service stays the authority.
 *
 * One file per Studio area, in ./confirmations/. To add a confirmation, add it to your area's file:
 * either a new member of an existing group (`mcp.removeClient`) or a new exported group. Every
 * export of an area file is re-exported here, so this file does not change and two areas never
 * edit the same lines. Import as before:
 *
 *   import * as confirmations from "../confirmations.ts";
 *   confirmations.admins.revoke(id)
 */
export type { Confirmation } from "./confirmations/types.ts";

export * from "./confirmations/people.ts";

export * from "./confirmations/applications.ts";

export * from "./confirmations/mcp.ts";

export * from "./confirmations/sign-in.ts";

export * from "./confirmations/settings.ts";
