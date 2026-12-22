/**
 * Applications: OIDC clients, protected applications and the domain realm, roles and access (RBAC), access tokens,
 * and the SAML identity provider's service providers and keys.
 *
 * Add this area's new confirmations here. confirmations.ts re-exports every name in this file, so
 * nothing else needs to change.
 */
import type { Confirmation } from "./types.ts";
import type { ClientImpact } from "../areas/applications/model.ts";

export const apps = {
  status: (id: string, enabled: boolean): Confirmation => ({
    title: enabled ? "Enable access policy" : "Disable access policy",
    phrase: "CONFIRM " + (enabled ? "ENABLE " : "DISABLE ") + id, destructive: !enabled,
    question: "Change access policy for " + id + "?"
  })
};

export const clients = {
  status: (clientId: string, disabled: boolean): Confirmation => ({
    title: disabled ? "Disable client" : "Re-enable client", destructive: disabled,
    question: disabled
      ? "Disable OIDC client " + clientId + "? It can no longer sign anyone in until it is re-enabled."
      : "Re-enable OIDC client " + clientId + "?"
  }),
  unlink: (clientId: string, app: string): Confirmation => ({
    title: "Unlink client", question: `Remove ${clientId} from ${app}? Its OAuth settings and existing grants are kept.`
  }),
  impact: (op: "redirects" | "rotate" | "delete", id: string, impact: ClientImpact): Confirmation => {
    const rotate = op === "rotate";
    const title = rotate ? "Rotate client secret" : op === "redirects" ? "Replace redirect URIs" : "Delete OAuth client";
    const count = (n: number, item: string) => `${n} ${item}${n === 1 ? "" : "s"}`;

    const details = rotate
      ? `The current secret for ${id} stops working immediately. Consents and tokens are kept.${impact.pendingHandoffs ? ` Pending deliveries canceled: ${impact.pendingHandoffs}.` : ""}`
      : `${op === "delete" ? "Delete" : "Change the exact callbacks for"} ${id}? This ends ${count(impact.consents, "consent")}, ${count(impact.refreshTokens, "refresh token")} and ${count(impact.accessTokens, "stored access token")}. ${impact.note}`;

    return { title, phrase: impact.confirm[op], typed: true, destructive: true, question: details };
  }
};

export const realm = {
  register: (): Confirmation => ({
    title: "Register hostname", confirmLabel: "Register",
    question: "Register this exact hostname as a new, initially disabled OIDC client?"
  }),
  batch: (): Confirmation => ({
    title: "Register hostnames", phrase: "REGISTER DOMAIN CLIENTS", confirmLabel: "Register",
    question: "Register the reviewed hostnames as disabled clients? Save the one-time secrets securely."
  })
};

export const rbac = {
  anySignedIn: (app: string): Confirmation => ({
    title: "Admit every signed-in user", phrase: "CONFIRM ANY SIGNED IN " + app,
    question: "Admit EVERY signed-in user to " + app + "? Roles still come only from grants."
  }),
  permissionDelete: (): Confirmation => ({ title: "Delete permission", destructive: true, question: "Remove this permission from every role?" }),
  roleDelete: (app: string, key: string): Confirmation => ({
    title: "Delete role", phrase: "CONFIRM DELETE ROLE " + app + "/" + key, destructive: true,
    question: "Delete role " + key + " and every grant of it?"
  }),
  grant: (app: string, role: string, who: string): Confirmation => ({
    title: "Grant role", confirmLabel: "Grant", question: "Grant " + role + " in " + app + " to " + who + "?"
  }),
  revoke: (app: string, id: string): Confirmation => ({
    title: "Revoke grant", destructive: true, question: "Revoke grant " + id + " in " + app + "?"
  }),
  groupDelete: (id: string): Confirmation => ({
    title: "Delete group", phrase: "CONFIRM DELETE GROUP " + id, destructive: true,
    question: "Delete group " + id + ", its memberships and grants?"
  }),
  memberRemove: (): Confirmation => ({ title: "Remove member", destructive: true, question: "Remove this member?" }),
  sync: (app: string, prune: boolean, anySignedIn: boolean): Confirmation & { confirmPrune?: string } => ({
    title: "Apply roles as code", destructive: prune, confirmLabel: "Apply",
    question: "Apply these permissions and roles to " + app + (prune ? " and DELETE undeclared code-managed ones" : "") + "?",
    phrase: anySignedIn ? "CONFIRM ANY SIGNED IN " + app : undefined,
    confirmPrune: prune ? "CONFIRM PRUNE " + app : undefined
  }),
  directoryClient: (name: string): Confirmation => ({
    title: "Register directory client", phrase: "CONFIRM DIRECTORY CLIENT " + name, confirmLabel: "Register",
    question: "Register directory client " + name + "? Its secret is shown once."
  })
};

export const tokens = {
  audienceRemove: (aud: string): Confirmation => ({
    title: "Remove audience", phrase: "CONFIRM REMOVE AUDIENCE " + aud, destructive: true,
    question: "Stop issuing tokens for " + aud + "? Issued tokens expire within 900 seconds."
  }),
  clientKind: (id: string, kind: "agent" | "auto"): Confirmation => kind === "auto"
    ? { title: "Classify by grant", phrase: "CONFIRM CLASSIFY BY GRANT " + id,
        question: "Classify " + id + " by grant again? Its user-delegated tokens will say user." }
    : { title: "Mark as agent", phrase: "CONFIRM MARK AGENT " + id, destructive: true,
        question: "Mark " + id + " as an agent? It may then refresh without a live session and use nathan:api. Its existing user grants are revoked." },
  machine: (name: string, audience: string): Confirmation => ({
    title: "Create client", phrase: "CONFIRM MACHINE CLIENT " + name, confirmLabel: "Create",
    question: "Create client " + name + " for " + audience + "? Its secret is shown once."
  })
};

export const samlIdp = {
  create: (id: string): Confirmation => ({ title: "Create service provider", typed: true, phrase: "CONFIRM CREATE SAML SP " + id, question: "The SP starts disabled." }),
  update: (id: string): Confirmation => ({ title: "Update service provider", typed: true, phrase: "CONFIRM UPDATE SAML SP " + id, question: "The SP's settings are replaced with this form." }),
  status: (id: string, enabled: boolean): Confirmation => ({
    title: enabled ? "Enable service provider" : "Disable service provider", typed: true, destructive: !enabled,
    phrase: "CONFIRM " + (enabled ? "ENABLE" : "DISABLE") + " SAML SP " + id,
    question: enabled ? "People its application allows can sign in to it." : "Sign-in to this SP stops immediately."
  }),
  generate: (): Confirmation => ({ title: "Generate signing key", typed: true, phrase: "CONFIRM GENERATE SAML IDP KEY", question: "The first key becomes active; later keys are published as next." }),
  activate: (): Confirmation => ({
    title: "Activate next key", typed: true, destructive: true, phrase: "CONFIRM ACTIVATE SAML IDP KEY",
    question: "Activate only after every SP has loaded the new metadata (at least 24 hours)."
  }),
  retire: (): Confirmation => ({ title: "Retire key", typed: true, destructive: true, phrase: "CONFIRM RETIRE SAML IDP KEY", question: "SPs stop trusting signatures made with this key." })
};
