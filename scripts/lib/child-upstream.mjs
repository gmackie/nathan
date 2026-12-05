/**
 * NATH-23 + NATH-51: `child upstream` gives a freshly provisioned child its parent as a sign-in
 * method ("Sign in with gmacko"), before the child has any administrator who could configure it
 * in Studio. The credential bundle goes to the child's Worker as the secret NATHAN_PROVIDER_NATHAN
 * (the CLI source in src/auth/provider-config.mjs), piped to wrangler on stdin. No value is printed.
 *
 * Order: provision → upstream → owner signs in → promote (wipes factors, revokes sessions, prints a
 * one-time enrollment code) → owner signs in again and enrolls the first factor with that code.
 */
import {
  NATHAN_UPSTREAM_ID, callbackUrl, envBundleName, getProvider, validateProviderCredentials
} from "../../src/shared/providers.mjs";

export const UPSTREAM_SECRET = envBundleName(NATHAN_UPSTREAM_ID);
export const DEFAULT_BUTTON_NAME = "gmacko";

/** The client to register on the parent for this child, and what the command will install. */
export function upstreamProposal(manifest) {
  const parent = new URL(manifest.parentIssuer);
  const redirectUri = callbackUrl(manifest.hostname, NATHAN_UPSTREAM_ID);
  return {
    child: manifest.issuer,
    parent: manifest.parentIssuer,
    registerOnParent: {
      studio: parent.origin + "/studio → OAuth clients → Register (External web app, confidential)",
      studioApi: { method: "POST", url: parent.origin + "/studio/api/v1/clients",
        body: { name: manifest.instanceName + " (child sign-in)", kind: "external", redirectUri } },
      redirectUri,
      scopes: [...getProvider(NATHAN_UPSTREAM_ID).scopes],
      note: "Leave it enabled: the child's owner signs in through it before the child has an administrator."
    },
    install: { worker: manifest.workerName, secret: UPSTREAM_SECRET, issuer: manifest.parentIssuer, buttonName: DEFAULT_BUTTON_NAME }
  };
}

/**
 * The validated bundle for NATHAN_PROVIDER_NATHAN. The issuer is always the manifest's parent:
 * the operator types only the client ID and secret. The same-owner trust is required, because a
 * child's owner signs in with the parent's verified email.
 */
export function upstreamBundle(manifest, { clientId, clientSecret, displayName = DEFAULT_BUTTON_NAME, sameOwner }) {
  if (sameOwner !== true)
    throw Error("A child trusts its parent's email_verified only when the same owner runs both. Cancelled; nothing was installed.");
  if (manifest.parentIssuer === manifest.issuer) throw Error("The parent issuer is the child's own issuer");
  return validateProviderCredentials(NATHAN_UPSTREAM_ID, {
    issuer: manifest.parentIssuer, clientId, clientSecret, displayName, trustEmailVerified: "true"
  });
}
