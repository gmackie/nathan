/**
 * NATH-68: the passkey step-up on /approve/oauth-client/<token> (src/auth/client-approval-pages.tsx).
 * Plain script, no React. A passkey sign-in through Better Auth's own endpoints, same-origin; the
 * identity Worker's after-hook records the passkey evidence on the new session. Then the page
 * reloads, and the server decides again. Nothing is stored or logged here.
 */
export {};
type Json = Record<string, any>;
const root = document.querySelector<HTMLElement>("[data-nathan-client-approval]");
if (root) {
  const status = root.querySelector<HTMLElement>("[data-step-up-error]");
  const button = root.querySelector<HTMLButtonElement>("button[data-passkey-step-up]");
  const decode = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encode = (b: ArrayBuffer) => {
    let s = "";
    for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fail = (e: unknown) => {
    if (button) button.disabled = false;
    if (!status) return;
    const text = status.querySelector<HTMLElement>("[data-text]") ?? status;
    text.textContent = e instanceof Error ? e.message : "Passkey verification failed";
    status.hidden = false;
  };
  if (button) button.addEventListener("click", () => {
    button.disabled = true;
    (async () => {
      if (!window.PublicKeyCredential) throw Error("Passkeys are unavailable in this browser");
      const optRes = await fetch("/api/auth/passkey/generate-authenticate-options", { credentials: "same-origin", cache: "no-store" });
      const options = await optRes.json().catch(() => null) as Json | null;
      if (!optRes.ok || !options) throw Error("Passkey challenge unavailable");
      const unwrapped = options.data ?? options;
      const publicKey = unwrapped.publicKey ?? unwrapped;
      publicKey.challenge = decode(publicKey.challenge);
      if (publicKey.allowCredentials) publicKey.allowCredentials = publicKey.allowCredentials.map((c: Json) => ({ ...c, id: decode(c.id) }));
      const cred = await navigator.credentials.get({ publicKey }) as PublicKeyCredential | null;
      if (!cred) throw Error("Passkey verification was cancelled");
      const r = cred.response as AuthenticatorAssertionResponse;
      const response = {
        id: cred.id, rawId: encode(cred.rawId), type: "public-key",
        response: {
          clientDataJSON: encode(r.clientDataJSON), authenticatorData: encode(r.authenticatorData), signature: encode(r.signature),
          userHandle: r.userHandle ? encode(r.userHandle) : undefined
        },
        clientExtensionResults: cred.getClientExtensionResults()
      };
      const verified = await fetch("/api/auth/passkey/verify-authentication", {
        method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ response })
      });
      if (!verified.ok) throw Error("Your passkey was not accepted");
      location.reload();
    })().catch(fail);
  });
  // Kumo renders a disabled Button with static disabled-look classes; drop them with the attribute.
  if (button) {
    button.disabled = false;
    button.classList.remove("cursor-not-allowed", "opacity-50");
  }
}
