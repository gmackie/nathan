/**
 * Passkey verification on client approval, OAuth consent and mounted MCP consent.
 * Plain script, no React. A passkey sign-in through Better Auth's own endpoints, same-origin; the
 * identity Worker's after-hook records the passkey evidence on the new session. OAuth reloads the signed
 * request. Mounted MCP replaces only the ticket, keeping the exact checkbox choices.
 */
import { isRecord, isText } from "../../shared/security.mjs";
type Json = Record<string, any>;
const root = document.querySelector<HTMLElement>("[data-nathan-client-approval]");
if (root) {
  const status = root.querySelector<HTMLElement>("[data-step-up-error]");
  const button = root.querySelector<HTMLButtonElement>("button[data-passkey-step-up]");
  const totp = root.querySelector<HTMLFormElement>("form[data-consent-totp]");
  const submit = totp?.querySelector<HTMLButtonElement>("button[type=submit]");
  const form = root.closest("form");
  const scope = root.dataset.stepUpScope;
  const ticket = form?.querySelector<HTMLInputElement>("input[name=ticket]");
  const allow = form?.querySelector<HTMLButtonElement>("button[value=allow]");
  const choice = scope && form ? Array.from(form.querySelectorAll<HTMLInputElement>("input[name=scope]")).find(c => c.value === scope) : null;
  let verifiedHere = false;

  function updateChoice() {
    if (!choice || !allow || !root) return;
    const needed = choice.checked && !verifiedHere;
    root.hidden = !needed;
    allow.disabled = needed;
  }

  choice?.addEventListener("change", updateChoice);
  updateChoice();

  function busy(value: boolean) {
    if (button) button.disabled = value;

    if (submit) submit.disabled = value;

    if (status) status.hidden = true;
  }
  const decode = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encode = (b: ArrayBuffer) => {
    let s = "";
    for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
    return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  };
  const fail = (e: unknown) => {
    busy(false);
    if (!status) return;
    const text = status.querySelector<HTMLElement>("[data-text]") ?? status;
    text.textContent = e instanceof Error && e.name === "NotAllowedError" ? "Passkey verification was cancelled. Try again when you’re ready."
      : e instanceof Error ? e.message : "Passkey verification failed";
    status.hidden = false;
  };
  if (button) button.addEventListener("click", () => {
    busy(true);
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

      if (scope && ticket && allow) {
        const result = await fetch("/mcp-oauth/authorize", {
          method: "POST", credentials: "same-origin", redirect: "error",
          body: new URLSearchParams({ ticket: ticket.value, decision: "verify", assertion: JSON.stringify(response) })
        });

        const next = await result.json().catch(() => null);

        if (!result.ok || !isRecord(next) || !("ticket" in next) || !isText(next.ticket)) throw Error("Could not verify this request. Try again with your own passkey.");
        ticket.value = next.ticket;
        verifiedHere = true;
        updateChoice();
        allow.focus();

        return;
      }
      const verified = await fetch("/api/auth/passkey/verify-authentication", {
        method: "POST", credentials: "same-origin", headers: { "content-type": "application/json" }, body: JSON.stringify({ response })
      });
      if (!verified.ok) throw Error("Your passkey was not accepted");

      const account: Json | null = root.dataset.consentAccount ? await verified.json() : null;

      if (root.dataset.consentAccount && account?.user?.email !== root.dataset.consentAccount)
        throw Error("This passkey belongs to a different account. No access was granted.");
      location.reload();
    })().catch(fail);
  });
  totp?.addEventListener("submit", event => {
    event.preventDefault();
    busy(true);
    const code = String(new FormData(totp).get("code") ?? "").trim();
    totp.reset();
    (async () => {
      const result = await fetch("/api/auth/two-factor/verify-totp", {
        method: "POST", credentials: "same-origin", redirect: "error", headers: { "content-type": "application/json" },
        body: JSON.stringify({ code, trustDevice: false })
      });

      if (!result.ok) throw Error("Enter a new code from your authenticator app and try again.");
      location.reload();
    })().catch(fail);
  });

  // Kumo renders a disabled Button with static disabled-look classes; drop them with the attribute.
  for (const control of [button, submit]) if (control) {
    control.disabled = false;
    control.classList.remove("cursor-not-allowed", "opacity-50");
  }
}
