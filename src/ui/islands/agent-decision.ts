/** Only the chosen decision is signed. The assertion never creates a session. */
import { startAuthentication } from "@simplewebauthn/browser";

const form = document.querySelector<HTMLFormElement>("form[data-agent-decision]");

if (form && window.PublicKeyCredential) {
  const buttons = form.querySelectorAll<HTMLButtonElement>("button[data-choice]");
  const error = form.querySelector<HTMLElement>("[role=alert]");

  const setBusy = (busy: boolean) => {
    for (const button of buttons) {
      button.disabled = busy;
      button.classList.toggle("cursor-not-allowed", busy);
      button.classList.toggle("opacity-50", busy);
    }
  };

  form.addEventListener("submit", event => {
    event.preventDefault();
    const choice = event.submitter?.dataset.choice;
    const challenge = choice === "approve" ? form.dataset.approve : choice === "deny" ? form.dataset.deny : undefined;

    if (!challenge || !choice || !form.dataset.rp || !form.dataset.keys) return;
    setBusy(true);

    if (error) error.hidden = true;
    const allowCredentials = form.dataset.keys.split(" ").map(id => ({ id, type: "public-key" as const }));

    void startAuthentication({ optionsJSON: {
      challenge, rpId: form.dataset.rp, allowCredentials, userVerification: "required", timeout: 120000
    } }).then(response => {
      for (const [name, value] of [["assertion", JSON.stringify(response)], ["decision", choice]]) {
        const field = document.createElement("input");
        field.type = "hidden";
        field.name = name;
        field.value = value;
        form.appendChild(field);
      }

      form.submit();
    }).catch(() => {
      if (error) error.hidden = false;
      setBusy(false);
    });
  });
  setBusy(false);
}
