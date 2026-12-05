const savePassword = document.querySelector<HTMLFormElement>("[data-save-password]");
const requestLink = document.querySelector<HTMLFormElement>("[data-request-link]");
if (savePassword && requestLink) {
  const proof = savePassword.elements.namedItem("proof") as HTMLInputElement;
  const showPasswordForm = () => {
    const token = location.hash.slice(1);
    if (!token) return;
    proof.value = token;
    history.replaceState(null, "", location.pathname);
    requestLink.hidden = true;
    savePassword.hidden = false;
  };
  showPasswordForm();
  // The email link may navigate within the page that requested it.
  addEventListener("hashchange", showPasswordForm);
}
