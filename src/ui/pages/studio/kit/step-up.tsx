/**
 * In-place step-up for Studio, the way the owners' /groups page does it (NATH-65).
 *
 * Nathan refuses Studio calls with `step_up_required` once the administrator's verification is
 * older than 15 minutes. <StepUpProvider> (mounted once by the shell) then opens a dialog, the
 * administrator confirms with their passkey (a click, so the browser allows WebAuthn), and the
 * refused call is repeated once by api.ts. They never leave the page or lose what they typed.
 *
 * The link to /security stays as the fallback for administrators who verify with an
 * authenticator app (TOTP) or have no passkey on this device: it is in the dialog and on every
 * error banner. Verifying there still means leaving Studio, as before.
 *
 * Nothing here changes what the server requires. A write always asks. A read asks too, unless the
 * administrator has just dismissed the dialog; the refused reads then show their error with a
 * "Confirm it's you" button, and load again once verification succeeds.
 */
import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { Fingerprint } from "@phosphor-icons/react/dist/ssr/Fingerprint";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import { passkeyStepUp } from "../../security/security-client.ts";
import { notifySteppedUp, setStepUpHandler } from "../api.ts";
import { Row, StepUpRecovery } from "./base.tsx";

/** Where an administrator verifies with an authenticator app. */
export const STEP_UP_FALLBACK = "/security?setup=admin";

export function StepUpProvider({ children, verify = passkeyStepUp }: { children?: ReactNode; verify?: () => Promise<void> }) {
  const [asking, setAsking] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const waiting = useRef<((ok: boolean) => void)[]>([]);
  const declined = useRef(false);

  const finish = useCallback((ok: boolean) => {
    const resolvers = waiting.current;
    waiting.current = [];
    declined.current = !ok;
    setAsking(false);
    setBusy(false);

    for (const resolve of resolvers) resolve(ok);

    if (ok) notifySteppedUp();
  }, []);

  /** One dialog however many calls are waiting; each gets the same answer. */
  const ask = useCallback(() => new Promise<boolean>(resolve => {
    waiting.current.push(resolve);
    setError(null);
    setAsking(true);
  }), []);

  useEffect(() => setStepUpHandler(({ write }) => {
    if (!write && declined.current && !waiting.current.length) return Promise.resolve(false);

    return ask();
  }), [ask]);
  // Leaving the page with the dialog open answers "no" to whoever is still waiting.
  useEffect(() => () => { for (const resolve of waiting.current) resolve(false); waiting.current = []; }, []);

  const confirm = async () => {
    setBusy(true);
    setError(null);

    try { await verify(); finish(true); }
    catch (e) { setBusy(false); setError(e instanceof Error ? e.message : "Passkey confirmation failed"); }
  };

  const icon = <Fingerprint size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />;

  const recovery = useCallback(() => <>
    <Button size="sm" variant="secondary" onClick={() => void ask()}>Confirm it's you</Button>
    <LinkButton href={STEP_UP_FALLBACK} variant="ghost" size="sm">Use an authenticator app</LinkButton>
  </>, [ask]);

  return (
    <StepUpRecovery.Provider value={recovery}>
      {children}
      <Dialog.Root open={asking} onOpenChange={open => { if (!open) finish(false); }}>
        <Dialog size="lg" className="nathan-studio-dialog">
          <form className="nathan-stack" onSubmit={e => { e.preventDefault(); void confirm(); }}>
            <Dialog.Title className="nathan-studio-section-title">Confirm it's you</Dialog.Title>
            <Dialog.Description className="nathan-studio-prose">
              Nathan asks administrators to verify again every 15 minutes. Use your passkey and you carry on where you were.
            </Dialog.Description>
            {error ? <div role="alert"><Banner variant="error" title={error}
              description="Try again, or verify with your authenticator app instead." /></div> : null}
            <Row>
              <Button type="submit" variant="primary" disabled={busy} icon={icon}>{busy ? "Waiting for your passkey…" : "Use your passkey"}</Button>
              <Button type="button" variant="secondary" onClick={() => finish(false)}>Cancel</Button>
            </Row>
            <p className="nathan-text nathan-studio-muted">
              No passkey on this device? <a className="nathan-studio-link" href={STEP_UP_FALLBACK}>Verify with your authenticator app</a>.
              That opens your security page, so finish or copy anything unsaved first.
            </p>
          </form>
        </Dialog>
      </Dialog.Root>
    </StepUpRecovery.Provider>
  );
}
