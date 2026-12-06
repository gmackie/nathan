/**
 * NATH-65: the owners' group management app (/groups island). The shared workspace over
 * /groups/api/*, plus the passkey confirmation writes need: a dialog the person clicks through
 * (WebAuthn needs a user gesture), after which the change is retried once.
 */
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { Fingerprint } from "@phosphor-icons/react/dist/ssr/Fingerprint";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../icon-defaults.ts";
import { passkeyStepUp } from "../security/security-client.ts";
import { ConfirmProvider, Row, StepUpRecovery, useLoad } from "../studio/kit.tsx";
import { GroupWorkspace } from "./GroupWorkspace.tsx";
import { ownerGroupClient, ownerSession } from "./owner-client.ts";
import { groupIdFromHash } from "./routes.ts";

export interface OwnerGroupsAppProps { email: string }

export function OwnerGroupsApp(_props: OwnerGroupsAppProps) {
  const [selected, setSelected] = useState<string | null>(null);
  useEffect(() => {
    const follow = () => setSelected(groupIdFromHash(location.hash));
    follow();
    addEventListener("hashchange", follow);
    return () => removeEventListener("hashchange", follow);
  }, []);
  const [asking, setAsking] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const session = useLoad(() => ownerSession(), []);
  const stepUp = useCallback(() => new Promise<boolean>(resolve => {
    resolver.current?.(false);
    resolver.current = resolve;
    setError(null);
    setAsking(true);
  }), []);
  const finish = (ok: boolean) => { resolver.current?.(ok); resolver.current = null; setAsking(false); setBusy(false); };
  const confirm = async () => {
    setBusy(true);
    setError(null);
    try { await passkeyStepUp(); void session.reload(); finish(true); }
    catch (e) { setBusy(false); setError(e instanceof Error ? e.message : "Passkey confirmation failed"); }
  };
  const client = useMemo(() => ownerGroupClient(stepUp), [stepUp]);
  const icon = <Fingerprint size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />;
  const confirmButton = () => <Button size="sm" variant="secondary" onClick={() => void stepUp()}>Confirm it's you</Button>;
  return (
    <ConfirmProvider>
      <StepUpRecovery.Provider value={confirmButton}>
        <div className="nathan-stack">
          {session.data && !session.data.steppedUp ? (
            <Banner variant="default" icon={icon} title="Changes need your passkey"
              description="You can look around now. Before your first change, Nathan asks you to confirm with your passkey; that lasts 15 minutes."
              action={<Button size="sm" variant="secondary" onClick={() => void stepUp()}>Confirm now</Button>} />
          ) : null}
          <GroupWorkspace client={client} initialSelected={selected}
            onSelect={id => { location.hash = id ? "#/groups/" + encodeURIComponent(id) : "#/groups"; }} />
        </div>
        <Dialog.Root open={asking} onOpenChange={open => { if (!open) finish(false); }}>
          <Dialog size="lg" className="nathan-studio-dialog">
            <form className="nathan-stack" onSubmit={e => { e.preventDefault(); void confirm(); }}>
              <Dialog.Title className="nathan-studio-section-title">Confirm it's you</Dialog.Title>
              <Dialog.Description className="nathan-studio-prose">
                Group changes can change who has access to applications, so Nathan asks for your passkey first. It's good for 15 minutes.
              </Dialog.Description>
              {error ? <Banner variant="error" title={error} description="Try again, or add a passkey under Account security." /> : null}
              <Row>
                <Button type="submit" variant="primary" disabled={busy} icon={icon}>{busy ? "Waiting for your passkey…" : "Use your passkey"}</Button>
                <Button type="button" variant="secondary" onClick={() => finish(false)}>Cancel</Button>
              </Row>
            </form>
          </Dialog>
        </Dialog.Root>
      </StepUpRecovery.Provider>
    </ConfirmProvider>
  );
}
