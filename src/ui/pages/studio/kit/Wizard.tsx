/**
 * A short stepped dialog for creating something, ending in a result step that says what to do
 * next: the credentials shown once, a snippet to paste, the record to open.
 *
 *   const [open, setOpen] = useState(false);
 *   const f = useFields({ name: "", redirectUri: "" });
 *   <Wizard open={open} onClose={() => setOpen(false)} title="Add an application" submitLabel="Create application"
 *     steps={[
 *       { id: "details", title: "Details", valid: Boolean(f.values.name.trim()),
 *         render: () => <TextField label="Name" {...f.text("name")} /> },
 *       { id: "redirect", title: "Where it signs in", render: () => <TextField label="Redirect URI" {...f.text("redirectUri")} /> }
 *     ]}
 *     onSubmit={() => apiPost("/clients", f.values)}
 *     result={created => <>
 *       {carriesSecret(created) ? <SecretOnce value={created} onDone={() => {}} /> : <CopyField label="Client ID" value={created.client_id} />}
 *     </>} />
 *
 * Next is disabled until the step is `valid`; Enter in a field goes forward. `onSubmit` runs on
 * the last step: a rejection is shown inline on that step and nothing is lost, and a resolved
 * value moves to the result step, where the only way out is the Done button (so a secret is not
 * dismissed by a stray click or Escape). Step-up, confirmation phrases and audit stay where they
 * are, in the call `onSubmit` makes. Closing the wizard forgets its position; the form state is
 * the caller's.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { ErrorBanner, Row } from "./base.tsx";

export interface WizardStep {
  id: string;
  /** Short name of the step, shown as "Step 2 of 3: Details". */
  title: string;
  description?: ReactNode;
  render: () => ReactNode;
  /** Next (or the submit button) stays disabled while false. Default true. */
  valid?: boolean;
}

export interface WizardProps<R> {
  open: boolean;
  /** Called on Cancel, Escape, and Done. `created` is true after the result step. */
  onClose: (created: boolean) => void;
  title: string;
  steps: readonly WizardStep[];
  onSubmit: () => Promise<R>;
  /** The last step's button. Default "Create". */
  submitLabel?: string;
  /** The result step. */
  result: (value: R) => ReactNode;
  /** The result step's heading. Default "Done". */
  resultTitle?: string;
  /** The result step's button. Default "Done". */
  doneLabel?: string;
}

export function Wizard<R>({ open, onClose, title, steps, onSubmit, submitLabel = "Create", result, resultTitle = "Done", doneLabel = "Done" }: WizardProps<R>) {
  const [index, setIndex] = useState(0);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const [created, setCreated] = useState<{ value: R } | null>(null);
  useEffect(() => { if (!open) { setIndex(0); setBusy(false); setError(null); setCreated(null); } }, [open]);
  // Moving between steps replaces the focused field: put focus on the new step's first field, or its main button.
  const body = useRef<HTMLDivElement>(null);
  const finished = created !== null;
  const moved = useRef(false);
  useEffect(() => {
    if (!open) {
      moved.current = false;

      return;
    }

    if (!moved.current) {
      moved.current = true;

      return;
    }

    const next = body.current?.querySelector<HTMLElement>("input:not([type=hidden]), select, textarea") ?? body.current?.querySelector<HTMLElement>("button");
    next?.focus();
  }, [open, index, finished]);

  const step = steps[Math.min(index, steps.length - 1)];
  const last = index >= steps.length - 1;

  const forward = async () => {
    if (!step || step.valid === false || busy) return;
    setError(null);

    if (!last) {
      setIndex(index + 1);

      return;
    }

    setBusy(true);

    try { setCreated({ value: await onSubmit() }); }
    catch (e) { setError(e instanceof Error ? e : new Error("Request failed")); }
    finally { setBusy(false); }
  };

  return (
    <Dialog.Root open={open} onOpenChange={next => { if (!next && !created && !busy) onClose(false); }}>
      <Dialog size="lg" className="nathan-studio-dialog nathan-studio-wizard">
        {created ? (
          <div className="nathan-stack" ref={body}>
            <Dialog.Title className="nathan-studio-section-title">{resultTitle}</Dialog.Title>
            <Dialog.Description className="nathan-visually-hidden">{title}: finished.</Dialog.Description>
            {result(created.value)}
            <Row><Button variant="primary" onClick={() => onClose(true)}>{doneLabel}</Button></Row>
          </div>
        ) : step ? (
          <form className="nathan-stack" noValidate onSubmit={e => { e.preventDefault(); void forward(); }}>
            <div className="nathan-stack" ref={body}>
            <Dialog.Title className="nathan-studio-section-title">{title}</Dialog.Title>
            <Dialog.Description className="nathan-studio-muted">
              Step {index + 1} of {steps.length}: {step.title}
            </Dialog.Description>
            {step.description ? <div className="nathan-studio-prose">{step.description}</div> : null}
            {step.render()}
            {error ? <div role="alert"><ErrorBanner error={error} /></div> : null}
            <Row>
              <Button type="submit" variant="primary" disabled={step.valid === false || busy}>{last ? (busy ? "Working…" : submitLabel) : "Next"}</Button>
              {index > 0 ? <Button type="button" variant="secondary" disabled={busy} onClick={() => { setError(null); setIndex(index - 1); }}>Back</Button> : null}
              <Button type="button" variant="ghost" disabled={busy} onClick={() => onClose(false)}>Cancel</Button>
            </Row>
            </div>
          </form>
        ) : null}
      </Dialog>
    </Dialog.Root>
  );
}
