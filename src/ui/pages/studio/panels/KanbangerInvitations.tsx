import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { previewFile, type Plan } from "../kanbanger-invitations.ts";
import { apiPost } from "../api.ts";
import { Prose, Section, useAction } from "../kit.tsx";

export function KanbangerInvitations({ onApplied }: { onApplied: () => void }) {
  const action = useAction();
  const [plan, setPlan] = useState<Plan>();
  const busy = action.outcome.kind === "busy";
  return <Section title="Import verified Kanbanger users">
    <Prose>Choose the private JSON file from the Kanbanger invitation export to preview seven-day invitations.</Prose>
    <label>Kanbanger export <input type="file" accept=".json" disabled={busy} onChange={event => {
      const file = event.currentTarget.files?.[0];
      event.currentTarget.value = "";
      setPlan(undefined);
      if (file) void action.run(async () => {
        const next = await previewFile(file);
        setPlan(next);
        return { eligible: next.eligible, existingAccounts: next.accounts, invitationHistory: next.history };
      }, { message: "Preview complete" });
    }} /></label>
    {plan && plan.eligible > 0 && <Button disabled={busy} onClick={() => void action.run(async () => {
      setPlan(undefined);
      let created = 0;
      try {
        for (const batch of plan.batches) {
          const result = await apiPost<{ created: number }>("/admission/kanbanger", { ...batch.data, preview: batch.preview });
          created += result.created;
        }
      } catch {
        throw Error(`Import interrupted after ${created} confirmed invitations. Preview the file again to reconcile the last batch and continue.`);
      } finally {
        onApplied();
      }
      return { created };
    }, { confirm: { title: "Create invitations", question: `Invite up to ${plan.eligible} verified users from database ${plan.database} to ${plan.issuer}?`, confirmLabel: "Create invitations" }, message: "Invitation import complete" })}>Create {plan.eligible} invitations</Button>}
    {action.view}
  </Section>;
}
