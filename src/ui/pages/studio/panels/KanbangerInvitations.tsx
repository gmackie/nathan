import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { apiPost } from "../api.ts";
import { Prose, Section, useAction } from "../kit.tsx";

interface Export { source: "kanbanger"; database: string; issuer: string; emails: string[] }
interface Batch { data: Export; preview: string }
interface Plan { batches: Batch[]; issuer: string; database: string; eligible: number; accounts: number; history: number }

async function previewFile(file: File): Promise<Plan> {
  const data = JSON.parse(await file.text()) as Export;
  if (!data || data.source !== "kanbanger" || typeof data.issuer !== "string" || typeof data.database !== "string" ||
      !Array.isArray(data.emails) || !data.emails.every(email => typeof email === "string"))
    throw Error("Choose a file from the Kanbanger invitation export.");
  const emails = [...new Set(data.emails)];
  const plan: Plan = { batches: [], database: data.database, issuer: data.issuer, eligible: 0, accounts: 0, history: 0 };
  for (let i = 0; i < emails.length; i += 100) {
    const batch: Export = { source: data.source, database: data.database, issuer: data.issuer, emails: emails.slice(i, i + 100) };
    const result = await apiPost<{ preview: string; eligible: number; accounts: number; invitationHistory: number }>("/admission/kanbanger", batch);
    plan.batches.push({ data: batch, preview: result.preview });
    plan.eligible += result.eligible;
    plan.accounts += result.accounts;
    plan.history += result.invitationHistory;
  }
  return plan;
}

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
      for (const batch of plan.batches) {
        created += (await apiPost<{ created: number }>("/admission/kanbanger", { ...batch.data, preview: batch.preview })).created;
      }
      onApplied();
      return { created };
    }, { confirm: { title: "Create invitations", question: `Invite up to ${plan.eligible} verified users from database ${plan.database} to ${plan.issuer}?`, confirmLabel: "Create invitations" }, message: "Invitation import complete" })}>Create {plan.eligible} invitations</Button>}
    {action.view}
  </Section>;
}
