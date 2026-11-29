import { apiGet, apiPost } from "./api.ts";

interface Export { source: "kanbanger"; database: string; issuer: string; emails: string[] }
interface Batch { data: Export; preview: string }
export interface Plan { batches: Batch[]; issuer: string; database: string; eligible: number; accounts: number; history: number }

export async function previewFile(file: File): Promise<Plan> {
  const data = JSON.parse(await file.text()) as Export;
  if (!data || data.source !== "kanbanger" || typeof data.issuer !== "string" || typeof data.database !== "string" ||
      !Array.isArray(data.emails) || !data.emails.every(email => typeof email === "string"))
    throw Error("Choose a file from the Kanbanger invitation export.");
  // Check the authenticated issuer before sending even one address to this deployment.
  const status = await apiGet<{ issuer: string }>("/status");
  if (status.issuer !== data.issuer) throw Error("This export is for a different Nathan issuer.");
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
