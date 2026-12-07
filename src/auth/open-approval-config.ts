import type { AuthEnv } from "./env";
import { isGroupId } from "../shared/policy.mjs";

export type OpenApprovalConfiguration = { tenantId: string; issuer: string; secret: string; binding: NonNullable<AuthEnv["OPEN_APPROVAL"]> };

/** A partially configured required integration stays gated; a missing secret never restores bypass. */
export function groupApprovalConfiguration(env: AuthEnv, groupId: string): {
  enabled: boolean; required: boolean; config: OpenApprovalConfiguration | null; message?: string
} {
  if (env.NATHAN_OPEN_APPROVAL_ENABLED !== "true") return { enabled: false, required: false, config: null };
  let groups: unknown;
  try { groups = JSON.parse(env.NATHAN_OPEN_APPROVAL_GROUPS ?? ""); } catch { groups = null; }
  if (!Array.isArray(groups) || groups.length < 1 || groups.length > 256 || !groups.every(isGroupId) || new Set(groups).size !== groups.length)
    return { enabled: true, required: true, config: null, message: "Open Approval is enabled but its group allowlist is invalid. Ask an administrator to finish configuration." };
  if (!groups.includes(groupId)) return { enabled: true, required: false, config: null };
  const tenantId = env.NATHAN_OPEN_APPROVAL_TENANT;
  const secret = env.NATHAN_OPEN_APPROVAL_SECRET;
  let issuer = "";
  try { const url = new URL(env.NATHAN_ISSUER); if (url.protocol === "https:") issuer = url.origin + "/api/auth"; } catch { /* unavailable */ }
  if (!tenantId || !/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/.test(tenantId) || !issuer ||
      typeof secret !== "string" || new TextEncoder().encode(secret).length < 32 || secret.length > 4096 ||
      !env.OPEN_APPROVAL || typeof env.OPEN_APPROVAL.fetch !== "function")
    return { enabled: true, required: true, config: null, message: "Open Approval is required for this group but the private service is not configured." };
  return { enabled: true, required: true, config: { tenantId, issuer, secret, binding: env.OPEN_APPROVAL } };
}
