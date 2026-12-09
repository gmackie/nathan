/**
 * Activity: audit log search and export.
 */
import { ClipboardText } from "@phosphor-icons/react/dist/ssr/ClipboardText";
import { AuditLog } from "./activity/AuditLog.tsx";
import { areaIcon } from "./icon.tsx";
import type { StudioArea } from "./types.ts";

export const activityArea: StudioArea = {
  id: "activity", label: "Activity", icon: areaIcon(ClipboardText),
  pages: [
    { id: "audit", label: "Audit log", icon: areaIcon(ClipboardText), keywords: "security audit events history export", render: () => <AuditLog /> }
  ],
  legacy: [{ hash: "audit", page: "audit" }]
};
