/**
 * Activity: what happened. Today the audit log; the plan adds filters, paging and export.
 *
 * Everything this area shows is declared here. To rebuild a page, change its entry (and put the
 * new components in ./activity/).
 */
import { ClipboardText } from "@phosphor-icons/react/dist/ssr/ClipboardText";
import { Audit } from "../panels/People.tsx";
import { areaIcon } from "./icon.tsx";
import type { StudioArea } from "./types.ts";

export const activityArea: StudioArea = {
  id: "activity", label: "Activity", icon: areaIcon(ClipboardText),
  pages: [
    { id: "audit", label: "Audit log", icon: areaIcon(ClipboardText), keywords: "security audit events history", render: () => <Audit /> }
  ],
  legacy: [{ hash: "audit", page: "audit" }]
};
