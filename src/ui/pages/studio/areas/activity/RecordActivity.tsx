import type { RecordKind } from "../../../../../auth/audit-log.ts";
import { AuditEvents } from "./AuditEvents.tsx";

export function RecordActivity({ id, kind = "record" }: { id: string; kind?: RecordKind }) {
  return <AuditEvents key={kind + ":" + id} path="/audit/record" query={{ id, kind }} record />;
}
