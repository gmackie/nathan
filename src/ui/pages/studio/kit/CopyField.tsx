/**
 * A read-only value with a copy button: IDs, endpoints, callback URLs, and the fields of a
 * one-time secret.
 *
 *   <CopyField label="Client ID" value={client.id} />
 *   <CopyField label="Endpoint" value={origin + "/mcp"} description="Paste this into the MCP client." />
 *
 * The value is plain text (React escapes it) and is never logged or stored; copying uses the
 * browser's clipboard API.
 */
import { useId, type ReactNode } from "react";
import { ClipboardText } from "@cloudflare/kumo/components/clipboard-text";

export function CopyField({ label, value, description }: { label: string; value: string; description?: ReactNode }) {
  const id = useId();

  return (
    <div className="nathan-studio-copy" role="group" aria-labelledby={id}>
      <span id={id} className="nathan-studio-copy-label">{label}</span>
      <ClipboardText text={value} size="base" className="nathan-studio-copy-value"
        labels={{ copyAction: "Copy " + label }} tooltip={{ text: "Copy", copiedText: "Copied" }} />
      {description ? <span className="nathan-studio-muted nathan-studio-copy-description">{description}</span> : null}
    </div>
  );
}
