import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { apiPost } from "../../api.ts";
import { AreaField, Code, ErrorBanner, Prose, ResourceList, Row, toast } from "../../kit.tsx";

interface ManifestEntry { identifier: string; tools?: Record<string, unknown> }
interface ImportPlan {
  ops: { op: "tool.create" | "tool.update" | "tool.delete"; name: string; scopes?: string[]; changes?: string[] }[];
  differences: { name: string; field: string; reason: string }[];
}

function toolsFromManifest(text: string, identifier: string): Record<string, unknown> {
  const document: { mcp?: ManifestEntry[]; tools?: Record<string, unknown> } = JSON.parse(text);
  if (!document || typeof document !== "object" || Array.isArray(document)) throw Error("Use a JSON manifest object.");
  const matching = Array.isArray(document.mcp) ? document.mcp.filter(entry => entry?.identifier === identifier) : [];
  if (Array.isArray(document.mcp) && matching.length !== 1) throw Error("The manifest must contain exactly one MCP entry for this server’s endpoint.");
  const tools = Array.isArray(document.mcp) ? matching[0].tools : document.tools;
  if (!tools || typeof tools !== "object" || Array.isArray(tools)) throw Error("The manifest needs a tools object keyed by tool name.");
  return tools;
}

export function ToolImport({ identifier, onClose, onChange }: { identifier: string; onClose: () => void; onChange: () => void }) {
  const [text, setText] = useState("");
  const [preview, setPreview] = useState<{ plan: ImportPlan; tools: Record<string, unknown> } | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<Error | null>(null);
  const run = async (apply: boolean) => {
    if (busy || !text.trim() || apply && !preview?.plan.ops.length) return;
    setBusy(true);
    setError(null);
    try {
      const tools = apply && preview ? preview.tools : toolsFromManifest(text, identifier);
      const result = await apiPost<ImportPlan & { applied?: number }>("/mcp/servers/tools", { op: "sync", identifier, tools, dryRun: !apply });
      if (apply) {
        toast.success(result.applied ? `${result.applied} changes applied` : "No tool changes to apply");
        onChange();
        onClose();
      } else setPreview({ plan: result, tools });
    } catch (reason) {
      setError(reason instanceof SyntaxError ? new Error("The manifest is not valid JSON.")
        : reason instanceof Error ? reason : new Error("Could not import the manifest"));
    } finally { setBusy(false); }
  };

  return <Dialog.Root open onOpenChange={open => { if (!open && !busy) onClose(); }}>
    <Dialog size="xl" className="nathan-studio-dialog">
      <div className="nathan-stack">
        <Dialog.Title className="nathan-studio-section-title">Import tools from a manifest</Dialog.Title>
        <Dialog.Description className="nathan-studio-muted">Preview the tool changes before applying them.</Dialog.Description>
        {preview ? <>
          <ResourceList label="Proposed changes" rows={preview.plan.ops} rowKey={r => r.name}
            columns={[{ key: "name", label: "Tool", render: r => <Code>{r.name}</Code> },
              { key: "op", label: "Change", render: r => r.op === "tool.create" ? "Add" : "Update" },
              { key: "scopes", label: "Required scopes" }]} empty={{ title: "No changes to apply" }} />
          {preview.plan.differences.length ? <ResourceList label="Skipped differences" rows={preview.plan.differences} rowKey={r => r.name + ":" + r.field}
            columns={[{ key: "name", label: "Tool", render: r => <Code>{r.name}</Code> }, { key: "field", label: "Field" }, { key: "reason", label: "Reason" }]}
            empty={{ title: "No differences" }} /> : null}
        </> : <>
          <AreaField label="Manifest JSON" rows={8} value={text} onChange={setText} />
          <Prose>This import adds tools and applies compatible updates. Use <Code>nathan mcp sync</Code> for imports that remove a requirement, turn a tool on, or prune tools.</Prose>
        </>}
        {error ? <ErrorBanner error={error} /> : null}
        <Row>
          {preview ? <>
            <Button type="button" variant="primary" disabled={busy || !preview.plan.ops.length} onClick={() => void run(true)}>Apply changes</Button>
            <Button type="button" variant="secondary" disabled={busy} onClick={() => { setPreview(null); setError(null); }}>Edit manifest</Button>
          </> : <Button type="button" variant="primary" disabled={busy || !text.trim()} onClick={() => void run(false)}>{busy ? "Checking…" : "Preview import"}</Button>}
          <Button type="button" variant="ghost" disabled={busy} onClick={onClose}>Close</Button>
        </Row>
      </div>
    </Dialog>
  </Dialog.Root>;
}
