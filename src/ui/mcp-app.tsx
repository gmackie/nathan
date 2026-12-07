/** A bundled, network-free Kumo MCP App; host-proxied reads retain the server's authorization. */
import { useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { Button } from "@cloudflare/kumo/components/button";
import { Badge } from "@cloudflare/kumo/components/badge";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { NathanAppBridge, APP_READ_TOOLS } from "../mcp/app-bridge.mjs";

function App() {
  const bridge = useRef<NathanAppBridge | null>(null);
  const [ready, setReady] = useState(false);
  const [capabilities, setCapabilities] = useState<any>({});
  const [tool, setTool] = useState("");
  const [args, setArgs] = useState<Record<string, unknown>>({});
  const [result, setResult] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  useEffect(() => {
    const context = (value: any) => {
      if (value.theme === "light" || value.theme === "dark") document.documentElement.dataset.mode = value.theme;
      if (typeof value.toolInfo?.tool?.name === "string" && APP_READ_TOOLS.includes(value.toolInfo.tool.name)) setTool(value.toolInfo.tool.name);
    };
    const connection = new NathanAppBridge(window.parent, (event: any) => {
      if (event.type === "ready") { setReady(true); setCapabilities(event.capabilities); context(event.context); }
      if (event.type === "context") context(event.context);
      if (event.type === "input") setArgs(event.arguments);
      if (event.type === "result") { setResult(event.result); setError(event.result.isError ? "The server could not complete this read. See the result for details." : ""); }
      if (event.type === "error") setError(event.message);
    }, 15000, document.querySelector<HTMLMetaElement>('meta[name="nathan-review-origin"]')?.content || null);
    bridge.current = connection;
    const receive = (event: MessageEvent) => connection.receive(event);
    window.addEventListener("message", receive);
    void connection.start().catch(e => setError(e.message));
    const observer = new ResizeObserver(() => connection.resize(document.documentElement.clientWidth, document.body.scrollHeight));
    observer.observe(document.body);
    return () => { window.removeEventListener("message", receive); observer.disconnect(); connection.dispose(); bridge.current = null; };
  }, []);
  let data = result?.structuredContent;
  if (!data) { try { data = JSON.parse(result?.content?.find((c: any) => c.type === "text")?.text || "null"); } catch { data = null; } }
  const approval = data?.approval || (typeof data?.enabled === "boolean" && "request" in data ? data : null);
  const people = Array.isArray(data?.people) ? data.people : data?.person ? [data.person] : [];
  const reviewUrl = approval?.reviewUrl || data?.reviewUrl;
  const act = async (action: () => Promise<unknown>) => { setBusy(true); setError(""); try { await action(); } catch (e) { setError((e as Error).message); } finally { setBusy(false); } };
  return <main className="nathan-mcp-app">
    <header className="nathan-mcp-app-heading"><div><h1>People &amp; approval review</h1><p className="nathan-studio-muted">Authorized Nathan results · read-only view</p></div><Badge variant="neutral">{ready ? "Host connected" : "Connecting to host"}</Badge></header>
    <p className="nathan-studio-muted">Human decisions and applying approved changes happen in the authenticated People workspace.</p>
    <div className="nathan-actions">
      <Button variant="secondary" disabled={!ready || busy || !tool || !capabilities.serverTools} onClick={() => void act(() => bridge.current!.callReadTool(tool, args))}>Refresh result</Button>
      {reviewUrl && approval?.request ? <Button variant="primary" disabled={!ready || busy || !capabilities.openLinks} onClick={() => void act(() => bridge.current!.openReview(reviewUrl))}>Open human review</Button> : null}
    </div>
    {error ? <p role="alert">{error}</p> : null}
    {!result ? <p role="status">Waiting for the host to supply the tool result. The text result remains available in your conversation.</p> : null}
    {approval ? <LayerCard><LayerCard.Primary className="nathan-mcp-app-card">
      <h2>Held group change</h2><Badge variant="neutral">{approval.request?.state || (approval.available ? "No current request" : "Unavailable")}</Badge>
      {approval.request ? <><p>Revision {approval.request.revision} · {approval.request.adds} additions · {approval.request.removes} removals</p><p>Group: <code>{approval.request.groupId}</code></p></> : null}
      {approval.message ? <p>{approval.message}</p> : null}
      <dl><dt>Native consumption receipt</dt><dd>{approval.receipt ? "Recorded" : "Not observed"}</dd><dt>Membership / effective access</dt><dd>Not independently verified by this workflow</dd></dl>
      {approval.observedAt ? <p className="nathan-studio-muted">Observed {approval.observedAt}</p> : null}
    </LayerCard.Primary></LayerCard> : null}
    {people.length ? <section aria-label="People" className="nathan-mcp-app-people">{people.map((person: any, index: number) => <LayerCard key={String(person.id || index)}><LayerCard.Primary className="nathan-mcp-app-card">
      <h2>{person.name || person.email || person.id}</h2><p>{person.title || "Title not set"}</p><p className="nathan-studio-muted">{person.department || "Department not set"}</p><Badge variant="neutral">{person.state || "State not supplied"}</Badge>
    </LayerCard.Primary></LayerCard>)}</section> : null}
    {data?.hasMore ? <p className="nathan-studio-muted">More results are available. Ask the assistant for the next page.</p> : null}
    {result ? <details><summary>Structured result</summary><pre>{JSON.stringify(data ?? result, null, 2)}</pre></details> : null}
  </main>;
}
const root = document.getElementById("app");
if (root) createRoot(root).render(<App />);
