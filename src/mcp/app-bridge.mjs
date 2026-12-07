/** The small read-only subset of MCP Apps 2026-01-26 used by Nathan's bundled view. */
export const APP_READ_TOOLS = Object.freeze(["nathan_people_list", "nathan_person_get", "nathan_org_get", "nathan_approval_get", "nathan_approval_review"]);
const object = v => v !== null && typeof v === "object" && !Array.isArray(v);
export class NathanAppBridge {
  /** @param {string | null} reviewOrigin Server-pinned origin for human-review links. */
  constructor(target, onEvent, timeoutMs = 15000, reviewOrigin = null) {
    this.target = target; this.onEvent = onEvent; this.timeoutMs = timeoutMs;
    this.pending = new Map(); this.nextId = 0; this.ready = false; this.closed = false; this.hostOrigin = null; this.hostCapabilities = {};
    this.reviewOrigin = reviewOrigin;
  }
  send(message) { if (!this.closed) this.target.postMessage(message, this.hostOrigin && this.hostOrigin !== "null" ? this.hostOrigin : "*"); }
  request(method, params) {
    if (this.closed) return Promise.reject(new Error("The MCP App connection is closed"));
    if (this.pending.size >= 8) return Promise.reject(new Error("Too many pending MCP App requests"));
    const id = `nathan-app-${++this.nextId}`;
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error("The host did not respond; use the text result or retry")); }, this.timeoutMs);
      this.pending.set(id, { resolve, reject, timer });
      this.send({ jsonrpc: "2.0", id, method, params });
    });
  }
  async start() {
    const result = await this.request("ui/initialize", { appInfo: { name: "Nathan People review", version: "0.1.0" },
      appCapabilities: { availableDisplayModes: ["inline"] }, protocolVersion: "2026-01-26" });
    if (!object(result) || result.protocolVersion !== "2026-01-26" || !object(result.hostCapabilities)) throw new Error("This host does not support the required MCP Apps version");
    this.hostCapabilities = result.hostCapabilities; this.ready = true;
    this.send({ jsonrpc: "2.0", method: "ui/notifications/initialized", params: {} });
    this.onEvent({ type: "ready", context: result.hostContext || {}, capabilities: this.hostCapabilities });
  }
  receive(event) {
    if (this.closed || event.source !== this.target || (this.hostOrigin !== null && event.origin !== this.hostOrigin)) return;
    const msg = event.data;
    if (!object(msg) || msg.jsonrpc !== "2.0") return;
    try { if (JSON.stringify(msg).length > 1_048_576) return; } catch { return; }
    if (Object.hasOwn(msg, "id") && this.pending.has(msg.id) && !Object.hasOwn(msg, "method")) {
      if (Object.hasOwn(msg, "result") === Object.hasOwn(msg, "error")) return;
      const request = this.pending.get(msg.id); clearTimeout(request.timer); this.pending.delete(msg.id);
      if (this.hostOrigin === null) this.hostOrigin = event.origin;
      if (msg.error) request.reject(new Error(typeof msg.error.message === "string" ? msg.error.message : "The host rejected the request"));
      else request.resolve(msg.result);
      return;
    }
    if (!this.ready) return;
    if (msg.method === "ping" && Object.hasOwn(msg, "id")) this.send({ jsonrpc: "2.0", id: msg.id, result: {} });
    else if (msg.method === "ui/resource-teardown" && Object.hasOwn(msg, "id")) {
      this.send({ jsonrpc: "2.0", id: msg.id, result: {} }); this.dispose();
    } else if (msg.method === "ui/notifications/tool-input" && object(msg.params?.arguments)) this.onEvent({ type: "input", arguments: msg.params.arguments });
    else if (msg.method === "ui/notifications/tool-result" && object(msg.params)) this.onEvent({ type: "result", result: msg.params });
    else if (msg.method === "ui/notifications/host-context-changed" && object(msg.params)) this.onEvent({ type: "context", context: msg.params });
    else if (msg.method === "ui/notifications/tool-cancelled") this.onEvent({ type: "error", message: "The tool call was cancelled. No new result is available." });
  }
  async callReadTool(name, args) {
    if (!this.ready || !this.hostCapabilities.serverTools || !APP_READ_TOOLS.includes(name) || !object(args)) throw new Error("This read operation is not available in the host");
    const result = await this.request("tools/call", { name, arguments: args });
    if (!object(result)) throw new Error("The host returned an invalid tool result");
    this.onEvent({ type: "result", result }); return result;
  }
  async openReview(url) {
    if (!this.ready || !this.hostCapabilities.openLinks) throw new Error("Open the review URL from the text result");
    const target = new URL(url);
    const group = target.searchParams.get("approvalGroup");
    if (!this.reviewOrigin || target.origin !== this.reviewOrigin || target.protocol !== "https:" || target.username || target.password || !["/studio", "/groups"].includes(target.pathname) ||
      !/^nhc_[a-f0-9]{64}$/.test(target.searchParams.get("approval") || "") || typeof group !== "string" || !/^[a-z][a-z0-9_-]{0,79}$/.test(group) ||
      target.searchParams.getAll("approval").length !== 1 || target.searchParams.getAll("approvalGroup").length !== 1 ||
      [...target.searchParams.keys()].some(key => !["approval", "approvalGroup"].includes(key)) || target.hash !== "#/groups/" + encodeURIComponent(group))
      throw new Error("Invalid Nathan approval review URL");
    return this.request("ui/open-link", { url: target.href });
  }
  resize(width, height) {
    if (this.ready && !this.closed && Number.isFinite(width) && Number.isFinite(height)) this.send({ jsonrpc: "2.0", method: "ui/notifications/size-changed", params: { width: Math.ceil(width), height: Math.ceil(height) } });
  }
  dispose() {
    if (this.closed) return; this.closed = true; this.ready = false;
    for (const p of this.pending.values()) { clearTimeout(p.timer); p.reject(new Error("The MCP App connection closed")); }
    this.pending.clear();
  }
}
