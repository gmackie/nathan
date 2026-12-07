import test from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { extraResourceDescriptors, readExtraResource, listMcpSkills, getMcpSkill, decorateUiTools, makeMcpServerCard, mcpServerCardResponse, UI_RESOURCE_URI, UI_MIME_TYPE, EXTRA_EXTENSIONS } from "../src/auth/mcp-extras.ts";
import { NathanAppBridge, APP_READ_TOOLS } from "../src/mcp/app-bridge.mjs";

test("published skills bind every byte to a complete manifest and reject unknown identities", async () => {
  const catalog = await listMcpSkills({});
  assert.equal(catalog.resultType, "complete"); assert.equal(catalog.cacheScope, "private"); assert.equal(catalog.ttlMs, 0);
  assert.equal(catalog.skills.length, 2);
  for (const skill of catalog.skills) {
    assert.equal(skill.uri.split("/").at(-2), skill.frontmatter.name);
    assert.deepEqual((await getMcpSkill({ uri: skill.uri })).skill, skill);
    assert.equal(skill.resources.length, 1);
    const result = await readExtraResource(skill.uri), text = result.contents[0].text;
    assert.equal(skill.resources[0].digest, "sha256:" + createHash("sha256").update(text).digest("hex"));
    assert.equal(skill.resources[0].size, Buffer.byteLength(text));
    for (const [key, value] of Object.entries(skill.frontmatter)) assert.ok(text.includes(`${key}: ${JSON.stringify(value)}\n`));
    assert.equal(result.contents[0].mimeType, "text/markdown");
  }
  await assert.rejects(listMcpSkills({ cursor: "stale" }));
  await assert.rejects(getMcpSkill({ uri: "skill://nathan/../SKILL.md" }));
  await assert.rejects(getMcpSkill({ name: catalog.skills[0].frontmatter.name }));
  assert.equal(await readExtraResource("file:///etc/passwd"), null);
  assert.ok(!EXTRA_EXTENSIONS["io.modelcontextprotocol/skills"].directoryRead);
});

test("Apps are linked only for capable clients and five authorized reads, with a bundled restrictive resource", async () => {
  const tools = [...APP_READ_TOOLS, "nathan_group_unfreeze", "nathan_approval_watch"].map(name => ({ name }));
  assert.deepEqual(decorateUiTools(tools, {}), tools);
  const decorated = decorateUiTools(tools, { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: [UI_MIME_TYPE] } } });
  for (const t of decorated) assert.equal(Boolean(t._meta), APP_READ_TOOLS.includes(t.name));
  assert.ok(tools.every(t => !t._meta), "client negotiation must not mutate the global catalog");
  const app = await readExtraResource(UI_RESOURCE_URI, "https://login.example.test"), content = app.contents[0];
  assert.equal(content.mimeType, UI_MIME_TYPE); assert.equal(app.cacheScope, "private");
  assert.deepEqual(content._meta.ui.csp, { connectDomains: [], resourceDomains: [], frameDomains: [], baseUriDomains: [] });
  assert.match(content.text, /^<!doctype html>/i);
  assert.match(content.text, /name="nathan-review-origin" content="https:\/\/login.example.test"/);
  assert.match(content.text, /data-kumo-component/);
  assert.doesNotMatch(content.text, /<(?:script|link|iframe)\b[^>]*(?:src|href)=/i);
  assert.ok(Buffer.byteLength(content.text) < 1_000_000);
  assert.ok(extraResourceDescriptors().some(r => r.uri === UI_RESOURCE_URI));
});

test("Server Card contains public connectivity and never caller data or a frozen primitive catalog", () => {
  const card = makeMcpServerCard("https://login.example.test/api/auth");
  assert.equal(card.remotes[0].url, "https://login.example.test/mcp");
  assert.deepEqual(card.remotes[0].supportedProtocolVersions, ["2026-07-28", "2025-11-25", "2025-06-18"]);
  assert.equal(card.remotes[0].type, "streamable-http");
  assert.equal(card.$schema, "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json");
  assert.match(card.name, /^[a-zA-Z0-9.-]+\/[a-zA-Z0-9._-]+$/);
  assert.ok(card.description.length <= 100);
  for (const key of ["tools", "resources", "prompts", "capabilities", "authorization", "users", "tokens"]) assert.ok(!(key in card));
  assert.throws(() => makeMcpServerCard("http://login.example.test"));
});

test("Server Card supports browser discovery, media negotiation and conditional requests without credentials", async () => {
  const url = "https://login.example.test/mcp/server-card", issuer = "https://login.example.test";
  const response = await mcpServerCardResponse(new Request(url, { headers: { Origin: "https://host.example.test", Accept: "application/mcp-server-card+json" } }), issuer);
  assert.equal(response.status, 200);
  assert.match(response.headers.get("Content-Type"), /^application\/mcp-server-card\+json/);
  assert.equal(response.headers.get("Access-Control-Allow-Origin"), "*");
  assert.equal(response.headers.get("Access-Control-Allow-Credentials"), null);
  assert.equal(response.headers.get("Access-Control-Expose-Headers"), "ETag");
  const cached = await mcpServerCardResponse(new Request(url, { headers: { "If-None-Match": response.headers.get("ETag") } }), issuer);
  assert.equal(cached.status, 304); assert.equal(await cached.text(), "");
  const head = await mcpServerCardResponse(new Request(url, { method: "HEAD", headers: { Accept: "application/json" } }), issuer);
  assert.match(head.headers.get("Content-Type"), /^application\/json/); assert.equal(await head.text(), "");
  const options = await mcpServerCardResponse(new Request(url, { method: "OPTIONS" }), issuer);
  assert.equal(options.status, 204); assert.match(options.headers.get("Access-Control-Allow-Headers"), /If-None-Match/);
  assert.equal((await mcpServerCardResponse(new Request(url, { method: "POST" }), issuer)).status, 405);
});

const fixture = () => {
  const sent = [], received = [], target = { postMessage: (message, origin) => sent.push({ message, origin }) };
  const bridge = new NathanAppBridge(target, event => received.push(event), 1000, "https://login.example.test");
  const reply = (message, source = target, origin = "https://host.example.test") => bridge.receive({ source, origin, data: message });
  const initialize = async () => {
    const ready = bridge.start();
    const init = sent.at(-1).message;
    assert.equal(init.method, "ui/initialize"); assert.equal(init.params.protocolVersion, "2026-01-26");
    reply({ jsonrpc: "2.0", id: init.id, result: { protocolVersion: "2026-01-26", hostCapabilities: { serverTools: {}, openLinks: {} }, hostContext: {} } });
    await ready;
    assert.equal(sent.at(-1).message.method, "ui/notifications/initialized");
  };
  return { bridge, target, sent, received, reply, initialize };
};
test("MCP App handshake and read refresh are correlated, source-bound, and cannot dispatch writes", async () => {
  const f = fixture();
  try {
    f.reply({ jsonrpc: "2.0", method: "ui/notifications/tool-result", params: { structuredContent: { forged: true } } });
    assert.equal(f.received.length, 0, "no results before initialization");
    await f.initialize();
    const call = f.bridge.callReadTool("nathan_people_list", { limit: 24 });
    const request = f.sent.at(-1).message;
    assert.equal(request.method, "tools/call");
    assert.equal(f.sent.at(-1).origin, "https://host.example.test");
    f.reply({ jsonrpc: "2.0", id: request.id, result: { structuredContent: { forged: true } } }, {});
    f.reply({ jsonrpc: "2.0", id: request.id, result: { structuredContent: { forged: true } } }, f.target, "https://other.example.test");
    assert.equal(f.bridge.pending.size, 1);
    f.reply({ jsonrpc: "2.0", id: request.id, result: { structuredContent: { people: [] } } });
    assert.deepEqual((await call).structuredContent, { people: [] });
    assert.equal(f.bridge.pending.size, 0);
    for (const name of ["nathan_group_unfreeze", "nathan_approval_apply", "nathan_approval_watch", "tasks/cancel"]) await assert.rejects(f.bridge.callReadTool(name, {}));
    assert.ok(!f.sent.some(s => s.message.params?.name === "nathan_group_unfreeze"));
  } finally { f.bridge.dispose(); }
});
test("MCP App keeps human review as an explicit host link and releases pending work on teardown", async () => {
  const f = fixture();
  try {
    await f.initialize();
    for (const url of ["javascript:alert(1)", "https://host.example.test/api/auth/sign-out", "https://user:pass@host.example.test/studio"]) await assert.rejects(f.bridge.openReview(url));
    const url = "https://login.example.test/studio?approval=nhc_" + "a".repeat(64) + "&approvalGroup=team#/groups/team";
    for (const bad of [url.replace("login.example.test", "phishing.example.test"), url.replace("#/groups/team", "#/groups/other"), url.replace("&approvalGroup=team", "&approvalGroup=team&approvalGroup=other")]) await assert.rejects(f.bridge.openReview(bad), /Invalid Nathan/);
    const opened = f.bridge.openReview(url), request = f.sent.at(-1).message;
    assert.equal(request.method, "ui/open-link"); assert.equal(request.params.url, url);
    f.reply({ jsonrpc: "2.0", id: request.id, result: {} }); await opened;
    const pending = f.bridge.callReadTool("nathan_approval_get", { group: "team" });
    const rejected = assert.rejects(pending, /connection closed/);
    f.reply({ jsonrpc: "2.0", id: 55, method: "ui/resource-teardown", params: {} });
    await rejected; assert.equal(f.bridge.pending.size, 0); assert.equal(f.bridge.closed, true);
    assert.deepEqual(f.sent.at(-1).message, { jsonrpc: "2.0", id: 55, result: {} });
  } finally { f.bridge.dispose(); }
});
