import { renderPage } from "../../src/ui/render.tsx";
import { ServerRecord } from "../../src/ui/pages/studio/areas/mcp/ServerPage.tsx";
import type { McpDetail } from "../../src/ui/pages/studio/areas/mcp/model.ts";

export { mcpArea } from "../../src/ui/pages/studio/areas/mcp.tsx";

export * from "../../src/ui/pages/studio/areas/mcp/model.ts";

export { mcp } from "../../src/ui/pages/studio/confirmations/mcp.ts";

export { resolveRoute } from "../../src/ui/pages/studio/routing.ts";

export const renderRecord = (detail: McpDetail, tab: string) => renderPage(<ServerRecord detail={detail} tab={tab} onChange={() => {}} />, { title: "MCP server" });
