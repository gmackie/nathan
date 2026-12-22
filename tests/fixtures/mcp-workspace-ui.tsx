import { renderToStaticMarkup } from "react-dom/server";
import { McpServer, TaskDetail } from "../../src/ui/pages/studio/panels/McpServer.tsx";

export { taskFacts, taskReviewHref, mcpWorkspaceTab, MCP_TABS } from "../../src/ui/pages/studio/panels/McpServer.tsx";

export { studioRoute, canonicalHash } from "../../src/ui/pages/studio/StudioApp.tsx";
export const renderTask = (task: any) => renderToStaticMarkup(<TaskDetail task={task} />);
export const renderWorkspace = (tabId: string) => renderToStaticMarkup(<McpServer tabId={tabId} />);
