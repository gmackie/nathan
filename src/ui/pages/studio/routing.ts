/** Hash routes for the People workspace. Record IDs remain opaque and are encoded once. */
export interface WorkspaceRoute { panel: string; id: string | null }

const RECORD_PANELS = new Set(["people", "org", "groups", "mcp-server"]);

export function workspaceRoute(hash: string, panels: ReadonlySet<string>): WorkspaceRoute | null {
  const match = /^#\/([a-z-]{1,40})(?:\/([^/?#]+))?\/?$/.exec(hash);
  if (!match) return null;
  const panel = match[1] === "users" ? "people" : match[1];
  if (!panels.has(panel) || (match[2] && !RECORD_PANELS.has(panel))) return null;
  let id: string | null = null;
  if (match[2]) {
    try { id = decodeURIComponent(match[2]); } catch { return null; }
    if (!id || id.length > 256 || id === "." || id === ".." || /[\u0000-\u001f\u007f]/.test(id)) return null;
  }
  return { panel, id };
}
