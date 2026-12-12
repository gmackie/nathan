/**
 * What a list, tab or page shows when there is nothing in it: what belongs here, and the one
 * action that puts something in it.
 *
 *   <EmptyState title="No MCP servers yet" description="Add the first server to let clients sign in through Nathan."
 *     action={<Button variant="primary" onClick={add}>Add an MCP server</Button>} />
 *
 * ResourceList renders one for you from its `empty` prop.
 */
import type { ReactNode } from "react";
import { Empty } from "@cloudflare/kumo/components/empty";

export function EmptyState({ title, description, icon, action }: { title: string; description?: string; icon?: ReactNode; action?: ReactNode }) {
  return <Empty size="sm" className="nathan-studio-empty" icon={icon} title={title} description={description} contents={action} />;
}
