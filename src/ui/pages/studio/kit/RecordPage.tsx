/**
 * The page of one record: breadcrumbs back to its list, its name and state, its actions, and its
 * sections as tabs that are part of the address (`#/area/page/id/tab`), so a tab can be
 * bookmarked, linked and reached with the back button.
 *
 *   // in the area file:  record: ctx => <ServerPage id={ctx.id} tab={ctx.tab} />
 *   function ServerPage({ id, tab }: { id: string; tab: string | null }) {
 *     const server = useLoad(() => apiGet("/mcp/server", { id }), [id]);
 *     return <RecordPage route={{ area: "mcp", page: "servers", id }} tab={tab}
 *       breadcrumbs={[{ label: "MCP", href: routeHref({ area: "mcp" }) }, { label: "Servers", href: routeHref({ area: "mcp", page: "servers" }) }]}
 *       title={server.data?.name ?? id} status={{ label: "Enabled", variant: "success" }}
 *       actions={<RowMenu label="Server actions" actions={[…]} />}
 *       tabs={[
 *         { id: "overview", label: "Overview", render: () => <Overview server={server} /> },
 *         { id: "scopes", label: "Scopes", render: () => <Scopes id={id} /> }
 *       ]} />;
 *   }
 *
 * Only the selected tab is rendered. An unknown or missing tab shows the first one. Tabs are
 * links, so they work with the keyboard as a tab list (arrow keys, then Enter) and open in a new
 * window like any link. Without `tabs`, `children` is the page.
 */
import type { ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Breadcrumbs } from "@cloudflare/kumo/components/breadcrumbs";
import { Tabs } from "@cloudflare/kumo/components/tabs";
import { routeHref } from "../routing.ts";

export interface RecordTab {
  /** Fourth route segment: lowercase letters, digits and "-". */
  id: string;
  label: string;
  render: () => ReactNode;
}

export interface RecordStatus {
  label: string;
  variant?: "success" | "neutral" | "warning" | "error" | "info";
}

export interface RecordPageProps {
  /** Where this record lives; tab links are built from it. */
  route: { area: string; page: string; id: string };
  /** The tab from the route (RecordContext.tab). */
  tab?: string | null;
  /** The trail before the record: its area and list page. The record's title is added as the current page. */
  breadcrumbs: readonly { label: string; href: string }[];
  title: string;
  /** One line under the title: what this record is. */
  description?: ReactNode;
  status?: RecordStatus | readonly RecordStatus[];
  /** Buttons or a RowMenu, beside the title. */
  actions?: ReactNode;
  tabs?: readonly RecordTab[];
  /** Above the tabs (a notice), or the whole page when there are no tabs. */
  children?: ReactNode;
}

/** The tab a record shows for a route's tab segment. */
export function currentTab(tabs: readonly RecordTab[], tab: string | null | undefined): RecordTab | undefined {
  return tabs.find(t => t.id === tab) ?? tabs[0];
}

export function RecordPage({ route, tab, breadcrumbs, title, description, status, actions, tabs, children }: RecordPageProps) {
  const selected = tabs?.length ? currentTab(tabs, tab) : undefined;
  const statuses = !status ? [] : Array.isArray(status) ? status as readonly RecordStatus[] : [status as RecordStatus];
  const href = (id: string) => routeHref({ ...route, tab: id });
  return (
    <section className="nathan-studio-panel nathan-studio-record" aria-labelledby="studio-panel-title">
      <header className="nathan-studio-record-header">
        <Breadcrumbs size="sm" aria-label="Breadcrumb">
          {breadcrumbs.map(crumb => [
            <Breadcrumbs.Link key={crumb.href} href={crumb.href}>{crumb.label}</Breadcrumbs.Link>,
            <Breadcrumbs.Separator key={crumb.href + "/"} />
          ])}
          <Breadcrumbs.Current>{title}</Breadcrumbs.Current>
        </Breadcrumbs>
        <div className="nathan-studio-record-title">
          <h1 id="studio-panel-title" className="nathan-title">{title}</h1>
          {statuses.length ? <span className="nathan-studio-record-status">
            {statuses.map(s => <Badge key={s.label} variant={s.variant ?? "neutral"}>{s.label}</Badge>)}
          </span> : null}
          {actions ? <div className="nathan-actions nathan-studio-record-actions">{actions}</div> : null}
        </div>
        {description ? <div className="nathan-studio-prose">{description}</div> : null}
      </header>
      {children}
      {tabs?.length && selected ? <>
        <Tabs variant="underline" className="nathan-studio-record-tabs" value={selected.id}
          onValueChange={value => { location.hash = href(value); }}
          tabs={tabs.map(t => ({ value: t.id, label: t.label, nativeButton: false,
            render: <a href={href(t.id)} aria-current={t.id === selected.id ? "page" : undefined} /> }))} />
        <div className="nathan-stack" role="tabpanel" aria-label={selected.label}>{selected.render()}</div>
      </> : null}
    </section>
  );
}
