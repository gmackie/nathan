/**
 * The list every resource type gets: search, paging, a row that opens the record, a "⋯" menu per
 * row, and an empty state. Actions live on the row or the record, never in a form that asks for
 * an ID.
 *
 * All rows in hand (a few hundred at most): pass `filter`, and the list searches and pages itself.
 *
 *   const admins = useLoad(() => apiGet("/admins"));
 *   <ResourceList label="Administrators" rows={admins.data?.grants} error={admins.error}
 *     rowKey={a => a.id} rowLabel={a => a.email}
 *     columns={[{ key: "email", label: "Email" }, { key: "state", label: "State", render: a => <Badge>…</Badge> }]}
 *     filter={(a, q) => a.email.toLowerCase().includes(q)}
 *     rowHref={a => routeHref({ area: "people", page: "directory", id: a.id })}
 *     rowMenu={a => [{ label: "Revoke administrator", destructive: true, onSelect: () => revoke(a) }]}
 *     actions={<Button variant="primary" onClick={add}>Add an administrator</Button>}
 *     empty={{ title: "No additional administrators", description: "Only the installer's first administrator can sign in to Studio." }} />
 *
 * The server searches and pages: pass `query` + `onQueryChange` and `paging` instead; `rows` is
 * then the current page, and `onQueryChange` fires 250 ms after typing stops.
 *
 *   <ResourceList … rows={page.data?.people} query={q} onQueryChange={setQ}
 *     paging={{ offset, limit: 25, total: page.data?.total, onPage: setOffset }} />
 *
 * `rows` undefined means loading. The first column is the row's name: with `rowHref` it is a link
 * and with `onRowClick` a button, so the row is reachable by keyboard; a mouse click anywhere on
 * the row does the same. Cell values are rendered as text unless a column has `render`.
 */
import { isBoolean } from "../../../../shared/security.mjs";
import { useEffect, useMemo, useRef, useState, type MouseEvent, type ReactNode } from "react";
import { Input } from "@cloudflare/kumo/components/input";
import { Pagination } from "@cloudflare/kumo/components/pagination";
import { Table } from "@cloudflare/kumo/components/table";
import { ErrorBanner } from "./base.tsx";
import { EmptyState } from "./EmptyState.tsx";
import { RowMenu, type RowAction } from "./RowMenu.tsx";

export interface ResourceColumn<T> {
  key: string;
  label: string;
  /** Defaults to the row's `key` property as text. */
  render?: (row: T) => ReactNode;
}

export interface ResourcePaging {
  offset: number;
  limit: number;
  /** Total rows, when the server knows it. */
  total?: number;
  /** For a server that only knows whether another page follows. */
  hasMore?: boolean;
  onPage: (offset: number) => void;
}

export interface ResourceListProps<T> {
  /** Names the table for screen readers, for example "Administrators". */
  label: string;
  columns: readonly ResourceColumn<T>[];
  /** undefined while loading. */
  rows: readonly T[] | undefined;
  rowKey: (row: T) => string;
  /** Names a row for its menu button ("Actions for …"). Defaults to the first column's text. */
  rowLabel?: (row: T) => string;
  error?: Error | null;
  /** Client-side search: true when the row matches `query` (already trimmed and lower-cased). */
  filter?: (row: T, query: string) => boolean;
  /** Server-side search. Takes precedence over `filter`. */
  query?: string;
  onQueryChange?: (query: string) => void;
  searchLabel?: string;
  searchPlaceholder?: string;
  /** Rows per page when the list pages itself. Default 25. */
  pageSize?: number;
  /** Server-side paging. */
  paging?: ResourcePaging;
  /** Opens the row's record: the first cell becomes a link. Usually `routeHref({ area, page, id })`. */
  rowHref?: (row: T) => string | null | undefined;
  /** Or runs something: the first cell becomes a button. */
  onRowClick?: (row: T) => void;
  rowMenu?: (row: T) => readonly (RowAction | null | undefined | false)[];
  /** Buttons beside the search box: the "Add …" action, Refresh. */
  actions?: ReactNode;
  /** Shown when there are no rows at all. */
  empty: { title: string; description?: string; action?: ReactNode; icon?: ReactNode };
}

function columnValue<T extends object>(row: T, key: string) {
  const hasKey = (name: string): name is keyof T & string => Object.hasOwn(row, name);

  return hasKey(key) ? row[key] : undefined;
}

function text<T extends object>(row: T, key: string): ReactNode {
  const value = columnValue(row, key);

  if (value === null || value === undefined || value === "") return <span className="nathan-studio-muted">—</span>;

  if (isBoolean(value)) return value ? "Yes" : "No";

  if (Array.isArray(value)) return value.join(", ");

  return String(value);
}

const INTERACTIVE = "a,button,input,select,textarea,label,[role=menuitem],[role=menu]";

export function ResourceList<T extends object>(props: ResourceListProps<T>) {
  const { label, columns, rows, rowKey, error, filter, onQueryChange, pageSize = 25, paging, rowHref, onRowClick, rowMenu, actions, empty } = props;
  const serverSearch = Boolean(onQueryChange);
  const [typed, setTyped] = useState(props.query ?? "");
  const [page, setPage] = useState(0);
  const notify = useRef(onQueryChange);
  notify.current = onQueryChange;
  const first = useRef(true);
  useEffect(() => {
    if (first.current) {
      first.current = false;

      return;
    }

    if (!serverSearch) {
      setPage(0);

      return;
    }

    const timer = setTimeout(() => notify.current?.(typed.trim()), 250);

    return () => clearTimeout(timer);
  }, [typed, serverSearch]);

  const needle = typed.trim().toLowerCase();

  const matching = useMemo(
    () => !rows ? undefined : serverSearch || !filter || !needle ? rows : rows.filter(row => filter(row, needle)),
    [rows, serverSearch, filter, needle]);

  const pages = matching && !paging ? Math.max(1, Math.ceil(matching.length / pageSize)) : 1;
  const current = Math.min(page, pages - 1);
  const shown = !matching ? undefined : paging ? matching : matching.slice(current * pageSize, (current + 1) * pageSize);
  const searchable = serverSearch || Boolean(filter);
  const searching = serverSearch ? Boolean(props.query) || Boolean(needle) : Boolean(needle);
  const hasMenu = Boolean(rowMenu);
  const nameOf = (row: T): string => props.rowLabel?.(row) ?? String(columnValue(row, columns[0]?.key) ?? rowKey(row));

  const open = (row: T, event: MouseEvent) => {
    if (event.target instanceof Element && event.target.closest(INTERACTIVE)) return;
    const href = rowHref?.(row);

    if (href?.startsWith("#")) location.hash = href;
    else if (href) location.assign(href);
    else onRowClick?.(row);
  };

  const clickable = Boolean(rowHref || onRowClick);

  return (
    <div className="nathan-stack nathan-studio-resources">
      {searchable || actions ? (
        <div className="nathan-studio-resources-bar">
          {searchable ? <form role="search" className="nathan-studio-resources-search" onSubmit={e => {
            e.preventDefault();

            if (serverSearch) onQueryChange?.(typed.trim());
          }}>
            <Input type="search" label={props.searchLabel ?? "Search " + label.toLowerCase()} placeholder={props.searchPlaceholder}
              value={typed} maxLength={200} autoComplete="off" spellCheck={false} onChange={e => setTyped(e.target.value)} />
          </form> : null}
          {actions ? <div className="nathan-actions nathan-studio-resources-actions">{actions}</div> : null}
        </div>
      ) : null}
      {error ? <div role="alert"><ErrorBanner error={error} /></div> : null}
      {!shown ? (error ? null : <p className="nathan-text nathan-studio-muted" role="status">Loading…</p>)
        : !shown.length ? (searching
          ? <EmptyState title={"No " + label.toLowerCase() + " match your search"} description="Check the spelling, or clear the search to see everything." />
          : <EmptyState title={empty.title} description={empty.description} icon={empty.icon} action={empty.action} />)
          : (
            <div className="nathan-studio-table" role="region" aria-label={label} tabIndex={0}>
              <Table>
                <Table.Header>
                  <Table.Row>
                    {columns.map(c => <Table.Head key={c.key}>{c.label}</Table.Head>)}
                    {hasMenu ? <Table.Head><span className="nathan-visually-hidden">Actions</span></Table.Head> : null}
                  </Table.Row>
                </Table.Header>
                <Table.Body>
                  {shown.map(row => {
                    const href = rowHref?.(row);

                    return (
                      <Table.Row key={rowKey(row)} className={clickable ? "nathan-studio-resources-row" : undefined} onClick={clickable ? e => open(row, e) : undefined}>
                        {columns.map((c, i) => {
                          const content = c.render ? c.render(row) : text(row, c.key);

                          return <Table.Cell key={c.key}>{i !== 0 ? content
                            : href ? <a className="nathan-studio-resources-name" href={href}>{content}</a>
                              : onRowClick ? <button type="button" className="nathan-workspace-record-link" onClick={() => onRowClick(row)}>{content}</button>
                                : content}</Table.Cell>;
                        })}
                        {rowMenu ? <Table.Cell className="nathan-studio-resources-menu">
                          <RowMenu label={"Actions for " + nameOf(row)} actions={rowMenu(row)} />
                        </Table.Cell> : null}
                      </Table.Row>
                    );
                  })}
                </Table.Body>
              </Table>
            </div>
          )}
      {paging ? (paging.offset > 0 || paging.hasMore || (paging.total ?? 0) > paging.limit
        ? <Pagination controls="simple" page={Math.floor(paging.offset / paging.limit) + 1} perPage={paging.limit} totalCount={paging.total}
          hasNextPage={paging.hasMore} setPage={p => paging.onPage((p - 1) * paging.limit)} /> : null)
        : matching && pages > 1
          ? <Pagination controls="simple" page={current + 1} perPage={pageSize} totalCount={matching.length} setPage={p => setPage(p - 1)} /> : null}
    </div>
  );
}
