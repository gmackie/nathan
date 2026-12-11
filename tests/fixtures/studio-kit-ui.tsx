/**
 * Test fixture for the shared Studio kit (src/ui/pages/studio/kit/). tests/studio-kit-ui.test.mjs
 * bundles this file with esbuild. Every component is rendered the way Studio renders it: inside an
 * island, through renderPage(), so the page's own CSP checks run over its markup.
 */
import type { ReactElement } from "react";
import { renderPage } from "../../src/ui/render.tsx";
import { Island } from "../../src/ui/island.tsx";
import {
  ApplicationPicker, ConfirmProvider, CopyField, EmptyState, Facts, GroupPicker, PersonPicker, RecordPage, ResourceList, RolePicker, RowMenu, ScopePicker,
  StepUpProvider, ToastHost, Wizard
} from "../../src/ui/pages/studio/kit.tsx";

export { rewriteTags } from "../../src/ui/csp-styles.ts";
export { currentTab, toast, STEP_UP_FALLBACK } from "../../src/ui/pages/studio/kit.tsx";
export { ApiError, apiGet, apiPost, setStepUpHandler, onSteppedUp, notifySteppedUp } from "../../src/ui/pages/studio/api.ts";

const SERVER = "https://notes.example.com/mcp";
const ROWS = [
  { id: "u1", email: "ada@example.com", role: "Owner" },
  { id: "u/2", email: "<img src=x onerror=alert(1)>@example.com", role: "Administrator" }
];
const noop = () => {};

const CASES: Record<string, () => ReactElement> = {
  list: () => <ResourceList label="Administrators" rows={ROWS} rowKey={r => r.id} rowLabel={r => r.email}
    columns={[{ key: "email", label: "Email" }, { key: "role", label: "Role" }]} filter={(r, q) => r.email.includes(q)}
    rowHref={r => "#/people/directory/" + encodeURIComponent(r.id)} rowMenu={() => [{ label: "Revoke", destructive: true, onSelect: noop }]}
    empty={{ title: "No administrators" }} />,
  "list-buttons": () => <ResourceList label="Clients" rows={ROWS} rowKey={r => r.id} columns={[{ key: "email", label: "Email" }]} onRowClick={noop}
    empty={{ title: "No clients" }} />,
  "list-empty": () => <ResourceList label="Servers" rows={[]} rowKey={(r: { id: string }) => r.id} columns={[{ key: "id", label: "Server" }]}
    empty={{ title: "No MCP servers yet", description: "Add the first server." }} />,
  "list-loading": () => <ResourceList label="Servers" rows={undefined} rowKey={(r: { id: string }) => r.id} columns={[{ key: "id", label: "Server" }]}
    empty={{ title: "No MCP servers yet" }} />,
  "list-paged": () => <ResourceList label="People" rows={ROWS} rowKey={r => r.id} columns={[{ key: "email", label: "Email" }]} query="" onQueryChange={noop}
    paging={{ offset: 25, limit: 25, total: 80, onPage: noop }} empty={{ title: "No people" }} />,
  record: () => <RecordPage route={{ area: "mcp", page: "servers", id: SERVER }} tab="scopes" title="Notes" description="A remote MCP server."
    breadcrumbs={[{ label: "MCP", href: "#/mcp" }, { label: "Servers", href: "#/mcp/servers" }]}
    status={[{ label: "Enabled", variant: "success" }, { label: "Tool switches enforced" }]}
    actions={<RowMenu label="Actions for Notes" actions={[{ label: "Disable", destructive: true, onSelect: noop }]} />}
    tabs={[{ id: "overview", label: "Overview", render: () => <p>overview body</p> }, { id: "scopes", label: "Scopes", render: () => <p>scopes body</p> },
      { id: "tools", label: "Tools", render: () => <p>tools body</p> }]} />,
  "record-first-tab": () => <RecordPage route={{ area: "mcp", page: "servers", id: SERVER }} tab="nope" title="Notes" breadcrumbs={[{ label: "MCP", href: "#/mcp" }]}
    tabs={[{ id: "overview", label: "Overview", render: () => <p>overview body</p> }, { id: "scopes", label: "Scopes", render: () => <p>scopes body</p> }]} />,
  menu: () => <RowMenu label="Actions for ada@example.com" actions={[{ label: "Open", href: "#/people" }, false, null, { label: "Revoke", destructive: true, onSelect: noop }]} />,
  "menu-empty": () => <div data-empty-menu=""><RowMenu label="Nothing" actions={[false, null, undefined]} /></div>,
  empty: () => <EmptyState title="Nothing here" description="Add the first one." action={<a href="#/home">Start</a>} />,
  copy: () => <CopyField label="Client ID" value={"abc\"<b>123"} description="Paste it into the app." />,
  facts: () => <Facts label="Result" value={{ client_id: "abc", note: "<script>alert(1)</script>" }} />,
  pickers: () => <>
    <ApplicationPicker label="Application" value={null} onChange={noop} />
    <PersonPicker label="Person" value={{ id: "u1", name: "Ada", email: "ada@example.com" }} onChange={noop} />
    <GroupPicker label="Group" value={null} onChange={noop} />
    <RolePicker label="Role" app={null} value={null} onChange={noop} />
    <RolePicker label="Role of notes" app="notes" value={null} onChange={noop} />
    <ScopePicker label="Scopes" server={null} value={[]} onChange={noop} />
    <ScopePicker label="Scopes of notes" server={SERVER} value={[{ scope: "notes:read", label: "Read notes", description: "", sensitive: false }]} onChange={noop} />
  </>,
  wizard: () => <Wizard open title="Add an application" steps={[{ id: "one", title: "Details", render: () => <p>step one</p> }]}
    onClose={noop} onSubmit={async () => ({})} result={() => <p>done</p>} />
};

export const KIT_CASES = Object.keys(CASES);

function Harness({ name }: { name: string }) {
  return <ToastHost><ConfirmProvider><StepUpProvider>{CASES[name]()}</StepUpProvider></ConfirmProvider></ToastHost>;
}

/** The page for one case, exactly as Studio is served. Throws if the markup needs anything the CSP forbids. */
export function kitPage(name: string): Response {
  return renderPage(<Island id="studio" component={Harness} props={{ name }} />, { title: "Kit", islands: ["studio"], bodyClass: "nathan-studio-body" });
}
