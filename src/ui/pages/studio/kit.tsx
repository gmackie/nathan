/**
 * The Studio kit: everything a Studio page is built from. Always import from this file
 * ("../kit.tsx"); the code lives in ./kit/, one file per component, each with a usage comment.
 *
 *   Layout and fields   Panel, Section, Subsection, Row, Prose, Code, Form, TextField, AreaField,
 *                       SelectField, CheckField, useFields, DataTable, when          ./kit/base.tsx
 *   Reading             useLoad, Loaded, RefreshButton, Facts, JsonView             ./kit/base.tsx
 *   Changing            useAction, useConfirm, ConfirmProvider, ErrorBanner, Notice,
 *                       SecretOnce, carriesSecret, OutcomeView                      ./kit/base.tsx
 *   ResourceList        a searchable, paged list with a row link and a row menu     ./kit/ResourceList.tsx
 *   RecordPage          breadcrumbs, title, status and tabs routed by hash          ./kit/RecordPage.tsx
 *   RowMenu             the "⋯" menu of a row or a record                           ./kit/RowMenu.tsx
 *   Wizard              a stepped dialog ending in a result step                    ./kit/Wizard.tsx
 *   EmptyState          what an empty list, tab or page shows                       ./kit/EmptyState.tsx
 *   toast               toast.success / toast.error / toast.info                    ./kit/toast.tsx
 *   CopyField           a read-only value with a copy button                        ./kit/CopyField.tsx
 *   ApplicationPicker, PersonPicker, GroupPicker, RolePicker, ScopePicker           ./kit/pickers.tsx
 *   StepUpProvider      verify with a passkey in place, then repeat the call        ./kit/step-up.tsx
 *
 * Stock Kumo throughout (DESIGN.md): no Studio theme, no new colours, Phosphor icons. These Kumo
 * 2.19 components were checked in a browser under the page's own Content-Security-Policy, with
 * `CSPProvider disableStyleElements`, rendered by renderPage() and hydrated: Dropdown, Combobox,
 * Toast, Popover, CommandPalette, Breadcrumbs, Pagination, Empty, Tooltip, Switch, ClipboardText,
 * and Dialog and Tabs as before. None of them needs an inline <style> or a style attribute in the
 * server HTML (base-ui positions popups through CSSOM, which the policy allows), none reports a
 * CSP violation, and none pulls echarts or shiki into a bundle. So nothing here falls back to
 * Dialog or Tabs, and the policy is unchanged. tests/studio-kit-ui.test.mjs keeps the server side
 * of that true.
 */
export * from "./kit/base.tsx";

export * from "./kit/toast.tsx";

export * from "./kit/CopyField.tsx";

export * from "./kit/EmptyState.tsx";

export * from "./kit/RowMenu.tsx";

export * from "./kit/ResourceList.tsx";

export * from "./kit/RecordPage.tsx";

export * from "./kit/Wizard.tsx";

export * from "./kit/pickers.tsx";

export * from "./kit/step-up.tsx";
