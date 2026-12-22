/**
 * NATH-39: the small toolkit every Studio panel is built from. Stock Kumo components only
 * (DESIGN.md: Studio is an Operate surface and is never themed), structure classes from
 * src/ui/layout.css, Phosphor icons. Everything renders through React, so API data is always
 * escaped text; nothing here injects raw HTML.
 *
 * Import from "../kit.tsx", never from this file: kit.tsx re-exports this module and the shared
 * components beside it (ResourceList, RecordPage, RowMenu, Wizard, the pickers and the rest).
 */
import type { JsonValue } from "../../../../shared/json";
import { isText, isBoolean, isRecord } from "../../../../shared/security.mjs";
import { createContext, useCallback, useContext, useEffect, useRef, useState, type FormEvent, type ReactNode } from "react";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Checkbox } from "@cloudflare/kumo/components/checkbox";
import { Dialog } from "@cloudflare/kumo/components/dialog";
import { Input, InputArea } from "@cloudflare/kumo/components/input";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { Select } from "@cloudflare/kumo/components/select";
import { Table } from "@cloudflare/kumo/components/table";
import { CheckCircle } from "@phosphor-icons/react/dist/ssr/CheckCircle";
import { Info } from "@phosphor-icons/react/dist/ssr/Info";
import { Key } from "@phosphor-icons/react/dist/ssr/Key";
import { Warning } from "@phosphor-icons/react/dist/ssr/Warning";
import { XCircle } from "@phosphor-icons/react/dist/ssr/XCircle";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../icon-defaults.ts";
import { ApiError, onSteppedUp } from "../api.ts";
import type { Confirmation } from "../confirmations.ts";
import { CopyField } from "./CopyField.tsx";
import { toast, useToastHost } from "./toast.tsx";

const icon = (Icon: typeof Info) => <Icon size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />;

// ---- Layout -------------------------------------------------------------------------------------

export function Panel({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  return (
    <section className="nathan-studio-panel" aria-labelledby="studio-panel-title">
      <header className="nathan-studio-panel-header">
        <h1 id="studio-panel-title" className="nathan-title">{title}</h1>
        {description ? <div className="nathan-studio-prose">{description}</div> : null}
      </header>
      {children}
    </section>
  );
}

export function Section({ title, description, children }: { title: string; description?: ReactNode; children?: ReactNode }) {
  return (
    <LayerCard className="nathan-studio-section">
      <LayerCard.Secondary>
        <h2 className="nathan-studio-section-title">{title}</h2>
      </LayerCard.Secondary>
      <LayerCard.Primary className="nathan-studio-section-body">
        {description ? <div className="nathan-studio-prose">{description}</div> : null}
        {children}
      </LayerCard.Primary>
    </LayerCard>
  );
}

export function Subsection({ title, children }: { title: string; children?: ReactNode }) {
  return (
    <div className="nathan-stack">
      <h3 className="nathan-studio-subtitle">{title}</h3>
      {children}
    </div>
  );
}

export function Row({ children }: { children?: ReactNode }) {
  return <div className="nathan-actions">{children}</div>;
}

export function Prose({ children }: { children?: ReactNode }) {
  return <p className="nathan-text">{children}</p>;
}

export function Code({ children }: { children?: ReactNode }) {
  return <code className="nathan-studio-code">{children}</code>;
}

/**
 * Pretty JSON as escaped text, for things that are JSON by nature: a tool's JSON Schema, advertised
 * protocol capabilities, and a one-time secret that is copied whole (<SecretOnce>). Never for the
 * result of a change or for a read: use <Facts> or a table.
 */
export function JsonView({ value, label }: { value: unknown; label?: string }) {
  if (value === undefined) return null;

  return <pre className="nathan-studio-json" aria-label={label}>{JSON.stringify(value, null, 2)}</pre>;
}

// ---- Facts --------------------------------------------------------------------------------------

export interface Fact { label: string; value: string }

const ACRONYMS = new Set(["id", "uri", "url", "oidc", "saml", "scim", "mcp", "dns", "txt", "jwks", "sp", "idp", "acs",
  "pkce", "totp", "mfa", "sso", "api", "aal", "ttl", "jit", "xml", "pem", "sha256"]);

/** "client_id" and "clientId" as "Client ID". */
export function factLabel(key: string): string {
  // "ids" and "uris" are plurals of an acronym: "IDs", "URIs".
  const word = (w: string) => {
    const l = w.toLowerCase();

    return ACRONYMS.has(l) ? l.toUpperCase() : l.endsWith("s") && ACRONYMS.has(l.slice(0, -1)) ? l.slice(0, -1).toUpperCase() + "s" : null;
  };

  const words = key.replace(/([a-z0-9])([A-Z])/g, "$1 $2").split(/[\s_.-]+/).filter(Boolean).map(w => word(w) ?? w.toLowerCase());

  if (!words.length) return key;

  if (word(words[0]) === null) words[0] = words[0][0].toUpperCase() + words[0].slice(1);

  return words.join(" ");
}

type DisplayValue = JsonValue | undefined | { [field: string]: DisplayValue };

const scalar = (v: DisplayValue): v is string | number | boolean => isText(v) || Number.isFinite(v) || isBoolean(v);

/** Flattens a value into labelled facts: nested objects join their labels, lists number their items. Bounded. */
export function toFacts(value: DisplayValue, label = "", depth = 0, out: Fact[] = []): Fact[] {
  if (out.length >= 200 || depth > 6 || value === null || value === undefined || value === "") return out;

  if (scalar(value)) {
    out.push({ label: label || "Value", value: isBoolean(value) ? (value ? "Yes" : "No") : String(value) });
  } else if (Array.isArray(value)) {
    if (value.every(scalar)) { if (value.length) out.push({ label: label || "Values", value: value.map(String).join(", ") }); }
    else value.forEach((item, i) => toFacts(item, (label ? label + " " : "Item ") + (i + 1), depth + 1, out));
  } else if (isRecord(value)) {
    for (const [k, v] of Object.entries(value)) toFacts(v, label ? label + " · " + factLabel(k) : factLabel(k), depth + 1, out);
  }

  return out;
}

/**
 * A value as a list of labelled facts instead of JSON.
 *
 *   <Facts label="Effective policy" value={policy} />
 *   <Facts label="New client" value={result} copy />     each value gets a copy button
 */
export function Facts({ value, label, copy = false, empty }: { value: DisplayValue; label: string; copy?: boolean; empty?: string }) {
  if (value === undefined) return null;
  const facts = toFacts(value);

  if (!facts.length) return empty ? <p className="nathan-text nathan-studio-muted">{empty}</p> : null;

  if (copy) return <div className="nathan-stack" role="group" aria-label={label}>{facts.map((f, i) => <CopyField key={i} label={f.label} value={f.value} />)}</div>;

  return (
    <dl className="nathan-studio-facts" aria-label={label}>
      {facts.map((f, i) => <div key={i}><dt>{f.label}</dt><dd>{f.value}</dd></div>)}
    </dl>
  );
}

/** A form that never navigates; submit runs `onSubmit`. */
export function Form({ onSubmit, children }: { onSubmit: () => void; children?: ReactNode }) {
  return (
    <form className="nathan-stack" noValidate onSubmit={(e: FormEvent) => { e.preventDefault(); onSubmit(); }}>
      {children}
    </form>
  );
}

// ---- Fields -------------------------------------------------------------------------------------

export function TextField(props: {
  label: string; value: string; onChange: (v: string) => void; placeholder?: string; type?: string;
  description?: ReactNode; autoComplete?: string; id?: string; min?: number; max?: number; step?: number
}) {
  const { label, value, onChange, type = "text", autoComplete = "off", ...rest } = props;

  return <Input label={label} type={type} value={value} autoComplete={autoComplete} spellCheck={false}
    onChange={e => onChange(e.target.value)} {...rest} />;
}

export function AreaField(props: { label: string; value: string; onChange: (v: string) => void; placeholder?: string; rows?: number; description?: ReactNode }) {
  const { label, value, onChange, rows = 5, ...rest } = props;

  return <InputArea label={label} value={value} rows={rows} spellCheck={false} onValueChange={onChange} {...rest} />;
}

export function SelectField<T extends string>(props: { label: string; value: T; onChange: (v: T) => void; options: Record<T, string>; description?: ReactNode; id?: string }) {
  const { label, value, onChange, options, description, id } = props;
  const isOption = (key: string): key is T => Object.hasOwn(options, key);

  return (
    <Select<T> label={label} value={value} id={id} description={description} items={options}
      onValueChange={v => { if (v !== null && isOption(v)) onChange(v); }}>
      {Object.keys(options).filter(isOption).map(k => <Select.Option key={k} value={k}>{options[k]}</Select.Option>)}
    </Select>
  );
}

export function CheckField({ label, checked, onChange }: { label: ReactNode; checked: boolean; onChange: (v: boolean) => void }) {
  return <Checkbox label={label} checked={checked} onCheckedChange={v => onChange(v === true)} />;
}

/** Form state for a flat object of fields. */
type KeysOfType<T, V> = { [K in keyof T]: T[K] extends V ? K : never }[keyof T];

type FormValues<I> = { [K in keyof I]: I[K] extends boolean ? boolean : I[K] };

export function useFields<I extends Record<string, string | boolean>>(initial: I) {
  type T = FormValues<I>;

  // SAFETY: FormValues only widens true and false to boolean. Every key and all string unions are unchanged.
  const [values, setValues] = useState<T>(initial as T);
  const set = useCallback(<K extends keyof T>(key: K, value: T[K]) => setValues(v => ({ ...v, [key]: value })), []);

  const text = (key: KeysOfType<T, string>) => ({
    value: String(values[key]), onChange: (value: string) => setValues(v => ({ ...v, [key]: value }))
  });

  const check = (key: KeysOfType<T, boolean>) => ({
    checked: values[key] === true, onChange: (value: boolean) => setValues(v => ({ ...v, [key]: value }))
  });

  return { values, set, text, check, setValues };
}

// ---- Tables -------------------------------------------------------------------------------------

export interface Column { key: string; label: string; render?: (row: any) => ReactNode }

const cell = (value: DisplayValue): ReactNode => {
  if (value === null || value === undefined || value === "") return <span className="nathan-studio-muted">—</span>;

  if (isBoolean(value)) return value ? "Yes" : "No";

  if (Array.isArray(value)) return value.join(", ");

  if (isRecord(value)) return JSON.stringify(value);

  return String(value);
};

export function DataTable({ columns, rows, empty, label, rowKey }: {
  columns: Column[]; rows: any[] | undefined; empty: string; label: string; rowKey?: (row: any, i: number) => string
}) {
  if (!rows) return null;

  if (!rows.length) return <p className="nathan-text nathan-studio-muted">{empty}</p>;

  return (
    <div className="nathan-studio-table" role="region" aria-label={label} tabIndex={0}>
      <Table>
        <Table.Header>
          <Table.Row>{columns.map(c => <Table.Head key={c.key}>{c.label}</Table.Head>)}</Table.Row>
        </Table.Header>
        <Table.Body>
          {rows.map((row, i) => (
            <Table.Row key={rowKey ? rowKey(row, i) : String(row.id ?? i)}>
              {columns.map(c => <Table.Cell key={c.key}>{c.render ? c.render(row) : cell(row[c.key])}</Table.Cell>)}
            </Table.Row>
          ))}
        </Table.Body>
      </Table>
    </div>
  );
}

/** Unix seconds or an ISO/SQL timestamp as "YYYY-MM-DD HH:MM UTC". */
export function when(value: string | number | null | undefined): string {
  if (value === null || value === undefined || value === "") return "—";
  const date = !isText(value) ? new Date(value < 1e12 ? value * 1000 : value) : new Date(String(value).replace(" ", "T") + (/Z|[+-]\d\d:?\d\d$/.test(String(value)) ? "" : "Z"));

  return Number.isNaN(date.getTime()) ? String(value) : date.toISOString().replace("T", " ").slice(0, 16) + " UTC";
}

// ---- Outcomes -----------------------------------------------------------------------------------

export type Outcome =
  | { kind: "idle" }
  | { kind: "busy" }
  | { kind: "ok"; message: string; data?: unknown; secret?: boolean; details?: ReactNode; /** A toast already said `message`. */ quiet?: boolean }
  | { kind: "error"; error: ApiError | Error };

/**
 * What an error banner offers when a call needs a fresh verification. Studio (kit/step-up.tsx) and
 * the owners' /groups page (NATH-65) both verify in place with a passkey; without a provider the
 * banner links to /security.
 */
export const StepUpRecovery = createContext<(() => ReactNode) | null>(null);

function recovery(error: ApiError | Error): ReactNode {
  if (!(error instanceof ApiError)) return null;

  if (error.code === "step_up_required") return <LinkButton href="/security?setup=admin" variant="secondary" size="sm">Verify your authenticator</LinkButton>;

  if (error.code === "enrollment_incomplete") return <LinkButton href="/security?setup=admin" variant="secondary" size="sm">Finish admin setup</LinkButton>;

  if (error.code === "unauthenticated") return <LinkButton href="/sign-in" variant="secondary" size="sm">Sign in</LinkButton>;

  return null;
}

export function ErrorBanner({ error }: { error: ApiError | Error }) {
  const stepUp = useContext(StepUpRecovery);
  const action = stepUp && error instanceof ApiError && error.code === "step_up_required" ? stepUp() : recovery(error);

  const issues = error instanceof ApiError && error.issues?.length
    ? error.issues.map(i => (i.path ? i.path + ": " : "") + i.message).join("; ") : undefined;

  return <Banner variant="error" icon={icon(XCircle)} title={error.message} description={issues} action={action} />;
}

/**
 * One-time secret display: client secrets and bearer tokens. Kept only in component state, never
 * logged or stored, and dropped when the administrator confirms they stored it (or leaves the panel).
 */
export function SecretOnce({ value, onDone }: { value: unknown; onDone: () => void }) {
  // NATH-51: an administrator enrollment code is for a person, not a secrets manager.
  const enrollment = isEnrollmentCode(value);

  return (
    <div className="nathan-stack" data-nathan-secret="">
      <Banner variant="alert" icon={icon(Key)} title="Shown once"
        description={enrollment ? ENROLLMENT_CODE_HANDOFF : "Copy the secret below to a secrets manager now. Nathan never shows it again."} />
      {/* The one place a response is shown whole: some secrets are pasted elsewhere as they are (a fleet invitation). */}
      <JsonView value={value} label={enrollment ? "One-time enrollment code" : "One-time secret"} />
      <Row><Button variant="secondary" onClick={onDone}>{enrollment ? "I handed it over, hide it" : "I stored it, hide it"}</Button></Row>
    </div>
  );
}

export const ENROLLMENT_CODE_HANDOFF = "Give this one-time enrollment code to the new administrator in person, or through a trusted channel " +
  "the parent Nathan doesn't control. Don't store it. It expires in 30 minutes, works once, and Nathan never shows it again.";

function isEnrollmentCode(value: unknown): value is { enrollmentCode: string } {
  return isRecord(value) && "enrollmentCode" in value && isText(value.enrollmentCode);
}

const SECRET_KEYS = /^(client_secret|clientSecret|secret|bearerToken|bearer_token|token|enrollmentCode)$/;

/** True when an API result carries a one-time secret anywhere (client secrets, SCIM bearer tokens). */
export function carriesSecret<T extends object>(value: T): boolean {
  return (isRecord(value) || Array.isArray(value)) && secretInFields(Object.entries(value), 0);
}

function secretInFields(fields: [string, DisplayValue][], depth: number): boolean {
  if (depth > 4) return false;

  for (const [k, v] of fields) {
    if (SECRET_KEYS.test(k) && isText(v) && v) return true;

    if ((isRecord(v) || Array.isArray(v)) && secretInFields(Object.entries(v), depth + 1)) return true;
  }

  return false;
}

export function OutcomeView({ outcome, onClear }: { outcome: Outcome; onClear?: () => void }) {
  if (outcome.kind === "idle") return null;

  if (outcome.kind === "busy") return <p className="nathan-text nathan-studio-muted" role="status">Working…</p>;

  if (outcome.kind === "error") return <div role="alert"><ErrorBanner error={outcome.error} /></div>;

  // A result is never printed as JSON: a secret gets its one-time view, anything else worth
  // reading is rendered by the caller (`details`), and the rest is the message alone.
  return (
    <div className="nathan-stack" role="status">
      {outcome.quiet ? null : <Banner variant="default" icon={icon(CheckCircle)} title={outcome.message} />}
      {outcome.secret ? <SecretOnce value={outcome.data} onDone={() => onClear?.()} /> : outcome.details ?? null}
    </div>
  );
}

export function Notice({ title, children, tone = "default", action }: { title: string; children?: ReactNode; tone?: "default" | "alert"; action?: ReactNode }) {
  return <Banner variant={tone} icon={icon(tone === "alert" ? Warning : Info)} title={title} description={children} action={action} />;
}

// ---- Confirmation dialog ------------------------------------------------------------------------

/** Resolves to the confirm value to send ("" when the confirmation has no phrase), or null if cancelled. */
type Ask = (c: Confirmation) => Promise<string | null>;

const ConfirmContext = createContext<Ask>(async () => null);

export function ConfirmProvider({ children }: { children?: ReactNode }) {
  const [pending, setPending] = useState<Confirmation | null>(null);
  const [typed, setTyped] = useState("");
  const resolver = useRef<((v: string | null) => void) | null>(null);

  const finish = (value: string | null) => {
    resolver.current?.(value);
    resolver.current = null;
    setPending(null);
    setTyped("");
  };

  const ask = useCallback<Ask>(c => new Promise(resolve => {
    resolver.current?.(null);
    resolver.current = resolve;
    setTyped("");
    setPending(c);
  }), []);

  const c = pending;

  return (
    <ConfirmContext.Provider value={ask}>
      {children}
      <Dialog.Root open={c !== null} onOpenChange={open => { if (!open) finish(null); }}>
        <Dialog size="lg" className="nathan-studio-dialog">
          {c ? (
            <form className="nathan-stack" onSubmit={e => { e.preventDefault(); finish(c.typed ? typed : c.phrase ?? ""); }}>
              <Dialog.Title className="nathan-studio-section-title">{c.title}</Dialog.Title>
              <Dialog.Description className="nathan-studio-prose nathan-studio-prewrap">{c.question}</Dialog.Description>
              {c.typed && c.phrase ? (
                <Input label={<>Type exactly: <Code>{c.phrase}</Code></>} value={typed} autoComplete="off" spellCheck={false}
                  onChange={e => setTyped(e.target.value)} autoFocus />
              ) : null}
              <Row>
                <Button type="submit" variant={c.destructive ? "destructive" : "primary"}
                  disabled={Boolean(c.typed && !typed)}>{c.confirmLabel ?? "Confirm"}</Button>
                <Button type="button" variant="secondary" onClick={() => finish(null)}>Cancel</Button>
              </Row>
            </form>
          ) : null}
        </Dialog>
      </Dialog.Root>
    </ConfirmContext.Provider>
  );
}

export const useConfirm = () => useContext(ConfirmContext);

// ---- Data hooks ---------------------------------------------------------------------------------

/**
 * Runs writes: optional confirmation, then the call, then the result.
 *
 *   const action = useAction();
 *   action.run(confirm => apiPost("/admins/revoke", { id, confirm }),
 *     { confirm: confirmations.admins.revoke(id), message: "Administrator revoked", after: reload });
 *   …
 *   {action.view}
 *
 * A success is a toast. `action.view` shows what has to stay on the page: an error (inline, with
 * the way to recover), a one-time secret (the dedicated shown-once view, whatever the caller
 * said), or `details` when the response is the point of the call (a preview, a DNS challenge).
 * Nothing is ever printed as JSON. On a page without a toast host (the owners' /groups page) the
 * success message is shown in `action.view` instead.
 */
export function useAction() {
  const ask = useConfirm();
  const toasts = useToastHost();
  const [outcome, setOutcome] = useState<Outcome>({ kind: "idle" });

  const run = useCallback(async <T,>(
    call: (confirm: string) => Promise<T>,
    opts: {
      confirm?: Confirmation; message?: string | ((r: T) => string); secret?: boolean | ((r: T) => boolean);
      /** Renders a response the administrator has to read. Stays in `action.view` until the next run. */
      details?: (r: T) => ReactNode;
      after?: (r: T) => void | Promise<void>
    } = {}
  ) => {
    let phrase = "";

    if (opts.confirm) {
      const answer = await ask(opts.confirm);

      if (answer === null) return;
      phrase = answer;
    }

    setOutcome({ kind: "busy" });

    try {
      const result = await call(phrase);
      const message = opts.message instanceof Function ? opts.message(result) : opts.message ?? "Saved";

      // Any result carrying a secret is shown once, whatever the caller said.
      const secret = (opts.secret instanceof Function ? opts.secret(result) : Boolean(opts.secret)) ||
        (isRecord(result) || Array.isArray(result)) && carriesSecret(result);

      const details = secret ? undefined : opts.details?.(result);

      if (toasts) toast.success(message);

      // Under a toast host only what must stay on the page stays: the secret, or the details.
      if (toasts && !secret && !details) setOutcome({ kind: "idle" });
      else setOutcome({ kind: "ok", message, data: secret ? result : undefined, secret, details, quiet: toasts });
      await opts.after?.(result);
    } catch (error) {
      setOutcome({ kind: "error", error: error instanceof Error ? error : new Error("Request failed") });
    }
  }, [ask, toasts]);

  const clear = useCallback(() => setOutcome({ kind: "idle" }), []);

  return { outcome, run, clear, view: <OutcomeView outcome={outcome} onClear={clear} /> };
}

/** Loads data on mount (and on reload()); `enabled` false waits until the caller has an id. */
export function useLoad<T>(load: () => Promise<T>, deps: unknown[] = [], enabled = true) {
  const [state, setState] = useState<{ data?: T; error?: ApiError | Error; loading: boolean }>({ loading: enabled });
  const latest = useRef(load);
  latest.current = load;
  const seq = useRef(0);

  const reload = useCallback(async () => {
    const n = ++seq.current;
    setState(s => ({ ...s, loading: true }));

    try {
      const data = await latest.current();

      if (n === seq.current) setState({ data, loading: false });

      return data;
    } catch (error) {
      if (n === seq.current) setState({ error: error instanceof Error ? error : new Error("Request failed"), loading: false });

      return undefined;
    }
  }, []);

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { if (enabled) void reload(); }, [enabled, reload, ...deps]);
  // A read refused for a stale verification loads again once the administrator has verified in place.
  const stale = state.error instanceof ApiError && state.error.code === "step_up_required";
  useEffect(() => stale ? onSteppedUp(() => { void reload(); }) : undefined, [stale, reload]);

  return { ...state, reload, setData: (data: T) => setState({ data, loading: false }) };
}

/** Loading, error or the children for a useLoad() result. */
export function Loaded<T>({ state, children }: { state: { data?: T; error?: ApiError | Error; loading: boolean }; children: (data: T) => ReactNode }) {
  if (state.error) return <ErrorBanner error={state.error} />;

  if (state.data === undefined) return state.loading ? <p className="nathan-text nathan-studio-muted" role="status">Loading…</p> : null;

  return <>{children(state.data)}</>;
}

export function RefreshButton({ onClick, label = "Refresh" }: { onClick: () => void; label?: string }) {
  return <Button variant="secondary" size="sm" onClick={onClick}>{label}</Button>;
}
