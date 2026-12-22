/**
 * NATH-39 Studio: social login providers (NATH-9). Everything renders from GET /providers, which
 * carries the shared registry guide (console deep link, exact callback URL, scopes, steps, field
 * schema) and non-secret status. Secrets are only ever sent to the server, never read back, and
 * the secret inputs are cleared after a save.
 */
import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { Checkbox } from "@cloudflare/kumo/components/checkbox";
import { Collapsible } from "@cloudflare/kumo/components/collapsible";
import { Input, InputArea } from "@cloudflare/kumo/components/input";
import { apiPost } from "../api.ts";
import * as confirmations from "../confirmations.ts";
import { CopyField, Prose, Row, Section, useAction, useConfirm, when, ErrorBanner, Notice } from "../kit.tsx";

const SOURCES: Record<string, string> = {
  "worker-secret": "Worker secret (CLI)", "encrypted-d1": "encrypted in D1 (Studio)", "legacy-worker-secret": "legacy Worker secrets"
};

function summary(p: any): string {
  return (SOURCES[p.source] || p.source) + (p.secretName ? " " + p.secretName : "") +
    " · last successful test: " + (p.testedAt ? when(p.testedAt) : "never") + (p.testedAt ? (p.testedByAdmin ? " (administrator)" : " (not an administrator)") : "");
}

const normalize = (field: any, value: string) => field.multiline ? value.replace(/\r\n?/g, "\n").trim() : value.trim();

export function ProviderSettings({ p, reload }: { p: any; reload: () => void }) {
  const action = useAction();
  const ask = useConfirm();
  const initial = Object.fromEntries(p.fields.map((f: any) => [f.name, !f.secret && p.values?.[f.name] ? String(p.values[f.name]) : ""]));
  const [values, setValues] = useState<Record<string, string>>(initial);
  const [testError, setTestError] = useState<Error | null>(null);
  const set = (name: string, v: string) => setValues(x => ({ ...x, [name]: v }));

  function collect(): Record<string, string> {
    const out: Record<string, string> = {}, errors: string[] = [];
    for (const field of p.fields) {
      const v = field.checkbox ? (values[field.name] === "true" ? "true" : "") : normalize(field, values[field.name] ?? "");
      if (field.optional && v === "") continue;
      if (v.length < field.min || v.length > field.max || !new RegExp(field.pattern).test(v)) errors.push(field.label + (field.hint ? " (" + field.hint + ")" : ""));
      out[field.name] = v;
    }
    if (errors.length) throw Error("Check these fields: " + errors.join("; ") + ". Credentials were not sent.");
    return out;
  }
  const save = () => {
    let fields: Record<string, string>;
    try { fields = collect(); } catch (e) { return action.run(async () => { throw e; }); }
    return action.run(() => apiPost("/providers", { id: p.id, fields }), {
      confirm: confirmations.providers.save(p.name), message: r => r?.note ?? "Saved",
      after: () => {
        setValues(x => Object.fromEntries(Object.entries(x).map(([k, v]) => [k, p.fields.find((f: any) => f.name === k)?.secret ? "" : v])));
        reload();
      }
    });
  };
  const setEnabled = (on: boolean) => action.run(confirm => apiPost("/providers/status", { id: p.id, enabled: on, confirm }),
    { confirm: confirmations.providers.status(p.id, p.name, on), message: on ? "Enabled" : "Disabled", after: reload });
  const test = async () => {
    setTestError(null);
    if (await ask(confirmations.providers.test(p.name)) === null) return;
    try {
      const t = await apiPost("/providers/test", { id: p.id });
      const r = await fetch("/api/auth/sign-in/social", { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ provider: p.id, callbackURL: t.callbackURL }) });
      const d = await r.json().catch(() => ({})) as any;
      const url = d.url || d.data?.url;

      if (!r.ok || !url) throw Error("The provider did not return a sign-in URL");
      location.assign(url);
    } catch (e) { setTestError(e instanceof Error ? e : Error("Test sign-in failed")); }
  };

  const notices = [p.error, ...(p.notices || [])].filter(Boolean);
  const consoleUrl = typeof p.consoleUrl === "string" && /^https:\/\//.test(p.consoleUrl) ? p.consoleUrl : null;
  return (
    <Section title="Provider setup">
      {p.configured ? <Prose>{summary(p)}</Prose> : null}
      {p.enabled ? <Prose>Before disabling this provider, test another enabled method with a Nathan administrator’s account.</Prose> : null}
      {notices.length ? <Notice title="Attention" tone="alert"><ul className="nathan-studio-list">{notices.map((n: string, i: number) => <li key={i}>{n}</li>)}</ul></Notice> : null}
      <Collapsible.Root defaultOpen={!p.configured}>
        <Collapsible.DefaultTrigger>{"Guided setup for " + p.name}</Collapsible.DefaultTrigger>
        <Collapsible.Panel>
          <div className="nathan-stack">
            {/* NATH-51: the Nathan upstream's client lives in the parent's Studio (known once an issuer is saved). */}
            {consoleUrl
              ? <p className="nathan-text"><a className="nathan-studio-link" href={consoleUrl} target="_blank" rel="noopener noreferrer">
                  {p.id === "nathan" ? "Open the parent Identity Studio" : "Open the " + p.name + " developer console"} ↗</a></p>
              : p.consoleHint ? <Prose>{p.consoleHint}</Prose> : null}
            <ol className="nathan-studio-list">{p.steps.map((s: string, i: number) => <li key={i}>{s}</li>)}</ol>
            <CopyField label="Callback URL" value={p.callbackUrl}
              description={p.responseMode === "form_post" ? "Apple posts the response to this URL." : "Paste this exact URL into the provider settings."} />
            <Prose>Scopes: {p.scopes.join(" ")}</Prose>
            <Prose>Email trust: {p.emailTrust}</Prose>
            {p.gotchas.length ? <ul className="nathan-studio-list">{p.gotchas.map((g: string, i: number) => <li key={i}>{g}</li>)}</ul> : null}
          </div>
        </Collapsible.Panel>
      </Collapsible.Root>
      <form className="nathan-stack" noValidate onSubmit={e => { e.preventDefault(); void save(); }}>
        {p.fields.map((field: any) => {
          const stored = p.secretsSet.includes(field.name);
          const placeholder = field.secret ? (stored ? "Stored and encrypted. Enter a new value to rotate." : "Paste " + field.label) : (field.hint || "");
          const id = "prov-" + p.id + "-" + field.name;
          return (
            <div key={field.name} className="nathan-stack">
              {field.checkbox
                ? <Checkbox label={field.label} checked={values[field.name] === "true"}
                    onCheckedChange={c => set(field.name, c === true ? "true" : "")} />
                : field.multiline
                ? <InputArea id={id} label={field.label} rows={6} value={values[field.name] ?? ""} placeholder={placeholder} spellCheck={false}
                    autoComplete="off" description={field.hint} onValueChange={v => set(field.name, v)} />
                : <Input id={id} label={field.label} type={field.secret ? "password" : "text"} value={values[field.name] ?? ""} placeholder={placeholder}
                    spellCheck={false} autoComplete={field.secret ? "new-password" : "off"} description={field.hint} onChange={e => set(field.name, e.target.value)} />}
              {field.file ? (
                <label className="nathan-text nathan-studio-muted">or choose the {field.file} file:{" "}
                  <input type="file" accept={field.file} onChange={async e => { const file = e.target.files?.[0]; if (file) set(field.name, await file.text()); }} />
                </label>
              ) : null}
            </div>
          );
        })}
        <Row>
          <Button type="submit" variant="primary" disabled={!p.canSaveInStudio}>{p.configured ? "Save / rotate credentials" : "Save credentials"}</Button>
          {p.enabled || p.unavailable
            ? <Button type="button" variant="secondary-destructive" onClick={() => void setEnabled(false)}>Disable</Button>
            : <Button type="button" variant="secondary" disabled={!p.configured} onClick={() => void setEnabled(true)}>Enable</Button>}
          <Button type="button" variant="secondary" disabled={!p.enabled} onClick={() => void test()}>Test sign-in</Button>
        </Row>
      </form>
      {testError ? <ErrorBanner error={testError} /> : null}
      {action.view}
    </Section>
  );
}
