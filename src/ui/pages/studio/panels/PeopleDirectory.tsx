/**
 * NATH-67 Studio: the people directory's settings. Whether members can use /people, who is in it,
 * which optional fields members see, celebrations and the new-hire window. Saving needs the typed
 * confirmation; the server validates and audits it (src/auth/people/service.ts).
 */
import { useEffect, useState } from "react";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import * as confirmations from "../confirmations.ts";
import { CheckField, Form, Loaded, Panel, Prose, Row, Section, SelectField, TextField, useAction, useLoad } from "../kit.tsx";

type Settings = {
  enabled: boolean; population: "directory" | "everyone"; visible: string[]; birthdays: boolean; anniversaries: boolean; newHireDays: number;
  fields: { field: string; label: string }[]; counts: { directory: number; everyone: number; photos: number };
};
const POPULATION = { directory: "People with HR directory data (recommended)", everyone: "Every active account" } as const;
const SENSITIVE = new Set(["email", "phone", "costCenter", "employeeNumber"]);

function SettingsForm({ s, reload }: { s: Settings; reload: () => void }) {
  const [draft, setDraft] = useState(s);
  useEffect(() => setDraft(s), [s]);
  const action = useAction();
  const toggle = (field: string, on: boolean) => setDraft(d => ({ ...d, visible: on ? [...d.visible, field] : d.visible.filter(f => f !== field) }));
  const save = () => action.run(phrase => apiPost("/people/settings", {
    enabled: draft.enabled, population: draft.population, visible: draft.visible, birthdays: draft.birthdays,
    anniversaries: draft.anniversaries, newHireDays: draft.newHireDays, confirm: phrase
  }), { confirm: confirmations.peopleDirectory.settings(draft.enabled, draft.population, draft.visible), after: reload });
  return (
    <Form onSubmit={() => void save()}>
      <Section title="Access" description={<Prose>
        Members sign in and open <a href="/people">/people</a>. Only people in the directory (and administrators) can look, and they see only
        each other. Blocked and deprovisioned accounts never appear.</Prose>}>
        <CheckField label="Turn on the people directory" checked={draft.enabled} onChange={v => setDraft(d => ({ ...d, enabled: v }))} />
        <SelectField id="people-population" label="Who is in the directory" value={draft.population}
          onChange={v => setDraft(d => ({ ...d, population: v }))} options={POPULATION}
          description={<>{s.counts.directory} with HR data · {s.counts.everyone} active accounts. "Every active account" suits an instance used only by staff;
            on a shared or customer-facing instance it shows every sign-up to every other.</>} />
      </Section>
      <Section title="What members see" description={<Prose>
        Name, title, department, manager and direct reports always show. Choose the rest. Hidden fields are never sent to members' browsers.</Prose>}>
        <div className="nathan-people-form-grid">
          {s.fields.map(f => <CheckField key={f.field} label={f.label + (SENSITIVE.has(f.field) ? " (sensitive)" : "")}
            checked={draft.visible.includes(f.field)} onChange={v => toggle(f.field, v)} />)}
        </div>
      </Section>
      <Section title="Celebrations and new hires" description={<Prose>
        Birthdays are opt-in: each person chooses to share a month and day. Anniversaries and new hires use the start date from your HR directory
        (SCIM <code>urn:nathan:scim:1.0:User:startDate</code>, or a People profile → Manage directory attributes), and need Start date to be visible.</Prose>}>
        <CheckField label="Show birthdays people chose to share" checked={draft.birthdays} onChange={v => setDraft(d => ({ ...d, birthdays: v }))} />
        <CheckField label="Show work anniversaries" checked={draft.anniversaries} onChange={v => setDraft(d => ({ ...d, anniversaries: v }))} />
        <TextField label="Show new hires for (days, 0 turns it off)" type="number" min={0} max={365} value={String(draft.newHireDays)}
          onChange={v => setDraft(d => ({ ...d, newHireDays: Math.max(0, Math.min(365, Math.floor(Number(v) || 0))) }))} />
      </Section>
      <Row>
        <Button type="submit" variant="primary">Save settings</Button>
        <LinkButton href="/people" variant="secondary">Open the directory</LinkButton>
      </Row>
      {action.view}
      <Prose>{s.counts.photos} {s.counts.photos === 1 ? "member has" : "members have"} a photo.</Prose>
    </Form>
  );
}

export function PeopleDirectory() {
  const settings = useLoad(() => apiGet<Settings>("/people/settings"));
  return (
    <Panel title="Member directory settings" description={<Prose>
      A Pingboard-style directory for your organization: profiles, an org chart from manager links, status, who's out and celebrations.
      HR fields come from your directory connections; members edit only their photo, pronouns, contact details, bio, skills, status and time off.</Prose>}>
      <Loaded state={settings}>{s => <SettingsForm s={s} reload={() => void settings.reload()} />}</Loaded>
    </Panel>
  );
}
