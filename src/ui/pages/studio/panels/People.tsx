/** NATH-39 Studio: the read-only user directory, directory attributes (NATH-61), account admission and invitations (NATH-16), and the audit log. */
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import * as confirmations from "../confirmations.ts";
import { useState } from "react";
import { AreaField, DataTable, Form, Loaded, Panel, Prose, RefreshButton, Row, Section, SelectField, TextField, useAction, useFields, useLoad, when } from "../kit.tsx";

export function Users() {
  const users = useLoad(() => apiGet("/users"));
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <Panel title="Users" description={<Prose>Read-only directory of recent accounts. Passwords, credentials and session values are never returned.
      Give people access to applications under Roles and access.</Prose>}>
      <Section title="Recent accounts">
        <Loaded state={users}>{(d: any) => (
          <DataTable label="Users" empty="No accounts yet." rows={d.users}
            columns={[{ key: "email", label: "Email" }, { key: "name", label: "Name" },
              { key: "emailVerified", label: "Verified", render: r => r.emailVerified ? "Yes" : "No" },
              { key: "administrator", label: "Nathan access", render: r => r.owner ? "Owner" : r.administrator ? "Administrator" : "User" },
              { key: "blocked", label: "State", render: r => <Badge variant={r.blocked || r.deprovisioned ? "error" : "success"}>
                {r.deprovisioned ? "Deprovisioned" : r.blocked ? "Blocked" : "Active"}</Badge> },
              { key: "createdAt", label: "Created", render: r => when(r.createdAt) }, { key: "id", label: "User ID" },
              { key: "attributes", label: "", render: r => <Button size="sm" variant="secondary" onClick={() => setSelected(String(r.id))}>Attributes</Button> }]} />
        )}</Loaded>
        <Row><RefreshButton onClick={() => void users.reload()} label="Refresh users" /></Row>
      </Section>
      {selected ? <DirectoryAttributes userId={selected} onClose={() => setSelected(null)} /> : null}
      <LevelLadder />
    </Panel>
  );
}

type Attribute = { key: string; label: string };
const MANAGER_OR_IC = { "": "From the directory", true: "Manager", false: "Individual contributor" } as const;

/** NATH-61: one user's resolved attributes, every source's values, and Studio overrides. */
export function DirectoryAttributes({ userId, onClose }: { userId: string; onClose: () => void }) {
  const view = useLoad(() => apiGet("/directory/user", { id: userId }), [userId]);
  const action = useAction();
  const f = useFields({ key: "costCenter", value: "", isManager: "" as keyof typeof MANAGER_OR_IC });
  const set = (attributes: Record<string, unknown>) =>
    action.run(() => apiPost("/directory", { op: "set", userId, attributes }), { after: () => void view.reload() });
  return (
    <Section title="Directory attributes" description={<Prose>
      Values from directory connections (SCIM) and Studio overrides. An override wins over every source for that attribute; clear it to use the
      directory again. Attributes grant nothing by themselves. They are personal data: they never appear in tokens, the change feed or the audit log.
      Give the manager by email.</Prose>}>
      <Loaded state={view}>{(d: any) => (
        <div className="nathan-stack">
          <Prose>{d.user.email}{d.profile ? <> · {d.profile.isManager ? "Manager" : "Individual contributor"}
            {d.profile.isManagerSource === "reports" ? " (from direct reports)" : " (explicit)"} · {d.profile.directReports} direct reports</> : null}</Prose>
          <DataTable label="Resolved attributes" empty="No directory attributes." rows={d.profile ? d.catalog.filter((c: Attribute) => c.key !== "isManager").map((c: Attribute) => ({
            ...c, value: c.key === "manager" ? (d.profile.manager?.email ?? "") : c.key === "level" && d.profile.level
              ? d.profile.level + (d.profile.levelRank === null ? " (not on the ladder)" : " (rank " + d.profile.levelRank + ")") : (d.profile[c.key] ?? "")
          })) : []} columns={[{ key: "label", label: "Attribute" }, { key: "value", label: "Value" }]} />
          <DataTable label="Values by source" empty="No values from any source." rows={d.values}
            columns={[{ key: "key", label: "Attribute" }, { key: "source", label: "Source", render: r => <Badge variant={r.source === "studio" ? "info" : "neutral"}>{r.source}</Badge> },
              { key: "value", label: "Value" }, { key: "updatedAt", label: "Updated", render: r => when(r.updatedAt) },
              { key: "clear", label: "", render: r => r.source === "studio"
                ? <Button size="sm" variant="secondary" onClick={() => set({ [r.key]: null })}>Clear override</Button> : null }]} />
          <Form onSubmit={() => set({ [f.values.key]: f.values.value.trim() || null })}>
            <SelectField id="dir-key" label="Attribute" value={f.values.key} onChange={v => f.set("key", v)}
              options={Object.fromEntries(d.catalog.filter((c: Attribute) => c.key !== "isManager").map((c: Attribute) => [c.key, c.label]))} />
            <TextField label={f.values.key === "manager" ? "Manager's email" : "Value (empty clears the override)"} {...f.text("value")} />
            <Row><Button type="submit" variant="primary">Set override</Button></Row>
          </Form>
          <Form onSubmit={() => set({ isManager: f.values.isManager === "" ? null : f.values.isManager === "true" })}>
            <SelectField id="dir-manager" label="Manager or individual contributor" value={f.values.isManager} onChange={v => f.set("isManager", v)} options={MANAGER_OR_IC} />
            <Row><Button type="submit" variant="secondary">Save</Button></Row>
          </Form>
        </div>
      )}</Loaded>
      <Row><Button size="sm" variant="secondary" onClick={onClose}>Close</Button></Row>
      {action.view}
    </Section>
  );
}

/** NATH-61: the order of levels for range rules. */
export function DirectorySettings() {
  return <Panel title="Directory settings" description={<Prose>Configure the level ladder used by directory profiles and group rules.</Prose>}><LevelLadder /></Panel>;
}

function LevelLadder() {
  const settings = useLoad(() => apiGet("/directory/settings"));
  const action = useAction();
  const [draft, setDraft] = useState<string | null>(null);
  return (
    <Section title="Level ladder" description={<Prose>
      Orders levels from lowest to highest, one per line, so group rules can match ranges such as "IC5 and above". Matching ignores case.
      Levels not on the ladder have no rank.</Prose>}>
      <Loaded state={settings}>{(d: any) => {
        const levels = (draft ?? d.levels.join("\n")).split("\n").map((l: string) => l.trim()).filter(Boolean);
        return (
          <Form onSubmit={() => action.run(phrase => apiPost("/directory", { op: "ladder", levels, confirm: phrase }),
            { confirm: confirmations.directory.ladder(levels), after: () => { setDraft(null); void settings.reload(); } })}>
            <AreaField label="Levels, lowest first" rows={6} placeholder={"IC1\nIC2\nIC3"} value={draft ?? d.levels.join("\n")} onChange={setDraft} />
            <Row><Button type="submit" variant="primary">Save ladder</Button></Row>
          </Form>
        );
      }}</Loaded>
      {action.view}
    </Section>
  );
}

const MODES = { "invitation-only": "Invitation-only (recommended)", "self-service": "Self-service" } as const;

export function Admission({ onNoticeChange }: { onNoticeChange?: () => void }) {
  const view = useLoad(() => apiGet("/admission"));
  const action = useAction();
  const f = useFields({ mode: "invitation-only" as keyof typeof MODES, email: "", days: "7", revokeId: "", reissue: "" });
  const op = (body: Record<string, unknown>, confirm?: confirmations.Confirmation) =>
    action.run(phrase => apiPost("/admission", confirm?.phrase ? { ...body, confirm: phrase } : body),
      { confirm, after: () => { void view.reload(); onNoticeChange?.(); } });
  return (
    <Panel title="Account admission and invitations" description={<Prose>
      Decides who may <strong>create</strong> a Nathan account, by any sign-in method: password, social providers, enterprise SSO (SAML and OIDC)
      and SCIM just-in-time provisioning. <strong>Invitation-only</strong> (the default) creates an account only for an email address with an open
      invitation, and only when the sign-in method proved that address: a provider-verified email, or an address inside the verified domain of the
      SAML, OIDC or SCIM connection. A password sign-up uses the invitation only once its address is verified, and cannot sign in before that.
      <strong> Self-service</strong> lets anyone who can sign in create one. Admission grants no application access and no administrator rights.
      The installer's first administrator is always admitted.</Prose>}>
      <Section title="Admission mode">
        <Loaded state={view}>{(d: any) => (
          <div className="nathan-stack">
            {d.upgradeNotice ? (
              <div className="nathan-stack" role="status">
                <Prose>{d.upgradeNotice}</Prose>
                <Row><Button size="sm" variant="secondary" onClick={() => op({ op: "dismiss-upgrade-notice" })}>Dismiss</Button></Row>
              </div>
            ) : null}
            <Prose>Current mode: <strong>{d.mode}</strong>{d.updatedAt ? " (changed " + when(d.updatedAt) + ")" : ""}</Prose>
          </div>
        )}</Loaded>
        <Form onSubmit={() => op({ op: "mode", mode: f.values.mode }, confirmations.admission.mode(f.values.mode))}>
          <SelectField id="adm-mode" label="Admission mode" value={f.values.mode} onChange={v => f.set("mode", v)} options={MODES} />
          <Row><Button type="submit" variant="primary">Change admission mode</Button></Row>
        </Form>
      </Section>
      <Section title="Invite someone" description={<Prose>
        The invitation is bound to this exact email address, works once and expires. The person signs in with any enabled method using that address;
        a provider that does not verify the address cannot use it.</Prose>}>
        <Form onSubmit={() => op({ op: "invite", email: f.values.email.trim(), days: Number(f.values.days) })}>
          <TextField label="Email address" type="email" placeholder="new.person@example.com" {...f.text("email")} />
          <TextField label="Valid for (days, 1 to 30)" type="number" min={1} max={30} {...f.text("days")} />
          <Row><Button type="submit" variant="primary">Create invitation</Button></Row>
        </Form>
        <Loaded state={view}>{(d: any) => (
          <DataTable label="Invitations" empty="No invitations." rows={d.invitations}
            columns={[{ key: "email", label: "Email" }, { key: "state", label: "State" }, { key: "createdBy", label: "Created by" },
              { key: "expiresAt", label: "Expires", render: r => when(r.expiresAt) }, { key: "usedAt", label: "Used", render: r => when(r.usedAt) },
              { key: "actions", label: "", render: r => r.state === "pending"
                ? <Button size="sm" variant="secondary-destructive" onClick={() => op({ op: "revoke", id: String(r.id) }, confirmations.admission.revoke(String(r.id)))}>Revoke</Button> : null }]} />
        )}</Loaded>
        <Form onSubmit={() => { const id = f.values.revokeId.trim(); op({ op: "revoke", id }, confirmations.admission.revoke(id)); }}>
          <TextField label="Invitation ID to revoke" {...f.text("revokeId")} />
          <Row><Button type="submit" variant="secondary-destructive">Revoke invitation</Button></Row>
        </Form>
      </Section>
      <Section title="Reissue an invitation" description={<Prose>
        If someone created an unverified account for an address (for example a password sign-up they cannot verify), the real person cannot get that
        address. Reissuing removes that unverified account (only if it has no current session, no passkey and no social or SSO login, is not an
        administrator and is not managed by a directory) and invites the address again. Audited. A real invitee who signs in with a social provider
        that verifies the address replaces such an account automatically.</Prose>}>
        <Form onSubmit={() => { const email = f.values.reissue.trim().toLowerCase(); op({ op: "reissue", email }, confirmations.admission.reissue(email)); }}>
          <TextField label="Email address to reissue" type="email" {...f.text("reissue")} />
          <Row><Button type="submit" variant="secondary-destructive">Remove unverified account and reissue invitation</Button></Row>
        </Form>
      </Section>
      {action.view}
    </Panel>
  );
}

const outcomeVariant = (o: string) =>
  /^(succeeded|applied)$/.test(o) ? "success" : /^(failed|refused|denied|rejected)$/.test(o) ? "error" : "neutral";

export function Audit() {
  const audit = useLoad(() => apiGet("/audit"));
  return (
    <Panel title="Security audit" description={<Prose>The latest 75 privileged operations, newest first. Every Studio write is recorded with its outcome.</Prose>}>
      <Section title="Recent events">
        <Loaded state={audit}>{(d: any) => (
          <DataTable label="Audit events" empty="No audit events." rows={d.events}
            columns={[{ key: "created_at", label: "When", render: r => when(r.created_at) }, { key: "action", label: "Action" },
              { key: "outcome", label: "Outcome", render: r => <Badge variant={outcomeVariant(String(r.outcome))}>{String(r.outcome)}</Badge> },
              { key: "target", label: "Target" }, { key: "actor", label: "Actor" }]} />
        )}</Loaded>
        <Row><RefreshButton onClick={() => void audit.reload()} label="Refresh security audit" /></Row>
      </Section>
    </Panel>
  );
}
