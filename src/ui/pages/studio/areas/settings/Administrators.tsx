/**
 * Settings › Administrators: who can sign in to Studio.
 *
 * The first page built on the shared kit, as the pattern for the rest: a ResourceList with the
 * action on the row (no form that asks for a user ID), a person chosen with a picker, a short
 * Wizard that ends with the one-time enrollment code, and a toast for the result. The calls,
 * confirmation phrases and audit are those of the panel this replaces (NATH-39, NATH-51).
 */
import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../../api.ts";
import * as confirmations from "../../confirmations.ts";
import {
  Notice, Panel, PersonPicker, Prose, ResourceList, SecretOnce, Section, Wizard, carriesSecret, toast, useAction, useLoad, when,
  type PickedPerson
} from "../../kit.tsx";
import { routeHref } from "../../routing.ts";

interface AdminRow { id: string; email: string; owner: boolean; enabled: boolean; state: string; grantedBy: string | null; createdAt: number | string | null }

/** The installer's first administrator, then every grant. */
export function adminRows(data: any): AdminRow[] {
  const rows: AdminRow[] = [];

  if (data?.owner?.id) rows.push({ id: String(data.owner.id), email: String(data.owner.email ?? ""), owner: true, enabled: true,
    state: String(data.owner.state ?? ""), grantedBy: null, createdAt: null });

  for (const g of data?.grants ?? []) rows.push({ id: String(g.id), email: String(g.email ?? ""), owner: false, enabled: Boolean(g.enabled),
    state: g.enabled ? "Enabled" : "Revoked", grantedBy: g.grantedBy ? String(g.grantedBy) : null, createdAt: g.createdAt ?? g.created_at ?? null });

  return rows;
}

export function Administrators({ classCheck = false }: { classCheck?: boolean }) {
  const admins = useLoad(() => apiGet("/admins"));
  const action = useAction();
  const [adding, setAdding] = useState(false);
  const reload = () => { void admins.reload(); };

  const revoke = (row: AdminRow) => action.run(confirm => apiPost("/admins/revoke", { id: row.id, confirm }),
    { confirm: confirmations.admins.revoke(row.id), message: "Administrator revoked: " + row.email, after: reload });

  return (
    <Panel title="Administrators and recovery" description={<Prose>
      The first administrator is bound to the Cloudflare installer's verified email and can never be revoked from this screen. Additional admins
      require an existing email-verified Nathan account, explicit approval, enrolled authenticators, and verification under this installation’s security policy. If a shared issuer has switched from passkey-or-TOTP to passkey-only, have the user enroll a passkey before granting access.
      A grant signs the user out everywhere. When the Nathan upstream can reach the account, it also removes their passkeys and authenticator apps
      and shows a one-time enrollment code once: hand it over in person, and they enter it on their Security page before enrolling again.</Prose>}>
      <Section title="Administrators">
        <ResourceList<AdminRow> label="Administrators" rows={admins.data ? adminRows(admins.data) : undefined} error={admins.error}
          rowKey={r => (r.owner ? "owner:" : "grant:") + r.id} rowLabel={r => r.email}
          filter={(r, q) => (r.email + " " + r.id).toLowerCase().includes(q)} searchPlaceholder="Email or user ID"
          rowHref={r => routeHref({ area: "people", page: "directory", id: r.id })}
          columns={[
            { key: "email", label: "Administrator" },
            { key: "role", label: "Role", render: r => r.owner ? <Badge variant="info">First administrator</Badge> : "Administrator" },
            { key: "state", label: "State", render: r => r.owner ? r.state || "—"
              : <Badge variant={r.enabled ? "success" : "neutral"}>{r.state}</Badge> },
            { key: "createdAt", label: "Granted", render: r => r.owner ? "At installation" : when(r.createdAt) },
            { key: "grantedBy", label: "Granted by" }
          ]}
          rowMenu={r => [
            { label: "Open in the directory", href: routeHref({ area: "people", page: "directory", id: r.id }) },
            !r.owner && r.enabled && { label: "Revoke administrator and sessions", destructive: true, onSelect: () => void revoke(r) }
          ]}
          actions={<>
            <Button variant="primary" onClick={() => setAdding(true)}>Add an administrator</Button>
            <Button variant="secondary" onClick={reload}>Refresh</Button>
          </>}
          empty={{ title: "No administrators recorded", description: "The installer's first administrator appears here once setup is complete.",
            action: <Button variant="primary" onClick={() => setAdding(true)}>Add an administrator</Button> }} />
        {action.view}
      </Section>
      <AddAdministrator open={adding} classCheck={classCheck} onClose={created => {
        setAdding(false);

        if (created) reload();
      }} />
    </Panel>
  );
}

function AddAdministrator({ open, classCheck, onClose }: { open: boolean; classCheck: boolean; onClose: (created: boolean) => void }) {
  const [person, setPerson] = useState<PickedPerson | null>(null);
  const email = person?.email.trim().toLowerCase() ?? "";
  // The review step is the human check: it states the consequence, and agreeing sends the exact phrase.
  const confirmation = confirmations.admins.grant(email, classCheck);
  const close = (created: boolean) => { setPerson(null); onClose(created); };

  return (
    <Wizard open={open} title="Add an administrator" submitLabel={confirmation.confirmLabel} resultTitle="Administrator granted" onClose={close}
      steps={[
        { id: "person", title: "Choose the person", valid: Boolean(person),
          description: "They need a Nathan account with a verified email address.",
          render: () => <PersonPicker label="Person" required value={person} onChange={setPerson}
            description="Search the directory by name or email. Someone who has no account yet needs an invitation first." /> },
        { id: "review", title: "Review",
          render: () => <Notice title={confirmation.title} tone="alert">{confirmation.question} They are signed out everywhere and
            sign in again with their authenticators before they can use Studio.</Notice> }
      ]}
      onSubmit={async () => {
        const result = await apiPost<any>("/admins/grant", { email, confirm: confirmation.phrase });
        toast.success("Administrator granted: " + email);

        return result;
      }}
      result={result => carriesSecret(result)
        ? <SecretOnce value={{ enrollmentCode: result.enrollmentCode }} onDone={() => close(true)} />
        : <Prose><strong>{email}</strong> can use Studio after signing in and verifying with their authenticators. Nothing else is needed from you.</Prose>} />
  );
}
