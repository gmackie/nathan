import { useState } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import { apiPost } from "../../api.ts";
import { tokens as confirmations } from "../../confirmations.ts";
import { Code, CopyField, Form, Prose, ResourceList, Row, Section, SelectField, TextField, useAction, useFields } from "../../kit.tsx";
import { ClientChooser } from "./Clients.tsx";
import { clientHref, displayName, enabledStatus, type Audience } from "./model.ts";

const KINDS = { machine: "Machine (service)", agent: "Agent" } as const;

export function ApiResources({ id, audiences, after }: { id: string; audiences: Audience[]; after: () => void }) {
  const [draft, setDraft] = useState<string | null>(null);
  const [selected, select] = useState<string | null>(null);
  const [linking, setLinking] = useState<Audience | null>(null);
  const [machine, setMachine] = useState<Audience | null>(null);
  const action = useAction();
  const current = audiences.find(row => row.identifier === selected);

  const register = () => {
    const identifier = draft?.trim();

    if (!identifier) return;
    void action.run(() => apiPost("/tokens", { op: "audience.register", identifier, app: id, keepOwner: true }), {
      message: "Audience registered", after: () => { setDraft(null); select(identifier); after(); }
    });
  };

  return <>
    <Section title="API audiences">
      <ResourceList label="API audiences" rows={audiences} rowKey={row => row.identifier} onRowClick={row => select(row.identifier)}
        filter={(row, query) => row.identifier.toLowerCase().includes(query)}
        actions={<Button variant="primary" onClick={() => setDraft("")}>Register audience</Button>}
        columns={[
          { key: "identifier", label: "Audience" }, { key: "accessTokenTtl", label: "Token lifetime (seconds)" },
          { key: "clients", label: "Allowed clients", render: row => row.clients.length },
          { key: "disabled", label: "Status", render: row => <Badge variant={enabledStatus(!row.disabled).variant}>{enabledStatus(!row.disabled).label}</Badge> }
        ]} rowMenu={row => [
          { label: "Allow existing client", onSelect: () => { select(row.identifier); setLinking(row); } },
          { label: "Create machine or agent client", disabled: row.disabled, onSelect: () => { select(row.identifier); setMachine(row); } },
          { label: "Remove audience", destructive: true, onSelect: () => void action.run(confirm => apiPost("/tokens", { op: "audience.remove", identifier: row.identifier, confirm }),
            { confirm: confirmations.audienceRemove(row.identifier), message: "Audience removed", after }) }
        ]} empty={{ title: "No API audiences" }} />
      {draft !== null ? <Form onSubmit={register}>
        <TextField label="Audience identifier (exact HTTPS URL)" value={draft} onChange={setDraft} placeholder="https://app.example.com/api" />
        <Row><Button type="submit" variant="primary" disabled={!draft.trim()}>Save audience</Button>
          <Button type="button" variant="secondary" onClick={() => setDraft(null)}>Cancel</Button></Row>
      </Form> : null}
      {action.view}
    </Section>
    {current ? <Section title="Allowed clients">
      <CopyField label="Audience identifier" value={current.identifier} />
      <ResourceList label="Clients allowed to request this audience" rows={current.clients} rowKey={row => row.id} rowHref={row => clientHref(row.id)}
        actions={<Button variant="secondary" onClick={() => setLinking(current)}>Allow client</Button>}
        columns={[{ key: "name", label: "Client", render: displayName }, { key: "id", label: "Client ID" }, { key: "application", label: "Application" }]}
        rowMenu={row => [{ label: "Remove audience access", destructive: true, onSelect: () => void action.run(() => apiPost("/tokens", {
          op: "audience.unlink", identifier: current.identifier, clientId: row.id
        }), { confirm: { title: "Disallow client", destructive: true, question: `Stop ${displayName(row)} from requesting ${current.identifier}?` },
          message: "Audience access removed", after }) }]}
        empty={{ title: "No allowed clients" }} />
    </Section> : null}
    {linking ? <ClientChooser title="Allow client to request this audience" excluded={linking.clients.map(c => c.id)}
      choose={async c => { await apiPost("/tokens", { op: "audience.link", identifier: linking.identifier, clientId: c.id }); after(); }}
      close={() => setLinking(null)} /> : null}
    {machine ? <MachineClient key={machine.identifier} audience={machine.identifier} close={() => setMachine(null)} after={after} /> : null}
  </>;
}

function MachineClient({ audience, close, after }: { audience: string; close: () => void; after: () => void }) {
  const f = useFields<{ name: string; kind: keyof typeof KINDS }>({ name: "", kind: "machine" });
  const action = useAction();

  const create = () => {
    const name = f.values.name.trim();

    if (!name) return;
    const confirmation = confirmations.machine(name, audience);
    void action.run(confirm => apiPost("/tokens", { op: "machine.create", name, audience, kind: f.values.kind, startDisabled: true, confirm }), {
      confirm: { ...confirmation, question: confirmation.question + " It starts disabled." },
      secret: true, message: "API client created (disabled)", after
    });
  };

  return <Section title="Create machine or agent client">
    <Prose>Audience <Code>{audience}</Code>. The client requests tokens using <Code>client_credentials</Code> and <Code>nathan:api</Code>.</Prose>
    {action.outcome.kind !== "ok" ? <Form onSubmit={create}>
      <TextField label="Client name" {...f.text("name")} />
      <SelectField label="Principal kind" value={f.values.kind} onChange={kind => f.set("kind", kind)} options={KINDS} />
      <Row><Button type="submit" variant="primary" disabled={!f.values.name.trim() || action.outcome.kind === "busy"}>Create client</Button>
        <Button type="button" variant="secondary" onClick={close} disabled={action.outcome.kind === "busy"}>Close</Button></Row>
    </Form> : null}
    {action.view}
  </Section>;
}
