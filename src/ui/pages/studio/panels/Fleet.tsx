import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import { DataTable, Form, Loaded, Panel, Prose, Row, Section, TextField, useAction, useFields, useLoad, when } from "../kit.tsx";

export function Fleet() {
  const fields = useFields({ childIssuer: "" });
  const view = useLoad(() => apiGet("/fleet/invitations"));
  const action = useAction();
  return <Panel title="Fleet enrollment">
    <Loaded state={view}>{data => <Section title="Enrollment invitations">
      <Prose>Parent issuer: {data.parentIssuer}. Invitations expire in ten minutes. A child owner must separately consent to management.</Prose>
      <Form onSubmit={() => {
        const childIssuer = fields.values.childIssuer.trim();
        void action.run(() => apiPost("/fleet/invitations", { childIssuer }), {
          secret: true, confirm: { title: "Issue enrollment invitation", question: `Create an invitation from ${data.parentIssuer} for ${childIssuer}?` },
          after: () => view.reload(),
        });
      }}>
        <TextField label="Child issuer" type="url" placeholder="https://login.example.com/api/auth" {...fields.text("childIssuer")} />
        <Row><Button type="submit" variant="primary">Issue invitation</Button></Row>
      </Form>
      <DataTable label="Enrollment invitations" rows={data.invitations} empty="No enrollment invitations." columns={[
        { key: "childIssuer", label: "Child issuer" }, { key: "state", label: "State" }, { key: "expiresAt", label: "Expires", render: r => when(r.expiresAt) },
        { key: "fingerprint", label: "Parent key fingerprint" },
        { key: "cancel", label: "Actions", render: r => r.state === "pending" ? <Button size="sm" variant="secondary" onClick={() =>
          void action.run(() => apiPost("/fleet/invitations/cancel", { id: r.id, childIssuer: r.childIssuer }), {
            confirm: { title: "Cancel invitation", question: `Invalidate the invitation for ${r.childIssuer}?`, destructive: true },
            after: () => view.reload(),
          })}>Cancel</Button> : null },
      ]} />
    </Section>}</Loaded>
    {action.view}
  </Panel>;
}
