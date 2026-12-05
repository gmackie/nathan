import { useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { apiGet, apiPost } from "../api.ts";
import { AreaField, CheckField, DataTable, Form, Loaded, Panel, Prose, Row, Section, useAction, useLoad, when } from "../kit.tsx";

const path = "/fleet/child";
const labels = {
  "fleet:read": "Read health and aggregate counts",
  "fleet:admin.roles": "Manage ordinary application role grants",
  "fleet:admin.apps": "Manage application registrations",
  "fleet:admin.users": "Manage ordinary users",
  federation: "Allow the parent as a sign-in provider"
};
type Preview = { id: string; parentIssuer: string; childIssuer: string; fingerprint: string; expiresAt: number };

export function ChildConsent() {
  const view = useLoad(() => apiGet(path + "/consents"));
  const action = useAction();
  const [text, setText] = useState("");
  const [review, setReview] = useState<{ offer: unknown; preview: Preview } | null>(null);
  const [choices, setChoices] = useState<string[]>([]);
  const clear = () => { setText(""); setReview(null); setChoices([]); };
  return <Panel title="Parent connection">
    <Loaded state={view}>{data => <Section title="Review an invitation">
      {!data.parentIssuer ? <Prose>This child has no configured parent service.</Prose> : review ? <Form onSubmit={() => {
        const { preview, offer } = review;
        void action.run(() => apiPost(path + "/consents", { offer, capabilities: choices }), {
          confirm: { title: "Record local consent", question: `Allow ${preview.parentIssuer} to request ${choices.join(", ")} on ${preview.childIssuer} with key ${preview.fingerprint}?` },
          message: "Consent recorded. Pairing awaits parent acknowledgment.",
          after: () => { clear(); return view.reload(); }
        });
      }}>
        <Prose>Parent: {review.preview.parentIssuer}<br />Child: {review.preview.childIssuer}<br />Verified parent key: {review.preview.fingerprint}<br />Expires: {when(review.preview.expiresAt)}</Prose>
        {Object.entries(labels).map(([value, label]) => <CheckField key={value} label={label} checked={choices.includes(value)}
          onChange={on => setChoices(previous => on ? [...previous, value] : previous.filter(x => x !== value))} />)}
        <Row><Button type="submit" variant="primary" disabled={!choices.length}>Record consent</Button>
          <Button type="button" variant="secondary" onClick={() => { clear(); action.clear(); }}>Discard</Button></Row>
      </Form> : <Form onSubmit={() => {
        void action.run(async () => {
          let offer: unknown;
          try { offer = JSON.parse(text); } catch { throw Error("Paste the complete JSON invitation from the parent Studio."); }
          const preview = await apiPost<Preview>(path + "/preview", offer);
          setReview({ offer, preview }); setText(""); setChoices([]);
          return { verified: true };
        }, { message: "Parent key verified. Select the permissions to approve." });
      }}>
        <Prose>Expected parent: {data.parentIssuer}<br />This child: {data.childIssuer}</Prose>
        <AreaField label="One-time parent invitation" value={text} onChange={setText} />
        <Row><Button type="submit" variant="primary" disabled={!text.trim()}>Verify invitation</Button></Row>
      </Form>}
      <DataTable label="Local consents" empty="No local consents." rows={data.consents} columns={[
        { key: "parentIssuer", label: "Parent" }, { key: "capabilities", label: "Permissions", render: row => row.capabilities.join(", ") },
        { key: "state", label: "State" }, { key: "expiresAt", label: "Expires", render: row => when(row.expiresAt) },
        { key: "withdraw", label: "Actions", render: row => row.state === "awaiting_parent_acknowledgment" ? <Button size="sm" variant="secondary" onClick={() =>
          void action.run(() => apiPost(path + "/withdraw", { id: row.id }), {
            confirm: { title: "Withdraw consent", question: `Withdraw local consent for ${row.parentIssuer} and invitation ${row.id}?`, destructive: true },
            after: () => view.reload()
          })}>Withdraw</Button> : null }
      ]} />
    </Section>}</Loaded>
    {action.view}
  </Panel>;
}
