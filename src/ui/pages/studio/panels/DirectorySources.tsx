import { LinkButton } from "@cloudflare/kumo/components/button";
import { apiGet } from "../api.ts";
import { DataTable, Loaded, Panel, Prose, Row, Section, useLoad } from "../kit.tsx";

export function DirectorySources() {
  const settings = useLoad(() => apiGet<{ levels: string[]; sources: { kind: string; id: string; priority: number }[]; defaultPriority: number }>("/directory/settings"));
  return <Panel title="Directory sources" description={<Prose>See how work profiles, group membership, and sign-in connections come together.</Prose>}>
    <div className="nathan-workspace-source-grid">
      <Section title="Directory connections"><Prose>SCIM connections supply directory attributes and source-managed memberships. Review mappings and lifecycle changes in their connection.</Prose>
        <Row><LinkButton href="#/scim" variant="secondary">Manage SCIM directories</LinkButton></Row></Section>
      <Section title="Group rules and ownership"><Prose>Nathan resolves rules, explicit exceptions, and generated groups. Group owners review held membership changes and attest their groups.</Prose>
        <Row><LinkButton href="#/groups" variant="secondary">Open groups</LinkButton></Row></Section>
      <Section title="Sign-in and federation"><Prose>Sign-in connections establish identity. Application roles and group grants determine access separately.</Prose>
        <Row><LinkButton href="#/providers" variant="secondary">Social providers</LinkButton><LinkButton href="#/sso" variant="secondary">Enterprise SSO</LinkButton></Row></Section>
    </div>
    <Section title="Attribute authority" description={<Prose>Studio overrides win per attribute. Otherwise, the configured source priority chooses the resolved value; lower numbers win. Inspect a person's profile to see its source values.</Prose>}>
      <Loaded state={settings}>{d => <>
        <DataTable label="Configured directory source priorities" empty="No explicit source priorities. Connected adapters use the default priority."
          rows={d.sources} rowKey={r => r.kind + ":" + r.id} columns={[
            { key: "kind", label: "Source" }, { key: "id", label: "Connection" }, { key: "priority", label: "Priority" }
          ]} />
        <Prose>Default priority: {d.defaultPriority}. {d.levels.length ? d.levels.length + " levels configured." : "No level ladder configured."}</Prose>
      </>}</Loaded>
      <Row><LinkButton href="#/directory-settings" variant="secondary">Directory settings</LinkButton><LinkButton href="#/people" variant="secondary">Find a profile</LinkButton></Row>
    </Section>
  </Panel>;
}
