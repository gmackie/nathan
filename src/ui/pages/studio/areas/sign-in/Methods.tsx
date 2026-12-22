import { Badge } from "@cloudflare/kumo/components/badge";
import { apiGet } from "../../api.ts";
import { Code, EmptyState, Loaded, Panel, Prose, RecordPage, RefreshButton, ResourceList, Section, useLoad, when } from "../../kit.tsx";
import { ProviderSettings } from "../../panels/Providers.tsx";
import { SecurityPolicy } from "../../panels/Overview.tsx";
import { RecordActivity } from "../activity/RecordActivity.tsx";
import { signInHref } from "./links.ts";

interface ProviderSummary {
  id: string;
  name: string;
  configured: boolean;
  enabled: boolean;
  unavailable?: unknown;
  testedAt?: string | number | null;
}

const loadProviders = () => apiGet<{ providers: ProviderSummary[] }>("/providers");

const state = (provider: ProviderSummary) => provider.unavailable
  ? { label: "Unavailable", variant: "warning" as const }
  : provider.enabled ? { label: "Enabled", variant: "success" as const }
    : { label: provider.configured ? "Disabled" : "Not configured", variant: "neutral" as const };

export async function findProviders() {
  return (await loadProviders()).providers.map(provider => ({ id: provider.id, title: provider.name, href: signInHref("methods", provider.id) }));
}

export function Methods() {
  const providers = useLoad(loadProviders);

  return <Panel title="Sign-in methods">
    <Section title="Social providers">
      <ResourceList label="Social providers" rows={providers.data?.providers} error={providers.error}
        rowKey={provider => provider.id} rowHref={provider => signInHref("methods", provider.id)}
        filter={(provider, query) => `${provider.name} ${provider.id}`.toLowerCase().includes(query)}
        actions={<RefreshButton onClick={() => void providers.reload()} />}
        empty={{ title: "No providers available" }} columns={[
          { key: "name", label: "Provider" },
          { key: "status", label: "Status", render: provider => <Badge variant={state(provider).variant}>{state(provider).label}</Badge> },
          { key: "testedAt", label: "Last successful test", render: provider => when(provider.testedAt) }
        ]} />
    </Section>
    <Section title="Email sign-in codes">
      <Prose>Enable <Code>ENABLE_EMAIL_OTP</Code> on the identity Worker and configure a Resend sender to offer email codes on hosted sign-in pages.</Prose>
    </Section>
    <SecurityPolicy />
  </Panel>;
}

export function ProviderRecord({ id, tab }: { id: string; tab: string | null }) {
  const list = useLoad(loadProviders);
  const provider = list.data?.providers.find(p => p.id === id);

  return <RecordPage route={{ area: "sign-in", page: "methods", id }} tab={tab}
    breadcrumbs={[{ label: "Sign-in methods", href: signInHref("methods") }]}
    title={provider?.name ?? id} status={provider ? state(provider) : undefined}
    tabs={provider ? [
      { id: "settings", label: "Settings", render: () => <ProviderSettings p={provider} reload={() => void list.reload()} /> },
      { id: "activity", label: "Activity", render: () => <RecordActivity id={id} /> }
    ] : undefined}>
    <Loaded state={list}>{() => provider
      ? null
      : <EmptyState title="Unknown provider" />}</Loaded>
  </RecordPage>;
}
