/**
 * Home, the page Studio opens on: what needs attention, where to start, and the administrator's
 * own setup. It reads only what other pages already read (groups, providers, SAML, the admission
 * notice, the bootstrap status); see ./attention.ts.
 */
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { AppWindow } from "@phosphor-icons/react/dist/ssr/AppWindow";
import { ArrowsClockwise } from "@phosphor-icons/react/dist/ssr/ArrowsClockwise";
import { CheckCircle } from "@phosphor-icons/react/dist/ssr/CheckCircle";
import { Envelope } from "@phosphor-icons/react/dist/ssr/Envelope";
import { MagnifyingGlass } from "@phosphor-icons/react/dist/ssr/MagnifyingGlass";
import { Plug } from "@phosphor-icons/react/dist/ssr/Plug";
import { User } from "@phosphor-icons/react/dist/ssr/User";
import type { Icon } from "@phosphor-icons/react";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../../../icon-defaults.ts";
import { ApiError, apiGet } from "../../api.ts";
import { EmptyState, ErrorBanner, Panel, Prose, RefreshButton, Row, Section, useLoad } from "../../kit.tsx";
import { routeHref } from "../../routing.ts";
import { ALL_APPLICATIONS, applicationHref } from "../applications/model.ts";
import { attentionItems, type AttentionItem } from "./attention.ts";

const TONE: Record<AttentionItem["tone"], { variant: "error" | "warning" | "info"; label: string }> = {
  error: { variant: "error", label: "Action needed" }, warning: { variant: "warning", label: "Review" }, info: { variant: "info", label: "For your information" }
};

/** The five things an administrator most often comes to do. */
export const START_HERE: readonly { label: string; detail: string; href: string; icon: Icon }[] = [
  { label: "Add an application", detail: "Register an application policy and choose an integration.", href: applicationHref(ALL_APPLICATIONS), icon: AppWindow },
  { label: "Invite someone", detail: "Create an invitation for one email address.", href: routeHref({ area: "people", page: "invitations" }), icon: Envelope },
  { label: "Add an MCP server", detail: "Let MCP clients sign in and ask for consent through Nathan.", href: routeHref({ area: "mcp", page: "servers" }), icon: Plug },
  { label: "Connect a directory", detail: "Provision people and groups from your identity provider with SCIM.", href: routeHref({ area: "sign-in", page: "scim" }), icon: ArrowsClockwise },
  { label: "Find a person", detail: "Open someone's profile, groups and reporting line.", href: routeHref({ area: "people", page: "directory" }), icon: User }
];

export function HomePage({ email, notice, openPalette }: { email: string; notice: string | null; openPalette: () => void }) {
  const bootstrap = useLoad(() => apiGet("/bootstrap"));
  const groups = useLoad(() => apiGet("/groups"));
  const providers = useLoad(() => apiGet("/providers"));
  const saml = useLoad(() => apiGet("/saml"));
  const samlIdp = useLoad(() => apiGet("/saml-idp"));
  const sources = [bootstrap, groups, providers, saml, samlIdp];
  const checking = sources.some(s => s.loading && s.data === undefined && !s.error);
  const errors = sources.map(s => s.error).filter((e): e is Error => Boolean(e));
  // One banner for a problem with the session itself; a check that merely failed is counted.
  const blocking = errors.find(e => e instanceof ApiError && ["step_up_required", "enrollment_incomplete", "unauthenticated", "network"].includes(e.code));
  const items = attentionItems({ bootstrap: bootstrap.data, groups: groups.data, providers: providers.data, saml: saml.data,
    samlIdp: samlIdp.data, admissionNotice: notice });
  const reload = () => { for (const s of sources) void s.reload(); };
  const b = bootstrap.data;

  return (
    <Panel title="Home" description={<Prose>Signed in as <strong>{email}</strong>.</Prose>}>
      <Section title="Needs attention">
        {blocking ? <div role="alert"><ErrorBanner error={blocking} /></div> : null}
        {items.length ? (
          <ul className="nathan-home-attention" aria-label="Needs attention">
            {items.map(item => (
              <li key={item.key}>
                <Badge variant={TONE[item.tone].variant}>{TONE[item.tone].label}</Badge>
                <span className="nathan-home-attention-copy"><strong>{item.title}</strong><small className="nathan-studio-muted">{item.detail}</small></span>
                <LinkButton href={item.href} variant="secondary" size="sm">{item.action}</LinkButton>
              </li>
            ))}
          </ul>
        ) : checking ? <p className="nathan-text nathan-studio-muted" role="status">Checking groups, sign-in providers and certificates…</p>
          : blocking ? null
            : <EmptyState title="Nothing needs attention" icon={<CheckCircle size={32} weight={ICON_WEIGHT} {...iconA11y()} />}
              description="No frozen groups, no unavailable sign-in providers and no certificate warnings." />}
        <Row>
          <RefreshButton onClick={reload} label="Check again" />
          {!blocking && errors.length ? <span className="nathan-text nathan-studio-muted" role="status">
            {errors.length === 1 ? "One check" : errors.length + " checks"} could not be loaded.</span> : null}
        </Row>
      </Section>

      <Section title="Start here">
        <ul className="nathan-home-start">
          {START_HERE.map(start => (
            <li key={start.href}>
              <a className="nathan-home-start-link" href={start.href}>
                <start.icon size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />
                <span><strong>{start.label}</strong><small className="nathan-studio-muted">{start.detail}</small></span>
              </a>
            </li>
          ))}
        </ul>
        <Row>
          <Button variant="secondary" size="sm" onClick={openPalette} icon={<MagnifyingGlass size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y()} />}>
            Search or jump anywhere</Button>
          <span className="nathan-text nathan-studio-muted">⌘ K or Ctrl K from any page.</span>
        </Row>
      </Section>

      <Section title="Your administrator setup">
        {b ? (
          <dl className="nathan-studio-facts" aria-label="Your administrator setup">
            <div><dt>Installation</dt><dd>{b.configured ? String(b.state) : "Not initialized"}</dd></div>
            <div><dt>Passkeys enrolled</dt><dd>{Number(b.passkeys ?? 0)}</dd></div>
            <div><dt>Authenticator app</dt><dd>{b.totpVerified ? "Verified" : "Not set up"}</dd></div>
            <div><dt>Meets the security policy</dt><dd><Badge variant={b.ready ? "success" : "warning"}>{b.ready ? "Yes" : "Not yet"}</Badge></dd></div>
          </dl>
        ) : bootstrap.error && bootstrap.error !== blocking ? <div role="alert"><ErrorBanner error={bootstrap.error} /></div>
          : !bootstrap.error ? <p className="nathan-text nathan-studio-muted" role="status">Loading…</p> : null}
        {b?.warning ? <Prose><span className="nathan-studio-muted">{String(b.warning)}</span></Prose> : null}
        <Row>
          <LinkButton href="/security" variant="secondary" size="sm">My security</LinkButton>
          <LinkButton href={routeHref({ area: "settings", page: "administrators" })} variant="ghost" size="sm">Administrators</LinkButton>
          <LinkButton href={routeHref({ area: "settings", page: "security-policy" })} variant="ghost" size="sm">Security policy</LinkButton>
        </Row>
      </Section>
    </Panel>
  );
}
