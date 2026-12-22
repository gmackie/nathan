/**
 * What Home lists under "Needs attention", worked out from reads Studio already makes elsewhere.
 * No new endpoint: each source is the same GET its own page uses, and a source that could not be
 * read contributes nothing. Pure, so tests can check it.
 */
import { routeHref } from "../../routing.ts";

export interface AttentionItem {
  /** Stable key for React and tests. */
  key: string;
  tone: "error" | "warning" | "info";
  title: string;
  detail: string;
  /** Where to deal with it. */
  href: string;
  action: string;
}

export interface AttentionSources {
  /** GET /bootstrap */
  bootstrap?: { configured?: boolean; state?: string; ready?: boolean; warning?: string } | null;
  /** GET /groups */
  groups?: { summary?: { frozen?: number; attestationDue?: number; withoutOwner?: number; orphaned?: number } } | null;
  /** GET /providers */
  providers?: { providers?: { id: string; name?: string; unavailable?: { reason?: string } | null }[] } | null;
  /** GET /saml */
  saml?: { connections?: { providerId: string; warnings?: string[] }[] } | null;
  /** GET /saml-idp */
  samlIdp?: { serviceProviders?: unknown[]; warnings?: string[] } | null;
  /** The admission upgrade notice from GET /admission. */
  admissionNotice?: string | null;
}

const count = (n: number, one: string, many: string) => n + " " + (n === 1 ? one : many);

export function attentionItems(s: AttentionSources): AttentionItem[] {
  const items: AttentionItem[] = [];
  const b = s.bootstrap;

  // The status carries a standing note about what enrollment proves; that is not something to act on.
  if (b && (b.ready === false || (b.configured && b.state !== "complete")))
    items.push({ key: "setup", tone: "error", title: "Finish your administrator setup",
      detail: "Your authenticators do not meet this installation's security policy yet.", href: "/security?setup=admin", action: "Open security" });

  if (s.admissionNotice)
    items.push({ key: "admission", tone: "warning", title: "Account admission changed", detail: s.admissionNotice,
      href: routeHref({ area: "people", page: "invitations" }), action: "Choose the admission mode" });

  const g = s.groups?.summary;
  const groups = routeHref({ area: "people", page: "groups" });

  if (g?.frozen) items.push({ key: "groups-frozen", tone: "warning", title: count(g.frozen, "group is frozen", "groups are frozen"),
    detail: "A rule computed a large change. It is held until the group's primary owner reviews it.", href: groups, action: "Review held changes" });

  if (g?.attestationDue) items.push({ key: "groups-attestation", tone: "warning",
    title: count(g.attestationDue, "group is due for attestation", "groups are due for attestation"),
    detail: "Owners confirm every 90 days that the members, owners and grants are right.", href: groups, action: "Open groups" });

  if (g?.withoutOwner) items.push({ key: "groups-owner", tone: "warning", title: count(g.withoutOwner, "group has no owner", "groups have no owner"),
    detail: "Nobody can review or attest a group without a primary owner.", href: groups, action: "Assign owners" });

  if (g?.orphaned) items.push({ key: "groups-orphaned", tone: "info", title: count(g.orphaned, "generated group lost its value", "generated groups lost their value"),
    detail: "The attribute value or manager a generator made the group for is gone. The group stays, empty, until you review it.", href: groups, action: "Open groups" });

  for (const p of s.providers?.providers ?? []) if (p.unavailable)
    items.push({ key: "provider-" + p.id, tone: "error", title: (p.name || p.id) + " sign-in is unavailable",
      detail: "Its credentials cannot be used, so the button is hidden. Other sign-in methods keep working.",
      href: routeHref({ area: "sign-in", page: "methods", id: p.id }), action: "Repair or disable it" });

  for (const c of s.saml?.connections ?? []) (c.warnings ?? []).forEach((warning, i) =>
    items.push({ key: "saml-" + c.providerId + "-" + i, tone: "warning", title: "Enterprise SAML: " + c.providerId, detail: warning,
      href: routeHref({ area: "sign-in", page: "oidc", id: c.providerId }), action: "Open the connection" }));

  // A SAML IdP nobody uses yet has nothing to warn about.
  if (s.samlIdp?.serviceProviders?.length) (s.samlIdp.warnings ?? []).forEach((warning, i) =>
    items.push({ key: "saml-idp-" + i, tone: "warning", title: "SAML applications", detail: warning,
      href: routeHref({ area: "applications", page: "saml" }), action: "Open SAML applications" }));

  return items;
}
