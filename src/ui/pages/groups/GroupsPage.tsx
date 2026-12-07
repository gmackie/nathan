/**
 * NATH-65: /groups, where group owners (not necessarily administrators) manage the groups they own.
 * Server-rendered with renderPage (CSP, SRI, nonce'd styles) hosting the `groups` island. The Worker
 * serves it only to a signed-in account; every API call is authorized again by /groups/api/*.
 */
import { Link } from "@cloudflare/kumo/components/link";
import { Island } from "../../island.tsx";
import { NathanMark } from "../../layouts/AuthLayout.tsx";
import { renderPage } from "../../render.tsx";
import { OwnerGroupsApp } from "./OwnerGroupsApp.tsx";

export function GroupsPage({ email }: { email: string }) {
  return (
    <main className="nathan-groups-page">
      <header className="nathan-stack">
        <nav aria-label="Account" className="nathan-groups-page-nav">
          <NathanMark />
          <span className="nathan-groups-page-links">
            <Link href="/people">People</Link>
            <Link href="/security">Account security</Link>
            <Link href="/sign-in">Switch account</Link>
          </span>
        </nav>
        <p className="nathan-muted">People workspace</p>
        <h1 className="nathan-title">Groups you own</h1>
        <p className="nathan-text">Signed in as <strong>{email}</strong>. Manage members, exceptions and owners of your groups, approve held changes and attest
          each quarter. Administrators decide what access each group gives.</p>
      </header>
      <Island id="groups" component={OwnerGroupsApp} props={{ email }} />
      <noscript><p className="nathan-text">Turn on JavaScript to manage your groups.</p></noscript>
    </main>
  );
}

export function groupsPage(email: string): Response {
  return renderPage(<GroupsPage email={email} />, { title: "Your groups", islands: ["groups"] });
}
