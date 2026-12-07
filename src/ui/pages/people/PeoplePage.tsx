/**
 * NATH-67: /people, /people/<id>, /people/chart and /people/me, the people directory for members.
 * Server-rendered with renderPage (CSP, SRI, nonce'd styles) hosting the `people` island. These are
 * the only pages that allow same-origin images (member photos from /people/api/photo); the Worker
 * serves them only to a signed-in account, and /people/api/* authorizes every call again.
 */
import { Link } from "@cloudflare/kumo/components/link";
import { Island } from "../../island.tsx";
import { NathanMark } from "../../layouts/AuthLayout.tsx";
import { renderPage } from "../../render.tsx";
import { PeopleApp, type PeopleAppProps } from "./PeopleApp.tsx";

const HEADINGS: Record<PeopleAppProps["view"], { title: string; lead?: string }> = {
  directory: { title: "People", lead: "Find anyone in your organization, see who's out, and celebrate birthdays, anniversaries and new faces." },
  person: { title: "Profile" },
  chart: { title: "Org chart", lead: "Built from each person's manager. Open a team to see who's in it, or focus on one person." },
  me: { title: "Your profile", lead: "What the people in your organization see about you: photo, status, time off and a little about you." }
};

export function PeoplePage({ view, personId }: PeopleAppProps) {
  const heading = HEADINGS[view];
  const current = (v: PeopleAppProps["view"]) => (view === v ? { "aria-current": "page" as const } : {});
  return (
    <main className="nathan-people-page">
      <header className="nathan-stack">
        <nav aria-label="People" className="nathan-groups-page-nav">
          <NathanMark />
          <span className="nathan-groups-page-links">
            <Link href="/people" {...current("directory")}>Directory</Link>
            <Link href="/people/chart" {...current("chart")}>Org chart</Link>
            <Link href="/people/me" {...current("me")}>Your profile</Link>
            <Link href="/groups">Groups</Link>
            <Link href="/security">Account security</Link>
          </span>
        </nav>
        {view === "person" ? null : <>
          <h1 className="nathan-title">{heading.title}</h1>
          {heading.lead ? <p className="nathan-text">{heading.lead}</p> : null}
        </>}
      </header>
      <Island id="people" component={PeopleApp} props={{ view, personId: personId ?? null }} />
      <noscript><p className="nathan-text">Turn on JavaScript to use the people directory.</p></noscript>
    </main>
  );
}

export function peoplePage(props: PeopleAppProps): Response {
  return renderPage(<PeoplePage {...props} />, { title: HEADINGS[props.view].title, islands: ["people"], images: true });
}
