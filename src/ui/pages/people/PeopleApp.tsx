/**
 * NATH-67: the people directory island (/people, /people/<id>, /people/chart, /people/me): a
 * Pingboard-style directory, profiles, org chart, who's out, celebrations and the member's own
 * profile, status and time off. Stock Kumo with Phosphor icons (DESIGN.md); React text only.
 * The server decides membership and field visibility (src/auth/people/service.ts); this UI shows
 * what it is given.
 */
import { useEffect, useMemo, useState, type ReactNode } from "react";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { Link } from "@cloudflare/kumo/components/link";
import { Airplane } from "@phosphor-icons/react/dist/ssr/Airplane";
import { Cake } from "@phosphor-icons/react/dist/ssr/Cake";
import { CaretDown } from "@phosphor-icons/react/dist/ssr/CaretDown";
import { CaretRight } from "@phosphor-icons/react/dist/ssr/CaretRight";
import { Clock } from "@phosphor-icons/react/dist/ssr/Clock";
import { Confetti } from "@phosphor-icons/react/dist/ssr/Confetti";
import { Envelope } from "@phosphor-icons/react/dist/ssr/Envelope";
import { HandWaving } from "@phosphor-icons/react/dist/ssr/HandWaving";
import { MagnifyingGlass } from "@phosphor-icons/react/dist/ssr/MagnifyingGlass";
import { MapPin } from "@phosphor-icons/react/dist/ssr/MapPin";
import { PencilSimple } from "@phosphor-icons/react/dist/ssr/PencilSimple";
import { Phone } from "@phosphor-icons/react/dist/ssr/Phone";
import { Trash } from "@phosphor-icons/react/dist/ssr/Trash";
import { TreeStructure } from "@phosphor-icons/react/dist/ssr/TreeStructure";
import { UploadSimple } from "@phosphor-icons/react/dist/ssr/UploadSimple";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../icon-defaults.ts";
import { ApiError } from "../studio/api.ts";
import { AreaField, CheckField, ErrorBanner, Form, Loaded, Notice, Row, Section, SelectField, TextField, useLoad } from "../studio/kit.tsx";
import {
  dateRange, initials, localTime, localToday, longDate, people, photoUrl, shortDate, squarePhoto, tenure,
  type Card, type Chart, type Me, type Person, type Status, type Today
} from "./people-client.ts";

export type PeopleView = "directory" | "person" | "chart" | "me";
export interface PeopleAppProps { view: PeopleView; personId?: string | null }

const icon = (Icon: typeof Cake, label?: string) => <Icon size={ICON_SIZE} weight={ICON_WEIGHT} {...iconA11y(label)} />;
const small = (Icon: typeof Cake) => <Icon size={16} weight={ICON_WEIGHT} {...iconA11y()} />;
const profileHref = (id: string) => "/people/" + encodeURIComponent(id);
const chartHref = (id?: string) => "/people/chart" + (id ? "?focus=" + encodeURIComponent(id) : "");
const plural = (n: number, one: string, many = one + "s") => n + " " + (n === 1 ? one : many);

// ---- Pieces ---------------------------------------------------------------------------------------

export function Avatar({ person, size = "md" }: { person: Pick<Card, "id" | "name" | "photo">; size?: "sm" | "md" | "lg" }) {
  const cls = "nathan-people-avatar nathan-people-avatar-" + size;
  if (person.photo) return <img className={cls} src={photoUrl(person.id, person.photo)} alt="" loading="lazy" decoding="async" />;
  return <span className={cls + " nathan-people-avatar-initials"} aria-hidden="true">{initials(person.name)}</span>;
}

function StatusLine({ status }: { status: Status | null }) {
  if (!status) return null;
  return <span className="nathan-people-status">{status.emoji ? <span aria-hidden="true">{status.emoji} </span> : null}{status.text ?? ""}</span>;
}
function OutBadge({ out }: { out: Card["out"] }) {
  if (!out) return null;
  return <Badge variant={out.kind === "remote" ? "info" : "warning"}>{out.label}{out.until ? " · until " + shortDate(out.until) : ""}</Badge>;
}
function Subtitle({ p }: { p: Card }) {
  const parts = [p.title, p.department].filter(Boolean);
  return parts.length ? <span className="nathan-people-sub">{parts.join(" · ")}</span> : null;
}

export function PersonCard({ p, extra }: { p: Card; extra?: ReactNode }) {
  return (
    <a className="nathan-people-card" href={profileHref(p.id)}>
      <Avatar person={p} />
      <span className="nathan-people-card-body">
        <span className="nathan-people-name">{p.name}{p.pronouns ? <span className="nathan-people-pronouns"> ({p.pronouns})</span> : null}</span>
        <Subtitle p={p} />
        {p.location ? <span className="nathan-people-meta">{small(MapPin)} {p.location}</span> : null}
        <StatusLine status={p.status} />
        {p.out ? <span><OutBadge out={p.out} /></span> : null}
        {extra}
      </span>
    </a>
  );
}

function MiniPerson({ p, note }: { p: Card; note?: ReactNode }) {
  return (
    <li className="nathan-people-mini">
      <Avatar person={p} size="sm" />
      <span className="nathan-people-mini-body">
        <Link href={profileHref(p.id)}>{p.name}</Link>
        {note ? <span className="nathan-people-sub">{note}</span> : <Subtitle p={p} />}
      </span>
    </li>
  );
}

/** Explains why the directory is not available, from the API's refusal. */
function Gate({ error }: { error: ApiError | Error }) {
  if (error instanceof ApiError && error.code === "not_member")
    return <Notice title="You're not in this directory">{error.message}</Notice>;
  if (error instanceof ApiError && error.code === "people_disabled")
    return <Notice title="The people directory is off">{error.message}</Notice>;
  return <ErrorBanner error={error} />;
}

// ---- Today: who's out and celebrations --------------------------------------------------------------

function when(inDays: number) {
  return inDays === 0 ? "Today" : inDays === 1 ? "Tomorrow" : "In " + inDays + " days";
}

export function TodayPanel({ today }: { today: Today }) {
  const { outToday, outSoon, birthdays, anniversaries, newHires, features } = today;
  const celebrations = birthdays.length + anniversaries.length;
  return (
    <div className="nathan-people-aside">
      <Section title={"Out today" + (outToday.length ? " (" + outToday.length + ")" : "")}>
        {outToday.length ? <ul className="nathan-people-minis">{outToday.map(o =>
          <MiniPerson key={o.person.id + o.startsOn} p={o.person} note={o.label + (o.endsOn !== today.today ? " · back after " + shortDate(o.endsOn) : "")} />)}</ul>
          : <p className="nathan-text nathan-studio-muted">Everyone's around today.</p>}
        {outSoon.length ? <details className="nathan-people-details">
          <summary>Coming up ({outSoon.length})</summary>
          <ul className="nathan-people-minis">{outSoon.map(o =>
            <MiniPerson key={o.person.id + o.startsOn} p={o.person} note={o.label + " · " + dateRange(o.startsOn, o.endsOn)} />)}</ul>
        </details> : null}
      </Section>
      {features.birthdays || features.anniversaries ? (
        <Section title="Celebrations">
          {celebrations ? <ul className="nathan-people-minis">
            {birthdays.map(b => <MiniPerson key={"b" + b.person.id} p={b.person}
              note={<>{small(Cake)} Birthday · {when(b.inDays)}</>} />)}
            {anniversaries.map(a => <MiniPerson key={"a" + a.person.id} p={a.person}
              note={<>{small(Confetti)} {plural(a.years, "year")} · {when(a.inDays)}</>} />)}
          </ul> : <p className="nathan-text nathan-studio-muted">No birthdays or work anniversaries in the next two weeks.</p>}
        </Section>
      ) : null}
      {features.newHires ? (
        <Section title="New faces">
          {newHires.length ? <ul className="nathan-people-minis">{newHires.map(h => <MiniPerson key={h.person.id} p={h.person}
            note={<>{small(HandWaving)} {h.startsIn > 0 ? "Starts " + shortDate(h.startDate) : h.startsIn === 0 ? "Starts today" : "Joined " + shortDate(h.startDate)}{h.person.title ? " · " + h.person.title : ""}</>} />)}</ul>
            : <p className="nathan-text nathan-studio-muted">Nobody new recently.</p>}
        </Section>
      ) : null}
    </div>
  );
}

// ---- Directory --------------------------------------------------------------------------------------

function Directory() {
  const [search, setSearch] = useState("");
  const [query, setQuery] = useState("");
  const [department, setDepartment] = useState("");
  const [location, setLocation] = useState("");
  const [extra, setExtra] = useState<Card[]>([]);
  const [paging, setPaging] = useState<{ offset: number; more: boolean; busy: boolean; error?: Error }>({ offset: 0, more: false, busy: false });
  const facets = useLoad(() => people.facets(), []);
  const results = useLoad(() => people.search({ q: query, department, location }), [query, department, location]);
  const today = useLoad(() => people.today(), []);
  useEffect(() => { const t = setTimeout(() => setQuery(search.trim()), 250); return () => clearTimeout(t); }, [search]);
  useEffect(() => { setExtra([]); setPaging({ offset: 0, more: results.data?.more ?? false, busy: false }); }, [results.data]);
  const more = async () => {
    const offset = paging.offset + 48;
    setPaging(p => ({ ...p, busy: true }));
    try {
      const page = await people.search({ q: query, department, location, offset });
      setExtra(e => [...e, ...page.people]);
      setPaging({ offset, more: page.more, busy: false });
    } catch (error) { setPaging(p => ({ ...p, busy: false, error: error as Error })); }
  };
  if (facets.error) return <Gate error={facets.error} />;
  const departments = Object.fromEntries([["", "All departments"], ...(facets.data?.departments ?? []).map(d => [d.value, d.value + " (" + d.n + ")"])]);
  const locations = facets.data?.locations ? Object.fromEntries([["", "All locations"], ...facets.data.locations.map(d => [d.value, d.value + " (" + d.n + ")"])]) : null;
  const list = [...(results.data?.people ?? []), ...extra];
  return (
    <div className="nathan-people-layout">
      <div className="nathan-stack">
        <div className="nathan-people-filters" role="search">
          <Input label="Search people" type="search" value={search} placeholder="Name, title, team or skill" autoComplete="off"
            onChange={e => setSearch(e.target.value)} />
          {facets.data?.departments.length ? <SelectField label="Department" value={department} onChange={setDepartment} options={departments} /> : null}
          {locations && Object.keys(locations).length > 1 ? <SelectField label="Location" value={location} onChange={setLocation} options={locations} /> : null}
        </div>
        <Loaded state={results}>{data => (
          <>
            <p className="nathan-text nathan-studio-muted" role="status">
              {query || department || location ? plural(data.total, "match", "matches") : plural(data.total, "person", "people")}
            </p>
            {list.length ? <div className="nathan-people-grid">{list.map(p => <PersonCard key={p.id} p={p} />)}</div>
              : <Notice title="Nobody matches">{small(MagnifyingGlass)} Try a shorter search, or clear the filters.</Notice>}
            {paging.error ? <ErrorBanner error={paging.error} /> : null}
            {paging.more ? <Row><Button variant="secondary" onClick={() => void more()} disabled={paging.busy}>{paging.busy ? "Loading…" : "Show more people"}</Button></Row> : null}
          </>
        )}</Loaded>
      </div>
      <Loaded state={today}>{data => <TodayPanel today={data} />}</Loaded>
    </div>
  );
}

// ---- Profile ------------------------------------------------------------------------------------------

function Fact({ label, icon: Icon, children }: { label: string; icon?: typeof Cake; children: ReactNode }) {
  return (
    <div className="nathan-people-fact">
      <dt>{Icon ? small(Icon) : null} {label}</dt>
      <dd>{children}</dd>
    </div>
  );
}

function Profile({ id }: { id: string }) {
  const state = useLoad(() => people.person(id), [id]);
  if (state.error) return state.error instanceof ApiError && state.error.status === 404
    ? <Notice title="Person not found">They may have left, or they aren't in this directory. <Link href="/people">Back to people</Link></Notice>
    : <Gate error={state.error} />;
  return <Loaded state={state}>{d => <ProfileView d={d} />}</Loaded>;
}

function ProfileView({ d }: { d: Person }) {
  const p = d.person;
  const today = localToday();
  const time = d.timezone ? localTime(d.timezone) : null;
  const chainTopDown = [...d.chain].reverse();
  useEffect(() => { document.title = p.name + " · People"; }, [p.name]);
  return (
    <div className="nathan-stack nathan-people-profile">
      <header className="nathan-people-hero">
        <Avatar person={p} size="lg" />
        <div className="nathan-stack nathan-people-hero-body">
          <h1 className="nathan-title">{p.name}{p.pronouns ? <span className="nathan-people-pronouns"> ({p.pronouns})</span> : null}</h1>
          <Subtitle p={p} />
          <StatusLine status={p.status} />
          {p.out ? <span><OutBadge out={p.out} /></span> : null}
          <Row>
            {d.self ? <LinkButton href="/people/me" variant="primary" icon={icon(PencilSimple)}>Edit your profile</LinkButton> : null}
            <LinkButton href={chartHref(p.id)} variant="secondary" icon={icon(TreeStructure)}>View in org chart</LinkButton>
            {d.email ? <LinkButton href={"mailto:" + d.email} variant="secondary" icon={icon(Envelope)}>Email</LinkButton> : null}
          </Row>
        </div>
      </header>
      {chainTopDown.length ? (
        <nav aria-label="Reporting line" className="nathan-people-chain">
          {chainTopDown.map((m, i) => <span key={m.id} className="nathan-people-chain-step">
            {i ? small(CaretRight) : null}<Link href={profileHref(m.id)}>{m.name}</Link>
          </span>)}
          <span className="nathan-people-chain-step">{small(CaretRight)}<strong>{p.name}</strong></span>
        </nav>
      ) : null}
      <div className="nathan-people-profile-grid">
        <div className="nathan-stack">
          {d.bio ? <Section title="About"><p className="nathan-text nathan-people-bio">{d.bio}</p></Section> : null}
          {d.skills.length ? <Section title="Skills"><div className="nathan-people-tags">{d.skills.map(s =>
            <a key={s} className="nathan-people-tag" href={"/people?q=" + encodeURIComponent(s)}><Badge variant="secondary">{s}</Badge></a>)}</div></Section> : null}
          {d.chain[0] ? <Section title="Reports to"><div className="nathan-people-grid"><PersonCard p={d.chain[0]} /></div></Section> : null}
          {d.reports.length ? <Section title={"Direct reports (" + d.reports.length + ")"}>
            <div className="nathan-people-grid">{d.reports.map(r => <PersonCard key={r.id} p={r}
              extra={r.reports ? <span className="nathan-people-meta">{plural(r.reports, "report")}</span> : null} />)}</div>
          </Section> : null}
        </div>
        <div className="nathan-stack">
          <Section title="Details">
            <dl className="nathan-people-facts">
              {d.email ? <Fact label="Email" icon={Envelope}><Link href={"mailto:" + d.email}>{d.email}</Link></Fact> : null}
              {d.phone ? <Fact label="Phone" icon={Phone}><Link href={"tel:" + d.phone.replace(/[^+0-9]/g, "")}>{d.phone}</Link></Fact> : null}
              {p.location ? <Fact label="Location" icon={MapPin}>{p.location}</Fact> : null}
              {time ? <Fact label="Local time" icon={Clock}>{time} ({d.timezone})</Fact> : null}
              {d.startDate ? <Fact label="Start date" icon={Confetti}>{longDate(d.startDate)}{tenure(d.startDate, today) ? " · " + tenure(d.startDate, today) : ""}</Fact> : null}
              {d.birthday ? <Fact label="Birthday" icon={Cake}>{shortDate(d.birthday)}</Fact> : null}
              {d.details.map(f => <Fact key={f.field} label={f.label}>{f.value}</Fact>)}
            </dl>
          </Section>
          <Section title="Time off">
            {d.timeOff.length ? <ul className="nathan-people-minis">{d.timeOff.map((t, i) => <li key={i} className="nathan-people-mini">
              {small(Airplane)}<span className="nathan-people-mini-body"><span>{t.label}</span><span className="nathan-people-sub">{dateRange(t.startsOn, t.endsOn)}</span></span>
            </li>)}</ul> : <p className="nathan-text nathan-studio-muted">Nothing planned in the next 60 days.</p>}
          </Section>
        </div>
      </div>
    </div>
  );
}

// ---- Org chart -----------------------------------------------------------------------------------------

function ChartNode({ p, depth = 0, open = false }: { p: Card & { reports: number }; depth?: number; open?: boolean }) {
  const [expanded, setExpanded] = useState(open);
  const [children, setChildren] = useState<(Card & { reports: number })[] | null>(null);
  const [error, setError] = useState<Error | null>(null);
  useEffect(() => {
    if (!expanded || children || !p.reports) return;
    people.chart(p.id).then(c => setChildren(c.reports), e => setError(e));
  }, [expanded, children, p.id, p.reports]);
  return (
    <li className="nathan-people-node">
      <div className="nathan-people-node-row">
        {p.reports ? <Button size="sm" variant="ghost" shape="square" aria-expanded={expanded}
          aria-label={(expanded ? "Hide " : "Show ") + p.name + "'s team"} onClick={() => setExpanded(e => !e)}
          icon={expanded ? small(CaretDown) : small(CaretRight)} /> : <span className="nathan-people-node-spacer" />}
        <Avatar person={p} size="sm" />
        <span className="nathan-people-mini-body">
          <Link href={profileHref(p.id)}>{p.name}</Link>
          <span className="nathan-people-sub">{[p.title, p.reports ? plural(p.reports, "report") : null].filter(Boolean).join(" · ")}</span>
        </span>
        {p.out ? <OutBadge out={p.out} /> : null}
        <Link href={chartHref(p.id)} aria-label={"Focus the chart on " + p.name}>Focus</Link>
      </div>
      {expanded && p.reports ? (error ? <ErrorBanner error={error} /> : children ? (
        <ul className="nathan-people-tree">{children.map(c => <ChartNode key={c.id} p={c} depth={depth + 1} />)}</ul>
      ) : <p className="nathan-text nathan-studio-muted" role="status">Loading…</p>) : null}
    </li>
  );
}

function OrgChart({ focus }: { focus: string | null }) {
  const state = useLoad(() => people.chart(focus), [focus]);
  if (state.error) return state.error instanceof ApiError && state.error.status === 404
    ? <Notice title="Person not found"><Link href="/people/chart">Show the whole organization</Link></Notice> : <Gate error={state.error} />;
  return <Loaded state={state}>{(c: Chart) => c.person ? (
    <div className="nathan-stack">
      <Row><LinkButton href="/people/chart" variant="secondary" icon={icon(TreeStructure)}>Whole organization</LinkButton></Row>
      <ul className="nathan-people-tree nathan-people-tree-root">
        {[...c.chain].reverse().map(m => <li key={m.id} className="nathan-people-node nathan-people-node-above">
          <div className="nathan-people-node-row"><span className="nathan-people-node-spacer" /><Avatar person={m} size="sm" />
            <span className="nathan-people-mini-body"><Link href={chartHref(m.id)}>{m.name}</Link><Subtitle p={m} /></span></div>
        </li>)}
        <ChartNode key={c.person.id} p={{ ...c.person, reports: c.reports.length }} open />
      </ul>
    </div>
  ) : (
    <div className="nathan-stack">
      {c.root?.length ? <ul className="nathan-people-tree nathan-people-tree-root">{c.root.map(t => <ChartNode key={t.id} p={t} open={c.root!.length === 1} />)}</ul>
        : <Notice title="No reporting lines yet">The org chart is built from each person's manager, which comes from your HR directory (SCIM) or Identity Studio.</Notice>}
      {c.unplaced ? <p className="nathan-text nathan-studio-muted">{plural(c.unplaced, "person has", "people have")} no manager or reports yet; find them in the <Link href="/people">directory</Link>.</p> : null}
    </div>
  )}</Loaded>;
}

// ---- My profile ---------------------------------------------------------------------------------------

const STATUS_PRESETS = [
  { emoji: "🏠", text: "Working from home" }, { emoji: "🏢", text: "In the office" }, { emoji: "📅", text: "In meetings" },
  { emoji: "🎧", text: "Focusing" }, { emoji: "🚆", text: "Commuting" }, { emoji: "🤒", text: "Out sick" }
];
type Until = "none" | "1h" | "4h" | "today" | "week";
const UNTIL: Record<Until, string> = { none: "Don't clear", "1h": "In an hour", "4h": "In 4 hours", today: "At the end of today", week: "At the end of this week" };
function untilSeconds(choice: Until, now = new Date()): number | null {
  if (choice === "none") return null;
  if (choice === "1h") return Math.floor(now.getTime() / 1000) + 3600;
  if (choice === "4h") return Math.floor(now.getTime() / 1000) + 4 * 3600;
  const end = new Date(now);
  end.setHours(24, 0, 0, 0);
  if (choice === "week") end.setDate(end.getDate() + ((7 - now.getDay()) % 7));
  return Math.floor(end.getTime() / 1000);
}

function useSaver() {
  const [state, setState] = useState<{ busy: boolean; error?: Error; done?: string }>({ busy: false });
  const run = async (fn: () => Promise<unknown>, done: string) => {
    setState({ busy: true });
    try { await fn(); setState({ busy: false, done }); return true; }
    catch (error) { setState({ busy: false, error: error as Error }); return false; }
  };
  const view = state.error ? <ErrorBanner error={state.error} /> : state.done ? <p className="nathan-text" role="status">{state.done}</p> : null;
  return { busy: state.busy, run, view };
}

function HiddenHint({ field, me }: { field: string; me: Me }) {
  if (field === "birthday") return me.settings.birthdays ? null : <>Your organization doesn't show birthdays right now.</>;
  return me.settings.visible.includes(field) ? null : <>Hidden from others in this organization.</>;
}

function PhotoEditor({ me, reload }: { me: Me; reload: () => void }) {
  const save = useSaver();
  const [preview, setPreview] = useState<string | null>(null);
  const choose = async (file: File | undefined) => {
    if (!file) return;
    await save.run(async () => {
      const blob = await squarePhoto(file);
      setPreview(URL.createObjectURL(blob));
      await people.uploadPhoto(blob);
      reload();
    }, "Photo updated.");
  };
  const person = { id: me.id, name: me.name ?? "You", photo: me.photo };
  return (
    <Section title="Photo" description="A square photo, resized in your browser before it's sent. Members of this directory see it.">
      <div className="nathan-people-photo-row">
        {preview ? <img className="nathan-people-avatar nathan-people-avatar-lg" src={preview} alt="" /> : <Avatar person={person} size="lg" />}
        <div className="nathan-stack">
          <label className="nathan-people-file">
            <span className="nathan-people-file-label">{small(UploadSimple)} {me.photo ? "Change photo" : "Upload a photo"}</span>
            <input type="file" accept="image/jpeg,image/png,image/webp" disabled={save.busy}
              onChange={e => { void choose(e.target.files?.[0]); e.target.value = ""; }} />
          </label>
          {me.photo ? <Button variant="secondary-destructive" size="sm" icon={small(Trash)} disabled={save.busy}
            onClick={() => void save.run(async () => { await people.removePhoto(); setPreview(null); reload(); }, "Photo removed.")}>Remove photo</Button> : null}
          {save.view}
        </div>
      </div>
    </Section>
  );
}

function ProfileEditor({ me, reload }: { me: Me; reload: () => void }) {
  const p = me.profile;
  const [fields, setFields] = useState({
    pronouns: p.pronouns ?? "", phone: p.phone ?? "", location: p.location ?? "", timezone: p.timezone ?? "",
    bio: p.bio ?? "", skills: p.skills.join(", "), birthday: p.birthday ?? "", shareBirthday: Boolean(p.birthday)
  });
  const set = <K extends keyof typeof fields>(k: K) => (v: (typeof fields)[K]) => setFields(f => ({ ...f, [k]: v }));
  const save = useSaver();
  const browserZone = useMemo(() => { try { return Intl.DateTimeFormat().resolvedOptions().timeZone; } catch { return ""; } }, []);
  const submit = () => void save.run(async () => {
    await people.saveProfile({
      pronouns: fields.pronouns, phone: fields.phone, location: fields.location, timezone: fields.timezone, bio: fields.bio,
      skills: fields.skills.split(",").map(s => s.trim()).filter(Boolean),
      birthday: fields.shareBirthday && fields.birthday ? fields.birthday : null
    });
    reload();
  }, "Profile saved.");
  return (
    <Section title="About you" description="Your name, title, team and manager come from your organization's HR directory. Ask an administrator to change them.">
      <Form onSubmit={submit}>
        <div className="nathan-people-form-grid">
          <TextField label="Pronouns" value={fields.pronouns} onChange={set("pronouns")} placeholder="she/her, he/him, they/them…" description={<HiddenHint field="pronouns" me={me} />} />
          <TextField label="Phone" type="tel" autoComplete="tel" value={fields.phone} onChange={set("phone")} description={<HiddenHint field="phone" me={me} />} />
          <TextField label="Location" value={fields.location} onChange={set("location")} placeholder="Office, city or Remote" description={<HiddenHint field="location" me={me} />} />
          <TextField label="Time zone" value={fields.timezone} onChange={set("timezone")} placeholder={browserZone || "Europe/London"}
            description={<>{browserZone && fields.timezone !== browserZone ? <Button size="sm" variant="ghost" onClick={() => set("timezone")(browserZone)}>Use {browserZone}</Button> : null}<HiddenHint field="timezone" me={me} /></>} />
        </div>
        <AreaField label="About" value={fields.bio} onChange={set("bio")} rows={4} placeholder="What you work on, what people can ask you about" description={<HiddenHint field="bio" me={me} />} />
        <TextField label="Skills" value={fields.skills} onChange={set("skills")} placeholder="Comma-separated, up to 20" description={<HiddenHint field="skills" me={me} />} />
        <CheckField label="Share my birthday (month and day only)" checked={fields.shareBirthday} onChange={set("shareBirthday")} />
        {fields.shareBirthday ? <TextField label="Birthday" type="text" value={fields.birthday} onChange={set("birthday")} placeholder="MM-DD, for example 04-21"
          description={<HiddenHint field="birthday" me={me} />} /> : null}
        <Row><Button type="submit" variant="primary" disabled={save.busy}>{save.busy ? "Saving…" : "Save profile"}</Button></Row>
        {save.view}
      </Form>
    </Section>
  );
}

function StatusEditor({ me, reload }: { me: Me; reload: () => void }) {
  const [emoji, setEmoji] = useState(me.status?.emoji ?? "");
  const [text, setText] = useState(me.status?.text ?? "");
  const [until, setUntil] = useState<Until>("today");
  const save = useSaver();
  return (
    <Section title="Status" description="A short note on your profile and in the directory, like where you're working today.">
      <div className="nathan-people-presets">{STATUS_PRESETS.map(s =>
        <Button key={s.text} size="sm" variant="secondary" onClick={() => { setEmoji(s.emoji); setText(s.text); }}>{s.emoji} {s.text}</Button>)}</div>
      <Form onSubmit={() => void save.run(async () => { await people.setStatus({ emoji, text, until: untilSeconds(until) }); reload(); }, "Status set.")}>
        <div className="nathan-people-form-grid">
          <TextField label="Emoji" value={emoji} onChange={setEmoji} placeholder="🏠" />
          <TextField label="Status" value={text} onChange={setText} placeholder="What's happening?" />
          <SelectField label="Clear it" value={until} onChange={setUntil} options={UNTIL} />
        </div>
        <Row>
          <Button type="submit" variant="primary" disabled={save.busy || (!emoji.trim() && !text.trim())}>Set status</Button>
          {me.status ? <Button variant="secondary" disabled={save.busy}
            onClick={() => void save.run(async () => { await people.setStatus(null); setEmoji(""); setText(""); reload(); }, "Status cleared.")}>Clear status</Button> : null}
        </Row>
        {save.view}
      </Form>
    </Section>
  );
}

const KINDS = { out: "Out of office", vacation: "Vacation", remote: "Working remotely", travel: "Traveling" };
function TimeOffEditor({ me, reload }: { me: Me; reload: () => void }) {
  const today = localToday();
  const [kind, setKind] = useState<keyof typeof KINDS>("vacation");
  const [from, setFrom] = useState(today);
  const [to, setTo] = useState(today);
  const save = useSaver();
  return (
    <Section title="Time off" description="Shown in Who's out and on your profile. Others see only the kind and the dates, never a reason.">
      <Form onSubmit={() => void save.run(async () => { await people.addTimeOff({ kind, startsOn: from, endsOn: to < from ? from : to }); reload(); }, "Added.")}>
        <div className="nathan-people-form-grid">
          <SelectField label="Kind" value={kind} onChange={setKind} options={KINDS} />
          <TextField label="From" type="date" value={from} onChange={v => { setFrom(v); if (to < v) setTo(v); }} />
          <TextField label="To" type="date" value={to} onChange={setTo} />
        </div>
        <Row><Button type="submit" variant="primary" disabled={save.busy}>Add time off</Button></Row>
        {save.view}
      </Form>
      {me.timeOff.length ? <ul className="nathan-people-minis">{me.timeOff.map(t => <li key={t.id} className="nathan-people-mini">
        {small(Airplane)}
        <span className="nathan-people-mini-body"><span>{t.label}</span><span className="nathan-people-sub">{dateRange(t.startsOn, t.endsOn)}</span></span>
        <Button size="sm" variant="ghost" icon={small(Trash)} aria-label={"Remove " + t.label + " " + dateRange(t.startsOn, t.endsOn)}
          onClick={() => void save.run(async () => { await people.removeTimeOff(t.id!); reload(); }, "Removed.")} />
      </li>)}</ul> : <p className="nathan-text nathan-studio-muted">No time off planned.</p>}
    </Section>
  );
}

function MyProfile() {
  const me = useLoad(() => people.me(), []);
  if (me.error) return <Gate error={me.error} />;
  return <Loaded state={me}>{m => !m.member
    ? <Notice title="You don't have a directory profile">Administrators can look around, but only people in this organization's directory have a profile to edit.</Notice>
    : (
      <div className="nathan-stack">
        <Row><LinkButton href={profileHref(m.id)} variant="secondary">See your profile as others do</LinkButton></Row>
        <div className="nathan-people-profile-grid">
          <div className="nathan-stack">
            <ProfileEditor me={m} reload={() => void me.reload()} />
          </div>
          <div className="nathan-stack">
            <PhotoEditor me={m} reload={() => void me.reload()} />
            <StatusEditor me={m} reload={() => void me.reload()} />
            <TimeOffEditor me={m} reload={() => void me.reload()} />
          </div>
        </div>
      </div>
    )}</Loaded>;
}

// ---- App ------------------------------------------------------------------------------------------------

export function PeopleApp({ view, personId }: PeopleAppProps) {
  if (view === "person" && personId) return <Profile id={personId} />;
  if (view === "chart") return <OrgChart focus={personId ?? null} />;
  if (view === "me") return <MyProfile />;
  return <Directory />;
}
