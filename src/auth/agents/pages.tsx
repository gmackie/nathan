/**
 * Pages for agent enrollment and plan approvals (./approve.ts) and the agents list (./manage.ts), in
 * stock Kumo on the hosted AuthLayout like the client approval pages.
 *
 * - The step-up page shows nothing about the request. Its one button runs a passkey sign-in through
 *   the shared `client-approval` island and reloads. Each decision needs its own tap after the request.
 * - Approval forms request a fresh WebAuthn assertion over the exact decision.
 *   Every value is React-escaped; names and host labels are marked as chosen by the agent.
 */
import type { Options } from "./decision.ts";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { renderPage } from "../../ui/render.tsx";
import { AuthLayout } from "../../ui/layouts/AuthLayout.tsx";
import { NathanIcon } from "../../ui/icons.tsx";

const Code = ({ children }: { children: string }) => <code className="nathan-code">{children}</code>;
const time = (s: number) => new Date(s * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";

/** A key thumbprint in groups of four, easier to compare by eye. */
export const grouped = (jkt: string) => jkt.match(/.{1,4}/g)!.join(" ");

export type AgentView = { agentId: string; name: string; host: string; jkt: string };

function AgentFacts({ agent }: { agent: AgentView }) {
  return (
    <>
      <p className="nathan-text">{"“" + agent.name + "” on “" + agent.host + "” "}<span className="nathan-muted">(names chosen by the agent, not verified by Nathan)</span></p>
      <p className="nathan-text">Agent <Code>{agent.agentId}</Code></p>
      <p className="nathan-text">Key thumbprint <Code>{grouped(agent.jkt)}</Code></p>
    </>
  );
}

export function agentStepUpPage(what: string, requester = "An agent"): Response {
  return renderPage(
    <AuthLayout title="Confirm it's you">
      <div className="nathan-stack" data-nathan-client-approval="">
        <p className="nathan-text">{requester + " is asking you to " + what + ". Sign in with your administrator passkey to see the request. " +
          "Each decision needs its own passkey confirmation, made after the request."}</p>
        <noscript>
          <Banner variant="alert" icon={<NathanIcon name="warning" />} description="Passkeys need JavaScript. Turn it on for this site and reload the page." />
        </noscript>
        <div data-step-up-error="" role="alert" hidden>
          <Banner variant="error" icon={<NathanIcon name="warning" />} description={<span data-text="">{""}</span>} />
        </div>
        <div className="nathan-actions">
          <Button type="button" variant="primary" size="lg" data-passkey-step-up="" disabled icon={<NathanIcon name="success" />}>Use your passkey</Button>
        </div>
      </div>
    </AuthLayout>,
    { title: "Confirm it's you", status: 401, islands: ["client-approval"], formAction: ["'none'"] }
  );
}

export function outcomePage(title: string, message: string, ok: boolean, status = 200, details: string[] = []): Response {
  return renderPage(
    <AuthLayout title={title}>
      <Banner variant={ok ? "default" : "error"} role={ok ? "status" : "alert"} icon={<NathanIcon name={ok ? "success" : "warning"} />} description={message} />
      {details.length ? <ul className="nathan-scope-list">{details.map((d, i) => <li key={i} className="nathan-text">{d}</li>)}</ul> : null}
    </AuthLayout>,
    { title, status, formAction: ["'none'"] }
  );
}

export function Decision({ options, csrf, action, approverEmail, approveLabel, note }: { options: Options; csrf: string; action: string; approverEmail: string; approveLabel: string; note: string }) {
  const reason = options.emergencyReason;

  return (
    <>
    {reason === "" ? (
      <form className="nathan-form" method="post" action={action}>
        <h2 className="nathan-subtitle">Emergency browser approval</h2>
        <p className="nathan-text">Use this only when the mobile app is unavailable. Another administrator will review your reason. Leave out credentials and other secrets.</p>
        <input type="hidden" name="csrf" value={csrf} />
        <Input type="text" name="reason" label="Why do you need emergency access?" required maxLength={300} autoComplete="off" />
        <Button type="submit" name="decision" value="preview" variant="primary" size="lg">Review reason</Button>
      </form>
    ) : null}
    <form className="nathan-form" method="post" action={action} data-agent-decision=""
      data-approve={options.approve} data-deny={options.deny} data-rp={options.rpId} data-keys={options.credentials.join(" ")}>
      {reason ? (
        <>
          <h2 className="nathan-subtitle">Emergency reason</h2>
          <p className="nathan-text"><bdi>{reason}</bdi></p>
          <p className="nathan-muted">Your passkey will sign this reason with the approval. Another administrator will review it.</p>
          <input type="hidden" name="reason" value={reason} />
          <a href={action}>Change reason</a>
        </>
      ) : null}
      <input type="hidden" name="issued" value={options.issued} />
      <p className="nathan-text">Confirm your decision with your passkey. If the request expires, reopen the link.</p>
      <p role="alert" hidden>Passkey verification did not finish. Try again with your own passkey.</p>
      <input type="hidden" name="csrf" value={csrf} />
      <p className="nathan-muted">{"Signed in as " + approverEmail + ". " + note}</p>
      <div className="nathan-actions">
        {options.approve ? <Button type="submit" disabled data-choice="approve" variant="primary" size="lg">{approveLabel}</Button> : null}
        {options.deny ? <Button type="submit" disabled data-choice="deny" variant="secondary" size="lg">Deny</Button> : null}
      </div>
    </form>
    </>
  );
}

export function enrollDetailsPage(v: { initialGrant: string; agent: AgentView; requestedAt: number; expiresAt: number; restoring: boolean; approverEmail: string }, csrf: string, action: string, options: Options): Response {
  return renderPage(
    <AuthLayout title="Enroll an agent?">
      <Banner variant="alert" icon={<NathanIcon name="warning" />}
        description="Approve only if you started this agent yourself, just now, and the key thumbprint matches the one the agent shows you." />
      <AgentFacts agent={v.agent} />
      <p className="nathan-muted">{"Requested at " + time(v.requestedAt) + ". This link expires at " + time(v.expiresAt) + "."}</p>
      <h2 className="nathan-subtitle">What it can do</h2>
      <ul className="nathan-scope-list">
        <li className="nathan-text">Act for you: you become its owner, and it stops working if you stop being an administrator.</li>
        <li className="nathan-text">Submit plans for passkey approval. A current standing grant can cover an individual change.</li>
        <li className="nathan-text">It can never approve anything itself. You can suspend it at any time on the Agents page.</li>
      </ul>
      {v.initialGrant ? <Banner variant="alert" description={v.initialGrant} /> : null}
      {v.restoring ? <p className="nathan-text">This agent was suspended. Approving restores it.</p> : null}
      <Decision options={options} csrf={csrf} action={action} approverEmail={v.approverEmail} approveLabel="Approve and enroll"
        note="Approving is recorded in the security audit." />
    </AuthLayout>,
    { title: "Enroll an agent?", islands: ["agent-decision"] }
  );
}

export type PlanStepView = { description: string; target: string; tier: string; tool: string; args: string };

export function planDetailsPage(v: { agent: AgentView; owner: string; summary: string; code: string; tier: string; steps: PlanStepView[];
  requestedAt: number; expiresAt: number; approverEmail: string }, csrf: string, action: string, options: Options): Response {
  return renderPage(
    <AuthLayout title="Approve this plan?">
      <Banner variant={v.tier === "low" ? "default" : "alert"} icon={<NathanIcon name="warning" />}
        description={"Check that the agent shows approval code " + v.code + ". Approving runs every step below now, in order, as you. " +
          "If anything changed since the plan was made, Nathan stops before that step."} />
      <p className="nathan-text">{"“" + v.summary + "”"} <span className="nathan-muted">(written by the agent)</span></p>
      <p className="nathan-text">Approval code <Code>{v.code}</Code>{" · risk " + v.tier}</p>
      <AgentFacts agent={v.agent} />
      <p className="nathan-muted">{"Owned by " + v.owner + ". Requested at " + time(v.requestedAt) + ". This link expires at " + time(v.expiresAt) + "."}</p>
      <h2 className="nathan-subtitle">Steps</h2>
      <ol className="nathan-scope-list">
        {v.steps.map((s, i) => (
          <li key={i} className="nathan-text">
            {s.description} <span className="nathan-muted">{"(" + s.tier + ")"}</span>
            <details><summary className="nathan-muted">Exact call</summary><p className="nathan-muted"><Code>{s.tool}</Code></p><pre className="nathan-code">{s.args}</pre></details>
          </li>
        ))}
      </ol>
      <Decision options={options} csrf={csrf} action={action} approverEmail={v.approverEmail} approveLabel="Approve and run"
        note="Approving runs the steps now and records each one in the security audit." />
    </AuthLayout>,
    { title: "Approve this plan?", islands: ["agent-decision"] }
  );
}

export type AgentListRow = AgentView & { state: string; owner: string | null; createdAt: number };

export type PendingReview = {
  challenge: string; actor: string; agent: string; plan: string | null; decided: number;
};

export function reviewPage(row: PendingReview & { reason: string; digest: string }, csrf: string, options: Options, email: string) {
  return renderPage(
    <AuthLayout title="Review emergency approval">
      <p className="nathan-text">{"Administrator " + row.actor + " approved " + (row.plan ? "a plan" : "an enrollment") + " at " + time(row.decided) + "."}</p>
      <p className="nathan-text">Agent <Code>{row.agent}</Code></p>
      {row.plan ? <p className="nathan-text">Plan <Code>{row.plan}</Code></p> : null}
      <p className="nathan-muted">Request digest <Code>{row.digest}</Code></p>
      <h2 className="nathan-subtitle">Emergency reason</h2>
      <p className="nathan-text"><bdi>{row.reason}</bdi></p>
      <Decision options={{ ...options, deny: "" }} csrf={csrf} action={"/agents?review=" + row.challenge} approverEmail={email}
        approveLabel="Mark reviewed" note="This records your review. It cannot authorize a request or change a vote." />
      <a href="/agents">Back to agents</a>
    </AuthLayout>,
    { title: "Review emergency approval", islands: ["agent-decision"] }
  );
}

export function agentsListPage(rows: AgentListRow[], csrf: string, notice: string | null, queue: PendingReview[], userId: string): Response {
  const hosts = [...new Set(rows.flatMap(r => r.state === "active" ? [r.host] : []))];

  return renderPage(
    <AuthLayout title="Agents">
      {notice ? <Banner variant="default" role="status" icon={<NathanIcon name="success" />} description={notice} /> : null}
      {queue.length ? (
        <section>
          <h2 className="nathan-subtitle">Emergency approvals awaiting review</h2>
          <ul className="nathan-scope-list">
            {queue.map(r => (
              <li key={r.challenge} className="nathan-text">
                {r.actor + " · " + time(r.decided)} <Code>{r.plan ?? r.agent}</Code>
                {r.actor === userId ? <p className="nathan-muted">Another administrator must review this.</p>
                  : <p><a href={"/agents?review=" + r.challenge}>Review emergency approval</a></p>}
              </li>
            ))}
          </ul>
        </section>
      ) : null}
      <p className="nathan-text">Agents act for their owner and can only submit plans for a person to approve. Suspending one revokes its access at once;
        to restore it, the agent enrolls again and a person approves with a passkey.</p>
      {rows.length ? null : <p className="nathan-muted">No agents.</p>}
      <ul className="nathan-scope-list">
        {rows.map(r => (
          <li key={r.agentId} className="nathan-text">
            {"“" + r.name + "” on “" + r.host + "” · " + r.state + (r.owner ? " · owner " + r.owner : "") + " · since " + time(r.createdAt)}
            <p className="nathan-muted">Key <Code>{grouped(r.jkt)}</Code></p>
            {r.state === "active" || r.state === "pending" ? (
              <form className="nathan-form" method="post" action="/agents">
                <input type="hidden" name="csrf" value={csrf} />
                <input type="hidden" name="agent" value={r.agentId} />
                <Button type="submit" name="action" value="suspend" variant="secondary">Suspend</Button>
              </form>
            ) : null}
          </li>
        ))}
      </ul>
      {hosts.length ? <h2 className="nathan-subtitle">Suspend everything on a host</h2> : null}
      {hosts.map(h => (
        <form key={h} className="nathan-form" method="post" action="/agents">
          <input type="hidden" name="csrf" value={csrf} />
          <input type="hidden" name="host" value={h} />
          <Button type="submit" name="action" value="suspend-host" variant="secondary">{"Suspend all agents on “" + h + "”"}</Button>
        </form>
      ))}
    </AuthLayout>,
    { title: "Agents" }
  );
}
