/**
 * NATH-68: pages for /approve/oauth-client/<token> (src/auth/client-approval.ts), in stock Kumo on
 * the hosted AuthLayout like the MCP consent and connections pages.
 *
 * - The step-up page shows nothing about the request. Its one button runs a passkey sign-in through
 *   the `client-approval` island (plain script, same-origin fetch to Better Auth) and reloads. Each
 *   decision needs its own tap made after the request (NATH-68 review S1).
 * - The details page runs no script (script-src 'none'): a plain same-origin form posts back to the
 *   same path with the session-bound CSRF token. Every value is React-escaped; the client's name is
 *   quoted and marked as chosen by whoever registered it.
 * - Outcome pages have no form and no script. Nothing on these pages redirects.
 */
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button } from "@cloudflare/kumo/components/button";
import { Fragment } from "react";
import { renderPage } from "../ui/render.tsx";
import { AuthLayout } from "../ui/layouts/AuthLayout.tsx";
import { NathanIcon } from "../ui/icons.tsx";

export type ClientApprovalView = {
  clientId: string; name: string; redirectUris: string[]; postLogoutRedirectUris: string[]; scopes: string[]; grantTypes: string[]; resources: string[];
  tokenEndpointAuthMethod: string; pkce: string;
  /** Why only a person may enable it, as sentences; previousRedirectUris is set when a redirect change is one of the reasons. */
  reasons: string[]; previousRedirectUris: string[] | null;
  /** The MCP OAuth client whose token asked; its name is chosen at registration, like the client's. */
  requesterClientId: string | null; requesterClientName: string | null;
  requestedBy: string; requestedAt: number; expiresAt: number; approverEmail: string;
};

const Code = ({ children }: { children: string }) => <code className="nathan-code">{children}</code>;
const time = (s: number) => new Date(s * 1000).toISOString().replace("T", " ").slice(0, 16) + " UTC";

function Values({ label, values }: { label: string; values: string[] }) {
  return (
    <>
      <h2 className="nathan-subtitle">{label}</h2>
      {values.length
        ? <ul className="nathan-scope-list">{values.map(v => <li key={v} className="nathan-text"><Code>{v}</Code></li>)}</ul>
        : <p className="nathan-muted">None.</p>}
    </>
  );
}

/** No fresh passkey verification on this session: offer it, show nothing else. */
export function approvalStepUpPage(): Response {
  return renderPage(
    <AuthLayout title="Confirm it's you">
      <div className="nathan-stack" data-nathan-client-approval="">
        <p className="nathan-text">An agent asked to enable an OAuth client that only a person may enable. Sign in with your administrator passkey to see the request.
          Each approval needs its own passkey confirmation, made after the request.</p>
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

/** The request, for a stepped-up administrator. */
export function approvalDetailsPage(v: ClientApprovalView, csrf: string, action: string): Response {
  return renderPage(
    <AuthLayout title="Enable an OAuth client?">
      <Banner variant="alert" icon={<NathanIcon name="warning" />}
        description="Approve only if you asked an agent to set this client up, just now, and you recognise every address below. Sign-in codes for this client go to these addresses." />
      <p className="nathan-text">
        {v.name ? <>{"“" + v.name + "”"} </> : null}<span className="nathan-muted">(name chosen at registration, not verified by Nathan)</span>
      </p>
      <p className="nathan-text">Client <Code>{v.clientId}</Code></p>
      <p className="nathan-muted">{"Requested by " + v.requestedBy + " at " + time(v.requestedAt) + ". This link expires at " + time(v.expiresAt) + "."}</p>
      <p className="nathan-text">
        {"Asked through MCP client "}{v.requesterClientId ? <Code>{v.requesterClientId}</Code> : "(not recorded)"}
        {v.requesterClientName ? <> {"“" + v.requesterClientName + "”"}</> : null}
      </p>
      <h2 className="nathan-subtitle">Why a person must enable it</h2>
      <ul className="nathan-scope-list">{v.reasons.map(r => <li key={r} className="nathan-text">{r}</li>)}</ul>
      <Values label="Redirect URIs" values={v.redirectUris} />
      {v.previousRedirectUris
        ? <Values label="Redirect URIs before the change over MCP" values={v.previousRedirectUris} />
        : null}
      <Values label="Post-logout redirect URIs" values={v.postLogoutRedirectUris} />
      <Values label="Scopes" values={v.scopes} />
      <Values label="Resources" values={v.resources} />
      {v.grantTypes.length ? <p className="nathan-muted">Grants: {v.grantTypes.map((g, i) => <Fragment key={g}>{i ? ", " : null}<Code>{g}</Code></Fragment>)}</p> : null}
      <p className="nathan-muted">Client authentication: <Code>{v.tokenEndpointAuthMethod}</Code></p>
      <p className="nathan-muted">{"PKCE: " + v.pkce}</p>
      <form className="nathan-form" method="post" action={action}>
        <input type="hidden" name="csrf" value={csrf} />
        <p className="nathan-muted">{"Signed in as " + v.approverEmail + ". Approving enables the client now and is recorded in the security audit."}</p>
        <div className="nathan-actions">
          <Button type="submit" name="decision" value="approve" variant="primary" size="lg">Approve and enable</Button>
          <Button type="submit" name="decision" value="deny" variant="secondary" size="lg">Deny</Button>
        </div>
      </form>
    </AuthLayout>,
    { title: "Enable an OAuth client?" }
  );
}

/** Migration 0066: a request to switch a server's registered-clients-only setting. */
export type SettingApprovalView = {
  identifier: string; appId: string; current: boolean; next: boolean;
  selfRegisteredGrants: number; selfRegisteredPending: number; registeredClients: number;
  requestedBy: string; requestedAt: number; expiresAt: number; approverEmail: string; requesterClientId: string | null;
};

export function approvalSettingPage(v: SettingApprovalView, csrf: string, action: string): Response {
  const title = v.next ? "Allow only registered clients?" : "Allow self-registered clients again?";

  return renderPage(
    <AuthLayout title={title}>
      {v.next
        ? <Banner variant="error" icon={<NathanIcon name="warning" />}
          description={"Approving permanently revokes " + v.selfRegisteredGrants + " connection(s) of self-registered clients to this server, " +
            "with their refresh tokens, and " + v.selfRegisteredPending + " pending sign-in(s). Turning the setting off later does not bring them back: " +
            "those people must connect again with a client an administrator registered."} />
        : <Banner variant="alert" icon={<NathanIcon name="warning" />}
          description="Approving lets any client that registers itself ask people to connect it to this server again. Connections revoked when the setting was switched on stay revoked." />}
      <p className="nathan-text">MCP server <Code>{v.identifier}</Code></p>
      <p className="nathan-text">Application <Code>{v.appId}</Code></p>
      <p className="nathan-text">{"Registered clients only: " + (v.current ? "on" : "off") + " → " + (v.next ? "on" : "off")}</p>
      <p className="nathan-muted">{v.registeredClients + " administrator-registered client(s) for this server are not affected."}</p>
      <p className="nathan-muted">{"Requested by " + v.requestedBy + " at " + time(v.requestedAt) + ". This link expires at " + time(v.expiresAt) + "."}</p>
      <p className="nathan-text">{"Asked through MCP client "}{v.requesterClientId ? <Code>{v.requesterClientId}</Code> : "(not recorded)"}</p>
      <form className="nathan-form" method="post" action={action}>
        <input type="hidden" name="csrf" value={csrf} />
        <p className="nathan-muted">{"Signed in as " + v.approverEmail + ". Approving changes the setting now and is recorded in the security audit."}</p>
        <div className="nathan-actions">
          <Button type="submit" name="decision" value="approve" variant="primary" size="lg">{v.next ? "Approve and revoke" : "Approve"}</Button>
          <Button type="submit" name="decision" value="deny" variant="secondary" size="lg">Deny</Button>
        </div>
      </form>
    </AuthLayout>,
    { title }
  );
}

export function approvalOutcomePage(title: string, message: string, ok: boolean, status = 200): Response {
  return renderPage(
    <AuthLayout title={title}>
      <Banner variant={ok ? "default" : "error"} role={ok ? "status" : "alert"} icon={<NathanIcon name={ok ? "success" : "warning"} />} description={message} />
    </AuthLayout>,
    { title, status, formAction: ["'none'"] }
  );
}
