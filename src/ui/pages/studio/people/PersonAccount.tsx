import type { JsonObject } from "../../../../shared/json";
import { useState } from "react";
import { previewWithoutGrant } from "../../../../shared/access-preview.mjs";
import { Badge } from "@cloudflare/kumo/components/badge";
import { Button } from "@cloudflare/kumo/components/button";
import type { accountView } from "../../../../auth/account-admin.ts";
import { apiGet, apiPost } from "../api.ts";
import { account as confirmations } from "../confirmations/people.ts";
import type { Confirmation } from "../confirmations/types.ts";
import { Code, DataTable, Facts, Loaded, Prose, RefreshButton, Row, Section, Subsection, factLabel, useAction, useLoad, when } from "../kit.tsx";
import { groupHref, PersonState } from "./shared.tsx";

type AccountView = Awaited<ReturnType<typeof accountView>>;

type Session = AccountView["sessions"][number];

type OidcApp = AccountView["connectedApps"]["oidc"][number];

type McpConnection = AccountView["connectedApps"]["mcp"][number];

type AppAccess = AccountView["access"]["applications"][number];

type AccountSection = "status" | "sessions" | "oidc" | "mcp";

export function PersonAccount({ id, onStateChange }: { id: string; onStateChange: () => void }) {
  const view = useLoad(() => apiGet<AccountView>("/users/account", { id }), [id]);

  return <>
    <Row><RefreshButton onClick={() => void view.reload()} label="Refresh account" /></Row>
    <Loaded state={view}>{data => <AccountDetails data={data} reload={() => void view.reload()} onStateChange={onStateChange} />}</Loaded>
  </>;
}

function AccountDetails({ data, reload, onStateChange }: { data: AccountView; reload: () => void; onStateChange: () => void }) {
  const { user, block, sessions, connectedApps, truncated } = data;
  const action = useAction();
  const [activeSection, setActiveSection] = useState<AccountSection>("status");
  const busy = action.outcome.kind === "busy";

  const change = (section: AccountSection, path: string, body: JsonObject, confirm: Confirmation, message: string,
    after: (result: { current?: boolean }) => void = reload) => {
    action.clear();
    setActiveSection(section);

    return action.run(phrase => apiPost<{ current?: boolean }>(path, { userId: user.id, ...body, confirm: phrase }), { confirm, message, after });
  };

  const refreshState = () => { reload(); onStateChange(); };
  const directoryOverride = block.unblockNeedsDirectoryOverride ? block.directory?.connection : undefined;
  const unblock = directoryOverride ? confirmations.unblockOverride(user.email, directoryOverride) : confirmations.unblock(user.email);
  const finishSessionChange = (current: boolean | undefined) => { if (current) location.assign("/sign-in"); else reload(); };

  return <>
    <Section title="Account status">
      <Row><PersonState state={block.deprovisioned ? "deprovisioned" : block.blocked ? "blocked" : "active"} /></Row>
      {block.reason ? <Prose>{block.reason}</Prose> : null}
      <Facts label="Account status details" value={{
        created: when(user.createdAt),
        directoryConnection: block.directory?.connection,
        blockedBy: block.by,
        blockedAt: block.at ? when(block.at) : undefined,
        blockExpires: block.expiresAt ? when(block.expiresAt) : undefined,
        directoryOverride: block.directory?.override ? "Active" : undefined
      }} />
      {block.unblockNeedsDirectoryOverride ? <Prose>The directory deprovisioned this account. Unblocking requires a recorded directory override.</Prose> : null}
      {block.blockRefusal && !block.canUnblock ? <p className="nathan-studio-muted">{block.blockRefusal}</p> : null}
      <Row>
        {block.canBlock ? <Button variant="secondary-destructive" disabled={busy}
          onClick={() => void change("status", "/users/block", {}, confirmations.block(user.email), "Account blocked", refreshState)}>Block account</Button> : null}
        {block.canUnblock ? <Button variant="secondary" disabled={busy}
          onClick={() => void change("status", "/users/unblock", { directoryOverride: Boolean(directoryOverride) }, unblock, "Account unblocked", refreshState)}>
          {directoryOverride ? "Override directory and unblock" : "Unblock account"}
        </Button> : null}
      </Row>
      {activeSection === "status" ? action.view : null}
    </Section>

    <Section title="Sessions">
      <Row><Button variant="secondary-destructive" disabled={busy}
        onClick={() => void change("sessions", "/users/sessions/end-all", {}, confirmations.signOutEverywhere(user.email), "Signed out everywhere",
          () => finishSessionChange(sessions.some(session => session.current)))}>Sign out everywhere</Button></Row>
      {activeSection === "sessions" ? action.view : null}
      <DataTable label="Active sessions" rows={sessions} empty="No active sessions." columns={[
        { key: "userAgent", label: "User agent", render: (session: Session) => <div className="nathan-stack-tight">
          {session.userAgent ?? "Unknown"}{session.current ? <Badge variant="info">Current session</Badge> : null}
        </div> },
        { key: "ipAddress", label: "IP address" },
        { key: "createdAt", label: "Signed in", render: (session: Session) => when(session.createdAt) },
        { key: "updatedAt", label: "Last extended", render: (session: Session) => when(session.updatedAt) },
        { key: "expiresAt", label: "Expires", render: (session: Session) => when(session.expiresAt) },
        { key: "actions", label: "Actions", render: (session: Session) => <Button size="sm" variant="secondary-destructive" disabled={busy}
          aria-label={session.current ? "End current session" : "End session " + session.id}
          onClick={() => void change("sessions", "/users/sessions/end", { sessionId: session.id }, confirmations.endSession(session.id, user.email, session.current),
            "Session ended", result => finishSessionChange(result.current))}>End session</Button> }
      ]} />
      {truncated.sessions ? <Prose>Showing a limited set of the most recent sessions. Sign out everywhere ends them all.</Prose> : null}
    </Section>

    <SignInMethods methods={data.signInMethods} truncated={truncated} />

    <Section title="Connected apps">
      <Subsection title="OIDC clients">
        {activeSection === "oidc" ? action.view : null}
        <DataTable label="Connected OIDC clients" rows={connectedApps.oidc} rowKey={(app: OidcApp) => app.clientId}
          empty="No OIDC consents or active tokens." columns={[
            { key: "client", label: "Client", render: (app: OidcApp) => <div className="nathan-stack-tight">
              <strong>{app.name || app.clientId}</strong>
              {app.name && app.name !== app.clientId ? <Code>{app.clientId}</Code> : null}
              {app.disabled ? <Badge variant="neutral">Disabled</Badge> : null}
            </div> },
            { key: "scopes", label: "Consented scopes", render: (app: OidcApp) => app.consent?.scopes.join(", ") || "—" },
            { key: "consent", label: "Consent granted", render: (app: OidcApp) => when(app.consent?.grantedAt) },
            { key: "tokens", label: "Active tokens", render: (app: OidcApp) => app.accessTokens + app.refreshTokens },
            { key: "actions", label: "Actions", render: (app: OidcApp) => <Button size="sm" variant="secondary-destructive" disabled={busy}
              aria-label={"Revoke OIDC access for " + (app.name || app.clientId)} onClick={() => void change("oidc", "/users/consents/revoke", { clientId: app.clientId },
                confirmations.revokeConsent(app.clientId, app.name || app.clientId, user.email), "OIDC access revoked")}>Revoke</Button> }
          ]} />
        {truncated.consents || truncated.tokens ? <Prose>Showing a limited set of the most recent consents and tokens.</Prose> : null}
      </Subsection>
      <Subsection title="MCP connections">
        {activeSection === "mcp" ? action.view : null}
        <DataTable label="MCP connections" rows={connectedApps.mcp} empty="No active MCP connections." columns={[
          { key: "client", label: "Client", render: (connection: McpConnection) => connection.clientName || connection.clientId },
          { key: "server", label: "Server", render: (connection: McpConnection) => <div className="nathan-stack-tight">
            {connection.resourceName ? <strong>{connection.resourceName}</strong> : null}<Code>{connection.resource}</Code>
          </div> },
          { key: "scopes", label: "Scopes" },
          { key: "expiresAt", label: "Expires", render: (connection: McpConnection) => when(connection.expiresAt) },
          { key: "actions", label: "Actions", render: (connection: McpConnection) => <Button size="sm" variant="secondary-destructive" disabled={busy}
            aria-label={"Revoke connection to " + (connection.resourceName || connection.resource)}
            onClick={() => void change("mcp", "/users/mcp-connections/revoke", { grantId: connection.id },
              confirmations.revokeMcpConnection(connection.id, connection.clientName || connection.clientId, connection.resourceName || connection.resource),
              "MCP connection revoked")}>Revoke</Button> }
        ]} />
        {truncated.mcp ? <Prose>Showing a limited set of the most recent MCP connections.</Prose> : null}
      </Subsection>
    </Section>

    <EffectiveAccess userId={user.id} applications={data.access.applications} />
  </>;
}

function SignInMethods({ methods, truncated }: { methods: AccountView["signInMethods"]; truncated: AccountView["truncated"] }) {
  return <Section title="Sign-in methods">
    <Facts label="Account sign-in methods" value={{
      email: methods.emailVerified ? "Verified" : "Awaiting verification",
      password: methods.password ? "Set" : "Not set",
      authenticatorApp: methods.totp.enrolled ? "Enrolled" : methods.totp.pending ? "Enrollment pending" : "Not enrolled",
      twoFactorEnabled: methods.twoFactorEnabled
    }} />
    <Subsection title="Passkeys">
      <DataTable label="Passkeys" rows={methods.passkeys} empty="No passkeys enrolled." columns={[
        { key: "name", label: "Name", render: (key: AccountView["signInMethods"]["passkeys"][number]) => key.name || "Unnamed passkey" },
        { key: "deviceType", label: "Device type", render: key => key.deviceType ? factLabel(key.deviceType) : "—" },
        { key: "backedUp", label: "Backed up" },
        { key: "createdAt", label: "Enrolled", render: key => when(key.createdAt) }
      ]} />
      {truncated.passkeys ? <Prose>Showing a limited set of enrolled passkeys.</Prose> : null}
    </Subsection>
    <Subsection title="Linked providers">
      <DataTable label="Linked providers" rows={methods.providers} empty="No sign-in providers linked." columns={[
        { key: "provider", label: "Provider" }, { key: "linkedAt", label: "Linked", render: provider => when(provider.linkedAt) }
      ]} />
      {truncated.providers ? <Prose>Showing a limited set of linked providers.</Prose> : null}
    </Subsection>
  </Section>;
}

const ACCESS_REASONS = new Map(Object.entries({
  granted: "Role grant", signed_in: "Available to signed-in users", no_grant: "No role grant",
  app_disabled: "Application disabled", user_blocked: "Account blocked", app_membership_revoked: "Application membership revoked"
}));

function GrantSources({ app, userId }: { app: AppAccess; userId: string }) {
  const [selected, setSelected] = useState<number | null>(null);
  const result = selected === null ? null : previewWithoutGrant(userId, app, selected);

  return <ul className="nathan-studio-list">
    {app.via.map((grant: { type: string; id: string; role: string; name?: string | null }, i: number) => {
      const group = grant.type === "group";
      const source = group ? grant.name || grant.id : "direct grant";

      return <li key={JSON.stringify([grant.type, grant.id, grant.role])}>
        <Code>{grant.role}</Code>{" via "}{group ? <a className="nathan-studio-link" href={groupHref(grant.id)}>{source}</a> : source}
        {app.allowed && <Button size="sm" variant="ghost" aria-expanded={selected === i}
          aria-label={"Preview removing " + grant.role + " via " + source + " for " + app.id}
          onClick={() => setSelected(selected === i ? null : i)}>
          {selected === i ? "Close preview" : "Preview removal"}
        </Button>}
        {selected === i && !result && <div role="status">Preview unavailable. Refresh the account and try again.</div>}
        {selected === i && result && <div role="status">
          <Prose>{result.allowed ? "Access would remain." : "Access would end."} {ACCESS_REASONS.get(result.reason)}</Prose>
          <Prose>Permissions lost · {result.lost.join(", ") || "None"}</Prose>
          <Prose>Roles retained · {result.roles.join(", ") || "None"}</Prose>
          <Prose>Permissions retained · {result.permissions.join(", ") || "None"}</Prose>
          {group && <Prose>Only this person’s result is shown. Revoking a group grant affects every member.</Prose>}
        </div>}
      </li>;
    })}
  </ul>;
}

function EffectiveAccess({ applications, userId }: { applications: AppAccess[]; userId: string }) {
  return <Section title="Effective access">
    <Prose>Preview one grant removal using this account snapshot. No changes are saved. Refresh before acting.</Prose>
    <DataTable label="Effective application access" rows={applications} empty="No application access recorded for this account." columns={[
      { key: "id", label: "Application" },
      { key: "allowed", label: "Access", render: (app: AppAccess) => <Badge variant={app.allowed ? "success" : "neutral"}>{app.allowed ? "Allowed" : "Denied"}</Badge> },
      { key: "reason", label: "Reason", render: (app: AppAccess) => ACCESS_REASONS.get(app.reason) ?? factLabel(app.reason) },
      { key: "roles", label: "Roles" }, { key: "permissions", label: "Permissions" },
      { key: "via", label: "Grant sources", render: (app: AppAccess) => app.via.length
        ? <GrantSources key={JSON.stringify([userId, app])} app={app} userId={userId} /> : "—" }
    ]} />
  </Section>;
}
