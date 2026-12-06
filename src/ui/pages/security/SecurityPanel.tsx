/**
 * NATH-38: the interactive part of /security, rendered by the Worker and hydrated by the
 * `security` island (src/ui/islands/security.tsx). One island for the whole panel: administrator
 * onboarding, TOTP enrolment and passkeys.
 *
 * - Every button is disabled in the server markup and enabled once React hydrates, so nothing
 *   looks usable without its script.
 * - The "Add to built-in authenticator" link has no href in the server markup. Its href is only
 *   ever authenticatorLink()'s result (src/auth/totp-link.mjs: otpauth://totp only, or null).
 * - The QR is inline SVG drawn from /security/api/totp-qr's module matrix, so img-src stays 'none'.
 * - All server-supplied text (status, passkey names, recovery codes) is rendered as React text.
 */
import { useEffect, useRef, useState, type ReactNode } from "react";
import { Banner } from "@cloudflare/kumo/components/banner";
import { Button, LinkButton } from "@cloudflare/kumo/components/button";
import { Input } from "@cloudflare/kumo/components/input";
import { Label } from "@cloudflare/kumo/components/label";
import { Link } from "@cloudflare/kumo/components/link";
import { LayerCard } from "@cloudflare/kumo/components/layer-card";
import { CheckCircle } from "@phosphor-icons/react/dist/ssr/CheckCircle";
import { Copy } from "@phosphor-icons/react/dist/ssr/Copy";
import { DeviceMobile } from "@phosphor-icons/react/dist/ssr/DeviceMobile";
import { Fingerprint } from "@phosphor-icons/react/dist/ssr/Fingerprint";
import { Info } from "@phosphor-icons/react/dist/ssr/Info";
import { Key } from "@phosphor-icons/react/dist/ssr/Key";
import { ListBullets } from "@phosphor-icons/react/dist/ssr/ListBullets";
import { ShieldCheck } from "@phosphor-icons/react/dist/ssr/ShieldCheck";
import { Usb } from "@phosphor-icons/react/dist/ssr/Usb";
import { XCircle } from "@phosphor-icons/react/dist/ssr/XCircle";
import type { IconProps } from "@phosphor-icons/react";
import type { ComponentType } from "react";
import { authenticatorLink } from "../../../auth/totp-link.mjs";
import { ICON_SIZE, ICON_WEIGHT, iconA11y } from "../../icon-defaults.ts";
import {
  api, addPasskey, bootstrapStatus, completeBootstrap, enableTotp, listPasskeys, passkeyStepUp, qrPath, redeemEnrollmentCode, totpQr, totpSecret,
  verifyTotp, type BootstrapStatus, type PasskeySummary, type QrMatrix
} from "./security-client.ts";

export interface SecurityPanelProps { managementHost?: boolean }

type Tone = "info" | "success" | "error";
interface Message { tone: Tone; text: string; lines?: string[] }

const icon = (Icon: ComponentType<IconProps>, size = ICON_SIZE) => <Icon size={size} weight={ICON_WEIGHT} {...iconA11y()} />;
const errorText = (e: unknown) => e instanceof Error ? e.message : String(e);

const S = {
  card: { padding: 20, display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: 14, minWidth: 0 },
  heading: { display: "flex", alignItems: "center", gap: 10, margin: 0, fontSize: 18, lineHeight: 1.3, fontWeight: 600 },
  subheading: { margin: 0, fontSize: 15, fontWeight: 600 },
  actions: { display: "flex", flexWrap: "wrap", gap: 8 },
  steps: { margin: 0, paddingLeft: 20, display: "grid", gap: 6, lineHeight: 1.5 },
  mono: { fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 15, letterSpacing: "0.04em", overflowWrap: "anywhere" },
  codes: { margin: 0, paddingLeft: 28, display: "grid", gridTemplateColumns: "repeat(auto-fill, minmax(120px, 1fr))", gap: "4px 16px",
    fontFamily: "ui-monospace, SFMono-Regular, Menlo, monospace", fontSize: 15 },
  qr: { display: "grid", placeItems: "center", padding: 8 },
  list: { margin: 0, padding: 0, listStyle: "none", display: "grid", gap: 8 },
  muted: { margin: 0, lineHeight: 1.5, opacity: 0.8 },
  /** A long label wraps inside the card at 375px instead of overflowing it. */
  wrapButton: { width: "100%", maxWidth: "100%", flexShrink: 1, height: "auto", minHeight: 36, paddingBlock: 8, whiteSpace: "normal", textAlign: "left" }
} as const;

function Section({ id, title, icon: Icon, children, hidden }: { id?: string; title: string; icon: ComponentType<IconProps>; children: ReactNode; hidden?: boolean }) {
  return (
    <LayerCard render={<section />} id={id} hidden={hidden} style={hidden ? { ...S.card, display: "none" } : S.card} aria-labelledby={id ? id + "-title" : undefined}>
      <h2 id={id ? id + "-title" : undefined} style={S.heading}>{icon(Icon, 22)}{title}</h2>
      {children}
    </LayerCard>
  );
}

/**
 * Kumo Label + Input with fixed ids. Input's own `label` prop takes React useId ids, which differ
 * between the full-page server render and the island-only hydration.
 */
function TextField({ id, label, children }: { id: string; label: string; children: ReactNode }) {
  return (
    <div style={{ display: "grid", gap: 6 }}>
      <Label htmlFor={id}>{label}</Label>
      {children}
    </div>
  );
}

function Status({ id, message }: { id: string; message: Message | null }) {
  // The live region is always present so screen readers announce later updates.
  return (
    <div id={id} role="status" aria-live="polite">
      {message ? (
        <Banner
          variant={message.tone === "error" ? "error" : "default"}
          icon={icon(message.tone === "error" ? XCircle : message.tone === "success" ? CheckCircle : Info)}
          description={message.lines ? (
            <>
              <span>{message.text}</span>
              <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>{message.lines.map(line => <li key={line}>{line}</li>)}</ul>
            </>
          ) : message.text}
        />
      ) : null}
    </div>
  );
}

function adminInstruction(status: BootstrapStatus) {
  if (status.requiresFactorRecovery) return "Contact your Cloudflare account operator to recover your authenticator before adding a sign-in method.";
  if (status.enrollmentCode === "code_required") return "Enter the one-time enrollment code your operator gave you, then add your first passkey or authenticator app on this page.";
  if (status.requiresSignIn) return "Sign in with your administrator identity provider, password, or passkey to continue.";
  if (status.requiresPasskeyRecovery) return status.isInitialAdmin
    ? "Contact your Cloudflare account operator for initial owner recovery. This installation requires a registered passkey."
    : "Ask an administrator to revoke your administrator grant. Then enroll a passkey on your Security page and ask them to restore your grant.";
  if (status.pendingLegacyTotp) return "Enter the six-digit code from the app where you saved your original setup key to finish enrollment.";
  if (status.managementTotp && status.totpVerified && !status.passkeys && status.requirements?.recentPasskey)
    return "Enter your authenticator code below, then add your first passkey and verify it to open Studio.";
  if (status.sessionReady) return "Your administrator session is verified.";
  if (!status.ready && status.requirements?.totp && !status.totpVerified) return "This installation requires both a passkey and an authenticator app. Set up your authenticator app below.";
  if ((!status.ready && status.requirements?.passkey) || (status.requirements?.recentPasskey && !status.passkeys))
    return "Add a passkey below, then verify with it to open Studio.";
  if (!status.ready) return "Choose an authenticator app or a passkey below.";
  if (status.state !== "complete") return status.isInitialAdmin ? "Your authenticator is enrolled. Complete initial setup to continue." : "The initial administrator needs to complete setup.";
  if (status.requirements?.recentPasskey) return "Verify with your passkey to open Studio.";
  return "Verify with your enrolled passkey or enter a six-digit code from your authenticator app to open Studio.";
}

function AdminSetup({ admin, busy, message, signIn, finishSetup, stepUp, checkStatus }: {
  admin: BootstrapStatus | null; busy: boolean; message: Message | null;
  signIn: () => void; finishSetup: () => void; stepUp: () => void; checkStatus: () => void;
}) {
  return (
    <Section id="admin-setup" title={admin?.state === "complete" ? "Administrator access" : "Administrator setup"} icon={ShieldCheck} hidden={!admin && !message}>
      {admin && <p style={S.muted}>{adminInstruction(admin)}</p>}
      <div style={S.actions}>
        {admin?.requiresSignIn && !admin.requiresFactorRecovery &&
          <Button variant="primary" disabled={busy} onClick={signIn}>Sign in for Studio</Button>}
        {admin && !admin.requiresSignIn && !admin.requiresFactorRecovery && !admin.requiresPasskeyRecovery && <>
          {admin.isInitialAdmin && admin.state !== "complete" && <Button id="admin-finish" variant="primary"
            disabled={busy || !admin.ready} onClick={finishSetup}>Complete initial setup</Button>}
          {admin.sessionReady ? (admin.managementHost
            ? <LinkButton href="/studio/users" variant="primary">Open user management</LinkButton>
            : <LinkButton href="/studio" variant="primary">Open Identity Studio</LinkButton>) : <>
            {admin.passkeys ? <Button id="admin-stepup" variant="secondary" icon={icon(Fingerprint)}
              disabled={busy} onClick={stepUp}>Verify with passkey</Button> : <Link href="#passkeys-section">Set up a passkey</Link>}
            {(admin.pendingLegacyTotp || (admin.totpVerified && (!admin.requirements?.recentPasskey || (admin.managementTotp && !admin.passkeys)))) &&
              <Link href="#totp-code">Use an authenticator code</Link>}
            {!admin.totpVerified && !admin.pendingLegacyTotp && <Link href="#totp">Set up an authenticator app</Link>}
          </>}
        </>}
        <Button id="admin-status" variant="secondary" disabled={busy} onClick={checkStatus}>Refresh status</Button>
      </div>
      <Status id="admin-setup-status" message={message} />
    </Section>
  );
}

/**
 * NATH-51: the operator's one-time enrollment code. Shown only while this session needs one; the
 * server consumes it and binds it to this session, which alone may then add the first factor.
 */
function EnrollmentCode({ busy, value, setValue, submit, message }: {
  busy: boolean; value: string; setValue: (v: string) => void; submit: () => void; message: Message | null;
}) {
  return (
    <Section id="enrollment-code" title="Enrollment code" icon={Key}>
      <p style={S.muted}>Your operator gave you a one-time code when they made you an administrator. Enter it here, then add your first passkey or authenticator app in this same session within 30 minutes. It works once.</p>
      <TextField id="enrollment-code-input" label="Enrollment code">
        <Input id="enrollment-code-input" aria-label="Enrollment code" autoComplete="one-time-code" spellCheck={false}
          maxLength={40} value={value} onChange={e => setValue(e.currentTarget.value)} />
      </TextField>
      <div style={S.actions}>
        <Button id="enrollment-code-submit" variant="primary" disabled={busy || value.trim().length < 25} onClick={submit}>Use code</Button>
      </div>
      <Status id="enrollment-code-status" message={message} />
    </Section>
  );
}

function QrCode({ matrix }: { matrix: QrMatrix }) {
  const { full, d } = qrPath(matrix);
  return (
    <svg viewBox={"0 0 " + full + " " + full} width="224" height="224" shapeRendering="crispEdges" aria-hidden="true">
      <rect width={full} height={full} fill="#fff" />
      <path d={d} fill="#000" />
    </svg>
  );
}

function TotpSetup({ totpUri, qr, recoveryCodes, hydrated, managementHost, copy }: {
  totpUri: string | null; qr: QrMatrix | null | "unavailable"; recoveryCodes: string[] | null;
  hydrated: boolean; managementHost: boolean; copy: (text: string, done: string) => void;
}) {
  const { secret, grouped } = totpSecret(totpUri ?? "");
  // The only href the built-in authenticator link ever gets.
  const openHref = totpUri ? authenticatorLink(totpUri) : null;

  return (
    <div id="totp-enroll" hidden={totpUri == null} style={{ display: totpUri == null ? "none" : "grid", gap: 14 }}>
      <h3 style={S.subheading}>Setting up on this phone?</h3>
      <div style={{ display: "grid", gap: 8 }}>
        <p style={{ margin: 0 }}><strong>Google Authenticator, Microsoft Authenticator or 1Password:</strong></p>
        <div style={S.actions}>
          <Button id="totp-copy" type="button" variant="primary" icon={icon(Copy)} disabled={!hydrated || !secret}
            onClick={() => copy(secret, "Key copied. Paste it into your authenticator app, then enter the 6-digit code.")}>Copy key</Button>
        </div>
        <ol style={S.steps}>
          <li>In the app tap <strong>+</strong>.</li>
          <li>Choose <strong>Enter a setup key</strong> and paste the key.</li>
          <li>Keep <strong>Time based</strong> and save.</li>
        </ol>
      </div>
      <div style={{ display: "grid", gap: 8 }}>
        <p style={{ margin: 0 }}><strong>Your phone&apos;s built-in code app:</strong></p>
        <div style={S.actions}>
          <LinkButton id="totp-open" variant="secondary" href={openHref ?? undefined} hidden={!openHref}>Add to built-in authenticator</LinkButton>
        </div>
        <p style={S.muted}>On iPhone this always opens Apple Passwords (iOS sends these links there, not to Google Authenticator); on Android it opens the app that handles authenticator links.</p>
      </div>
      <p style={{ margin: 0 }}>Then come back to this page and enter the 6-digit code the app shows.</p>

      <h3 style={S.subheading}>On a computer?</h3>
      <p style={S.muted}>Scan this code with your phone&apos;s authenticator app (or Yubico Authenticator for a YubiKey):</p>
      <div id="totp-qr" role="img" aria-label="TOTP enrollment QR code" style={S.qr}>
        {qr && qr !== "unavailable" ? <QrCode matrix={qr} /> : null}
        {qr === "unavailable" ? <span>QR code unavailable; enter the key manually.</span> : null}
      </div>
      <div style={{ display: "grid", gap: 4 }}>
        <span>Setup key (time-based, 6 digits):</span>
        <code id="totp-secret" style={S.mono}>{grouped}</code>
      </div>

      {!managementHost && <div id="totp-setup" style={{ display: recoveryCodes ? "grid" : "none", gap: 8 }}>
        <Banner variant="alert" icon={icon(Key)} title="Recovery codes"
          description="Shown once. Copy them to a secure offline manager now; each code works one time." />
        {recoveryCodes && recoveryCodes.length ? (
          <>
            <ol id="recovery-codes" style={S.codes}>{recoveryCodes.map(c => <li key={c}>{c}</li>)}</ol>
            <div style={S.actions}>
              <Button id="recovery-copy" type="button" variant="secondary" icon={icon(Copy)} disabled={!hydrated}
                onClick={() => copy(recoveryCodes.join("\n"), "Recovery codes copied. Store them offline.")}>Copy recovery codes</Button>
            </div>
          </>
        ) : null}
      </div>}
    </div>
  );
}

export function SecurityPanel({ managementHost = false }: SecurityPanelProps) {
  const [hydrated, setHydrated] = useState(false);
  const [busy, setBusy] = useState(false);

  const [admin, setAdmin] = useState<BootstrapStatus | null>(null);
  const [adminMessage, setAdminMessage] = useState<Message | null>(null);

  // TOTP
  const passwordInput = useRef<HTMLInputElement>(null);
  const [totpUri, setTotpUri] = useState<string | null>(null);
  const [qr, setQr] = useState<QrMatrix | null | "unavailable">(null);
  const [recoveryCodes, setRecoveryCodes] = useState<string[] | null>(null);
  const [code, setCode] = useState("");
  const [totpMessage, setTotpMessage] = useState<Message | null>(null);

  // NATH-51 enrollment code
  const [enrollmentCode, setEnrollmentCode] = useState("");
  const [codeMessage, setCodeMessage] = useState<Message | null>(null);

  // Passkeys
  const [passkeyMessage, setPasskeyMessage] = useState<Message | null>(null);
  const [passkeys, setPasskeys] = useState<PasskeySummary[] | null>(null);

  const showBootstrap = (s: BootstrapStatus) => {
    setAdmin(s.isAdministrator ? s : null);
    setAdminMessage(null);
  };

  useEffect(() => {
    setHydrated(true);
    void bootstrapStatus().then(showBootstrap).catch(() => {
      if (managementHost || new URLSearchParams(location.search).get("setup") === "admin")
        setAdminMessage({ tone: "error", text: "Could not load your setup requirements. Refresh the status to try again." });
    });
  }, [managementHost]);

  const run = (work: () => Promise<void>) => async () => {
    setBusy(true);
    try { await work(); } finally { setBusy(false); }
  };
  const disabled = !hydrated || busy;
  const codeRequired = admin?.enrollmentCode === "code_required";
  const factorsDisabled = disabled || (managementHost && !admin) || admin?.requiresFactorRecovery ||
    admin?.requiresPasskeyRecovery || admin?.requiresSignIn || codeRequired;

  const signIn = run(async () => {
    try { await api("/sign-out", "POST", {}); location.assign("/sign-in?setup=admin"); }
    catch (e) { setAdminMessage({ tone: "error", text: errorText(e) }); }
  });

  const signInForPasskey = run(async () => {
    try { await api("/sign-out", "POST", {}); location.assign("/sign-in?setup=passkey"); }
    catch (e) { setPasskeyMessage({ tone: "error", text: errorText(e) }); }
  });

  const checkStatus = run(async () => {
    try { showBootstrap(await bootstrapStatus()); }
    catch (e) { setAdminMessage({ tone: "error", text: errorText(e) }); }
  });

  const finishSetup = run(async () => {
    if (!managementHost && !confirm(admin?.totpVerified ? "Have you saved your authenticator recovery codes? Complete administrator setup?" : "Complete administrator setup with your passkey?")) return;
    try {
      await completeBootstrap();
      const status = await bootstrapStatus();
      if (managementHost && status.sessionReady) location.assign("/studio/users");
      else showBootstrap(status);
    } catch (e) { setAdminMessage({ tone: "error", text: errorText(e) }); }
  });

  const stepUp = run(async () => {
    try {
      await passkeyStepUp();
      setAdminMessage({ tone: "success", text: "Fresh passkey authentication completed. Redirecting to Identity Studio." });
      const status = await bootstrapStatus();
      if (status.sessionReady) location.assign(managementHost ? "/studio/users" : "/studio");
      else showBootstrap(status);
    } catch (e) { setAdminMessage({ tone: "error", text: errorText(e) }); }
  });

  const useCode = run(async () => {
    try {
      await redeemEnrollmentCode(enrollmentCode);
      setEnrollmentCode("");
      setCodeMessage(null);
      showBootstrap(await bootstrapStatus());
    } catch (e) { setCodeMessage({ tone: "error", text: errorText(e) }); }
  });

  const startTotp = run(async () => {
    try {
      // Autofill can populate the server-rendered password field before hydration.
      const result = await enableTotp(passwordInput.current?.value ?? "");
      const uri = String(result.totpURI || "");
      setTotpUri(uri);
      setQr(null);
      if (!managementHost) setRecoveryCodes(Array.isArray(result.backupCodes) ? result.backupCodes.map(String) : []);
      setTotpMessage({ tone: "info", text: "Enter the 6-digit code to verify enrollment." });
      setQr((await totpQr(uri)) ?? "unavailable");
    } catch (e) { setTotpMessage({ tone: "error", text: errorText(e) }); }
  });

  const copy = async (text: string, done: string) => {
    try { await navigator.clipboard.writeText(text); setTotpMessage({ tone: "success", text: done }); }
    catch { setTotpMessage({ tone: "error", text: "Copy failed; select the text and copy it manually." }); }
  };

  const verify = run(async () => {
    try {
      await verifyTotp(code);
      setCode("");
      setTotpMessage({ tone: "success", text: admin && !admin.totpVerified ? "TOTP enrollment verified." : "Authenticator code verified." });
      if (admin) {
        const status = await bootstrapStatus();
        if (managementHost && status.sessionReady && location.hash !== "#passkeys-section") location.assign("/studio/users");
        else showBootstrap(status);
      }
    } catch (e) { setTotpMessage({ tone: "error", text: errorText(e) }); }
  });

  const enrol = (attachment: "" | "cross-platform", label: string) => run(async () => {
    try {
      await addPasskey(attachment, label);
      setPasskeyMessage({ tone: "success", text: label + " successfully enrolled." });
      if (admin) showBootstrap(await bootstrapStatus());
    } catch (e) { setPasskeyMessage({ tone: "error", text: errorText(e) }); }
  });

  const list = run(async () => {
    try {
      const keys = await listPasskeys();
      setPasskeys(keys);
      setPasskeyMessage(keys.length ? null : { tone: "info", text: "No passkeys enrolled yet." });
    } catch (e) { setPasskeyMessage({ tone: "error", text: errorText(e) }); }
  });

  return (
    <div style={{ display: "grid", gridTemplateColumns: "minmax(0, 1fr)", gap: 16 }}>
      <AdminSetup admin={admin} busy={disabled} message={adminMessage} signIn={signIn}
        finishSetup={finishSetup} stepUp={stepUp} checkStatus={checkStatus} />

      {codeRequired && <EnrollmentCode busy={disabled} value={enrollmentCode} setValue={setEnrollmentCode} submit={useCode} message={codeMessage} />}

      <Section id="totp" title="Authenticator application (TOTP)" icon={DeviceMobile}>
        <p style={S.muted}>
          {managementHost ? "If you lose your only Studio authenticator, contact your Cloudflare account operator for recovery."
            : admin?.totpVerified ? "Enter the current six-digit code from your authenticator app." : "Connect your authenticator app, save the recovery codes, and enter a six-digit code to verify setup."}
        </p>
        {!admin?.totpVerified && !admin?.pendingLegacyTotp && !admin?.requiresFactorRecovery && <>
          <TextField id="password" label="Password (if this account uses password login)">
            <Input id="password" aria-label="Password" type="password" autoComplete="current-password"
              ref={passwordInput} />
          </TextField>
          <div style={S.actions}>
            <Button id="totp-start" variant="primary" disabled={factorsDisabled} onClick={startTotp}>Set up authenticator app</Button>
          </div>
        </>}

        <TotpSetup totpUri={totpUri} qr={qr} recoveryCodes={recoveryCodes} hydrated={hydrated} managementHost={managementHost} copy={copy} />

        <form className="nathan-stack" onSubmit={event => { event.preventDefault(); void verify(); }}>
          <TextField id="totp-code" label="Six-digit code">
            <Input id="totp-code" aria-label="Six-digit code" inputMode="numeric" autoComplete="one-time-code" pattern="[0-9]{6}"
              disabled={factorsDisabled} required maxLength={6} value={code} onChange={e => setCode(e.currentTarget.value)} />
          </TextField>
          <div style={S.actions}>
            <Button id="totp-verify" type="submit" variant="primary" disabled={factorsDisabled || !/^[0-9]{6}$/.test(code)}>Verify code</Button>
          </div>
        </form>
        <Status id="totp-status" message={totpMessage} />
      </Section>

      <Section id="passkeys-section" title="Passkeys" icon={Fingerprint}>
        <p style={S.muted}>Use your device’s screen lock or a hardware security key for phishing-resistant sign-in.</p>
        {managementHost && !admin?.requiresFactorRecovery && <>
          <p style={S.muted}>If your last sign-in was over 24 hours ago, sign in again. You’ll return here to add your passkey.</p>
          <Button variant="secondary" disabled={factorsDisabled} onClick={signInForPasskey}>Sign in again to add a passkey</Button>
        </>}
        <div style={S.actions}>
          <Button id="passkey-add" variant="primary" icon={icon(Fingerprint)} disabled={factorsDisabled}
            onClick={enrol("", "Passkey")}>Add passkey</Button>
          <Button id="security-key-add" variant="secondary" icon={icon(Usb)} disabled={factorsDisabled}
            onClick={enrol("cross-platform", "Security key")}>Add security key (YubiKey)</Button>
          <Button id="passkey-list" variant="ghost" icon={icon(ListBullets)} disabled={factorsDisabled}
            onClick={list}>List my passkeys</Button>
        </div>
        <Status id="passkeys" message={passkeyMessage} />
        {passkeys && passkeys.length ? (
          <ul id="passkey-items" style={S.list}>
            {passkeys.map((k, n) => (
              <li key={k.id ?? n}>
                <LayerCard style={{ padding: "10px 12px", display: "flex", gap: 10, alignItems: "center" }}>
                  {icon(Key)}
                  <span style={{ display: "grid", minWidth: 0 }}>
                    <strong style={{ overflowWrap: "anywhere" }}>{k.name || "Unnamed passkey"}</strong>
                    <span style={{ fontSize: 13, opacity: 0.8 }}>
                      {[k.deviceType === "multiDevice" ? "Synced" : k.deviceType === "singleDevice" ? "Device-bound" : null,
                        k.backedUp ? "backed up" : null,
                        k.createdAt ? "added " + new Date(k.createdAt).toLocaleDateString() : null].filter(Boolean).join(" · ")}
                    </span>
                  </span>
                </LayerCard>
              </li>
            ))}
          </ul>
        ) : null}
      </Section>
    </div>
  );
}
