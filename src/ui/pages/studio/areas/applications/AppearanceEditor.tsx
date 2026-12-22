import { isText } from "../../../../../shared/security.mjs";
import { useEffect, useRef, useState } from "react";
import { Button } from "@cloudflare/kumo/components/button";
import { APPEARANCE_FONTS, appearanceSchema, KUMO_DEFAULTS, resolveAppearance, type AppearanceInput, type ResolvedAppearance } from "../../../../appearance.ts";
import { apiPost } from "../../api.ts";
import { ErrorBanner, Form, Prose, Row, Section, SelectField, TextField, useAction } from "../../kit.tsx";
import type { Capability, ClientDetails } from "./model.ts";

const COLORS = [
  ["colorPrimary", "Primary button"], ["colorBackground", "Page background"], ["colorSurface", "Card surface"],
  ["colorPlate", "Brand panel"], ["colorPlateAccent", "Brand accent"]
] as const;

type ColorKey = typeof COLORS[number][0];

type AppearanceLayout = NonNullable<AppearanceInput["layout"]>;

const PLATE = { "": "Inherit", left: "Left", top: "Top", none: "Hidden" } as const;
const SOCIAL = { "": "Inherit", blockButton: "Full buttons", iconButton: "Icons" } as const;
const LOGO = { "": "Inherit", plate: "Brand panel", form: "Sign-in form", none: "Hidden" } as const;
const FONTS = { "": "Inherit", ...Object.fromEntries(APPEARANCE_FONTS.map(font => [font, font])) };

export function AppearanceEditor({ client, capability, after }: { client: ClientDetails; capability: Capability; after: () => void }) {
  if (!capability.allowed) return <Section title="Hosted sign-in appearance"><Prose>{capability.reason ?? "Appearance is unavailable for this client."}</Prose></Section>;

  return <EditAppearance client={client} after={after} />;
}

function EditAppearance({ client, after }: { client: ClientDetails; after: () => void }) {
  const [fields, setFields] = useState<AppearanceInput>(() => {
    const parsed = appearanceSchema.safeParse(client.appearance);

    return parsed.success ? parsed.data : {};
  });

  const [mode, setMode] = useState<"light" | "dark">("light");
  const action = useAction();
  const variables = fields.variables ?? {};
  const layout = fields.layout ?? {};

  const setVariable = <K extends keyof typeof variables>(name: K, value?: (typeof variables)[K]) =>
    setFields(old => ({ ...old, variables: { ...old.variables, [name]: value } }));

  const setLayout = <K extends keyof AppearanceLayout>(name: K, value?: AppearanceLayout[K]) =>
    setFields(old => ({ ...old, layout: { ...old.layout, [name]: value } }));

  let preview: ResolvedAppearance | undefined;
  let previewError: Error | undefined;

  try { preview = resolveAppearance(undefined, fields); }
  catch (error) { previewError = error instanceof Error ? error : new Error("Invalid appearance"); }

  const editColor = (color: ColorKey, shade: "light" | "dark", value: string) => {
    const current = variables[color];
    const pair = isText(current) ? { light: current, dark: current } : current ?? { light: "", dark: "" };
    const next = { ...pair, [shade]: value };
    setVariable(color, !next.light && !next.dark ? undefined : next);
  };

  const save = () => void action.run(() => apiPost("/clients/appearance", { clientId: client.id, appearance: fields }),
    { message: "Appearance saved", after });

  const clear = () => void action.run(() => apiPost("/clients/appearance", { clientId: client.id, appearance: null }), {
    confirm: { title: "Use instance appearance", question: "Clear this client’s branding and use the instance settings?" }, message: "Appearance cleared", after
  });

  return <>
    <Section title="Hosted sign-in appearance">
      <Form onSubmit={save}>
        <TextField label="Wordmark" value={fields.wordmark ?? ""} onChange={wordmark => setFields(old => ({ ...old, wordmark: wordmark || undefined }))} />
        <TextField label="Uploaded logo ID" value={fields.logo ?? ""} description="Use the ID of an image already stored on this instance."
          onChange={logo => setFields(old => ({ ...old, logo: logo || undefined }))} />
        <SelectField label="Brand panel placement" value={layout.platePlacement ?? ""} options={PLATE} onChange={value => setLayout("platePlacement", value || undefined)} />
        <SelectField label="Logo placement" value={layout.logoPlacement ?? ""} options={LOGO} onChange={value => setLayout("logoPlacement", value || undefined)} />
        <SelectField label="Social buttons" value={layout.socialButtonsVariant ?? ""} options={SOCIAL} onChange={value => setLayout("socialButtonsVariant", value || undefined)} />
        <TextField label="Primary sign-in method" value={layout.primaryMethod ?? ""} onChange={value => setLayout("primaryMethod", value || undefined)}
          description="Use passkey, email, or provider followed by its ID, such as provider:google." />
        <SelectField<string> label="Font" value={variables.fontFamily ?? ""} options={FONTS} onChange={value => setVariable("fontFamily", APPEARANCE_FONTS.find(font => font === value))} />
        <TextField label="Corner radius (px)" type="number" value={variables.borderRadius?.toString() ?? ""}
          description="Choose 0 to 16, or 999 for pill buttons." onChange={value => setVariable("borderRadius", value === "" ? undefined : Number(value))} />
        <details><summary>Colors</summary>
          <Prose>Leave both fields empty to inherit a color. Use the same hex value in both to share a color across themes.</Prose>
          {COLORS.map(([key, label]) => {
            const value = variables[key];

            return <div className="nathan-stack" key={key}>
              <TextField label={`${label} (light)`} value={isText(value) ? value : value?.light ?? ""} onChange={next => editColor(key, "light", next)} placeholder="#056DFF" />
              <TextField label={`${label} (dark)`} value={isText(value) ? value : value?.dark ?? ""} onChange={next => editColor(key, "dark", next)} placeholder="#056DFF" />
            </div>;
          })}
        </details>
        <Row><Button type="submit" variant="primary" disabled={!appearanceSchema.safeParse(fields).success}>Save appearance</Button>
          {client.appearance ? <Button type="button" variant="secondary" onClick={clear}>Use instance appearance</Button> : null}</Row>
      </Form>
      {action.view}
    </Section>
    <Section title="Sign-in preview">
      <SelectField label="Color mode" value={mode} options={{ light: "Light", dark: "Dark" }} onChange={setMode} />
      <Prose>The preview uses Nathan defaults for inherited settings. An instance’s own branding still applies on the hosted page.</Prose>
      {preview ? <Preview appearance={preview} mode={mode} client={client.name || client.id} /> : previewError ? <ErrorBanner error={previewError} /> : null}
    </Section>
  </>;
}

function Preview({ appearance, mode, client }: { appearance: ResolvedAppearance; mode: "light" | "dark"; client: string }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  useEffect(() => {
    const ctx = canvas.current?.getContext("2d");

    if (!ctx) return;
    const colors = appearance[mode];
    const defaults = KUMO_DEFAULTS[mode];
    const layout = appearance.layout.platePlacement;
    const plateWidth = layout === "left" ? 150 : 0;
    const plateHeight = layout === "top" ? 70 : 0;
    ctx.fillStyle = colors.background ?? defaults.background;
    ctx.fillRect(0, 0, 360, 220);

    const text = (value: string, x: number, y: number, width: number, color: string, size: number, bold = false) => {
      ctx.font = `${bold ? "600 " : ""}${size}px ${appearance.fontFamily === "Kumo" ? "system-ui" : JSON.stringify(appearance.fontFamily)}, system-ui`;
      ctx.fillStyle = color;
      ctx.fillText(value, x, y, width);
    };

    if (layout !== "none" && colors.plate) {
      ctx.fillStyle = colors.plate;
      ctx.fillRect(0, 0, plateWidth || 360, plateHeight || 220);

      if (colors.plateAccent) { ctx.fillStyle = colors.plateAccent; ctx.fillRect(16, 14, 22, 4); }

      if (appearance.wordmark) text(appearance.wordmark, 16, 47, (plateWidth || 360) - 32, colors.onPlate ?? defaults.text, 23, true);
    }

    const width = 360 - plateWidth - 28;
    const x = plateWidth + 14;
    const y = plateHeight + 13;
    const height = 220 - y - 14;

    const rounded = (x: number, y: number, w: number, h: number, color: string) => {
      ctx.beginPath(); ctx.roundRect(x, y, w, h, Math.min(appearance.borderRadius ?? 8, h / 2)); ctx.fillStyle = color; ctx.fill();
    };

    rounded(x, y, width, height, colors.surface ?? defaults.surface);
    text("Sign in to " + client, x + 14, y + 31, width - 28, defaults.text, 17, true);
    rounded(x + 14, y + 51, width - 28, 32, colors.primary ?? "#056DFF");
    const method = appearance.layout.primaryMethod;
    text(method === "email" ? "Email me a code" : method.startsWith("provider:") ? "Continue with " + method.slice(9) : "Continue with a passkey",
      x + 24, y + 72, width - 48, colors.onPrimary ?? "#FFFFFF", 12, true);
    text("Example hosted page", x + 14, y + 107, width - 28, defaults.textMuted, 11);
  }, [appearance, mode, client]);

  return <canvas ref={canvas} width={360} height={220} className="max-w-full" role="img" aria-label={`Illustrative ${mode} sign-in preview for ${client}`} />;
}
