/**
 * Input schemas for the Applications part of the Identity Studio JSON API v1: OAuth client
 * lifecycle, the client list and detail reads, the application list and detail, and admin MCP
 * client registration. Like ./schemas.ts this module imports nothing but zod (and that module's
 * primitives), so the Studio SPA can share it.
 *
 * The schemas describe shape only (types, bounds, identifier syntax). The services
 * (src/auth/client-lifecycle.ts, src/auth/admin-service.ts) repeat every check against current
 * state: which operations a client's origin allows, the exact redirect URI rules of its kind and
 * the confirm string naming the client.
 */
import { z } from "zod";
import { appId } from "./schemas";

const text = (max: number) => z.string().max(max);
const confirm = text(600);

/** OAuth client ids (oauthClient.clientId). */
export const clientId = z.string().regex(/^[A-Za-z0-9._-]{1,200}$/, "Letters, digits, dot, dash and underscore, at most 200 characters");
const redirectUri = z.string().min(1).max(2048);

/** 1 to 5 exact redirect URIs. The service applies the rules of the client's kind. */
export const redirectUriList = z.array(redirectUri).min(1).max(5);

const pageFields = {
  offset: z.string().regex(/^\d{1,6}$/).optional(),
  limit: z.string().regex(/^\d{1,3}$/).refine(value => Number(value) >= 1 && Number(value) <= 100, "Limit must be between 1 and 100").optional()
};

// ---- Clients: reads ------------------------------------------------------------------------------

/**
 * GET /clients. Without any of these parameters the response is the original one (the newest 100
 * clients, no paging). With at least one, it is a page of richer rows and a `page` object.
 */
export const clientListQuery = z.looseObject({
  q: text(200).optional(),
  link: z.enum(["linked", "unlinked"]).optional(),
  app: appId.optional(),
  ...pageFields
});

export const CLIENT_LIST_PARAMETERS = ["q", "link", "app", "offset", "limit"] as const;
export const clientQuery = z.looseObject({ id: clientId });

// ---- Clients: writes -----------------------------------------------------------------------------

/**
 * POST /clients. `redirectUri` (one URI, as before) or `redirectUris` (1 to 5, each already in
 * normal form), never both. `application` links the new client to an existing application.
 */
export const clientCreateInputV2 = z.looseObject({
  name: z.string().min(1).max(100),
  kind: z.enum(["external", "worker", "gateway", "mcp", "native"]),
  redirectUri: text(2048).optional(),
  redirectUris: redirectUriList.optional(),
  publicClient: z.boolean().optional(),
  startDisabled: z.boolean().optional(),
  application: z.union([appId, z.literal(""), z.null()]).optional()
}).refine(value => (value.redirectUri === undefined) !== (value.redirectUris === undefined),
  { path: ["redirectUris"], message: "Give redirectUri or redirectUris, not both" });

export const clientRenameInput = z.looseObject({ clientId, name: z.string().min(1).max(100) });

/** confirm: `CONFIRM REDIRECTS <clientId>`. */
export const clientRedirectsInput = z.looseObject({ clientId, redirectUris: redirectUriList, confirm });

export const clientLogoutInput = z.looseObject({
  clientId,
  endSession: z.boolean(),
  /** 0 to 5 exact URIs; an empty list clears them. */
  postLogoutRedirectUris: z.array(redirectUri).max(5)
});

/** confirm: `CONFIRM ROTATE <clientId>`. The response holds the new secret once. */
export const clientRotateInput = z.looseObject({ clientId, confirm });

/** confirm: `CONFIRM DELETE <clientId>`. */
export const clientDeleteInput = z.looseObject({ clientId, confirm });

/**
 * `appearance` is the object src/ui/appearance.ts validates (variables, layout, wordmark, logo) or
 * null to clear it. Only its outline is checked here; resolveAppearance is strict and refuses any
 * other key, so no CSS and no URL can be stored.
 */
export const clientAppearanceInput = z.looseObject({
  clientId,
  appearance: z.union([z.null(), z.strictObject({
    variables: z.record(z.string().max(32), z.unknown()).optional(),
    layout: z.record(z.string().max(32), z.unknown()).optional(),
    wordmark: text(24).optional(),
    logo: text(64).optional()
  })])
});

export const clientApplicationInput = z.discriminatedUnion("op", [
  z.looseObject({ op: z.literal("link"), clientId, app: appId }),
  z.looseObject({ op: z.literal("unlink"), clientId, app: appId })
]);

/** A public PKCE client of Nathan's own admin MCP server. It is created disabled. */
export const adminMcpClientInput = z.looseObject({ name: z.string().min(1).max(100), redirectUris: redirectUriList });

// ---- Applications --------------------------------------------------------------------------------

export const applicationListQuery = z.looseObject({ q: text(200).optional(), ...pageFields });
export const applicationQuery = z.looseObject({ id: appId });

/** `name: null` clears the display name; the application's id is then shown. */
export const applicationNameInput = z.looseObject({ id: appId, name: z.union([z.string().min(1).max(100), z.null()]) });

export type ClientCreateInputV2 = z.infer<typeof clientCreateInputV2>;

export type ClientRedirectsInput = z.infer<typeof clientRedirectsInput>;

export type ClientLogoutInput = z.infer<typeof clientLogoutInput>;

export type ClientApplicationInput = z.infer<typeof clientApplicationInput>;

export type AdminMcpClientInput = z.infer<typeof adminMcpClientInput>;
