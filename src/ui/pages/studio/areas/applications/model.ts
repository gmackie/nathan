import { routeHref } from "../../routing.ts";

// A route ID outside the application slug syntax, so it cannot hide an application's record.
export const ALL_APPLICATIONS = "@all";

export interface Page { offset: number; limit: number; total: number; nextOffset: number | null }

export interface AppIdentity { id: string; name: string | null }

export interface Application extends AppIdentity { hostname: string; enabled: boolean; accessMode: "approved" | "any_signed_in" }

export interface ApplicationRow extends Application {
  counts: { clients: number; audiences: number; mcpServers: number; samlServiceProviders: number; roles: number; grants: number };
}

export interface ApplicationPage { applications: ApplicationRow[]; page: Page; unlinkedClients: number }

export interface ClientRow {
  id: string;
  name: string;
  redirectUris: string[];
  disabled: boolean;
  origin: string;
  adminMcp: boolean;
  authMethod: string | null;
  application: AppIdentity | null;
  principalKind: "auto" | "agent";
  interactive: boolean;
  linkable: boolean;
  public: boolean;
}

export interface ClientPage { clients: ClientRow[]; page: Page }

export type ClientOperation = "rename" | "redirects" | "logout" | "rotate" | "delete" | "appearance" | "link";

export type Capability = { allowed: boolean; reason?: string };

export interface ClientImpact {
  consents: number;
  refreshTokens: number;
  accessTokens: number;
  people: number;
  pendingHandoffs: number;
  confirm: Record<"redirects" | "rotate" | "delete", string>;
  note: string;
}

export interface ClientDetails extends Omit<ClientRow, "linkable"> {
  gateway: boolean;
  native: boolean;
  adminMcp: boolean;
  hasSecret: boolean;
  resources: string[];
  grantTypes: string[];
  postLogoutRedirectUris: string[];
  endSession: boolean;
  backchannelLogoutUri: string | null;
  appearance: unknown;
}

export interface ClientDetail { client: ClientDetails; capabilities: Record<ClientOperation, Capability>; impact: ClientImpact }

export interface Audience {
  identifier: string;
  accessTokenTtl: number | null;
  disabled: boolean;
  clients: { id: string; name: string | null; application: string | null }[];
}

export interface McpSummary { identifier: string; name: string; enabled: boolean; clients: number; connections: number }

export interface SamlSummary { id: string; name: string; entityId: string; enabled: boolean; nameIdFormat: string; requirePasskey: boolean }

export interface ApplicationDetail {
  application: Application;
  clients: ClientRow[];
  clientsPage: Page;
  unlinkedClients: number;
  audiences: Audience[];
  mcpServers: McpSummary[];
  samlServiceProviders: SamlSummary[];
}

export function applicationHref(id?: string, tab?: string) {
  return routeHref({ area: "applications", page: "protected", id, tab });
}

export function clientHref(id?: string, tab?: string) {
  return routeHref({ area: "applications", page: "clients", id, tab });
}

export const displayName = (row: { id: string; name?: string | null }) => row.name || row.id;
export const enabledStatus = (enabled: boolean) => ({ label: enabled ? "Enabled" : "Disabled", variant: enabled ? "success" as const : "neutral" as const });

/** Blank rows are ignored; preserve every other byte for exact URI validation on the server. */
export const uriLines = (value: string) => value.split(/\r?\n/).filter(line => line !== "");
