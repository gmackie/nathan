/**
 * MCP: remote MCP servers and their connections.
 *
 * Add this area's new confirmations here. confirmations.ts re-exports every name in this file, so
 * nothing else needs to change.
 */
import type { Confirmation } from "./types.ts";

export const mcp = {
  disable: (id: string): Confirmation => ({
    title: "Disable MCP server", phrase: "CONFIRM DISABLE MCP " + id, typed: true, destructive: true,
    question: "Stop issuing tokens for " + id + "? Issued tokens stop working within a minute."
  }),
  enable: (id: string): Confirmation => ({ title: "Enable MCP server", phrase: "CONFIRM ENABLE MCP " + id, typed: true, question: "Start issuing tokens for " + id + " again?" }),
  remove: (id: string): Confirmation => ({
    title: "Remove MCP server", phrase: "CONFIRM REMOVE MCP " + id, typed: true, destructive: true, question: "Remove " + id + " and every connection to it?"
  }),
  revoke: (grant: string): Confirmation => ({
    title: "Revoke connection", phrase: "CONFIRM REVOKE " + grant, typed: true, destructive: true, question: "Revoke connection " + grant + "?"
  }),
  scopeDelete: (id: string, scope: string, impact: string): Confirmation => ({
    title: "Delete scope", phrase: `CONFIRM DELETE MCP SCOPE ${id} ${scope}`, typed: true, destructive: true,
    question: `Delete ${scope} and remove it from every application role? Tools that require this scope will be blocked wherever tool rules are on.\n${impact}`
  }),
  scopeRelax: (id: string, scope: string): Confirmation => ({
    title: "Reduce scope restrictions", phrase: `CONFIRM RELAX MCP SCOPE ${id} ${scope}`, typed: true,
    question: `Changing protection for ${scope} can make it eligible for more people or for bundled consent. Continue?`
  }),
  aliasRemove: (id: string, alias: string): Confirmation => ({
    title: "Delete scope alias", phrase: `CONFIRM REMOVE MCP ALIAS ${id} ${alias}`, typed: true, destructive: true,
    question: `Clients will no longer be able to request ${alias} as a group of scopes.`
  }),
  fullChange: (id: string): Confirmation => ({
    title: "Change Full access marker", phrase: `CONFIRM CHANGE MCP FULL ACCESS ${id}`, typed: true, destructive: true,
    question: "Connections that held the old marker will lose the scopes they had through it."
  }),
  toolDelete: (id: string, tool: string, enforced: boolean): Confirmation => ({
    title: "Delete tool", phrase: `CONFIRM DELETE MCP TOOL ${id} ${tool}`, typed: true, destructive: true,
    question: enforced ? `Remove ${tool} from the catalog? The gate will deny calls to it while tool rules are on.`
      : `Remove ${tool} from the catalog? The app controls whether it can be called until tool rules are turned on.`
  }),
  toolSwitch: (tool: string, enabled: boolean, enforced: boolean): Confirmation => ({
    title: enabled ? "Switch tool on" : "Switch tool off", destructive: !enabled,
    question: enabled ? `${tool} can be called through the gate when a connection has every required scope and tool rules are on.`
      : enforced ? `The gate will hide ${tool} and refuse calls to it.` : `${tool} is marked off in the catalog. The app controls calls until tool rules are turned on.`
  }),
  enforcement: (id: string, enabled: boolean, impact: string): Confirmation => ({
    title: enabled ? "Turn on tool rules" : "Turn off tool rules",
    phrase: `CONFIRM ${enabled ? "ENFORCE" : "STOP ENFORCING"} MCP TOOLS ${id}`, typed: true, destructive: !enabled,
    question: enabled ? `The gate will deny tools that are off, unmapped, unknown or require scopes the caller lacks.\n${impact}`
      : "The gate will stop restricting tools by their catalog entries. Token scopes and the app’s own checks still apply."
  }),
  clientRemove: (clientId: string): Confirmation => ({
    title: "Remove client registration everywhere", phrase: `CONFIRM REMOVE MCP CLIENT ${clientId}`, typed: true, destructive: true,
    question: "This removes the client and ends its connections on every MCP server. It can register again, with new consent."
  }),
  clientRevoke: (id: string, clientId: string): Confirmation => ({
    title: "Revoke this client’s server connections", phrase: `CONFIRM REVOKE MCP CLIENT ${clientId} ON ${id}`, typed: true, destructive: true,
    question: "End every connection from this client on this server? Its registration and other servers’ connections will remain."
  }),
  adminToolSwitch: (tool: string, off: boolean): Confirmation => ({
    title: off ? "Switch off Nathan tool" : "Restore deployment setting", destructive: off, typed: true,
    phrase: `CONFIRM ${off ? "SWITCH OFF" : "RESTORE"} MCP TOOL ${tool}`,
    question: off ? `Hide ${tool} and refuse calls to it from Nathan’s MCP clients?`
      : `Restore ${tool} to the deployment’s policy? It stays unavailable if the deployment disables it.`
  })
};
