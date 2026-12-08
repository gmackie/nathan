/**
 * MCP: remote MCP servers and their connections.
 *
 * Add this area's new confirmations here. confirmations.ts re-exports every name in this file, so
 * nothing else needs to change.
 */
import type { Confirmation } from "./types.ts";

export const mcp = {
  disable: (id: string): Confirmation => ({
    title: "Disable MCP server", phrase: "CONFIRM DISABLE MCP " + id, destructive: true,
    question: "Stop issuing tokens for " + id + "? Issued tokens stop working within a minute."
  }),
  enable: (id: string): Confirmation => ({ title: "Enable MCP server", phrase: "CONFIRM ENABLE MCP " + id, question: "Start issuing tokens for " + id + " again?" }),
  remove: (id: string): Confirmation => ({
    title: "Remove MCP server", phrase: "CONFIRM REMOVE MCP " + id, destructive: true, question: "Remove " + id + " and every connection to it?"
  }),
  revoke: (grant: string): Confirmation => ({
    title: "Revoke connection", phrase: "CONFIRM REVOKE " + grant, destructive: true, question: "Revoke connection " + grant + "?"
  })
};
