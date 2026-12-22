/** The CLI and Nathan validate the same signed, bounded Steward request. */
import { z } from "zod";

const reserved = /(^|[._-])(admin|administrator|approve|approvals?|grants?)([._-]|$)/i;

const pair = z.strictObject({
  resource: z.string().regex(/^(app|client):[a-zA-Z0-9][a-zA-Z0-9._-]{0,191}$/),
  action: z.enum(["app.enable", "app.disable", "client.enable", "client.disable"])
}).refine(({ resource, action }) => {
  const [kind, id] = resource.split(":");

  return action.startsWith(kind + ".") && !reserved.test(id) && id !== "nathan-mcp";
});

export const InitialGrant = z.strictObject({
  kind: z.literal("expiring"),
  ttlDays: z.number().int().min(1).max(30),
  permissions: z.array(pair).min(1).max(10)
}).refine(({ permissions }) => new Set(permissions.map(p => p.resource + "/" + p.action)).size === permissions.length);
