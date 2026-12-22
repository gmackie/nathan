import { evaluateAccess } from "./policy.mjs";
import { revokedMembership } from "./rbac-store.mjs";
import { isBoolean } from "./security.mjs";

/**
 * Simulate dropping a single grant path in the admin account snapshot. The
 * snapshot already contains only the memberships that reach this person.
 * This never authorizes a request or writes a change.
 * @param {string} userId
 * @param {{id:string,allowed:boolean,enabled:boolean,accessMode:"approved"|"any_signed_in",
 *   tenantAccess:boolean, requiresMember:boolean, roles:string[], permissions:string[], roleDefinitions:{key:string,permissions:string[]}[],
 *   via:{role:string,type:"user"|"group",id:string}[]}} app
 * @param {number} index
 */
export function previewWithoutGrant(userId, app, index) {
  // Do not reinterpret an account block or a withdrawn app membership as active.
  if (!app.allowed || !app.enabled || !Number.isInteger(index) || !app.via[index]) return null;

  if (!isBoolean(app.tenantAccess) || !isBoolean(app.requiresMember)) return null;

  const input = {
    app: { id: app.id, enabled: app.enabled, accessMode: app.accessMode },
    user: { id: userId, banned: false },
    groups: app.via.filter(g => g.type === "group").map(g => g.id),
    grants: app.via.map(g => ({
      role: g.role, principalType: g.type, principalId: g.id
    })),
    roles: app.roleDefinitions
  };
  // Mixed-version Studio and Worker releases can omit role definitions.
  // Show a prediction only when the same input reproduces the live decision.

  const current = evaluateAccess(input);

  if (!current.allowed || JSON.stringify(current.roles) !== JSON.stringify(app.roles)
    || JSON.stringify(current.permissions) !== JSON.stringify(app.permissions)) return null;
  // Migration 0022 ties provisioned membership to the direct member grant.
  const removed = input.grants[index];

  if (app.requiresMember && removed.principalType === "user" && removed.role === "member")
    return { ...revokedMembership(), lost: [...app.permissions] };

  const decision = evaluateAccess({ ...input, grants: input.grants.filter((_, i) => i !== index) });

  if (app.tenantAccess && (decision.reason === "no_grant" || decision.reason === "signed_in"))
    return { allowed: true, reason: "granted", roles: [], permissions: [], lost: [...app.permissions] };
  const retained = new Set(decision.permissions);

  return { ...decision, lost: app.permissions.filter(key => !retained.has(key)) };
}
