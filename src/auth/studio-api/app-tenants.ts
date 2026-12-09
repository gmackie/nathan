import type { StudioRoute } from "./router";
import { applyTenantAdmin, tenantAdminInput, tenantAdminOverview, tenantAdminQuery } from "../app-tenant-admin";
import { rejected } from "./http";

export const routes: StudioRoute[] = [{
  method: "GET", path: "/app-tenants", action: "app_tenants.read", input: tenantAdminQuery,
  run: ({ env }, input) => tenantAdminOverview(env, input.app)
}, {
  method: "POST", path: "/app-tenants", action: "app_tenants.apply", input: tenantAdminInput, maxBytes: 8192,
  refusal: error => rejected(error instanceof Error && /^(Invalid|Unknown|Explicit)/.test(error.message) ?
    error.message : "Application tenant change rejected"),
  run: ({ env, auth, request, actor }, input) => applyTenantAdmin(env, auth, request.headers, input, actor)
}];
