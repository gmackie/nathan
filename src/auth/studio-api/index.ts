/**
 * NATH-24: Identity Studio JSON API v1, mounted at /studio/api/v1 (see docs/studio-api.md).
 * One route table; the legacy /studio/api/* routes in worker.ts call the same service functions.
 */
import { createStudioRouter, type StudioRoute } from "./router";
import { routes as status } from "./status";
import { routes as audit } from "./audit";
import { routes as users } from "./users";
import { routes as admins } from "./admins";
import { routes as clients } from "./clients";
import { routes as applications } from "./applications";
import { routes as realm } from "./realm";
import { routes as providers } from "./providers";
import { routes as sso } from "./sso";
import { routes as scim } from "./scim";
import { routes as rbac } from "./rbac";
import { routes as directory } from "./directory";
import { routes as groups } from "./groups";
import { routes as people } from "./people";
import { routes as peoplePublications } from "./people-publication";
import { routes as childConsents } from "../fleet/consent";
import { routes as fleet } from "../fleet/invitations";
import { routes as fleetRegistry } from "../fleet/registry";
import { routes as admission } from "./admission";
import { routes as appTenants } from "./app-tenants";
import { routes as tokens } from "./tokens";
import { routes as mcp } from "./mcp";
import { routes as mcpServer } from "./mcp-server";
import { routes as security } from "./security";

export { STUDIO_API_V1 } from "./router";
export { authorizeStudioRequest, type StudioPrincipal } from "./authorize";

export const STUDIO_API_V1_ROUTES: readonly StudioRoute[] = Object.freeze([
  ...status, ...audit, ...users, ...admins, ...clients, ...applications, ...realm, ...providers, ...sso,
  ...scim, ...rbac, ...appTenants, ...directory, ...groups, ...people, ...peoplePublications, ...admission, ...fleet, ...fleetRegistry, ...childConsents, ...tokens, ...mcp, ...mcpServer, ...security
]);

export const handleStudioApiV1 = createStudioRouter([...STUDIO_API_V1_ROUTES]);
