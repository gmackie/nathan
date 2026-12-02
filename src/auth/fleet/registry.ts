/**
 * NATH-23: the parent's registry of provisioned child instances (migration 0035).
 *
 * The child provisioning CLI writes a row with operator Cloudflare authority over the parent's
 * D1 database, in the same batch as its audit record. A row is an inventory entry: it grants no
 * access to the child. Management still needs the child owner's local consent (NATH-27).
 */
import type { AuthEnv } from "../env";
import type { StudioRoute } from "../studio-api/router";
import { noInput } from "../studio-api/schemas";
import { fleetIssuer } from "./invitations";

export const routes: StudioRoute[] = [
  { method: "GET", path: "/fleet/instances", action: "fleet.instances.read", input: noInput,
    run: async ({ env }: { env: AuthEnv }) => {
      const parentIssuer = fleetIssuer(env);
      const { results } = await env.DB.prepare(`SELECT child_issuer AS childIssuer,app,stage,hostname,ownership,state,
        worker_name AS workerName,registered_by AS registeredBy,registered_at AS registeredAt,updated_at AS updatedAt
        FROM nathan_fleet_instances WHERE parent_issuer=? ORDER BY app,stage LIMIT 500`).bind(parentIssuer).all();
      return { parentIssuer, instances: results };
    } },
];
