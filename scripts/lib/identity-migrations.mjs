import { readdir } from "node:fs/promises";

// The released layout after the 0063 split: three files applied live from the app re-import,
// then #164's disabled audiences, #159's registered clients and the app authz resource fence.
// Runway pins these exact filenames, so a renumbering or a missing file fails here.
export const PINNED_IDENTITY_MIGRATIONS = [
  "0063_app_tenants.sql",
  "0063_fleet_owner_start.sql",
  "0064_app_admin_upstream_isolation.sql",
  "0065_disabled_mcp_audiences.sql",
  "0066_mcp_registered_clients.sql",
  "0067_app_authz_resource_fence.sql"
];

export async function identityMigrationNames(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const names = entries.filter(entry => entry.isFile() && entry.name.endsWith(".sql"))
    .map(entry => entry.name).sort();
  // D1 records full filenames. Fleet and tenants shipped independently at
  // 0063. Preserve both ledger keys and reject every other duplicate or gap.

  if (PINNED_IDENTITY_MIGRATIONS.some((name, offset) => names[62 + offset] !== name))
    throw Error("Missing or unexpected identity migration at the 0063 history split");

  if (names.some((name, index) => !/^\d{4}_[a-z0-9_]+\.sql$/.test(name) || Number(name.slice(0, 4)) !== (index < 63 ? index + 1 : index)))
    throw Error("Identity migrations must be numbered consecutively");
  return names;
}
