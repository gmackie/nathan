import { readdir } from "node:fs/promises";

export async function identityMigrationNames(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const names = entries.filter(entry => entry.isFile() && entry.name.endsWith(".sql"))
    .map(entry => entry.name).sort();
  // D1 records full filenames. Fleet and tenants shipped independently at
  // 0063. Preserve both ledger keys and reject every other duplicate or gap.
  if (names[62] !== "0063_app_tenants.sql" || names[63] !== "0063_fleet_owner_start.sql" ||
      names[64] !== "0064_app_admin_upstream_isolation.sql")
    throw Error("Missing or unexpected identity migration at the 0063 history split");
  if (names.some((name, index) => !/^\d{4}_[a-z0-9_]+\.sql$/.test(name) || Number(name.slice(0, 4)) !== (index < 63 ? index + 1 : index)))
    throw Error("Identity migrations must be numbered consecutively");
  return names;
}
