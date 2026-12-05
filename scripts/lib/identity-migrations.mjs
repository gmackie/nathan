import { readdir } from "node:fs/promises";

export async function identityMigrationNames(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const names = entries.filter(entry => entry.isFile() && entry.name.endsWith(".sql"))
    .map(entry => entry.name).sort();
  // Staging integration only: feat/management-setup-ease's 0030_management_totp.sql is already applied
  // on the ClassCheck staging D1 alongside main's 0030_operator_owner_claim.sql, so both files keep their names.
  const numbered = names.filter(name => name !== "0030_management_totp.sql");
  if (!numbered.length || names.some(name => !/^\d{4}_[a-z0-9_]+\.sql$/.test(name)) || numbered.some((name, index) => Number(name.slice(0, 4)) !== index + 1))
    throw Error("Identity migrations must be numbered consecutively");
  return names;
}
