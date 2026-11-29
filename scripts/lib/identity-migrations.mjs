import { readdir } from "node:fs/promises";

export async function identityMigrationNames(directory) {
  const entries = await readdir(directory, { withFileTypes: true });
  const names = entries.filter(entry => entry.isFile() && entry.name.endsWith(".sql"))
    .map(entry => entry.name).sort();
  if (!names.length || names.some((name, index) => !/^\d{4}_[a-z0-9_]+\.sql$/.test(name) || Number(name.slice(0, 4)) !== index + 1))
    throw Error("Identity migrations must be numbered consecutively");
  return names;
}
