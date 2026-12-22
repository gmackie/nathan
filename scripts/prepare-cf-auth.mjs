import { execFileSync } from "node:child_process";
import { readFile, writeFile, mkdir, mkdtemp, copyFile, rm, symlink } from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { stripJsonc } from "./lib/wrangler.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const profile = process.argv[2];

if (!/^(?:(?:classcheck|insure)-)?(?:staging|production)$/.test(profile ?? "")) {
  throw new Error("Select a managed Nathan authentication profile");
}

const source = join(root, "deploy", profile, "wrangler.auth.jsonc");
const config = JSON.parse(stripJsonc(await readFile(source, "utf8")));

config.main = relative(root, resolve(dirname(source), config.main));

delete config.$schema;

delete config.build;

for (const database of config.d1_databases ?? []) {
  delete database.migrations_dir;
}

const scratch = await mkdtemp(join(tmpdir(), "nathan-cf-migrate-"));

try {
  await symlink(join(root, "node_modules"), join(scratch, "node_modules"), "junction");
  await copyFile(join(root, "package.json"), join(scratch, "package.json"));
  await writeFile(join(scratch, "wrangler.json"), JSON.stringify(config));
  execFileSync(join(root, "node_modules/.bin/cf"), ["migrate"], {
    cwd: scratch,
    stdio: "inherit",
  });
  const generated = join(root, ".nathan", "cf", profile);
  await mkdir(generated, { recursive: true });
  await copyFile(join(scratch, "cloudflare.config.ts"), join(generated, "cloudflare.config.ts"));
} finally {
  await rm(scratch, { force: true, recursive: true });
}
