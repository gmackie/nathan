/**
 * Builds the test-only member tools Worker into <repo>/.nathan/build-member-tools, after the UI
 * assets (the group service's imports reach the generated UI manifest). Absolute --outdir, as in
 * build-upstream.mjs. tests/runtime/member-mcp-tools.test.mjs runs this itself, so it needs no
 * entry in `npm run test:runtime`.
 */
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");

for (const args of [
  ...(existsSync(resolve(root, "src/ui/generated")) ? [] : [[resolve(root, "scripts/build-ui.mjs")]]),
  [resolve(root, "node_modules/wrangler/bin/wrangler.js"), "deploy",
    "--config", resolve(root, "tests/runtime/fixtures/wrangler.member-tools.jsonc"),
    "--dry-run", "--outdir", resolve(root, ".nathan/build-member-tools")]
]) {
  const result = spawnSync(process.execPath, args, { cwd: root, stdio: "inherit" });

  if (result.status !== 0) process.exit(result.status ?? 1);
}
