/**
 * Builds every Worker bundle `npm run test:runtime` loads: the UI assets once, then the
 * independent `build:*` scripts in parallel. Each script is still the single definition of its
 * build. scripts/build-ui.mjs replaces its outputs only when they change, so the copies Wrangler's
 * custom build runs alongside one another leave the assets built here untouched.
 *
 * Output is buffered per build and printed when it ends, with its duration. The first failure
 * stops nothing already running, but the run exits non-zero after every build has finished.
 */
import { spawn } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../../..");
const npm = process.platform === "win32" ? "npm.cmd" : "npm";
export const FIRST = "build:ui";

export const PARALLEL = ["build:auth", "build:gateway", "build:installer", "build:test-upstream",
  "build:test-mcp", "build:test-ui", "build:test-embedded"];

function run(script) {
  const start = performance.now();

  return new Promise(done => {
    const child = spawn(npm, ["run", script], { cwd: root, stdio: ["ignore", "pipe", "pipe"] });
    const output = [];
    child.stdout.on("data", chunk => output.push(chunk));
    child.stderr.on("data", chunk => output.push(chunk));

    let ended = false;

    // A spawn error can be followed by close; report the build once.
    const finish = (status, reason) => {
      if (ended) return;

      ended = true;

      const seconds = ((performance.now() - start) / 1000).toFixed(1);
      process.stdout.write(Buffer.concat(output));
      console.log("[build-all] " + script + " " + (status === 0 ? "ok" : "FAILED (" + reason + ")") + " in " + seconds + "s");
      done(status === 0);
    };

    child.on("error", error => finish(1, error.message));
    child.on("close", (code, signal) => finish(code ?? 1, signal ?? "exit " + code));
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const start = performance.now();
  const ok = await run(FIRST) && (await Promise.all(PARALLEL.map(run))).every(Boolean);
  console.log("[build-all] " + (ok ? "built" : "failed") + " in " + ((performance.now() - start) / 1000).toFixed(1) + "s");
  process.exit(ok ? 0 : 1);
}
