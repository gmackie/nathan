/**
 * Runs every tests/runtime/*.test.mjs file, several files at once. Each file starts its own
 * Miniflare instances with in-memory D1 and Durable Object storage, takes its ports from the OS
 * and writes only to its own mkdtemp directories, so files share no state; the Worker bundles
 * they load are built beforehand by fixtures/build-all.mjs and only read.
 *
 * The concurrency follows the CPUs this process may actually use: a CI container's cgroup quota
 * (for example `--cpus 6` on a 20-core host), else the CPUs Node reports. NATHAN_RUNTIME_CONCURRENCY
 * overrides it, and 1 restores one file at a time.
 */
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

export const MAX_CONCURRENCY = 6;

/** CPUs allowed by a cgroup v2 `cpu.max` ("<quota> <period>" or "max <period>"), or null. */
export function cgroupCpus(text) {
  const [quota, period] = String(text ?? "").trim().split(/\s+/);

  if (!quota || quota === "max" || !Number(period)) return null;

  return Number(quota) / Number(period);
}

export function concurrency({ env = process.env, cpus = availableParallelism(), cpuMax } = {}) {
  if (env.NATHAN_RUNTIME_CONCURRENCY !== undefined) {
    const n = Number(env.NATHAN_RUNTIME_CONCURRENCY);

    if (!Number.isInteger(n) || n < 1) throw Error("NATHAN_RUNTIME_CONCURRENCY must be a positive integer");

    return n;
  }

  if (cpuMax === undefined) {
    try { cpuMax = readFileSync("/sys/fs/cgroup/cpu.max", "utf8"); } catch { cpuMax = null; }
  }

  const quota = cgroupCpus(cpuMax);
  const usable = quota ? Math.min(cpus, Math.floor(quota)) : cpus;

  return Math.max(1, Math.min(MAX_CONCURRENCY, usable));
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
  const n = concurrency();
  console.log("[runtime] node --test with " + n + " files at a time");
  // node --test expands the glob itself, so the file set is exactly tests/runtime/*.test.mjs.

  const { status } = spawnSync(process.execPath,
    ["--test", "--test-concurrency=" + n, ...process.argv.slice(2), "tests/runtime/*.test.mjs"], { cwd: root, stdio: "inherit" });

  process.exit(status ?? 1);
}
