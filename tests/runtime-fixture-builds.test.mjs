import test from "node:test";
import assert from "node:assert/strict";
import { globSync, readFileSync, readdirSync } from "node:fs";
import { FIRST, PARALLEL } from "./runtime/fixtures/build-all.mjs";
import { MAX_CONCURRENCY, cgroupCpus, concurrency } from "./runtime/run.mjs";

const { scripts } = JSON.parse(readFileSync("package.json", "utf8"));

test("test:runtime builds every Worker bundle, then runs the runtime suite", () => {
  assert.equal(scripts["test:runtime"], "node tests/runtime/fixtures/build-all.mjs && node tests/runtime/run.mjs");
  assert.equal(FIRST, "build:ui");
  // The three deployable Workers and every test-only fixture with an npm script.

  const expected = ["build:auth", "build:gateway", "build:installer",
    ...Object.keys(scripts).filter(name => name.startsWith("build:test-"))];

  assert.deepEqual([...PARALLEL].sort(), expected.sort());

  for (const name of [FIRST, ...PARALLEL]) assert.ok(scripts[name], name + " is a package script");
});

test("the runtime glob node --test expands is every runtime test file", () => {
  const listed = readdirSync("tests/runtime").filter(name => name.endsWith(".test.mjs")).map(name => "tests/runtime/" + name);
  assert.ok(listed.length > 50);
  assert.deepEqual(globSync("tests/runtime/*.test.mjs").sort(), listed.sort());
});

test("runtime concurrency follows the container's CPU quota, capped, and can be overridden", () => {
  assert.equal(cgroupCpus("600000 100000"), 6);
  assert.equal(cgroupCpus("250000 100000"), 2.5);
  assert.equal(cgroupCpus("max 100000"), null);
  assert.equal(cgroupCpus(null), null);
  assert.equal(concurrency({ env: {}, cpus: 20, cpuMax: "600000 100000" }), 6);
  assert.equal(concurrency({ env: {}, cpus: 20, cpuMax: "250000 100000" }), 2);
  assert.equal(concurrency({ env: {}, cpus: 20, cpuMax: "50000 100000" }), 1);
  assert.equal(concurrency({ env: {}, cpus: 10, cpuMax: null }), MAX_CONCURRENCY);
  assert.equal(concurrency({ env: {}, cpus: 3, cpuMax: "max 100000" }), 3);
  assert.equal(concurrency({ env: { NATHAN_RUNTIME_CONCURRENCY: "1" }, cpus: 20, cpuMax: null }), 1);
  assert.throws(() => concurrency({ env: { NATHAN_RUNTIME_CONCURRENCY: "0" } }), /positive integer/);
});
