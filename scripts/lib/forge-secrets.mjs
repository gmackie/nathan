/**
 * Writes deployment secrets with `forge secret set <KEY> --stage <stage> --stdin`, one value per
 * call on stdin. Values never appear in arguments, and forge's stdout is discarded so nothing it
 * echoes reaches a transcript. Shared by `client deliver` (NATH-57); the child kit's
 * `child deliver` (NATH-23, nathan#48) pipes the same way and can call this once rebased.
 */
import { spawn } from "node:child_process";

export const SECRET_KEY = /^[A-Z][A-Z0-9_]{1,63}$/;
export const STAGE = /^[a-z][a-z0-9-]{0,31}$/;

export function forgeBin() {
  return process.env.NATHAN_FORGE_BIN || "forge";
}

/** stdout is discarded; stderr is passed on with every secret value replaced, in case forge echoes input. */
function run(bin, args, { input, cwd, redact = [] }) {
  return new Promise((resolve, reject) => {
    const child = spawn(bin, args, { cwd, stdio: ["pipe", "ignore", "pipe"], shell: false });
    let stderr = "";
    child.stderr.on("data", chunk => { if (stderr.length < 65536) stderr += chunk; });
    child.on("error", error => reject(Error(bin + " could not start: " + error.code)));
    child.on("close", code => {
      let text = stderr;
      for (const value of redact) if (value) text = text.split(value).join("[redacted]");
      if (text.trim()) process.stderr.write(text.endsWith("\n") ? text : text + "\n");
      code === 0 ? resolve() : reject(Error(bin + " " + args.slice(0, 2).join(" ") + " exited with status " + code));
    });
    child.stdin.end(input === undefined ? "" : input + "\n");
  });
}

/** Checks that forge is installed, signed in and resolves the app in `cwd`, without reading values. */
export async function checkForge({ stage, cwd, bin = forgeBin() }) {
  if (!STAGE.test(stage ?? "")) throw Error("--stage must be the app's ForgeGraph stage");
  await run(bin, ["secret", "list", "--stage", stage], { cwd });
}

/** entries: [[KEY, value], ...]. */
export async function setForgeSecrets(entries, { stage, cwd, bin = forgeBin() }) {
  if (!STAGE.test(stage ?? "")) throw Error("--stage must be the app's ForgeGraph stage");
  for (const [key] of entries) if (!SECRET_KEY.test(key)) throw Error("Invalid secret key name " + key);
  for (const [key, value] of entries) {
    if (typeof value !== "string" || !value || /[\r\n]/.test(value)) throw Error("Refusing to store an empty or multi-line value for " + key);
    await run(bin, ["secret", "set", key, "--stage", stage, "--stdin"], { input: value, cwd, redact: entries.map(([, v]) => v) });
  }
}
