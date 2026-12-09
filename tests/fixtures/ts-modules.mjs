/**
 * Lets node --test import Worker TypeScript modules that use bundler-style imports.
 * - An extensionless relative import ("./admin-service") resolves to the sibling .ts file.
 * - esbuild compiles TypeScript and TSX, including constructor parameter properties.
 * Import this module first, then load Worker modules with a dynamic import().
 */
import { registerHooks } from "node:module";
import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { transformSync } from "esbuild";

registerHooks({
  resolve(specifier, context, next) {
    if (/^\.\.?\//.test(specifier) && !/\.[a-z]+$/i.test(specifier) && context.parentURL?.startsWith("file:")) {
      const candidate = new URL(specifier + ".ts", context.parentURL);
      if (existsSync(fileURLToPath(candidate))) return next(candidate.href, context);
    }
    return next(specifier, context);
  },
  load(url, context, next) {
    if (!url.startsWith("file:") || !/\.tsx?$/.test(url)) return next(url, context);
    const sourcefile = fileURLToPath(url);
    const { code } = transformSync(readFileSync(sourcefile, "utf8"), {
      loader: url.endsWith(".tsx") ? "tsx" : "ts",
      jsx: "automatic",
      format: "esm",
      sourcefile,
      sourcemap: "inline"
    });
    return { format: "module", shortCircuit: true, source: code };
  }
});
