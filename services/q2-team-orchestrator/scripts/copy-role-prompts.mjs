/**
 * Copy role prompt assets into the compiled output tree.
 *
 * `tsc` does not copy non-TypeScript assets, so the role prompts under
 * `src/roles/prompts/` must be mirrored into `dist/src/roles/prompts/` for
 * `loadPrompt` to find them at runtime (B1). The copy is recursive and
 * idempotent; stale prompt files are removed so a rename cannot leave the
 * previous prompt behind.
 */

import { cpSync, existsSync, readdirSync, rmSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const srcDir = path.resolve(here, "../src/roles/prompts");
const destDir = path.resolve(here, "../dist/src/roles/prompts");

if (!existsSync(srcDir)) {
  throw new Error(`role prompt source directory missing: ${srcDir}`);
}

if (existsSync(destDir)) {
  rmSync(destDir, { recursive: true, force: true });
}
cpSync(srcDir, destDir, { recursive: true });

const shipped = readdirSync(destDir).filter((name) => name.endsWith(".txt"));
if (shipped.length === 0) {
  throw new Error(`no role prompts shipped to ${destDir}`);
}
console.log(`[build] shipped role prompts: ${shipped.join(", ")}`);
