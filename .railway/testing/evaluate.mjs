import { register } from "node:module";
import { pathToFileURL } from "node:url";

register("./iac-loader.mjs", import.meta.url);

const blueprintPath = process.argv[2];
if (!blueprintPath) {
  process.stderr.write("usage: node evaluate.mjs <path-to-railway.ts>\n");
  process.exit(2);
}

const contextInput = JSON.parse(process.env.RAILWAY_IAC_CONTEXT ?? "{}");
const iac = await import("./iac-shim.mjs");
const ctx = iac.createRailwayContext(contextInput);
const mod = await import(pathToFileURL(blueprintPath).href);
const project = await mod.default(ctx);
const errors = iac.validateGraph(project);

process.stdout.write(
  JSON.stringify({
    blueprintVersion: mod.BLUEPRINT_VERSION,
    project,
    manifest: mod.blueprintManifest,
    errors,
  }),
);
