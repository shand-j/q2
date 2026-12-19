import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { inspect } from "node:util";
import test from "node:test";
import {
  RAILWAY_GRAPHQL_DOCUMENTS,
  RealRailwayClient,
} from "../src/railway/real-client.js";
import {
  RailwayAuthError,
  RailwayConnectionError,
  RailwayGraphQLError,
} from "../src/railway/types.js";
import { BROKER_ROOT } from "./helpers.js";

const PROJECT_TOKEN = "pt_r3_destroy_project_token_0123456789abcdef";
const IMAGE = "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34";

function rawSandbox(status: string, id = "sb-1") {
  return {
    id,
    status,
    networkIsolation: "ISOLATED",
    environmentId: "env-1",
    region: "us-west1",
    idleTimeoutMinutes: 15,
    createdAt: "2026-12-19T00:00:00Z",
    image: IMAGE,
    failureReason: null,
  };
}

interface GqlField {
  name: string;
  argsRaw: string;
  children: GqlField[] | null;
}

function skipSpace(text: string, i: number): number {
  let p = i;
  while (p < text.length && /\s/.test(text[p]!)) p += 1;
  return p;
}

function skipBalancedParens(text: string, i: number): number {
  assert.equal(text[i], "(", `expected '(' at ${i}`);
  let depth = 0;
  for (let p = i; p < text.length; p += 1) {
    if (text[p] === "(") depth += 1;
    else if (text[p] === ")") {
      depth -= 1;
      if (depth === 0) return p + 1;
    }
  }
  throw new Error(`unbalanced parentheses starting at ${i}`);
}

function parseFieldList(text: string, startBraceIdx: number): { fields: GqlField[]; endPos: number } {
  assert.equal(text[startBraceIdx], "{", `expected '{' at ${startBraceIdx}`);
  const fields: GqlField[] = [];
  let i = startBraceIdx + 1;
  while (true) {
    i = skipSpace(text, i);
    assert.ok(i < text.length, "unterminated selection set");
    if (text[i] === "}") {
      return { fields, endPos: i + 1 };
    }
    const m = /^[A-Za-z_][A-Za-z0-9_]*/.exec(text.slice(i));
    assert.ok(m, `unexpected token in selection set at ${i}: ${text.slice(i, i + 30)}`);
    const name = m[0];
    i += name.length;
    i = skipSpace(text, i);
    let argsRaw = "";
    if (text[i] === "(") {
      const endArgs = skipBalancedParens(text, i);
      argsRaw = text.slice(i, endArgs);
      i = skipSpace(text, endArgs);
    }
    let children: GqlField[] | null = null;
    if (text[i] === "{") {
      const sub = parseFieldList(text, i);
      children = sub.fields;
      i = sub.endPos;
    }
    fields.push({ name, argsRaw, children });
  }
}

function parseOperation(doc: string): {
  kind: string;
  opName: string;
  varsRaw: string;
  rootFields: GqlField[];
} {
  const trimmed = doc.trim();
  const header = /^(query|mutation)\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmed);
  assert.ok(header, `operation must start with query/mutation <Name>: ${trimmed.slice(0, 60)}`);
  let i = skipSpace(trimmed, header[0].length);
  let varsRaw = "";
  if (trimmed[i] === "(") {
    const endVars = skipBalancedParens(trimmed, i);
    varsRaw = trimmed.slice(i, endVars);
    i = skipSpace(trimmed, endVars);
  }
  assert.equal(trimmed[i], "{", `root selection set missing after variables in ${header[2]}`);
  const parsed = parseFieldList(trimmed, i);
  assert.equal(parsed.endPos, trimmed.length, `trailing tokens or unbalanced braces after root set in ${header[2]}`);
  const openCurly = (trimmed.match(/\{/g) ?? []).length;
  const closeCurly = (trimmed.match(/\}/g) ?? []).length;
  assert.equal(openCurly, closeCurly, `unbalanced curly braces in ${header[2]}`);
  return { kind: header[1]!, opName: header[2]!, varsRaw, rootFields: parsed.fields };
}

const OBJECT_FIELDS_WITH_SUBFIELDS = new Set([
  "projectToken",
  "sandboxCreate",
  "sandbox",
  "sandboxes",
  "sandboxDestroy",
  "sandboxHeartbeat",
  "sandboxSessions",
  "edges",
  "node",
  "pageInfo",
  "runState",
]);

function validateFieldTree(fields: GqlField[], declaredVars: Set<string>, pathLabel: string): void {
  for (const f of fields) {
    for (const v of f.argsRaw.matchAll(/\$([A-Za-z_][A-Za-z0-9_]*)/g)) {
      assert.ok(declaredVars.has(v[1]!), `undeclared GraphQL variable $${v[1]} used on ${pathLabel}.${f.name}`);
    }
    if (OBJECT_FIELDS_WITH_SUBFIELDS.has(f.name)) {
      assert.ok(
        f.children !== null && f.children.length > 0,
        `object field ${pathLabel}.${f.name} must have a non-empty selection set`,
      );
      validateFieldTree(f.children, declaredVars, `${pathLabel}.${f.name}`);
    } else {
      assert.equal(f.children, null, `scalar field ${pathLabel}.${f.name} must not have a selection set`);
    }
  }
}

test("all RAILWAY_GRAPHQL_DOCUMENTS have balanced braces and selections on every object field (and none on scalars)", () => {
  const expectedKeys = [
    "generateShellToken",
    "projectToken",
    "sandboxCreate",
    "sandboxDestroy",
    "sandboxGet",
    "sandboxHeartbeat",
    "sandboxList",
    "sandboxSessions",
  ];
  assert.deepEqual(Object.keys(RAILWAY_GRAPHQL_DOCUMENTS).sort(), expectedKeys);

  const parsedByOp = new Map<string, ReturnType<typeof parseOperation>>();
  for (const [key, doc] of Object.entries(RAILWAY_GRAPHQL_DOCUMENTS)) {
    const parsed = parseOperation(doc);
    assert.ok(parsed.rootFields.length > 0, `${key} root selection must not be empty`);
    const declared = new Set(
      [...parsed.varsRaw.matchAll(/\$([A-Za-z_][A-Za-z0-9_]*)\s*:/g)].map((m) => m[1]!),
    );
    validateFieldTree(parsed.rootFields, declared, key);
    parsedByOp.set(parsed.opName, parsed);
  }

  const destroy = parsedByOp.get("RailwaySandboxDestroy");
  assert.ok(destroy);
  assert.equal(destroy.kind, "mutation");
  const destroyField = destroy.rootFields.find((f) => f.name === "sandboxDestroy");
  assert.ok(destroyField);
  assert.deepEqual(destroyField.children?.map((c) => c.name).sort(), ["environmentId", "id", "status"]);
  assert.ok(destroy.varsRaw.includes("$id: String!") && destroy.varsRaw.includes("$environmentId: String!"));

  const shellMint = parsedByOp.get("RailwayGenerateShellToken");
  assert.ok(shellMint);
  assert.equal(shellMint.rootFields[0]?.name, "generateShellToken");
  assert.equal(shellMint.rootFields[0]?.children, null, "generateShellToken returns scalar String -> no subfields");
});

test("no bare scalar-assumed sandboxDestroy(...) or inline GraphQL docs exist anywhere in src/", () => {
  const srcDir = path.join(BROKER_ROOT, "src");
  const entries = readdirSync(srcDir, { recursive: true, encoding: "utf8" });
  const tsFiles = entries.filter((f) => f.endsWith(".ts"));
  assert.ok(tsFiles.length > 10);
  let destroyCallSites = 0;
  for (const rel of tsFiles) {
    const text = readFileSync(path.join(srcDir, rel), "utf8");
    const compact = text.replace(/\s+/g, " ");
    assert.ok(
      !/sandboxDestroy\s*\([^)]*\)\s*\}/.test(compact),
      `bare sandboxDestroy without selection set in src/${rel}`,
    );
    const count = (text.match(/\bsandboxDestroy\s*\(/g) ?? []).length;
    destroyCallSites += count;
    if (rel !== path.join("railway", "real-client.ts")) {
      assert.equal(count, 0, `unexpected sandboxDestroy string in src/${rel}`);
    }
  }
  assert.equal(destroyCallSites, 1, "exactly one sandboxDestroy operation definition in map");

  const realClientSrc = readFileSync(path.join(srcDir, "railway", "real-client.ts"), "utf8");
  const mapEnd = realClientSrc.indexOf("\n});\n", realClientSrc.indexOf("export const RAILWAY_GRAPHQL_DOCUMENTS"));
  assert.ok(mapEnd !== -1);
  const afterMap = realClientSrc.slice(mapEnd + 5);
  assert.ok(!/[`"]\s*(?:query|mutation)\s+Railway/.test(afterMap), "all GraphQL calls must reference exported map constants");
});

interface FetchRecord {
  query: string;
  variables: Record<string, unknown>;
  headers: Headers;
}

function makeDestroyClient(
  onCall: (callIndex: number, body: { query: string; variables: Record<string, unknown> }) => Response,
): { client: RealRailwayClient; calls: FetchRecord[] } {
  const calls: FetchRecord[] = [];
  const fetchImpl = (async (_url: unknown, init?: RequestInit) => {
    const body = JSON.parse(String(init?.body)) as { query: string; variables: Record<string, unknown> };
    calls.push({ query: body.query, variables: body.variables, headers: new Headers(init?.headers) });
    return onCall(calls.length - 1, body);
  }) as typeof fetch;
  const client = new RealRailwayClient({
    token: PROJECT_TOKEN,
    authType: "project-token",
    environmentId: "env-1",
    fetchImpl,
    destroyPollMs: 5,
    destroyTimeoutMs: 1000,
    killGraceMs: 100,
  });
  return { client, calls };
}

test("sandboxDestroy mutation sends selection set with project-access-token and destroy() polls RUNNING then DESTROYED to completion", async () => {
  const getStatuses = ["RUNNING", "RUNNING", "DESTROYED"];
  let mutationCount = 0;
  const { client, calls } = makeDestroyClient((_idx, body) => {
    if (body.query.includes("RailwaySandboxDestroy")) {
      mutationCount += 1;
      return Response.json({
        data: { sandboxDestroy: { id: "sb-1", status: "DESTROYING", environmentId: "env-1" } },
      });
    }
    if (body.query.includes("RailwaySandbox(")) {
      const st = getStatuses.shift() ?? "DESTROYED";
      return Response.json({ data: { sandbox: rawSandbox(st) } });
    }
    throw new Error(`unexpected query: ${body.query}`);
  });

  const handle = await client.connect("sb-1");
  assert.equal(handle.status, "RUNNING");
  await handle.destroy();
  assert.equal(mutationCount, 1);
  assert.equal(handle.status, "DESTROYED");

  const mutIdx = calls.findIndex((c) => c.query.includes("RailwaySandboxDestroy"));
  assert.ok(mutIdx >= 1);
  const mutCall = calls[mutIdx]!;
  assert.match(mutCall.query, /sandboxDestroy\s*\([^)]*\)\s*\{\s*id\s+status\s+environmentId\s*\}/);
  assert.deepEqual(mutCall.variables, { id: "sb-1", environmentId: "env-1" });
  assert.equal(mutCall.headers.get("project-access-token"), PROJECT_TOKEN);
  assert.equal(mutCall.headers.get("authorization"), null);
  assert.equal(mutCall.headers.get("content-type"), "application/json");
  assert.ok(mutCall.headers.get("user-agent")?.startsWith("qaas-sandbox-broker/"));

  const pollsAfterDestroy = calls.slice(mutIdx + 1).filter((c) => c.query.includes("RailwaySandbox("));
  assert.equal(pollsAfterDestroy.length, 2, "polled _getRaw twice after mutation (RUNNING then DESTROYED)");
  for (const p of pollsAfterDestroy) {
    assert.equal(p.headers.get("project-access-token"), PROJECT_TOKEN);
    assert.equal(p.headers.get("authorization"), null);
  }
});

test("destroy() resolves idempotently on null mutation data / !raw poll / already-DESTROYED poll and concurrent double destroy", async () => {
  let mutationMode: "null" | "destroying" = "null";
  const getQueue: Array<string | null> = ["RUNNING"];
  const { client, calls } = makeDestroyClient((_idx, body) => {
    if (body.query.includes("RailwaySandboxDestroy")) {
      return Response.json({
        data:
          mutationMode === "null"
            ? { sandboxDestroy: null }
            : { sandboxDestroy: { id: "sb-1", status: "DESTROYING", environmentId: "env-1" } },
      });
    }
    const st = getQueue.shift() ?? null;
    return Response.json({ data: { sandbox: st ? rawSandbox(st) : null } });
  });

  // Null mutation data short-circuits as already-gone without polling.
  const h1 = await client.connect("sb-1");
  await h1.destroy();
  assert.equal(h1.status, "DESTROYED");
  assert.ok(calls.some((c) => c.query.includes("RailwaySandboxDestroy")));

  // Non-null mutation followed by !raw on poll resolves via the !raw branch.
  mutationMode = "destroying";
  getQueue.push("RUNNING", null);
  const h2 = await client.connect("sb-1");
  await h2.destroy();
  assert.equal(h2.status, "DESTROYED");

  // Two concurrent destroy() calls where VM reaches DESTROYED -> both resolve without throw.
  getQueue.push("RUNNING", "DESTROYED", "DESTROYED", "DESTROYED");
  const h3 = await client.connect("sb-1");
  await Promise.all([h3.destroy(), h3.destroy()]);
  assert.equal(h3.status, "DESTROYED");
});

test("destroy() poll status FAILED throws RailwayConnectionError without token leak", async () => {
  const statuses = ["RUNNING", "FAILED"];
  const { client } = makeDestroyClient((_idx, body) => {
    if (body.query.includes("RailwaySandboxDestroy")) {
      return Response.json({ data: { sandboxDestroy: { id: "sb-1", status: "FAILED", environmentId: "env-1" } } });
    }
    return Response.json({ data: { sandbox: rawSandbox(statuses.shift() ?? "FAILED") } });
  });
  const handle = await client.connect("sb-1");
  await assert.rejects(handle.destroy(), (error: unknown) => {
    assert.ok(error instanceof RailwayConnectionError);
    assert.ok(error.message.includes("FAILED"));
    assert.ok(!inspect(error, { depth: 8 }).includes(PROJECT_TOKEN));
    return true;
  });
});

test("sandboxDestroy 401 or GraphQL errors surface redacted errors and never leak token", async () => {
  for (const mode of ["http401", "graphql-error"] as const) {
    const { client } = makeDestroyClient((_idx, body) => {
      if (body.query.includes("RailwaySandboxDestroy")) {
        if (mode === "http401") return new Response("unauthorized", { status: 401 });
        return Response.json({
          errors: [{ message: `Field validation failed for credential ${PROJECT_TOKEN} Bearer ${PROJECT_TOKEN}` }],
        });
      }
      return Response.json({ data: { sandbox: rawSandbox("RUNNING") } });
    });
    const handle = await client.connect("sb-1");
    await assert.rejects(handle.destroy(), (error: unknown) => {
      if (mode === "http401") assert.ok(error instanceof RailwayAuthError);
      else assert.ok(error instanceof RailwayGraphQLError);
      const rendered = `${error.message}\n${inspect(error, { depth: 10, showHidden: true })}\n${safeStringify(error)}`;
      assert.ok(!rendered.includes(PROJECT_TOKEN), `token leaked: ${rendered}`);
      return true;
    });
  }
});

function safeStringify(value: unknown): string {
  try {
    return JSON.stringify(value);
  } catch {
    return "";
  }
}
