import { describe, it } from "node:test";
import assert from "node:assert/strict";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const serviceDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "..");

function logicalLines(dockerfile: string): string[] {
  return dockerfile
    .replace(/\\\r?\n/g, " ")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0 && !line.startsWith("#"));
}

describe("orchestrator container init (tini PID 1)", () => {
  it("keeps both build stages on the same digest-pinned Node 24 slim base", async () => {
    const dockerfile = await readFile(path.join(serviceDir, "Dockerfile"), "utf8");
    const froms = logicalLines(dockerfile).filter((l) => l.startsWith("FROM "));
    assert.equal(froms.length, 2, "expected builder and runtime FROM stages");
    const digests = froms.map((from) => {
      const m = from.match(/^FROM node:24-slim@sha256:([0-9a-f]{64})(?: AS builder)?$/);
      assert.ok(m, `base image must be digest-pinned node:24-slim, got: ${from}`);
      return m[1];
    });
    assert.equal(digests[0], digests[1], "builder and runtime base digests must match");
  });

  it("installs tini from the signed Debian apt repo and cleans apt lists in the same layer", async () => {
    const dockerfile = await readFile(path.join(serviceDir, "Dockerfile"), "utf8");
    const lines = logicalLines(dockerfile);
    const aptInstalls = lines.filter((l) => l.startsWith("RUN apt-get update && apt-get install"));
    assert.equal(aptInstalls.length, 1, "expected a single apt-get install layer");
    const aptLine = aptInstalls[0] ?? "";
    assert.ok(aptLine.includes("--no-install-recommends"), "apt install must use --no-install-recommends");
    assert.ok(
      aptLine.includes("rm -rf /var/lib/apt/lists/*"),
      "apt lists must be removed in the same layer",
    );

    const pkgs = aptLine
      .replace(/^RUN apt-get update && apt-get install -y --no-install-recommends\s*/, "")
      .replace(/\s*&& rm -rf \/var\/lib\/apt\/lists\/\*\s*$/, "")
      .split(/\s+/)
      .filter(Boolean)
      .sort();
    assert.deepEqual(pkgs, [
      "ca-certificates",
      "curl",
      "gh",
      "git",
      "gosu",
      "python3",
      "python3-pip",
      "tini",
    ]);

    for (const line of lines) {
      if (/\b(curl|wget)\b/.test(line) && /\|\s*(sh|bash)\b/.test(line)) {
        assert.ok(!/\btini\b/.test(line), "tini must come from signed apt packages, not curl|sh");
      }
    }
  });

  it("runs tini as PID 1 in exec form without -g or a bypassing CMD/startCommand", async () => {
    const dockerfile = await readFile(path.join(serviceDir, "Dockerfile"), "utf8");
    const lines = logicalLines(dockerfile);
    const entrypoints = lines.filter((l) => l.startsWith("ENTRYPOINT"));
    assert.deepEqual(entrypoints, [
      'ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]',
    ]);
    const parsed: unknown = JSON.parse(entrypoints[0]?.slice("ENTRYPOINT ".length) ?? "[]");
    assert.ok(Array.isArray(parsed), "ENTRYPOINT must use JSON exec form");
    assert.equal(parsed[0], "/usr/bin/tini");
    assert.equal(parsed[parsed.length - 1], "/usr/local/bin/docker-entrypoint.sh");
    assert.ok(
      !parsed.includes("-g"),
      "omit -g so tini forwards SIGTERM to Node, preserving supervisor-led role/Lark shutdown",
    );
    assert.ok(
      !lines.some((l) => l.startsWith("CMD ")),
      "no CMD may replace the tini -> docker-entrypoint.sh chain",
    );

    const railway = JSON.parse(
      await readFile(path.join(serviceDir, "railway.json"), "utf8"),
    ) as { build?: { builder?: string }; deploy?: Record<string, unknown> };
    assert.equal(railway.build?.builder, "DOCKERFILE");
    assert.equal(
      railway.deploy?.startCommand,
      undefined,
      "railway.json must not override the image ENTRYPOINT",
    );
  });

  it("preserves root volume chown followed by exec gosu drop to the q2 user", async () => {
    const [dockerfile, entrypoint] = await Promise.all([
      readFile(path.join(serviceDir, "Dockerfile"), "utf8"),
      readFile(path.join(serviceDir, "docker-entrypoint.sh"), "utf8"),
    ]);
    const lines = logicalLines(dockerfile);
    assert.ok(!lines.some((l) => l.startsWith("USER ")), "no USER directive may skip root volume chown");
    assert.ok(lines.some((l) => l === "RAILWAY_RUN_UID=0" || l.includes("RAILWAY_RUN_UID=0")));
    assert.ok(lines.some((l) => l.includes("NODE_ENV=production")));
    assert.ok(lines.some((l) => l.includes("npm install --omit=dev")));

    const entryLines = entrypoint
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    assert.ok(entryLines.includes("chown -R q2:q2 /var/lib/q2"));
    assert.ok(entryLines.includes('exec gosu q2:q2 node dist/src/index.js "$@"'));
    assert.ok(entryLines.includes('exec node dist/src/index.js "$@"'));
    const nodeInvocations = entryLines.filter((l) => l.includes("node dist/src/index.js"));
    assert.equal(nodeInvocations.length, 2);
    for (const line of nodeInvocations) {
      assert.ok(line.startsWith("exec "), `node must be exec'd to keep tini's child PID: ${line}`);
    }

    const entryStat = await stat(path.join(serviceDir, "docker-entrypoint.sh"));
    assert.ok((entryStat.mode & 0o111) !== 0, "docker-entrypoint.sh must be executable");
  });

  it("adds no secrets or dev tooling to the image or build context", async () => {
    const [dockerfile, dockerignore] = await Promise.all([
      readFile(path.join(serviceDir, "Dockerfile"), "utf8"),
      readFile(path.join(serviceDir, ".dockerignore"), "utf8"),
    ]);
    for (const line of logicalLines(dockerfile)) {
      assert.ok(!/^ARG\s+/i.test(line), `unexpected build ARG: ${line}`);
      if (/^(ENV|COPY)\b/i.test(line)) {
        assert.ok(
          !/\b(SECRET|TOKEN|PASSWORD|PRIVATE_KEY|API_KEY)\b/i.test(line),
          `secret-like name in ${line}`,
        );
        assert.ok(!/\.env\b/.test(line), `must not copy .env files: ${line}`);
      }
    }
    const ignored = dockerignore
      .split(/\r?\n/)
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#"));
    for (const required of ["node_modules", "dist", ".git", ".env*", "*.log"]) {
      assert.ok(ignored.includes(required), `.dockerignore must exclude ${required}`);
    }
  });
});
