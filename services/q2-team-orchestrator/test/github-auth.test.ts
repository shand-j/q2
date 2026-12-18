import { describe, it, beforeEach, afterEach } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import crypto from "node:crypto";
import http from "node:http";
import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath } from "node:url";
import jwt from "jsonwebtoken";
import {
  buildGitHubAuthEnv,
  createGitHubTokenBroker,
  handleGitCredential,
  resolveRealGh,
  runGhWrapper,
} from "../src/github-auth.js";
import type { GitHubTokenClient } from "../src/github.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SERVICE_BIN = path.resolve(__dirname, "..", "..", "bin");

function generateKeyPair(): Promise<{ privateKey: string; publicKey: string }> {
  return new Promise((resolve, reject) => {
    crypto.generateKeyPair(
      "rsa",
      {
        modulusLength: 2048,
        publicKeyEncoding: { type: "spki", format: "pem" },
        privateKeyEncoding: { type: "pkcs8", format: "pem" },
      },
      (err, publicKey, privateKey) => {
        if (err) reject(err);
        else resolve({ privateKey, publicKey });
      },
    );
  });
}

function runCommand(
  command: string,
  args: string[],
  opts: { env: NodeJS.ProcessEnv; cwd: string; input?: string },
): Promise<{ code: number | null; stdout: string; stderr: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      env: opts.env,
      cwd: opts.cwd,
      stdio: ["pipe", "pipe", "pipe"],
    });
    const stdout: Buffer[] = [];
    const stderr: Buffer[] = [];
    child.stdout.on("data", (c: Buffer) => stdout.push(c));
    child.stderr.on("data", (c: Buffer) => stderr.push(c));
    child.once("error", reject);
    child.once("exit", (code) => {
      resolve({
        code,
        stdout: Buffer.concat(stdout).toString("utf8"),
        stderr: Buffer.concat(stderr).toString("utf8"),
      });
    });
    if (opts.input !== undefined) child.stdin.end(opts.input);
    else child.stdin.end();
  });
}

describe("github token broker", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-ghauth-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("caches tokens in memory and on a 0600 volume file, refreshing before expiry", async () => {
    let now = Date.parse("2026-12-17T12:00:00.000Z");
    let mints = 0;
    const client: GitHubTokenClient = {
      async mintInstallationToken() {
        return (await this.mintInstallationTokenDetails("shand-j/q2")).token;
      },
      async mintInstallationTokenDetails() {
        mints += 1;
        return {
          token: `mock-ghs-token-${mints}`,
          expiresAt: new Date(now + 60 * 60 * 1000).toISOString(),
        };
      },
    };
    const creds = { appId: "1", installationId: "2", privateKey: "unused" };

    const broker1 = createGitHubTokenBroker({
      creds,
      repository: "shand-j/q2",
      stateDir: tmpDir,
      client,
      now: () => now,
    });
    const [t1, t2, t3] = await Promise.all([broker1.getToken(), broker1.getToken(), broker1.getToken()]);
    assert.equal(t1, "mock-ghs-token-1");
    assert.equal(t2, t1);
    assert.equal(t3, t1);
    assert.equal(mints, 1, "concurrent callers share a single in-flight mint");
    assert.equal(await broker1.getToken(), t1);
    assert.equal(mints, 1);

    const cacheFile = path.join(tmpDir, "orchestrator", "github-token.json");
    const mode = (await stat(cacheFile)).mode & 0o777;
    assert.equal(mode, 0o600, "cached installation token must be restricted to 0600");

    // A separate role process (new broker instance) reuses the shared disk cache.
    const broker2 = createGitHubTokenBroker({
      creds,
      repository: "shand-j/q2",
      stateDir: tmpDir,
      client,
      now: () => now,
    });
    assert.equal(await broker2.getToken(), t1);
    assert.equal(mints, 1, "second process must reuse the unexpired disk cache");

    // 56 minutes later (inside the 5-minute refresh skew), the next caller renews.
    now += 56 * 60 * 1000;
    assert.equal(await broker2.getToken(), "mock-ghs-token-2");
    assert.equal(mints, 2);
  });

  it("falls back to a bounded TTL when GitHub omits expires_at", async () => {
    let now = 1_800_000_000_000;
    const client: GitHubTokenClient = {
      async mintInstallationToken() {
        return "mock-ghs-no-expiry";
      },
      async mintInstallationTokenDetails() {
        return { token: "mock-ghs-no-expiry", expiresAt: null };
      },
    };
    const broker = createGitHubTokenBroker({
      creds: { appId: "1", installationId: "2", privateKey: "unused" },
      repository: "shand-j/q2",
      stateDir: tmpDir,
      client,
      now: () => now,
    });
    assert.equal(await broker.getToken(), "mock-ghs-no-expiry");
    const cached = JSON.parse(
      await readFile(path.join(tmpDir, "orchestrator", "github-token.json"), "utf8"),
    ) as { expiresAt: string };
    assert.equal(Date.parse(cached.expiresAt), now + 50 * 60 * 1000);
  });

  it("answers only https github.com get requests in the git credential protocol", async () => {
    const getToken = async (): Promise<string> => "mock-ghs-cred";
    assert.equal(
      await handleGitCredential("get", "protocol=https\nhost=github.com\n\n", getToken),
      "username=x-access-token\npassword=mock-ghs-cred\n\n",
    );
    assert.equal(
      await handleGitCredential("get", "protocol=https\nhost=example.com\n\n", getToken),
      "",
    );
    assert.equal(
      await handleGitCredential("store", "protocol=https\nhost=github.com\n\n", getToken),
      "",
    );
    assert.equal(
      await handleGitCredential("erase", "protocol=https\nhost=github.com\n\n", getToken),
      "",
    );
  });
});

describe("role git/gh renewable authentication", () => {
  let tmpDir: string;
  let privateKey: string;
  let mintCount: number;
  let server: http.Server;
  let apiBase: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(path.join(os.tmpdir(), "q2-gh-e2e-"));
    const keys = await generateKeyPair();
    privateKey = keys.privateKey;
    mintCount = 0;
    server = http.createServer((req, res) => {
      if (req.method !== "POST" || req.url !== "/app/installations/456/access_tokens") {
        res.writeHead(404);
        res.end();
        return;
      }
      const auth = req.headers.authorization;
      if (!auth?.startsWith("Bearer ")) {
        res.writeHead(401);
        res.end();
        return;
      }
      try {
        jwt.verify(auth.slice(7), keys.publicKey, { algorithms: ["RS256"] });
      } catch {
        res.writeHead(403);
        res.end();
        return;
      }
      mintCount += 1;
      res.writeHead(201, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          token: `mock-ghs-live-${mintCount}`,
          expires_at: new Date(Date.now() + 60 * 60 * 1000).toISOString(),
        }),
      );
    });
    await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
    const address = server.address();
    const port = typeof address === "object" && address !== null ? address.port : 0;
    apiBase = `http://127.0.0.1:${port}`;
  });

  afterEach(async () => {
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await rm(tmpDir, { recursive: true, force: true });
  });

  it("renews git and gh credentials beyond the initial one-hour token without host wrappers", async () => {
    const home = path.join(tmpDir, "home");
    const work = path.join(tmpDir, "work");
    const realBin = path.join(tmpDir, "real-bin");
    const stateDir = path.join(tmpDir, "state");
    await mkdir(home, { recursive: true });
    await mkdir(work, { recursive: true });
    await mkdir(realBin, { recursive: true });

    // Simulate a stale static helper in the user's global gitconfig.
    await writeFile(
      path.join(home, ".gitconfig"),
      "[credential]\n\thelper = !f() { echo username=old; echo password=stale-static-token; }; f\n",
    );
    // Mock the real gh binary; prints the token it received.
    const realGh = path.join(realBin, "gh");
    await writeFile(realGh, '#!/bin/sh\nprintf "%s" "$GH_TOKEN"\n', { mode: 0o755 });
    await chmod(realGh, 0o755);

    const baseEnv: NodeJS.ProcessEnv = {
      PATH: `${realBin}${path.delimiter}${path.dirname(process.execPath)}${path.delimiter}/usr/bin${path.delimiter}/bin`,
      HOME: home,
      GIT_CONFIG_NOSYSTEM: "1",
      GITHUB_APP_ID: "123",
      GITHUB_APP_INSTALLATION_ID: "456",
      GITHUB_APP_PRIVATE_KEY: privateKey,
      Q2_REPOSITORY: "shand-j/q2",
      Q2_STATE_DIR: stateDir,
      Q2_GITHUB_API_BASE: apiBase,
    };

    const env = await buildGitHubAuthEnv(baseEnv, { repository: "shand-j/q2", stateDir });
    assert.equal(env.GH_TOKEN, "mock-ghs-live-1");
    assert.equal(env.PATH?.split(path.delimiter)[0], SERVICE_BIN);
    assert.equal(mintCount, 1);

    // 1. git credential fill uses the broker (overriding the stale static helper).
    await runCommand("git", ["init", "-q"], { env, cwd: work });
    await runCommand("git", ["remote", "add", "origin", "https://github.com/shand-j/q2.git"], {
      env,
      cwd: work,
    });
    const cred = await runCommand("git", ["credential", "fill"], {
      env,
      cwd: work,
      input: "protocol=https\nhost=github.com\n\n",
    });
    assert.equal(cred.code, 0, cred.stderr);
    assert.match(cred.stdout, /username=x-access-token/);
    assert.match(cred.stdout, /password=mock-ghs-live-1/);
    assert.doesNotMatch(cred.stdout, /stale-static-token/);
    assert.equal(mintCount, 1, "git reuses the cached installation token");

    // 2. gh resolved through the service bin/gh wrapper gets a valid GH_TOKEN
    //    and never recurses into itself.
    const ghBin = path.join(SERVICE_BIN, "gh");
    const resolved = await resolveRealGh(env, SERVICE_BIN);
    assert.equal(resolved, realGh);
    const gh1 = await runCommand(ghBin, ["api", "/repos/shand-j/q2"], { env, cwd: work });
    assert.equal(gh1.code, 0, gh1.stderr);
    assert.equal(gh1.stdout, "mock-ghs-live-1");
    assert.equal(mintCount, 1);

    // 3. Simulate the one-hour token expiring: the next gh/git call renews it
    //    automatically via the shared broker.
    const cachePath = path.join(stateDir, "orchestrator", "github-token.json");
    await writeFile(
      cachePath,
      JSON.stringify({ token: "mock-ghs-live-1", expiresAt: new Date(Date.now() - 1000).toISOString() }),
      { mode: 0o600 },
    );
    const gh2 = await runCommand(ghBin, ["api", "/repos/shand-j/q2"], { env, cwd: work });
    assert.equal(gh2.code, 0, gh2.stderr);
    assert.equal(gh2.stdout, "mock-ghs-live-2");
    assert.equal(mintCount, 2, "expired token must be renewed beyond the first hour");

    const cred2 = await runCommand("git", ["credential", "fill"], {
      env,
      cwd: work,
      input: "protocol=https\nhost=github.com\n\n",
    });
    assert.match(cred2.stdout, /password=mock-ghs-live-2/);
    assert.equal(mintCount, 2);
  });

  it("preserves existing GH_TOKEN and environment when App credentials are absent", async () => {
    const baseEnv: NodeJS.ProcessEnv = { PATH: "/usr/bin:/bin", GH_TOKEN: "existing-dev-token" };
    const env = await buildGitHubAuthEnv(baseEnv, { repository: "shand-j/q2", stateDir: tmpDir });
    assert.deepEqual(env, baseEnv);

    const realBin = path.join(tmpDir, "real-bin");
    await mkdir(realBin, { recursive: true });
    const realGh = path.join(realBin, "gh");
    await writeFile(realGh, '#!/bin/sh\nprintf "%s" "$GH_TOKEN"\n', { mode: 0o755 });
    await chmod(realGh, 0o755);
    const code = await runGhWrapper(["auth", "status"], {
      ...env,
      Q2_ORCHESTRATOR_BIN_DIR: SERVICE_BIN,
      Q2_REAL_GH_BIN: realGh,
    });
    assert.equal(code, 0);
  });

  it("skips symlinked self-wrappers when resolving the real gh binary", async () => {
    const aliasBin = path.join(tmpDir, "alias-bin");
    const realBin = path.join(tmpDir, "real-bin");
    await mkdir(aliasBin, { recursive: true });
    await mkdir(realBin, { recursive: true });
    await symlink(path.join(SERVICE_BIN, "gh"), path.join(aliasBin, "gh"));
    const realGh = path.join(realBin, "gh");
    await writeFile(realGh, "#!/bin/sh\nexit 0\n", { mode: 0o755 });
    await chmod(realGh, 0o755);

    const resolved = await resolveRealGh(
      { PATH: `${SERVICE_BIN}${path.delimiter}${aliasBin}${path.delimiter}${realBin}` },
      SERVICE_BIN,
    );
    assert.equal(resolved, realGh);
  });
});
