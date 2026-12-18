/**
 * Renewable GitHub App authentication for supervised role children.
 *
 * Installation tokens expire after one hour, while a Kimi role session can run
 * much longer. This module provides:
 * - a token broker that caches installation tokens in memory and in a 0600
 *   file on the state volume, refreshing before expiry (single-flight);
 * - a `git-credential` helper (`credential.https://github.com.helper`) so every
 *   `git fetch`/`git push` obtains a currently valid token on demand;
 * - a portable `bin/gh` wrapper so every `gh` invocation gets a fresh token
 *   without relying on host-specific `/var/lib/q2/bin` stopgaps.
 */

import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { access, chmod, mkdir, readFile, realpath, rename, writeFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  createGitHubTokenClient,
  githubAppCredentialsFromEnv,
  type GitHubAppCredentials,
  type GitHubTokenClient,
} from "./github.js";
import { redactSecrets } from "./config.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));

/** Refresh at least five minutes before the one-hour installation token expires. */
export const DEFAULT_REFRESH_SKEW_MS = 5 * 60 * 1000;
/** Assumed lifetime when GitHub omits `expires_at` (50 minutes, safely < 1h). */
export const FALLBACK_TOKEN_TTL_MS = 50 * 60 * 1000;

const CACHE_FILE = "orchestrator/github-token.json";

export interface CachedGitHubToken {
  token: string;
  expiresAt: string;
}

export interface GitHubTokenBrokerOptions {
  creds: GitHubAppCredentials;
  repository: string;
  stateDir: string;
  refreshSkewMs?: number;
  apiBase?: string;
  client?: GitHubTokenClient;
  now?: () => number;
}

export interface GitHubTokenBroker {
  getToken(): Promise<string>;
  readonly cachePath: string;
}

export function createGitHubTokenBroker(opts: GitHubTokenBrokerOptions): GitHubTokenBroker {
  const client =
    opts.client ??
    createGitHubTokenClient(opts.creds, {
      ...(opts.apiBase !== undefined ? { apiBase: opts.apiBase } : {}),
    });
  const refreshSkewMs = opts.refreshSkewMs ?? DEFAULT_REFRESH_SKEW_MS;
  const now = opts.now ?? (() => Date.now());
  const cachePath = path.join(opts.stateDir, CACHE_FILE);
  let memory: CachedGitHubToken | null = null;
  let inFlight: Promise<string> | null = null;

  const isFresh = (entry: CachedGitHubToken | null): entry is CachedGitHubToken => {
    if (!entry || typeof entry.token !== "string" || entry.token.length === 0) return false;
    const expiresMs = Date.parse(entry.expiresAt);
    return !Number.isNaN(expiresMs) && expiresMs - refreshSkewMs > now();
  };

  const readDiskCache = async (): Promise<CachedGitHubToken | null> => {
    try {
      const parsed = JSON.parse(await readFile(cachePath, "utf8")) as CachedGitHubToken;
      return isFresh(parsed) ? parsed : null;
    } catch {
      return null;
    }
  };

  const writeDiskCache = async (entry: CachedGitHubToken): Promise<void> => {
    await mkdir(path.dirname(cachePath), { recursive: true });
    const tempFile = `${cachePath}.tmp.${process.pid}.${randomUUID()}`;
    await writeFile(tempFile, JSON.stringify(entry), { mode: 0o600 });
    await chmod(tempFile, 0o600);
    await rename(tempFile, cachePath);
  };

  const refresh = async (): Promise<string> => {
    const minted = await client.mintInstallationTokenDetails(opts.repository);
    const entry: CachedGitHubToken = {
      token: minted.token,
      expiresAt:
        minted.expiresAt ?? new Date(now() + FALLBACK_TOKEN_TTL_MS).toISOString(),
    };
    memory = entry;
    await writeDiskCache(entry);
    return entry.token;
  };

  return {
    cachePath,
    async getToken(): Promise<string> {
      if (isFresh(memory)) return memory.token;
      if (inFlight) return inFlight;
      inFlight = (async () => {
        const cached = await readDiskCache();
        if (cached) {
          memory = cached;
          return cached.token;
        }
        return refresh();
      })();
      try {
        return await inFlight;
      } finally {
        inFlight = null;
      }
    },
  };
}

export function redactGitHubToken(text: string, token?: string | null): string {
  const redacted = redactSecrets(text);
  return token ? redacted.split(token).join("[REDACTED-GH-INSTALLATION-TOKEN]") : redacted;
}

export function serviceBinDir(env: NodeJS.ProcessEnv = process.env): string {
  return env.Q2_ORCHESTRATOR_BIN_DIR ?? path.resolve(__dirname, "..", "..", "bin");
}

export function gitCredentialHelperCommand(): string {
  const script = path.resolve(__dirname, "github-auth.js");
  return `!${JSON.stringify(process.execPath)} ${JSON.stringify(script)} git-credential`;
}

function prependPath(binDir: string, currentPath: string | undefined): string {
  const parts = (currentPath ?? "").split(path.delimiter).filter(Boolean);
  const filtered = parts.filter((p) => path.resolve(p) !== path.resolve(binDir));
  return [binDir, ...filtered].join(path.delimiter);
}

/**
 * Build the environment for role children (and their `kimi` tool subprocesses)
 * so both `git` and `gh` renew GitHub App installation tokens beyond one hour.
 * When App credentials are absent, the environment is returned unchanged.
 */
export async function buildGitHubAuthEnv(
  baseEnv: NodeJS.ProcessEnv,
  opts: { repository: string; stateDir: string },
): Promise<NodeJS.ProcessEnv> {
  const creds = githubAppCredentialsFromEnv(baseEnv);
  if (!creds) return { ...baseEnv };

  const binDir = serviceBinDir(baseEnv);
  const env: NodeJS.ProcessEnv = {
    ...baseEnv,
    PATH: prependPath(binDir, baseEnv.PATH),
    Q2_ORCHESTRATOR_BIN_DIR: binDir,
  };

  // Reset inherited static helpers (e.g. a stale host wrapper) and route all
  // github.com HTTPS credentials through the renewable broker.
  const existingCount = Number.parseInt(baseEnv.GIT_CONFIG_COUNT ?? "0", 10);
  const index = Number.isNaN(existingCount) || existingCount < 0 ? 0 : existingCount;
  env.GIT_CONFIG_COUNT = String(index + 2);
  env[`GIT_CONFIG_KEY_${index}`] = "credential.helper";
  env[`GIT_CONFIG_VALUE_${index}`] = "";
  env[`GIT_CONFIG_KEY_${index + 1}`] = "credential.https://github.com.helper";
  env[`GIT_CONFIG_VALUE_${index + 1}`] = gitCredentialHelperCommand();

  try {
    const broker = createGitHubTokenBroker({
      creds,
      repository: opts.repository,
      stateDir: opts.stateDir,
      ...(baseEnv.Q2_GITHUB_API_BASE !== undefined
        ? { apiBase: baseEnv.Q2_GITHUB_API_BASE }
        : {}),
    });
    const token = await broker.getToken();
    env.GH_TOKEN = token;
    env.GITHUB_TOKEN = token;
  } catch (err) {
    // Boot must not fail on a transient GitHub API outage: git and bin/gh will
    // mint lazily on first use via the same broker.
    const message = err instanceof Error ? err.message : String(err);
    process.stderr.write(`[github-auth] initial token mint deferred: ${redactSecrets(message)}\n`);
  }

  return env;
}

export function parseGitCredentialInput(input: string): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const line of input.split("\n")) {
    const trimmed = line.trim();
    if (!trimmed) break;
    const eq = trimmed.indexOf("=");
    if (eq > 0) {
      fields[trimmed.slice(0, eq)] = trimmed.slice(eq + 1);
    }
  }
  return fields;
}

export async function handleGitCredential(
  action: string,
  input: string,
  getToken: () => Promise<string>,
  host = "github.com",
): Promise<string> {
  if (action !== "get") return "";
  const fields = parseGitCredentialInput(input);
  if (fields.protocol !== "https" || fields.host !== host) return "";
  const token = await getToken();
  return `username=x-access-token\npassword=${token}\n\n`;
}

async function isExecutable(filePath: string): Promise<boolean> {
  try {
    await access(filePath, constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

/**
 * Locate the real `gh` binary without recursing into our own wrapper, even if
 * the wrapper directory was symlinked onto PATH under another name.
 */
export async function resolveRealGh(
  env: NodeJS.ProcessEnv = process.env,
  binDir: string = serviceBinDir(env),
): Promise<string | null> {
  const selfPath = path.join(binDir, "gh");
  const selfReal = await realpath(selfPath).catch(() => path.resolve(selfPath));
  const candidates: string[] = [];
  if (env.Q2_REAL_GH_BIN) candidates.push(env.Q2_REAL_GH_BIN);
  for (const dir of (env.PATH ?? "").split(path.delimiter).filter(Boolean)) {
    if (path.resolve(dir) === path.resolve(binDir)) continue;
    candidates.push(path.join(dir, "gh"));
  }
  candidates.push("/usr/bin/gh", "/usr/local/bin/gh", "/bin/gh");

  for (const candidate of candidates) {
    if (!(await isExecutable(candidate))) continue;
    const real = await realpath(candidate).catch(() => path.resolve(candidate));
    if (real !== selfReal) return candidate;
  }
  return null;
}

export async function runGhWrapper(
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  const binDir = serviceBinDir(env);
  const realGh = await resolveRealGh(env, binDir);
  if (!realGh) {
    process.stderr.write("[github-auth] real gh executable not found on PATH\n");
    return 127;
  }

  const childEnv: NodeJS.ProcessEnv = { ...env };
  const creds = githubAppCredentialsFromEnv(env);
  if (creds) {
    const broker = createGitHubTokenBroker({
      creds,
      repository: env.Q2_REPOSITORY ?? "shand-j/q2",
      stateDir: env.Q2_STATE_DIR ?? "/var/lib/q2",
    });
    try {
      const token = await broker.getToken();
      childEnv.GH_TOKEN = token;
      childEnv.GITHUB_TOKEN = token;
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[github-auth] ${redactSecrets(message)}\n`);
      return 1;
    }
  }

  return new Promise<number>((resolve) => {
    const child = spawn(realGh, args, { env: childEnv, stdio: "inherit" });
    const forward = (signal: NodeJS.Signals): void => {
      if (!child.killed) child.kill(signal);
    };
    process.once("SIGINT", forward);
    process.once("SIGTERM", forward);
    child.once("error", (err) => {
      process.stderr.write(`[github-auth] failed to exec gh: ${redactSecrets(err.message)}\n`);
      resolve(127);
    });
    child.once("exit", (code, signal) => {
      process.removeListener("SIGINT", forward);
      process.removeListener("SIGTERM", forward);
      if (signal) {
        process.kill(process.pid, signal);
        return;
      }
      resolve(code ?? 1);
    });
  });
}

async function readStdin(): Promise<string> {
  const chunks: Buffer[] = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks).toString("utf8");
}

export async function main(argv: string[] = process.argv.slice(2)): Promise<number> {
  const command = argv[0];
  const creds = githubAppCredentialsFromEnv();
  const getToken = async (): Promise<string> => {
    if (!creds) {
      const fallback = process.env.GH_TOKEN ?? process.env.GITHUB_TOKEN;
      if (fallback) return fallback;
      throw new Error("GitHub App credentials are not configured");
    }
    const broker = createGitHubTokenBroker({
      creds,
      repository: process.env.Q2_REPOSITORY ?? "shand-j/q2",
      stateDir: process.env.Q2_STATE_DIR ?? "/var/lib/q2",
    });
    return broker.getToken();
  };

  if (command === "token") {
    process.stdout.write(`${await getToken()}\n`);
    return 0;
  }
  if (command === "git-credential") {
    const input = await readStdin();
    process.stdout.write(await handleGitCredential(argv[1] ?? "get", input, getToken));
    return 0;
  }
  if (command === "gh") {
    return runGhWrapper(argv.slice(1));
  }
  process.stderr.write("usage: github-auth <token|git-credential|gh>\n");
  return 2;
}

const invokedDirectly =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (invokedDirectly) {
  main()
    .then((code) => {
      process.exitCode = code;
    })
    .catch((err: unknown) => {
      const message = err instanceof Error ? err.message : String(err);
      process.stderr.write(`[github-auth] ${redactSecrets(message)}\n`);
      process.exitCode = 1;
    });
}
