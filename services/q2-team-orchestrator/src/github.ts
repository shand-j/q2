/**
 * GitHub App installation-token support.
 *
 * Mints a short-lived JWT from the App private key, then exchanges it for an
 * even shorter-lived installation access token scoped to the configured
 * repository. No personal access tokens or copied OAuth files are used.
 */

import jwt from "jsonwebtoken";

export interface GitHubAppCredentials {
  appId: string;
  installationId: string;
  privateKey: string;
}

export interface GitHubInstallationToken {
  token: string;
  /** ISO-8601 expiry reported by GitHub, or null when omitted. */
  expiresAt: string | null;
}

export const DEFAULT_GITHUB_PERMISSIONS: Record<string, string> = {
  contents: "write",
  pull_requests: "write",
  issues: "write",
  actions: "read",
  checks: "read",
  workflows: "write",
};

export interface GitHubTokenClient {
  mintInstallationToken(
    repo: string,
    permissions?: Record<string, string>,
  ): Promise<string>;
  mintInstallationTokenDetails(
    repo: string,
    permissions?: Record<string, string>,
  ): Promise<GitHubInstallationToken>;
}

const DEFAULT_GITHUB_API_BASE = "https://api.github.com";

export function githubApiBase(env: NodeJS.ProcessEnv = process.env): string {
  return (env.Q2_GITHUB_API_BASE ?? DEFAULT_GITHUB_API_BASE).replace(/\/+$/, "");
}

function createAppJwt(creds: GitHubAppCredentials): string {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iat: now - 60,
    exp: now + 540,
    iss: creds.appId,
  };
  return jwt.sign(payload, creds.privateKey, { algorithm: "RS256" });
}

export function hasGitHubAppCredentials(
  env: NodeJS.ProcessEnv = process.env,
): boolean {
  return Boolean(
    env.GITHUB_APP_ID?.trim() &&
      env.GITHUB_APP_INSTALLATION_ID?.trim() &&
      env.GITHUB_APP_PRIVATE_KEY?.trim(),
  );
}

export function githubAppCredentialsFromEnv(
  env: NodeJS.ProcessEnv = process.env,
): GitHubAppCredentials | null {
  if (!hasGitHubAppCredentials(env)) return null;
  return {
    appId: env.GITHUB_APP_ID!.trim(),
    installationId: env.GITHUB_APP_INSTALLATION_ID!.trim(),
    privateKey: env.GITHUB_APP_PRIVATE_KEY!,
  };
}

export function createGitHubTokenClient(
  creds: GitHubAppCredentials,
  opts: { apiBase?: string } = {},
): GitHubTokenClient {
  const apiBase = (opts.apiBase ?? githubApiBase()).replace(/\/+$/, "");
  const mintInstallationTokenDetails = async (
    repo: string,
    permissions: Record<string, string> = DEFAULT_GITHUB_PERMISSIONS,
  ): Promise<GitHubInstallationToken> => {
    const appJwt = createAppJwt(creds);
    const url = `${apiBase}/app/installations/${creds.installationId}/access_tokens`;
    const response = await fetch(url, {
      method: "POST",
      headers: {
        Accept: "application/vnd.github+json",
        Authorization: `Bearer ${appJwt}`,
        "X-GitHub-Api-Version": "2022-11-28",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ repositories: [repo.split("/").pop()], permissions }),
    });
    if (!response.ok) {
      const body = await response.text();
      throw new Error(
        `GitHub installation token request failed ${response.status}: ${body.slice(0, 200)}`,
      );
    }
    const data = (await response.json()) as { token: string; expires_at?: string };
    return {
      token: data.token,
      expiresAt:
        typeof data.expires_at === "string" && !Number.isNaN(Date.parse(data.expires_at))
          ? new Date(data.expires_at).toISOString()
          : null,
    };
  };

  return {
    async mintInstallationToken(
      repo: string,
      permissions: Record<string, string> = DEFAULT_GITHUB_PERMISSIONS,
    ): Promise<string> {
      const result = await mintInstallationTokenDetails(repo, permissions);
      return result.token;
    },
    mintInstallationTokenDetails,
  };
}
