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

export interface GitHubTokenClient {
  mintInstallationToken(
    repo: string,
    permissions?: Record<string, string>,
  ): Promise<string>;
}

const GITHUB_API_BASE = "https://api.github.com";

function createAppJwt(creds: GitHubAppCredentials): string {
  const now = Math.floor(Date.now() / 1000);
  const payload = {
    iat: now - 60,
    exp: now + 540,
    iss: creds.appId,
  };
  return jwt.sign(payload, creds.privateKey, { algorithm: "RS256" });
}

export function createGitHubTokenClient(creds: GitHubAppCredentials): GitHubTokenClient {
  return {
    async mintInstallationToken(
      repo: string,
      permissions: Record<string, string> = {
        contents: "write",
        pull_requests: "write",
        issues: "read",
        actions: "read",
        checks: "read",
      },
    ): Promise<string> {
      const appJwt = createAppJwt(creds);
      const url = `${GITHUB_API_BASE}/app/installations/${creds.installationId}/access_tokens`;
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
      const data = (await response.json()) as { token: string };
      return data.token;
    },
  };
}
