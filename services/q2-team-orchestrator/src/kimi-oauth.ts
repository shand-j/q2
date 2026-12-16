/**
 * Kimi managed-subscription OAuth setup.
 *
 * The orchestrator does NOT use KIMI_MODEL_API_KEY or any direct Moonshot
 * metered API configuration. Instead, it relies on a managed OAuth credential
 * persisted under KIMI_CODE_HOME on the durable volume. The directory is
 * restricted to the service user (0700 by default) and is never included in
 * images, git, logs, or checkpoints. If the credential is absent the service
 * enters a waiting-for-kimi-oauth state and publishes instructions for an
 * admin to complete a fresh cloud OAuth device login inside the running
 * service.
 */

import { mkdir, readdir, stat, chmod } from "node:fs/promises";
import path from "node:path";

export interface KimiOAuthManager {
  readonly kimiCodeHome: string;
  ensureDirectory(): Promise<void>;
  hasValidSession(): Promise<boolean>;
}

export interface KimiOAuthOptions {
  kimiCodeHome: string;
  mode: number;
}

function isSensitiveFile(name: string): boolean {
  // Treat session stores, credentials, and auth state as sensitive.
  const lower = name.toLowerCase();
  return (
    lower.includes("credential") ||
    lower.includes("auth") ||
    lower.includes("token") ||
    lower.includes("session") ||
    lower.includes("profile")
  );
}

export function createKimiOAuthManager(opts: KimiOAuthOptions): KimiOAuthManager {
  return {
    kimiCodeHome: opts.kimiCodeHome,

    async ensureDirectory(): Promise<void> {
      await mkdir(opts.kimiCodeHome, { recursive: true });
      await chmod(opts.kimiCodeHome, opts.mode);
    },

    async hasValidSession(): Promise<boolean> {
      try {
        const info = await stat(opts.kimiCodeHome);
        if (!info.isDirectory()) return false;
        const entries = await readdir(opts.kimiCodeHome, { withFileTypes: true });
        // A valid session is assumed when there is at least one sensitive file
        // or directory inside the restricted Kimi home. The exact filenames are
        // an implementation detail of the Kimi CLI; we only check presence.
        return entries.some(
          (entry) =>
            isSensitiveFile(entry.name) ||
            (entry.isDirectory() &&
              ["sessions", "credentials", "auth"].includes(entry.name.toLowerCase())),
        );
      } catch (err) {
        if (
          err instanceof Error &&
          "code" in err &&
          (err as NodeJS.ErrnoException).code === "ENOENT"
        ) {
          return false;
        }
        throw err;
      }
    },
  };
}

export function kimiOAuthInstructions(kimiCodeHome: string): string {
  return `Kimi OAuth session not found in ${kimiCodeHome}. Complete a fresh cloud OAuth device login inside this service (e.g., via Railway shell) using the Kimi CLI /login flow. The directory is restricted to the service user and persists across redeploys. Do not copy OAuth files from another machine.`;
}
