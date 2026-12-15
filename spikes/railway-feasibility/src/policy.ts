import { FORBIDDEN_ENV_PATTERNS, FORBIDDEN_HOST_PATHS } from "./constants.js";
import type { RunSpecInput } from "./types.js";

export const DIGEST_PINNED_IMAGE_RE = /^(?:(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)(?::[0-9]+)?\/)?[a-z0-9._-]+(?:\/[a-z0-9._-]+)*(?::[a-zA-Z0-9._-]+)?@sha256:[0-9a-f]{64}$/;
const SAFE_ARG_RE = /^[a-zA-Z0-9_@%+=:,./-]+$/;
const SHELL_METACHARS_RE = /[;&|`$()<>\\\n\r]/;
const ALLOWED_MOUNT_TYPES = new Set(["tmpfs"]);

export interface PolicyDecision {
  ok: boolean;
  violations: string[];
}

export function isDigestPinnedImage(image: string): boolean {
  return DIGEST_PINNED_IMAGE_RE.test(image);
}

export function validateRunSpecPolicy(
  spec: RunSpecInput,
  opts: { allowedEgressDestinations: readonly string[]; approvedPrivateNetwork?: boolean; approvedCommands?: readonly string[] },
): PolicyDecision {
  const violations: string[] = [];

  if (!isDigestPinnedImage(spec.image)) {
    violations.push(`image must be pinned by @sha256:<64-hex> digest: ${spec.image}`);
  }
  if (/\.railway-registry\.com|\.rlwy\.net/.test(spec.image)) {
    violations.push("Railway internal registry images are not permitted for external sandbox boot");
  }

  if (!Array.isArray(spec.command) || spec.command.length === 0) {
    violations.push("command must be a non-empty argv array");
  } else {
    const joined = spec.command.join(" ");
    if (opts.approvedCommands && !opts.approvedCommands.some((prefix) => joined.startsWith(prefix))) {
      violations.push(`command is not in the approved runner-profile command templates: ${joined}`);
    }
    for (const arg of spec.command) {
      if (!SAFE_ARG_RE.test(arg) || SHELL_METACHARS_RE.test(arg)) {
        violations.push(`arbitrary shell syntax or unsafe argument rejected: ${JSON.stringify(arg)}`);
      }
    }
    if (spec.command[0] === "sh" || spec.command[0] === "bash" || spec.command[0] === "/bin/sh" || spec.command[0] === "/bin/bash") {
      if (spec.command[1] === "-c" || spec.command[1] === "-lc") {
        violations.push("inline shell -c execution is rejected; use a signed runner-profile script");
      }
    }
  }

  for (const mount of spec.mounts ?? []) {
    if (!ALLOWED_MOUNT_TYPES.has(mount.type)) {
      violations.push(`host mount type rejected: ${mount.type}`);
    }
    if (FORBIDDEN_HOST_PATHS.some((p) => mount.source.startsWith(p) || mount.target.startsWith(p))) {
      violations.push(`forbidden host/container socket path: ${mount.source}`);
    }
    if (mount.source.startsWith("/") && mount.type !== "tmpfs") {
      violations.push(`hostPath mount rejected: ${mount.source}`);
    }
  }

  for (const [key, value] of Object.entries(spec.env ?? {})) {
    if (FORBIDDEN_ENV_PATTERNS.some((re) => re.test(key))) {
      violations.push(`credential-bearing or platform env var rejected in RunSpec: ${key}`);
    }
    if (/\$\{\{[^}]+\}\}/.test(value)) {
      violations.push(`Railway variable reference rejected in sandbox env: ${key}`);
    }
  }

  if (spec.networkIsolation === "PRIVATE" && !opts.approvedPrivateNetwork) {
    violations.push("PRIVATE networkIsolation requires explicit narrow approval");
  }

  for (const dest of spec.egressAllowlist ?? []) {
    if (!opts.allowedEgressDestinations.includes(dest)) {
      violations.push(`unapproved egress destination: ${dest}`);
    }
  }

  if (spec.resources?.cpu !== undefined && (!(spec.resources.cpu > 0) || spec.resources.cpu > 4)) {
    violations.push(`cpu ceiling out of range: ${spec.resources.cpu}`);
  }
  if (spec.resources?.memoryGB !== undefined && (!(spec.resources.memoryGB > 0) || spec.resources.memoryGB > 8)) {
    violations.push(`memoryGB ceiling out of range: ${spec.resources.memoryGB}`);
  }

  if (spec.idleTimeoutMinutes !== undefined && spec.idleTimeoutMinutes <= 0) {
    violations.push("idleTimeoutMinutes must be positive so idle teardown backstop remains active");
  }

  return { ok: violations.length === 0, violations };
}

export function classifyShardOutcome(input: {
  sandboxStatus?: string;
  exitCode: number | null;
  timedOut?: boolean;
  cancelled?: boolean;
  quarantined?: boolean;
  expectedArtifacts: string[];
  presentArtifacts: string[];
  missingShard?: boolean;
}): "passed" | "failed" | "infrastructure_failed" | "cancelled" | "quarantined" | "incomplete" {
  if (input.quarantined) return "quarantined";
  if (input.cancelled) return "cancelled";
  if (input.missingShard || input.sandboxStatus === "FAILED" || input.sandboxStatus === "DESTROYED") {
    return input.missingShard ? "incomplete" : "infrastructure_failed";
  }
  if (input.exitCode === null) return "incomplete";
  const missing = input.expectedArtifacts.filter((a) => !input.presentArtifacts.includes(a));
  if (missing.length > 0) return "incomplete";
  if (input.timedOut) return "infrastructure_failed";
  return input.exitCode === 0 ? "passed" : "failed";
}
