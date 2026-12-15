import type { CheckResult, SpikeId, SuiteStatus } from "./types.js";

export function computeSuiteStatus(
  checks: Record<SpikeId, CheckResult>,
  opts: { anySelectedFailed: boolean; remainingOrphans: number; websiteUnchanged: boolean },
): SuiteStatus {
  if (opts.anySelectedFailed || opts.remainingOrphans > 0 || !opts.websiteUnchanged) return "FAILED";
  const all = Object.values(checks);
  if (all.some((c) => c.status === "blocked" || c.status === "not_run")) return "PARTIAL";
  return "PASSED";
}
