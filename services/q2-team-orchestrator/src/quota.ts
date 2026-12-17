/**
 * Quota recovery integration.
 *
 * Watches orchestrator state for a quota-pause flag. When paused, availability
 * stays false until the persisted reset time passes (reset-aware), at which
 * point the monitor invokes onResume exactly once and the supervisor resumes
 * the persisted role sessions. No paid overage is ever enabled: a resumed role
 * that hits quota again simply re-pauses with a fresh reset window.
 */

/**
 * Fallback reset window for Kimi subscription pauses that carry no structured
 * reset hint. Matches the shortest documented Kimi quota window (5 hours) used
 * by the quota recovery work; a premature resume simply re-pauses.
 */
export const DEFAULT_QUOTA_RESET_WINDOW_MS = 5 * 60 * 60 * 1000;

/**
 * Compute the ISO reset time for a new pause, preferring a strictly-future
 * CLI-provided hint. Past or current hints are ignored so a repeated pause
 * never reuses a stale reset timestamp and hot-loops.
 */
export function computeQuotaResetAt(now: Date, hint?: string | null): string {
  if (hint) {
    const parsed = Date.parse(hint);
    if (!Number.isNaN(parsed) && parsed > now.getTime()) {
      return new Date(parsed).toISOString();
    }
  }
  return new Date(now.getTime() + DEFAULT_QUOTA_RESET_WINDOW_MS).toISOString();
}

/** True when a paused quota state may be resumed at `now`. */
export function isQuotaResetDue(resetAt: string | null, now: Date): boolean {
  if (resetAt === null) return false;
  const parsed = Date.parse(resetAt);
  return !Number.isNaN(parsed) && parsed <= now.getTime();
}

export interface QuotaRecoveryOptions {
  /** Minimum seconds between quota checks. */
  minIntervalSeconds: number;
  /** Callback invoked when recovery is attempted. */
  onResume: () => Promise<void> | void;
  /**
   * Reconcile persisted quota state on the first check (default true). A fresh
   * process starts in the reconciling state so a persisted pause whose reset
   * already passed while the service was down still fires onResume once.
   */
  reconcileOnBoot: boolean;
}

export interface QuotaMonitor {
  check(): Promise<boolean>;
  lastCheckAt: Date | null;
  paused: boolean;
}

export function createQuotaMonitor(
  isQuotaAvailable: () => Promise<boolean>,
  opts: Partial<QuotaRecoveryOptions> = {},
): QuotaMonitor {
  const minIntervalSeconds = opts.minIntervalSeconds ?? 60;
  const onResume = opts.onResume ?? ((): void => {});
  let lastCheckAt: Date | null = null;
  let reconciled = false;
  let paused = opts.reconcileOnBoot ?? true;

  return {
    get lastCheckAt() {
      return lastCheckAt;
    },
    get paused() {
      return paused;
    },
    async check(): Promise<boolean> {
      const now = Date.now();
      if (
        reconciled &&
        lastCheckAt !== null &&
        now - lastCheckAt.getTime() < minIntervalSeconds * 1000
      ) {
        return !paused;
      }
      lastCheckAt = new Date();
      const available = await isQuotaAvailable();
      reconciled = true;
      if (!available) {
        paused = true;
        return false;
      }
      if (paused) {
        paused = false;
        await onResume();
      }
      return true;
    },
  };
}
