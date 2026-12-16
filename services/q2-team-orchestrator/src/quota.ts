/**
 * Quota recovery integration.
 *
 * Watches orchestrator state for a quota-pause flag. When paused, schedules a
 * reset-aware resume check. In M0/M1 this is advisory: the orchestrator records
 * the pause but does not automatically resume paid usage.
 */

export interface QuotaRecoveryOptions {
  /** Minimum seconds between quota checks. */
  minIntervalSeconds: number;
  /** Callback invoked when recovery is attempted. */
  onResume: () => Promise<void> | void;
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
  let paused = false;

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
        lastCheckAt !== null &&
        now - lastCheckAt.getTime() < minIntervalSeconds * 1000
      ) {
        return !paused;
      }
      lastCheckAt = new Date();
      const available = await isQuotaAvailable();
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
