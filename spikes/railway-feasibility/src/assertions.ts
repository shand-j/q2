export function isValidIdleTimeoutBackstop(value: number | null | undefined): boolean {
  return typeof value === "number" && Number.isInteger(value) && value > 0;
}

export interface CpuCeilingInput {
  cpuMax?: string;
  cfsQuotaUs?: string;
  cfsPeriodUs?: string;
  guestVisibleVcpus?: number;
  hypervisorEnforced?: boolean;
}

export interface CpuCeilingVerdict {
  ok: boolean;
  quotaCores: number | null;
  detail: string;
}

export function countCpusetCpus(spec: string | undefined): number | null {
  const trimmed = spec?.trim();
  if (!trimmed) return null;
  let total = 0;
  for (const part of trimmed.split(",")) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(part.trim());
    if (!m) return null;
    const start = Number(m[1]);
    const end = m[2] === undefined ? start : Number(m[2]);
    if (!Number.isSafeInteger(start) || !Number.isSafeInteger(end) || end < start) return null;
    total += end - start + 1;
  }
  return total > 0 ? total : null;
}

export function expectedGuestVcpus(requestedCpu: number): number {
  return Math.max(1, Math.ceil(requestedCpu));
}

export function evaluateCpuCeiling(input: CpuCeilingInput, requestedCpu: number): CpuCeilingVerdict {
  const cpuMax = input.cpuMax?.trim();
  if (cpuMax) {
    const [quota, periodStr] = cpuMax.split(/\s+/);
    if (quota === "max") {
      const expectedVcpus = expectedGuestVcpus(requestedCpu);
      if (
        input.hypervisorEnforced === true &&
        typeof input.guestVisibleVcpus === "number" &&
        Number.isInteger(input.guestVisibleVcpus) &&
        input.guestVisibleVcpus >= 1 &&
        input.guestVisibleVcpus <= expectedVcpus
      ) {
        return {
          ok: true,
          quotaCores: null,
          detail: `guest cpu.max="${cpuMax}" (no inner guest quota); hypervisor caps guest at ${input.guestVisibleVcpus} vCPU(s) <= ceil(${requestedCpu})=${expectedVcpus}`,
        };
      }
      return { ok: false, quotaCores: null, detail: `cpu.max is unlimited: "${cpuMax}"` };
    }
    const period = Number(periodStr);
    const quotaNum = Number(quota);
    if (!Number.isFinite(quotaNum) || !Number.isFinite(period) || period <= 0 || quotaNum <= 0) {
      return { ok: false, quotaCores: null, detail: `unparseable cpu.max: "${cpuMax}"` };
    }
    const cores = quotaNum / period;
    return {
      ok: cores <= requestedCpu * 1.001,
      quotaCores: cores,
      detail: `cpu.max=${cpuMax} (${cores.toFixed(3)} cores vs requested ${requestedCpu})`,
    };
  }

  const quota = Number(input.cfsQuotaUs);
  const period = Number(input.cfsPeriodUs);
  if (input.cfsQuotaUs !== undefined && input.cfsPeriodUs !== undefined && Number.isFinite(quota) && Number.isFinite(period) && period > 0) {
    if (quota <= 0) {
      return { ok: false, quotaCores: null, detail: `cgroup v1 cfs_quota_us unlimited: ${input.cfsQuotaUs}` };
    }
    const cores = quota / period;
    return {
      ok: cores <= requestedCpu * 1.001,
      quotaCores: cores,
      detail: `cfs_quota_us/cfs_period_us=${input.cfsQuotaUs}/${input.cfsPeriodUs} (${cores.toFixed(3)} cores vs requested ${requestedCpu})`,
    };
  }

  return { ok: false, quotaCores: null, detail: "no cgroup CPU quota reported (cpu.max and cfs_quota_us missing)" };
}

export interface SequenceGapReport {
  expectedLines: number;
  receivedLines: number;
  receivedBytes: number;
  contiguous: boolean;
  gapDetected: boolean;
  gapCount: number;
  missingLines: number;
  firstSequence: number | null;
  lastSequence: number | null;
}

export function analyzeSequenceLines(text: string, lineBytes: number, expectedLines: number): SequenceGapReport {
  const lines = text.split("\n").filter((l) => l.length > 0);
  let gapCount = 0;
  let missingLines = 0;
  let contiguous = true;
  let firstSequence: number | null = null;
  let lastSequence: number | null = null;
  let prev: number | null = null;

  for (const line of lines) {
    if (line.length !== lineBytes || !/^\d{8}:B+$/.test(line)) {
      contiguous = false;
      continue;
    }
    const seq = Number(line.slice(0, 8));
    if (firstSequence === null) firstSequence = seq;
    if (prev !== null && seq !== prev + 1) {
      contiguous = false;
      gapCount += 1;
      if (seq > prev + 1) missingLines += seq - prev - 1;
    }
    prev = seq;
    lastSequence = seq;
  }

  const receivedBytes = Buffer.byteLength(text);
  const expectedBytes = expectedLines * (lineBytes + 1);
  const gapDetected = contiguous === false || lines.length !== expectedLines || receivedBytes !== expectedBytes || (expectedLines > 0 && firstSequence !== 0);
  return {
    expectedLines,
    receivedLines: lines.length,
    receivedBytes,
    contiguous,
    gapDetected,
    gapCount,
    missingLines,
    firstSequence,
    lastSequence,
  };
}
