import { inflateRawSync } from "node:zlib";
import { BrokerError } from "./errors.js";

export interface PlaywrightShardReport {
  shard_index: number;
  shard_total: number;
  stats: Record<string, number>;
  suites: Array<Record<string, unknown>>;
  errors: Array<Record<string, unknown>>;
}

export interface MergedPlaywrightReport {
  expected_shards: number;
  received_shards: number[];
  missing_shards: number[];
  complete: boolean;
  passed: boolean;
  stats: Record<string, number>;
  suites: Array<Record<string, unknown>>;
  errors: Array<Record<string, unknown>>;
}

export interface MergedK6Report {
  expected_instances: number;
  received_instances: number;
  complete: boolean;
  passed: boolean;
  thresholds_passed: boolean;
  metrics: Record<string, Record<string, number>>;
  thresholds: Record<string, boolean>;
  ceilings_exceeded: string[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

export const MAX_BLOB_REPORT_BYTES = 1024 * 1024;

export function parsePlaywrightBlobZip(data: Uint8Array): Record<string, unknown> {
  if (!(data instanceof Uint8Array) || data.byteLength < 22 || data[0] !== 0x50 || data[1] !== 0x4b) {
    throw new BrokerError("MALFORMED_RESPONSE", "Invalid Playwright blob zip header");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  let eocd = -1;
  for (let i = data.byteLength - 22; i >= Math.max(0, data.byteLength - 65557); i -= 1) {
    if (
      data[i] === 0x50 &&
      data[i + 1] === 0x4b &&
      data[i + 2] === 0x05 &&
      data[i + 3] === 0x06 &&
      i + 22 + view.getUint16(i + 20, true) === data.byteLength
    ) {
      eocd = i;
      break;
    }
  }
  if (eocd === -1) {
    throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob zip missing end-of-central-directory");
  }
  const diskNo = view.getUint16(eocd + 4, true);
  const cdDisk = view.getUint16(eocd + 6, true);
  const diskCount = view.getUint16(eocd + 8, true);
  const count = view.getUint16(eocd + 10, true);
  const cdSize = view.getUint32(eocd + 12, true);
  const cdOffset = view.getUint32(eocd + 16, true);
  if (
    count === 0xffff ||
    diskCount === 0xffff ||
    cdSize === 0xffffffff ||
    cdOffset === 0xffffffff ||
    diskNo !== 0 ||
    cdDisk !== 0 ||
    diskCount !== count
  ) {
    throw new BrokerError("MALFORMED_RESPONSE", "Unsupported or corrupt Playwright blob zip EOCD fields");
  }
  if (count === 0 || cdOffset + cdSize > eocd || cdOffset + cdSize > data.byteLength) {
    throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob zip central directory bounds invalid or empty");
  }

  let offset = cdOffset;
  let reportFound = false;
  let reportObject: Record<string, unknown> | null = null;
  const decoder = new TextDecoder();

  for (let entry = 0; entry < count; entry += 1) {
    if (
      offset + 46 > data.byteLength ||
      offset + 46 > cdOffset + cdSize ||
      view.getUint32(offset, true) !== 0x02014b50
    ) {
      throw new BrokerError("MALFORMED_RESPONSE", "Corrupt Playwright blob zip central directory");
    }
    const flags = view.getUint16(offset + 8, true);
    const method = view.getUint16(offset + 10, true);
    const compressedSize = view.getUint32(offset + 20, true);
    const uncompressedSize = view.getUint32(offset + 24, true);
    const nameLen = view.getUint16(offset + 28, true);
    const extraLen = view.getUint16(offset + 30, true);
    const commentLen = view.getUint16(offset + 32, true);
    const localOffset = view.getUint32(offset + 42, true);
    const entryEnd = offset + 46 + nameLen + extraLen + commentLen;
    if (entryEnd > data.byteLength || entryEnd > cdOffset + cdSize) {
      throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob zip entry exceeds central directory bounds");
    }
    if (compressedSize === 0xffffffff || uncompressedSize === 0xffffffff || localOffset === 0xffffffff) {
      throw new BrokerError("MALFORMED_RESPONSE", "Zip64 Playwright blob entries are not supported");
    }
    const name = decoder.decode(data.subarray(offset + 46, offset + 46 + nameLen));

    if (name === "report.json") {
      if (reportFound || (flags & 0x1) !== 0) {
        throw new BrokerError("MALFORMED_RESPONSE", "Duplicate or encrypted report.json in Playwright blob zip");
      }
      reportFound = true;
      if (compressedSize > MAX_BLOB_REPORT_BYTES || uncompressedSize > MAX_BLOB_REPORT_BYTES) {
        throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob report.json exceeds uncompressed size bound");
      }
      if (localOffset + 30 > data.byteLength || localOffset + 30 > cdOffset) {
        throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob zip local header out of bounds");
      }
      if (view.getUint32(localOffset, true) !== 0x04034b50) {
        throw new BrokerError("MALFORMED_RESPONSE", "Corrupt Playwright blob zip local header");
      }
      const localMethod = view.getUint16(localOffset + 8, true);
      const localNameLen = view.getUint16(localOffset + 26, true);
      const localExtraLen = view.getUint16(localOffset + 28, true);
      if (localMethod !== method || localNameLen !== nameLen) {
        throw new BrokerError("MALFORMED_RESPONSE", "Local header method or name length mismatch");
      }
      const start = localOffset + 30 + localNameLen + localExtraLen;
      if (
        start > data.byteLength ||
        start + compressedSize > data.byteLength ||
        localOffset + 30 + localNameLen > data.byteLength
      ) {
        throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob local entry exceeds archive bounds");
      }
      const localName = decoder.decode(data.subarray(localOffset + 30, localOffset + 30 + localNameLen));
      if (localName !== name) {
        throw new BrokerError("MALFORMED_RESPONSE", "Local header name does not match central directory");
      }
      const compressed = data.subarray(start, start + compressedSize);
      let raw: Uint8Array;
      if (method === 0) {
        if (compressed.byteLength !== uncompressedSize) {
          throw new BrokerError("MALFORMED_RESPONSE", "Stored Playwright blob size mismatch");
        }
        raw = compressed;
      } else if (method === 8) {
        try {
          raw = inflateRawSync(compressed, { maxOutputLength: MAX_BLOB_REPORT_BYTES });
        } catch (error) {
          throw new BrokerError(
            "MALFORMED_RESPONSE",
            "Playwright blob report.json failed bounded inflate",
            { cause: error },
          );
        }
      } else {
        throw new BrokerError("MALFORMED_RESPONSE", `Unsupported Playwright blob compression ${method}`);
      }
      if (raw.byteLength > MAX_BLOB_REPORT_BYTES || raw.byteLength !== uncompressedSize) {
        throw new BrokerError("MALFORMED_RESPONSE", "Inflated Playwright blob size mismatch");
      }

      let parsed: unknown;
      try {
        parsed = JSON.parse(decoder.decode(raw));
      } catch (error) {
        throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob report.json is not valid JSON", { cause: error });
      }
      if (!isRecord(parsed)) {
        throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob report.json must be a JSON object");
      }
      const stats = parsed["stats"];
      if (
        !isRecord(stats) ||
        typeof stats["expected"] !== "number" ||
        !Number.isFinite(stats["expected"]) ||
        stats["expected"] < 0 ||
        Object.values(stats).some(
          (v) => typeof v !== "number" || !Number.isFinite(v) || v < 0,
        )
      ) {
        throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob report.json stats must be finite non-negative numbers");
      }
      reportObject = parsed;
    }

    offset = entryEnd;
  }

  if (offset !== cdOffset + cdSize) {
    throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob central directory entry count mismatch");
  }
  if (!reportFound || !reportObject) {
    throw new BrokerError("MALFORMED_RESPONSE", "Playwright blob zip missing exact report.json entry");
  }
  return reportObject;
}

export function normalizePlaywrightReport(
  payload: Record<string, unknown>,
  shardIndex: number,
  shardTotal: number,
): PlaywrightShardReport {
  const statsRaw = isRecord(payload["stats"]) ? payload["stats"] : {};
  const stats: Record<string, number> = {};
  for (const [key, value] of Object.entries(statsRaw)) {
    if (typeof value === "number" && Number.isFinite(value)) {
      stats[key] = value;
    }
  }
  return {
    shard_index: shardIndex,
    shard_total: shardTotal,
    stats,
    suites: Array.isArray(payload["suites"])
      ? payload["suites"].filter(isRecord)
      : [],
    errors: Array.isArray(payload["errors"])
      ? payload["errors"].filter(isRecord)
      : [],
  };
}

export function mergePlaywrightReports(
  reports: PlaywrightShardReport[],
  expectedShards?: number,
): MergedPlaywrightReport {
  const expected = expectedShards ?? reports[0]?.shard_total ?? 1;
  const seen = new Set<number>();
  const mergedStats: Record<string, number> = { expected: 0, unexpected: 0, flaky: 0, skipped: 0 };
  const suites: Array<Record<string, unknown>> = [];
  const errors: Array<Record<string, unknown>> = [];
  for (const report of [...reports].sort((a, b) => a.shard_index - b.shard_index)) {
    if (seen.has(report.shard_index)) {
      throw new BrokerError("MALFORMED_RESPONSE", `Duplicate Playwright shard index ${report.shard_index}`);
    }
    if (report.shard_index < 1 || report.shard_index > expected) {
      throw new BrokerError("MALFORMED_RESPONSE", `Playwright shard index ${report.shard_index} out of range`);
    }
    seen.add(report.shard_index);
    for (const key of new Set([...Object.keys(mergedStats), ...Object.keys(report.stats)])) {
      mergedStats[key] = (mergedStats[key] ?? 0) + (report.stats[key] ?? 0);
    }
    suites.push(...report.suites.map((s) => ({ shard_index: report.shard_index, ...s })));
    errors.push(...report.errors.map((e) => ({ shard_index: report.shard_index, ...e })));
  }
  const missing = Array.from({ length: expected }, (_, i) => i + 1).filter((i) => !seen.has(i));
  const complete = missing.length === 0;
  return {
    expected_shards: expected,
    received_shards: [...seen].sort((a, b) => a - b),
    missing_shards: missing,
    complete,
    passed:
      complete &&
      (mergedStats["unexpected"] ?? 0) === 0 &&
      (mergedStats["flaky"] ?? 0) === 0 &&
      errors.length === 0,
    stats: mergedStats,
    suites,
    errors,
  };
}

const THRESHOLD_PATTERN =
  /^(p\(\d+(?:\.\d+)?\)|avg|min|max|med|rate|count)\s*(<=|>=|==|!=|<|>)\s*(\d+(?:\.\d+)?)$/;

export function mergeK6Summaries(
  summaries: Array<Record<string, unknown>>,
  options: {
    expectedInstances: number;
    maxVus?: number;
    maxRps?: number;
    thresholds?: Record<string, string | string[]>;
  },
): MergedK6Report {
  if (!Number.isInteger(options.expectedInstances) || options.expectedInstances < 1) {
    throw new BrokerError("VALIDATION_FAILED", "expectedInstances must be >= 1");
  }
  const normalized = summaries.map((summary) => {
    if (!isRecord(summary["metrics"])) {
      throw new BrokerError("MALFORMED_RESPONSE", "k6 summary is missing metrics object");
    }
    const map: Record<string, Record<string, number>> = {};
    for (const [name, values] of Object.entries(summary["metrics"])) {
      if (isRecord(values)) {
        map[name] = {};
        for (const [k, v] of Object.entries(values)) {
          if (typeof v === "number" && Number.isFinite(v)) map[name][k] = v;
        }
      }
    }
    return map;
  });
  const complete = normalized.length === options.expectedInstances;
  const metricNames = new Set(normalized.flatMap((m) => Object.keys(m)));
  const aggregated: Record<string, Record<string, number>> = {};
  for (const name of [...metricNames].sort()) {
    const entries = normalized.filter((m) => name in m).map((m) => m[name] ?? {});
    const keys = new Set(entries.flatMap((e) => Object.keys(e)));
    const weights = normalized.map((m) => m["http_reqs"]?.["count"] || 1);
    const result: Record<string, number> = {};
    for (const key of [...keys].sort()) {
      const values = entries.map((e) => e[key]).filter((v): v is number => v !== undefined);
      if (values.length === 0) continue;
      if (key === "count" || (name === "http_reqs" && key === "rate")) {
        result[key] = values.reduce((a, b) => a + b, 0);
      } else if (key === "min") {
        result[key] = Math.min(...values);
      } else if (key === "avg" || (key === "rate" && (name === "http_req_failed" || name === "checks"))) {
        const weighted = entries.reduce((acc, e, idx) => acc + (e[key] ?? 0) * (weights[idx] ?? 1), 0);
        result[key] = weighted / weights.reduce((a, b) => a + b, 0);
      } else {
        result[key] = Math.max(...values);
      }
    }
    aggregated[name] = result;
  }
  const ceilings: string[] = [];
  const totalRps = aggregated["http_reqs"]?.["rate"] ?? 0;
  if (options.maxRps !== undefined && totalRps > options.maxRps) {
    ceilings.push(`rps:${totalRps}>${options.maxRps}`);
  }
  const totalVus = normalized.reduce((acc, m) => acc + (m["vus"]?.["value"] ?? 0), 0);
  if (options.maxVus !== undefined && totalVus > options.maxVus) {
    ceilings.push(`vus:${totalVus}>${options.maxVus}`);
  }
  const expressions = new Map<string, string[]>();
  if (options.thresholds) {
    for (const [metric, exprs] of Object.entries(options.thresholds)) {
      expressions.set(metric, Array.isArray(exprs) ? exprs : [exprs]);
    }
  }
  for (const item of normalized) {
    if (item["checks"]?.["rate"] !== undefined) {
      expressions.set("checks", [...(expressions.get("checks") ?? []), "rate==1"]);
    }
  }
  const thresholdResults: Record<string, boolean> = {};
  for (const [metric, exprs] of expressions) {
    for (const expr of exprs) {
      const match = THRESHOLD_PATTERN.exec(expr.trim());
      if (!match) {
        throw new BrokerError("VALIDATION_FAILED", `Unsupported k6 threshold expression: ${expr}`);
      }
      const [, agg, op, rawTarget] = match;
      const actual = aggregated[metric]?.[agg ?? ""];
      const target = Number(rawTarget);
      let ok = false;
      if (actual !== undefined) {
        switch (op) {
          case "<": ok = actual < target; break;
          case "<=": ok = actual <= target; break;
          case ">": ok = actual > target; break;
          case ">=": ok = actual >= target; break;
          case "==": ok = actual === target; break;
          case "!=": ok = actual !== target; break;
        }
      }
      thresholdResults[`${metric}{${expr}}`] = ok;
    }
  }
  const thresholdsPassed = Object.values(thresholdResults).every(Boolean);
  return {
    expected_instances: options.expectedInstances,
    received_instances: normalized.length,
    complete,
    passed: complete && thresholdsPassed && ceilings.length === 0,
    thresholds_passed: thresholdsPassed,
    metrics: aggregated,
    thresholds: thresholdResults,
    ceilings_exceeded: ceilings,
  };
}
