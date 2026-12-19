import { createHash, createHmac, timingSafeEqual } from "node:crypto";

export function canonicalJson(value: unknown): string {
  return serializeCanonical(value, new Set());
}

function serializeCanonical(value: unknown, seen: Set<object>): string {
  if (value === null) {
    return "null";
  }
  if (typeof value === "boolean") {
    return value ? "true" : "false";
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new TypeError("Canonical JSON cannot encode non-finite numbers");
    }
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      throw new TypeError("Canonical JSON cannot encode cyclic structures");
    }
    seen.add(value);
    const items = value.map((item) => serializeCanonical(item, seen));
    seen.delete(value);
    return `[${items.join(",")}]`;
  }
  if (typeof value === "object") {
    if (seen.has(value)) {
      throw new TypeError("Canonical JSON cannot encode cyclic structures");
    }
    seen.add(value);
    const record = value as Record<string, unknown>;
    const keys = Object.keys(record)
      .filter((key) => record[key] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map(
      (key) => `${JSON.stringify(key)}:${serializeCanonical(record[key], seen)}`,
    );
    seen.delete(value);
    return `{${entries.join(",")}}`;
  }
  throw new TypeError(`Canonical JSON cannot encode value of type ${typeof value}`);
}

export function sha256Hex(data: string | Uint8Array): string {
  return createHash("sha256").update(data).digest("hex");
}

export function sha256Digest(data: string | Uint8Array): string {
  return `sha256:${sha256Hex(data)}`;
}

export function canonicalSha256(value: unknown): string {
  return sha256Digest(canonicalJson(value));
}

export function computeProfileDigest(profile: Record<string, unknown>): string {
  const { signature: _signature, ...unsigned } = profile;
  return canonicalSha256(unsigned);
}

export function hmacSha256Hex(secretHex: string, payload: string | Uint8Array): string {
  return createHmac("sha256", Buffer.from(secretHex, "hex")).update(payload).digest("hex");
}

export function timingSafeEqualHex(expectedHex: string, actualHex: string): boolean {
  if (!/^[0-9a-f]+$/i.test(expectedHex) || !/^[0-9a-f]+$/i.test(actualHex)) {
    return false;
  }
  if (expectedHex.length !== actualHex.length || expectedHex.length % 2 !== 0) {
    return false;
  }
  const expected = Buffer.from(expectedHex, "hex");
  const actual = Buffer.from(actualHex, "hex");
  return timingSafeEqual(expected, actual);
}

export function computeShardKey(
  runId: string,
  profileDigest: string,
  suiteDigest: string,
  ordinal: number,
  total: number,
): string {
  return canonicalSha256([runId, profileDigest, suiteDigest, ordinal, total]);
}

export function computeShardIdempotencyKey(
  instanceId: string,
  runId: string,
  attempt: number,
  shardKey: string,
): string {
  return `idem:${sha256Hex(canonicalJson([instanceId, runId, attempt, shardKey]))}`;
}
