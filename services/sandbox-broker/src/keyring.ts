import { readFile } from "node:fs/promises";
import path from "node:path";
import { BrokerError } from "./errors.js";

export const KNOWN_SYNTHETIC_SECRETS: ReadonlySet<string> = new Set([
  "a2c49ba666722906a4cf1464da46dcaf1196d6b6215d136e7b740e4b28968672",
  "02d63f9849504d53b04ac1d040ca91950773fa98844f43bd310cb44a760227d5",
]);

export const KNOWN_SYNTHETIC_KEY_IDS: ReadonlySet<string> = new Set([
  "qaas-synthetic-hmac-v1",
  "qaas-synthetic-runspec-vector-v1",
]);

const SYNTHETIC_ID_PATTERN =
  /(?:^|[-_.])(synthetic|test[-_]?only|fixture|dummy|placeholder|example)(?:[-_.]|$)/i;
const REPEATED_BYTE_PATTERN = /^([0-9a-f]{2})\1{31}$/i;
const HEX_256_PATTERN = /^[0-9a-f]{64}$/;

export interface ProfileSigningKey {
  keyId: string;
  secretHex: string;
  testOnly: boolean;
}

export interface ProfileKeyring {
  keyringId: string;
  testOnly: boolean;
  keys: Map<string, ProfileSigningKey>;
}

export interface KeyringOptions {
  allowSyntheticTestKeys?: boolean;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(record: Record<string, unknown>, allowed: readonly string[]): boolean {
  const permitted = new Set(allowed);
  return Object.keys(record).every((key) => permitted.has(key));
}

export function isSyntheticKeyMaterial(keyId: string, secretHex: string): boolean {
  return (
    KNOWN_SYNTHETIC_SECRETS.has(secretHex.toLowerCase()) ||
    KNOWN_SYNTHETIC_KEY_IDS.has(keyId.toLowerCase()) ||
    SYNTHETIC_ID_PATTERN.test(keyId)
  );
}

export function parseKeyring(raw: unknown, options: KeyringOptions = {}): ProfileKeyring {
  const allowTest = options.allowSyntheticTestKeys === true;
  if (!isRecord(raw) || !hasOnlyKeys(raw, ["schema_version", "keyring_id", "test_only", "warning", "keys"])) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", "Invalid profile signing keyring structure");
  }
  if (raw["schema_version"] !== "1.0.0") {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", "Unsupported keyring schema_version");
  }
  const keyringId = raw["keyring_id"];
  if (typeof keyringId !== "string" || keyringId.trim().length === 0 || keyringId.length > 128) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", "Keyring keyring_id must be a non-empty string");
  }
  if (typeof raw["test_only"] !== "boolean") {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Keyring ${keyringId} is ambiguous: explicit root test_only boolean is required`,
    );
  }
  if (typeof raw["warning"] !== "string" || raw["warning"].trim().length === 0) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Keyring ${keyringId} requires a warning string`);
  }
  const rawKeys = raw["keys"];
  if (!Array.isArray(rawKeys) || rawKeys.length === 0 || rawKeys.length > 64) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Keyring ${keyringId} must contain between 1 and 64 keys`,
    );
  }

  const keys = new Map<string, ProfileSigningKey>();
  let sawTestKey = false;
  let sawProductionKey = false;

  for (const entry of rawKeys) {
    if (
      !isRecord(entry) ||
      !hasOnlyKeys(entry, ["key_id", "algorithm", "test_only", "secret_hex", "description"])
    ) {
      throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Keyring ${keyringId} has an invalid key entry`);
    }
    const keyId = entry["key_id"];
    if (typeof keyId !== "string" || keyId.trim().length === 0 || keyId.length > 128) {
      throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Keyring ${keyringId} has an invalid key_id`);
    }
    if (entry["algorithm"] !== "HMAC-SHA256") {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Key ${keyId} must use algorithm HMAC-SHA256`,
      );
    }
    if (typeof entry["test_only"] !== "boolean") {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Keyring ${keyringId} is ambiguous: key ${keyId} lacks an explicit test_only boolean`,
      );
    }
    if (keys.has(keyId)) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Keyring ${keyringId} contains duplicate key id ${keyId}`,
      );
    }
    if (entry["description"] !== undefined && typeof entry["description"] !== "string") {
      throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Key ${keyId} description must be a string`);
    }
    const secretHex = entry["secret_hex"];
    if (typeof secretHex !== "string" || !HEX_256_PATTERN.test(secretHex)) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Key ${keyId} secret_hex must be 64 lowercase hex characters (256 bits)`,
      );
    }
    const normalizedSecret = secretHex.toLowerCase();
    if (/^0{64}$/.test(normalizedSecret) || REPEATED_BYTE_PATTERN.test(normalizedSecret)) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Key ${keyId} uses a degenerate low-entropy secret and is forbidden`,
      );
    }

    const knownSynthetic = KNOWN_SYNTHETIC_SECRETS.has(normalizedSecret) || KNOWN_SYNTHETIC_KEY_IDS.has(keyId.toLowerCase());
    if (knownSynthetic && !entry["test_only"]) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Known synthetic key material (${keyId}) is marked test_only=false; refusing copy-and-flip key`,
      );
    }
    if (!allowTest && isSyntheticKeyMaterial(keyId, normalizedSecret)) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Synthetic or test-only signing key ${keyId} is forbidden outside explicit fake/test mode`,
      );
    }

    if (entry["test_only"]) {
      sawTestKey = true;
    } else {
      sawProductionKey = true;
    }
    keys.set(keyId, { keyId, secretHex: normalizedSecret, testOnly: entry["test_only"] });
  }

  if (sawTestKey && sawProductionKey) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Keyring ${keyringId} mixes test-only and production keys; refusing ambiguous keyring`,
    );
  }
  const rootTestOnly = raw["test_only"];
  if (rootTestOnly !== sawTestKey) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Keyring ${keyringId} root test_only marker disagrees with its keys`,
    );
  }
  if (!allowTest) {
    if (rootTestOnly) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Synthetic test-only keyring ${keyringId} is forbidden outside explicit fake/test mode`,
      );
    }
    if (SYNTHETIC_ID_PATTERN.test(keyringId)) {
      throw new BrokerError(
        "PROFILE_SIGNATURE_INVALID",
        `Synthetic or test-only keyring id ${keyringId} is forbidden outside explicit fake/test mode`,
      );
    }
  }

  return { keyringId, testOnly: rootTestOnly, keys };
}

export async function loadKeyring(filePath: string, options: KeyringOptions = {}): Promise<ProfileKeyring> {
  if (!filePath || filePath.trim().length === 0) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", "Signing keyring path must not be empty");
  }
  const resolved = path.resolve(filePath);
  if (options.allowSyntheticTestKeys !== true && /synthetic|test[-_]?only/i.test(path.basename(resolved))) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Synthetic or test-only keyring path is forbidden outside explicit fake/test mode: ${path.basename(resolved)}`,
    );
  }
  let text: string;
  try {
    text = await readFile(resolved, "utf8");
  } catch (error) {
    throw new BrokerError(
      "PROFILE_SIGNATURE_INVALID",
      `Cannot read profile signing keyring at ${resolved}`,
      { cause: error },
    );
  }
  if (text.trim().length === 0) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Profile signing keyring at ${resolved} is empty`);
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch (error) {
    throw new BrokerError("PROFILE_SIGNATURE_INVALID", `Keyring at ${resolved} is not valid JSON`, {
      cause: error,
    });
  }
  return parseKeyring(parsed, options);
}
