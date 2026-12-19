#!/usr/bin/env node
import { createHmac, createHash } from "node:crypto";
import { readdir, readFile, writeFile } from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";

const brokerRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const profileDir = path.resolve(process.argv[2] ?? path.join(brokerRoot, "test/fixtures/profiles"));
const keyringPath = path.resolve(
  process.argv[3] ?? path.join(brokerRoot, "test/fixtures/signing-keys.synthetic.json"),
);

function canonicalJson(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("Non-finite number");
    return JSON.stringify(Object.is(value, -0) ? 0 : value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  throw new TypeError(`Unsupported type: ${typeof value}`);
}

const keyring = JSON.parse(await readFile(keyringPath, "utf8"));
if (typeof keyring.test_only !== "boolean") {
  throw new Error("Keyring must declare an explicit root test_only boolean");
}
if (keyring.test_only && !profileDir.includes(`${path.sep}test${path.sep}`)) {
  throw new Error("Test-only keys may only sign profiles under a test/ directory");
}

const files = (await readdir(profileDir))
  .filter((f) => f.endsWith(".json") && !f.startsWith("signing-keys"))
  .sort();

for (const file of files) {
  const filePath = path.join(profileDir, file);
  const profile = JSON.parse(await readFile(filePath, "utf8"));
  delete profile.signature;
  if (keyring.test_only) {
    const key = keyring.keys.find((k) => k.test_only === true);
    if (!key) throw new Error("No test_only=true key found in synthetic keyring");
    const canonical = canonicalJson(profile);
    const digest = `sha256:${createHash("sha256").update(canonical, "utf8").digest("hex")}`;
    const value = createHmac("sha256", Buffer.from(key.secret_hex, "hex")).update(canonical, "utf8").digest("hex");
    profile.signature = {
      algorithm: "HMAC-SHA256",
      key_id: key.key_id,
      digest,
      value,
    };
  } else {
    throw new Error("Production signing requires an external KMS/HSM signer; this script only signs test fixtures");
  }
  await writeFile(filePath, `${JSON.stringify(profile, null, 2)}\n`, "utf8");
  process.stdout.write(`signed ${file} ${profile.signature.digest}\n`);
}
