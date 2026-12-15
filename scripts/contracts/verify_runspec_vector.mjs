#!/usr/bin/env node
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import Ajv2020 from "ajv/dist/2020.js";
import addFormats from "ajv-formats";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const contractsDir = join(repoRoot, "contracts", "v1");

function readJson(path) {
  return JSON.parse(readFileSync(path, "utf8"));
}

function canonicalJson(value) {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("non-finite number");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  if (typeof value === "object") {
    const keys = Object.keys(value)
      .filter((k) => value[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(value[k])}`).join(",")}}`;
  }
  throw new TypeError(`unsupported canonical type: ${typeof value}`);
}

const sha256Digest = (text) => `sha256:${createHash("sha256").update(text, "utf8").digest("hex")}`;
const sha256Hex = (text) => createHash("sha256").update(text, "utf8").digest("hex");

const ajv = new Ajv2020({ allErrors: true, strict: true, strictRequired: false });
addFormats(ajv);
ajv.addSchema(readJson(join(contractsDir, "common.json")));
const validateRunSpec = ajv.compile(readJson(join(contractsDir, "run-spec.json")));

const examplePath = join(contractsDir, "examples", "run-spec.json");
const fixturePath = join(repoRoot, "tests", "fixtures", "contracts", "valid", "run-spec.json");
const vector = readJson(join(contractsDir, "test-vectors", "runspec-v1-vector.json"));

const exampleRaw = readFileSync(examplePath, "utf8");
const fixtureRaw = readFileSync(fixturePath, "utf8");
if (exampleRaw !== fixtureRaw) {
  throw new Error("contracts/v1/examples/run-spec.json and tests/fixtures/contracts/valid/run-spec.json differ");
}

const runSpec = JSON.parse(exampleRaw);
if (!validateRunSpec(runSpec)) {
  throw new Error(`golden RunSpec failed JSON Schema: ${JSON.stringify(validateRunSpec.errors)}`);
}

const canonical = canonicalJson(runSpec);
if (canonical !== vector.canonicalization.canonical_json) {
  throw new Error("canonical JSON mismatch between Node.js and shared vector");
}
const digest = sha256Digest(canonical);
if (digest !== vector.run_spec_sha256) {
  throw new Error(`run_spec_sha256 mismatch: ${digest} != ${vector.run_spec_sha256}`);
}

const key = Buffer.from(vector.hmac.secret_hex, "hex");
const mac = createHmac("sha256", key).update(canonical, "utf8").digest();
const expectedMac = Buffer.from(vector.hmac.mac_hex, "hex");
if (mac.length !== expectedMac.length || !timingSafeEqual(mac, expectedMac)) {
  throw new Error("HMAC-SHA256 mismatch between Node.js and shared vector");
}

for (const sample of vector.number_vectors) {
  const encoded = JSON.stringify(JSON.parse(sample.input_json));
  if (encoded !== sample.expected) {
    throw new Error(`ECMAScript number mismatch: ${encoded} != ${sample.expected}`);
  }
}

for (const variant of vector.fractional_runspec_vectors) {
  const variantSpec = structuredClone(runSpec);
  variantSpec.resources.model_budget_usd = variant.model_budget_usd;
  if (!validateRunSpec(variantSpec)) {
    throw new Error(`fractional RunSpec failed JSON Schema: ${JSON.stringify(validateRunSpec.errors)}`);
  }
  const variantCanon = canonicalJson(variantSpec);
  if (variantCanon !== variant.canonical_json) {
    throw new Error(`fractional canonical JSON mismatch for ${variant.model_budget_usd}`);
  }
  const variantDigest = sha256Digest(variantCanon);
  if (variantDigest !== variant.run_spec_sha256) {
    throw new Error(`fractional run_spec_sha256 mismatch for ${variant.model_budget_usd}`);
  }
  const variantMac = createHmac("sha256", key).update(variantCanon, "utf8").digest();
  const variantExpectedMac = Buffer.from(variant.mac_hex, "hex");
  if (variantMac.length !== variantExpectedMac.length || !timingSafeEqual(variantMac, variantExpectedMac)) {
    throw new Error(`fractional HMAC mismatch for ${variant.model_budget_usd}`);
  }
}

for (const shard of vector.shard_vectors) {
  const shardKey = sha256Digest(
    canonicalJson([
      runSpec.run_id,
      shard.profile_digest,
      shard.suite_digest,
      shard.ordinal,
      shard.total,
    ]),
  );
  if (shardKey !== shard.shard_key) {
    throw new Error(`shard_key mismatch: ${shardKey} != ${shard.shard_key}`);
  }
  const idem = `idem:${sha256Hex(canonicalJson([runSpec.instance_id, runSpec.run_id, shard.attempt, shardKey]))}`;
  if (idem !== shard.idempotency_key) {
    throw new Error(`shard idempotency_key mismatch: ${idem} != ${shard.idempotency_key}`);
  }
}

console.log(
  JSON.stringify({
    status: "passed",
    vector_id: vector.vector_id,
    run_spec_sha256: digest,
    hmac_verified: true,
    shards_verified: vector.shard_vectors.length,
    number_vectors_verified: vector.number_vectors.length,
    fractional_runspec_vectors_verified: vector.fractional_runspec_vectors.length,
  }),
);
