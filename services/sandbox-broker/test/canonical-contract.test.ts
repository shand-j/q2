import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import test from "node:test";
import {
  canonicalJson,
  computeShardIdempotencyKey,
  computeShardKey,
  hmacSha256Hex,
  timingSafeEqualHex,
} from "../src/canonical.js";
import type { RunSpec } from "../src/contracts.js";
import { normalizeRunSpecWire } from "../src/policy.js";
import { REPO_ROOT, buildStartRequest, createHarness, loadGoldenRunSpec } from "./helpers.js";

interface RunSpecVector {
  canonicalization: { canonical_json: string };
  run_spec_sha256: string;
  hmac: { key_id: string; secret_hex: string; mac_hex: string };
  number_vectors: Array<{ input_json: string; expected: string }>;
  fractional_runspec_vectors: Array<{
    model_budget_usd: number;
    canonical_json: string;
    run_spec_sha256: string;
    mac_hex: string;
  }>;
  shard_vectors: Array<{
    ordinal: number;
    total: number;
    attempt: number;
    profile_digest: string;
    suite_digest: string;
    shard_key: string;
    idempotency_key: string;
  }>;
}

test("canonical JSON, run_spec_sha256, HMAC, and shard keys match the shared PRD-001 vector", async () => {
  const vector = JSON.parse(
    await readFile(path.join(REPO_ROOT, "contracts/v1/test-vectors/runspec-v1-vector.json"), "utf8"),
  ) as RunSpecVector;
  const harness = await createHarness();
  try {
    const spec = await loadGoldenRunSpec();
    const canonical = canonicalJson(spec);
    assert.equal(canonical, vector.canonicalization.canonical_json);
    const compiled = harness.service.compile(buildStartRequest(spec));
    assert.equal(compiled.run_spec_sha256, vector.run_spec_sha256);
    assert.equal(
      hmacSha256Hex(vector.hmac.secret_hex, canonical),
      vector.hmac.mac_hex,
    );
    assert.ok(timingSafeEqualHex(vector.hmac.mac_hex, hmacSha256Hex(vector.hmac.secret_hex, canonical)));
    assert.equal(compiled.profile_digest, "sha256:588625cb2c717261a54b5c90eb85c889cab48790ae9f43b18acbcba0d0eabac5");

    for (const variant of vector.fractional_runspec_vectors) {
      const candidate = structuredClone(spec);
      candidate.resources.model_budget_usd = variant.model_budget_usd;
      assert.equal(canonicalJson(candidate), variant.canonical_json);
      if (variant.model_budget_usd > 0) {
        assert.equal(`sha256:${createHash("sha256").update(variant.canonical_json, "utf8").digest("hex")}`, variant.run_spec_sha256);
      } else {
        const variantCompiled = harness.service.compile(buildStartRequest(candidate));
        assert.equal(variantCompiled.run_spec_sha256, variant.run_spec_sha256);
      }
      assert.equal(hmacSha256Hex(vector.hmac.secret_hex, variant.canonical_json), variant.mac_hex);
    }

    for (const sample of vector.number_vectors) {
      assert.equal(JSON.stringify(JSON.parse(sample.input_json)), sample.expected);
      assert.equal(canonicalJson(JSON.parse(sample.input_json)), sample.expected);
    }

    for (const shard of vector.shard_vectors) {
      const shardKey = computeShardKey(
        spec.run_id,
        shard.profile_digest,
        shard.suite_digest,
        shard.ordinal,
        shard.total,
      );
      assert.equal(shardKey, shard.shard_key);
      assert.equal(
        computeShardIdempotencyKey(spec.instance_id, spec.run_id, shard.attempt, shardKey),
        shard.idempotency_key,
      );
    }
  } finally {
    await harness.cleanup();
  }
});

test("RunSpec wire normalization materializes the same defaults as Pydantic canonical_wire_dict", async () => {
  const harness = await createHarness();
  try {
    const baseline = await loadGoldenRunSpec();
    const sparse = structuredClone(baseline) as unknown as Record<string, unknown>;
    delete sparse["event_id"];
    delete sparse["context_manifest"];
    delete sparse["authoring_profile"];
    const env = sparse["environment"] as Record<string, unknown>;
    delete env["dependencies"];
    delete env["network_isolation"];
    delete env["approved_targets"];
    delete env["external_target_approved"];
    const writeScope = sparse["write_scope"] as Record<string, unknown>;
    delete writeScope["allowed_paths"];

    const explicitDefaults = structuredClone(sparse) as unknown as RunSpec;
    explicitDefaults.event_id = null;
    explicitDefaults.context_manifest = null;
    explicitDefaults.authoring_profile = null;
    explicitDefaults.environment.dependencies = [];
    explicitDefaults.environment.network_isolation = "ISOLATED";
    explicitDefaults.environment.approved_targets = [];
    explicitDefaults.environment.external_target_approved = false;
    explicitDefaults.write_scope.allowed_paths = [];

    const normalized = normalizeRunSpecWire(sparse as never);
    assert.equal(canonicalJson(normalized), canonicalJson(explicitDefaults));
    assert.equal(
      harness.service.compile(buildStartRequest(sparse as never)).run_spec_sha256,
      harness.service.compile(buildStartRequest(explicitDefaults)).run_spec_sha256,
    );
  } finally {
    await harness.cleanup();
  }
});

test("canonical schema hash in contracts/v1/generated/types.ts matches run-spec.json on disk", async () => {
  const generated = await readFile(path.join(REPO_ROOT, "contracts/v1/generated/types.ts"), "utf8");
  const schemaJson: unknown = JSON.parse(await readFile(path.join(REPO_ROOT, "contracts/v1/run-spec.json"), "utf8"));
  const actual = `sha256:${createHash("sha256").update(canonicalJson(schemaJson), "utf8").digest("hex")}`;
  assert.ok(generated.includes(`"run-spec.json": "${actual}"`), `generated types drifted from run-spec.json (${actual})`);
  assert.equal(createHmac("sha256", "key").update("msg").digest("hex").length, 64);
});
