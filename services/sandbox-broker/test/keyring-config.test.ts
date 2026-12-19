import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { loadConfig } from "../src/config.js";
import { BrokerError } from "../src/errors.js";
import { KNOWN_SYNTHETIC_SECRETS, loadKeyring, parseKeyring } from "../src/keyring.js";
import { BROKER_ROOT, FIXTURES_DIR, INSTANCE_ID, REPO_ROOT, SERVICE_TOKEN } from "./helpers.js";

const SYNTHETIC_SECRET = "a2c49ba666722906a4cf1464da46dcaf1196d6b6215d136e7b740e4b28968672";
const VECTOR_SECRET = "02d63f9849504d53b04ac1d040ca91950773fa98844f43bd310cb44a760227d5";
const PROD_LIKE_SECRET = "9f2c7a41e8b34d6c8f01a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f7";

function keyringDoc(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    schema_version: "1.0.0",
    keyring_id: "qaas-engagement-alpha-prod-v1",
    test_only: false,
    warning: "Production profile signing keyring",
    keys: [
      {
        key_id: "qaas-prod-hmac-2026-12",
        algorithm: "HMAC-SHA256",
        test_only: false,
        secret_hex: PROD_LIKE_SECRET,
      },
    ],
    ...overrides,
  };
}

function keyEntry(overrides: Record<string, unknown> = {}): Record<string, unknown> {
  return {
    key_id: "qaas-prod-hmac-2026-12",
    algorithm: "HMAC-SHA256",
    test_only: false,
    secret_hex: PROD_LIKE_SECRET,
    ...overrides,
  };
}

test("non-test keyring parser accepts a well-formed production keyring", () => {
  const parsed = parseKeyring(keyringDoc());
  assert.equal(parsed.testOnly, false);
  assert.equal(parsed.keys.size, 1);
});

test("audit (a): copy-and-flip synthetic secrets with test_only=false are blocklisted in non-test mode", () => {
  for (const [secret, keyId] of [
    [SYNTHETIC_SECRET, "qaas-synthetic-hmac-v1"],
    [VECTOR_SECRET, "qaas-synthetic-runspec-vector-v1"],
    [SYNTHETIC_SECRET.toUpperCase(), "renamed-prod-key"],
  ] as const) {
    assert.throws(
      () =>
        parseKeyring(
          keyringDoc({ keys: [keyEntry({ key_id: keyId, secret_hex: secret, test_only: false })] }),
          { allowSyntheticTestKeys: false },
        ),
      (err: unknown) => err instanceof BrokerError && err.code === "PROFILE_SIGNATURE_INVALID",
    );
  }
});

test("audit (a): known synthetic secrets are rejected even in test mode when marked test_only=false", () => {
  assert.ok(KNOWN_SYNTHETIC_SECRETS.has(SYNTHETIC_SECRET));
  assert.throws(
    () =>
      parseKeyring(
        keyringDoc({ test_only: false, keys: [keyEntry({ key_id: "qaas-synthetic-hmac-v1", secret_hex: SYNTHETIC_SECRET })] }),
        { allowSyntheticTestKeys: true },
      ),
    /copy-and-flip/,
  );
});

test("audit (a/b): test_only keys, synthetic IDs, mixed keyrings, missing markers, and weak keys are rejected", () => {
  const invalidDocs: Array<[string, Record<string, unknown>]> = [
    ["test_only key", keyringDoc({ keys: [keyEntry({ test_only: true })] })],
    ["test_only root", keyringDoc({ test_only: true, keys: [keyEntry({ test_only: true })] })],
    ["synthetic key id", keyringDoc({ keys: [keyEntry({ key_id: "qaas-synthetic-hmac-v1" })] })],
    ["synthetic keyring id", keyringDoc({ keyring_id: "qaas-synthetic-prod-v1" })],
    [
      "mixed test and prod keys",
      keyringDoc({
        keys: [
          keyEntry(),
          keyEntry({ key_id: "qaas-test-key", test_only: true, secret_hex: "1".repeat(64) }),
        ],
      }),
    ],
    ["missing root test_only", { ...keyringDoc(), test_only: undefined }],
    ["missing key test_only", keyringDoc({ keys: [{ key_id: "k", algorithm: "HMAC-SHA256", secret_hex: PROD_LIKE_SECRET }] })],
    ["empty keys", keyringDoc({ keys: [] })],
    ["all-zero key", keyringDoc({ keys: [keyEntry({ secret_hex: "0".repeat(64) })] })],
    ["repeated-byte key", keyringDoc({ keys: [keyEntry({ secret_hex: "ab".repeat(32) })] })],
    ["short key", keyringDoc({ keys: [keyEntry({ secret_hex: "abcd" })] })],
    ["duplicate key id", keyringDoc({ keys: [keyEntry(), keyEntry()] })],
  ];
  for (const [label, doc] of invalidDocs) {
    assert.throws(
      () => parseKeyring(doc, { allowSyntheticTestKeys: false }),
      (err: unknown) => err instanceof BrokerError && err.code === "PROFILE_SIGNATURE_INVALID",
      label,
    );
  }
});

test("audit (b): loadKeyring fails closed on missing, unreadable, empty, malformed, or renamed synthetic files", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-keyring-"));
  try {
    const renamed = path.join(tmp, "prod-keys.json");
    await writeFile(renamed, await readFile(path.join(FIXTURES_DIR, "signing-keys.synthetic.json"), "utf8"));
    const empty = path.join(tmp, "empty.json");
    await writeFile(empty, "   \n");
    const badJson = path.join(tmp, "bad.json");
    await writeFile(badJson, "{not json");

    for (const target of [path.join(tmp, "missing.json"), renamed, empty, badJson]) {
      await assert.rejects(
        () => loadKeyring(target, { allowSyntheticTestKeys: false }),
        (err: unknown) => err instanceof BrokerError && err.code === "PROFILE_SIGNATURE_INVALID",
      );
    }
    await assert.rejects(
      () => loadKeyring(path.join(FIXTURES_DIR, "signing-keys.synthetic.json"), { allowSyntheticTestKeys: false }),
      /Synthetic or test-only keyring path/,
    );
    const ok = await loadKeyring(path.join(FIXTURES_DIR, "signing-keys.synthetic.json"), {
      allowSyntheticTestKeys: true,
    });
    assert.equal(ok.testOnly, true);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (b/c): loadConfig fails closed in railway/production mode on insecure overrides", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-cfg-"));
  try {
    const prodKeys = path.join(tmp, "prod-keys.json");
    await writeFile(
      prodKeys,
      JSON.stringify(
        keyringDoc({
          keys: [
            keyEntry({
              key_id: "qaas-synthetic-hmac-v1",
              secret_hex: SYNTHETIC_SECRET,
              test_only: false,
            }),
          ],
        }),
      ),
    );
    const validProdKeys = path.join(tmp, "valid-prod-keys.json");
    await writeFile(validProdKeys, JSON.stringify(keyringDoc()));

    const base: Record<string, string> = {
      BROKER_INSTANCE_ID: INSTANCE_ID,
      BROKER_SERVICE_TOKEN: SERVICE_TOKEN,
      BROKER_RAILWAY_MODE: "railway",
      RAILWAY_TOKEN: "rw_scoped_project_token_value_123456",
      BROKER_STATE_PATH: path.join(tmp, "state.json"),
      BROKER_SIGNING_KEYS_PATH: validProdKeys,
      BROKER_APPROVED_TARGETS_JSON: JSON.stringify([{ host: "app.synthetic.internal", ports: [443], allow_load: true }]),
    };

    const valid = loadConfig(base);
    assert.equal(valid.allowSyntheticTestKeys, false);
    assert.equal(valid.stateRequireDedicatedMount, true);
    await assert.rejects(
      () => loadKeyring(prodKeys, { allowSyntheticTestKeys: valid.allowSyntheticTestKeys }),
      /copy-and-flip/,
    );

    const badCases: Array<[Record<string, string | undefined>, RegExp]> = [
      [{ BROKER_SIGNING_KEYS_PATH: undefined }, /BROKER_SIGNING_KEYS_PATH is required/],
      [{ BROKER_SIGNING_KEYS_PATH: "" }, /BROKER_SIGNING_KEYS_PATH is required/],
      [{ BROKER_SIGNING_KEYS_PATH: path.join(tmp, "renamed-synthetic-keys.json") }, /Synthetic or test-only/],
      [{ BROKER_SIGNING_KEYS_PATH: path.join(FIXTURES_DIR, "signing-keys.synthetic.json") }, /Synthetic or test-only/],
      [{ BROKER_ALLOW_SYNTHETIC_TEST_KEYS: "true" }, /BROKER_ALLOW_SYNTHETIC_TEST_KEYS=true is forbidden/],
      [{ BROKER_STATE_PATH: undefined }, /BROKER_STATE_PATH is required/],
      [{ BROKER_STATE_PATH: "  " }, /BROKER_STATE_PATH is required/],
      [{ BROKER_STATE_REQUIRE_MOUNT: "false" }, /BROKER_STATE_REQUIRE_MOUNT=false is forbidden/],
      [{ BROKER_STATE_REQUIRE_MOUNT: "0" }, /BROKER_STATE_REQUIRE_MOUNT=false is forbidden/],
      [{ BROKER_CAP_HEADROOM: "0" }, /BROKER_CAP_HEADROOM must be >= 1/],
      [{ BROKER_APPROVED_TARGETS_JSON: undefined }, /BROKER_APPROVED_TARGETS_JSON is required/],
      [{ BROKER_APPROVED_TARGETS_JSON: "" }, /BROKER_APPROVED_TARGETS_JSON is required/],
      [{ BROKER_APPROVED_TARGETS_JSON: "[]" }, /BROKER_APPROVED_TARGETS_JSON must contain at least 1 target/],
      [{ BROKER_AGENT_AUTHORING: "true" }, /agent_authoring is disabled/],
      [{ RAILWAY_TOKEN: undefined }, /RAILWAY_TOKEN/],
      [{ NODE_ENV: "production", BROKER_RAILWAY_MODE: "fake" }, /fake is forbidden when NODE_ENV=production/],
      [
        { RAILWAY_TOKEN: undefined, RAILWAY_API_TOKEN: "rw_bearer_token_value_1234567890", RAILWAY_ENVIRONMENT_ID: undefined },
        /RAILWAY_ENVIRONMENT_ID is required/,
      ],
    ];
    for (const [override, pattern] of badCases) {
      assert.throws(() => loadConfig({ ...base, ...override }), pattern);
    }
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (f3/#36): strict mode requires 1..64 approved targets while fake non-prod allows empty", async () => {
  const tmp = await mkdtemp(path.join(tmpdir(), "qaas-targets-"));
  try {
    const validProdKeys = path.join(tmp, "valid-prod-keys.json");
    await writeFile(validProdKeys, JSON.stringify(keyringDoc()));
    const strictBase: Record<string, string> = {
      BROKER_INSTANCE_ID: INSTANCE_ID,
      BROKER_SERVICE_TOKEN: SERVICE_TOKEN,
      BROKER_RAILWAY_MODE: "railway",
      RAILWAY_TOKEN: "rw_scoped_project_token_value_123456",
      BROKER_STATE_PATH: path.join(tmp, "state.json"),
      BROKER_SIGNING_KEYS_PATH: validProdKeys,
    };

    for (const env of [strictBase, { ...strictBase, NODE_ENV: "production" }]) {
      for (const raw of [undefined, "", "   ", "[]"]) {
        assert.throws(
          () => loadConfig({ ...env, ...(raw === undefined ? {} : { BROKER_APPROVED_TARGETS_JSON: raw }) }),
          (err: unknown) =>
            err instanceof BrokerError &&
            err.code === "VALIDATION_FAILED" &&
            /BROKER_APPROVED_TARGETS_JSON/.test(err.message),
          `strict mode must reject BROKER_APPROVED_TARGETS_JSON=${String(raw)}`,
        );
      }
    }

    const tooMany = JSON.stringify(Array.from({ length: 65 }, (_, i) => `t${i}.synthetic.internal`));
    assert.throws(
      () => loadConfig({ ...strictBase, BROKER_APPROVED_TARGETS_JSON: tooMany }),
      (err: unknown) => err instanceof BrokerError && err.code === "VALIDATION_FAILED",
    );

    const one = loadConfig({
      ...strictBase,
      NODE_ENV: "production",
      BROKER_APPROVED_TARGETS_JSON: JSON.stringify([{ host: "app.synthetic.internal", ports: [443] }]),
    });
    assert.equal(one.approvedTargets.length, 1);
    assert.equal(one.approvedTargets[0]?.host, "app.synthetic.internal");

    const fakeDefault = loadConfig({
      BROKER_INSTANCE_ID: INSTANCE_ID,
      BROKER_SERVICE_TOKEN: SERVICE_TOKEN,
      BROKER_RAILWAY_MODE: "fake",
    });
    assert.deepEqual(fakeDefault.approvedTargets, []);
    const fakeEmpty = loadConfig({
      BROKER_INSTANCE_ID: INSTANCE_ID,
      BROKER_SERVICE_TOKEN: SERVICE_TOKEN,
      BROKER_RAILWAY_MODE: "fake",
      BROKER_APPROVED_TARGETS_JSON: "[]",
    });
    assert.deepEqual(fakeEmpty.approvedTargets, []);
  } finally {
    await rm(tmp, { recursive: true, force: true });
  }
});

test("audit (a): Dockerfile digest-pins base images and excludes synthetic keys/profiles from runtime", async () => {
  const dockerfile = await readFile(path.join(BROKER_ROOT, "Dockerfile"), "utf8");
  const fromLines = dockerfile.split("\n").filter((line) => line.startsWith("FROM "));
  assert.ok(fromLines.length >= 2);
  for (const line of fromLines) {
    assert.match(line, /^FROM node:22-bookworm-slim@sha256:[0-9a-f]{64} AS (build|runtime)$/);
  }
  const runtimeStage = dockerfile.split(/^FROM /m).pop() ?? "";
  assert.ok(!runtimeStage.includes("test/fixtures"));
  assert.ok(!runtimeStage.includes("signing-keys.synthetic"));
  assert.ok(!runtimeStage.includes("COPY services/sandbox-broker/test"));
  assert.ok(runtimeStage.includes("--omit=dev"));
  const dockerignore = await readFile(path.join(BROKER_ROOT, ".dockerignore"), "utf8");
  assert.ok(dockerignore.split("\n").includes("test"));
  assert.ok(dockerignore.split("\n").includes("**/*synthetic*"));
  assert.ok(REPO_ROOT.endsWith("m1-prd-004-broker") || REPO_ROOT.length > 0);
});
