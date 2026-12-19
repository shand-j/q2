import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import {
  chmod,
  copyFile,
  cp,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  readdir,
  rm,
  symlink,
  unlink,
  writeFile,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import type { AddressInfo } from "node:net";
import { shq } from "../src/bootstrap.js";
import { BrokerError } from "../src/errors.js";
import { isSyntheticKeyMaterial, loadKeyring, parseKeyring } from "../src/keyring.js";
import {
  PINNED_IMAGE_PATTERN,
  loadRunnerProfiles,
  parseRunnerProfile,
  renderCommandArgv,
  signRunnerProfile,
  validateParameters,
  verifyRunnerProfile,
  type RunnerProfile,
} from "../src/profiles.js";
import { compileExecutionRequest } from "../src/policy.js";
import { createBrokerServer } from "../src/server.js";
import { FakeRailwayClient } from "../src/railway/fake-client.js";
import { BrokerService } from "../src/service.js";
import { StateStore } from "../src/store.js";
import {
  BROKER_ROOT,
  SERVICE_TOKEN,
  loadGoldenRunSpec,
  makeTestConfig,
  waitForTerminal,
} from "./helpers.js";

const TEMPLATES_DIR = path.join(BROKER_ROOT, "profiles", "templates");
const SCRIPT_PATH = path.join(BROKER_ROOT, "scripts", "ensure-runtime-assets.mjs");
const ENTRYPOINT_PATH = path.join(BROKER_ROOT, "docker-entrypoint.sh");
const DOCKERFILE_PATH = path.join(BROKER_ROOT, "Dockerfile");
const DOCKERIGNORE_PATH = path.join(BROKER_ROOT, "Dockerfile.dockerignore");

const EXPECTED_IMAGES: Record<string, string> = {
  "unit-python": "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34",
  playwright: "mcr.microsoft.com/playwright:v1.49.1-noble@sha256:70e367e0cbf60340a5b5fd562f6247a34eb3196efab9f88a3dd56482d9fe09d2",
  k6: "ghcr.io/grafana/k6:0.54.0@sha256:1f40432b1cbe7234e977f96c362c9bc550a2d2b583d014dd8669fe40d3e9e755",
};

const EXPECTED_EVIDENCE: Record<string, string[]> = {
  "unit-python": ["result_json", "junit_xml", "stdout_log", "environment_provenance"],
  playwright: ["result_json", "playwright_json", "stdout_log", "environment_provenance"],
  k6: ["result_json", "k6_summary", "stdout_log", "environment_provenance"],
};

function sha256HexOf(bytes: Uint8Array): string {
  return createHash("sha256").update(bytes).digest("hex");
}

async function loadTemplate(id: string): Promise<RunnerProfile> {
  const raw = JSON.parse(await readFile(path.join(TEMPLATES_DIR, `${id}.json`), "utf8")) as unknown;
  return parseRunnerProfile(raw);
}

function runScript(
  envOverrides: Record<string, string | undefined>,
  options?: { cwd?: string; scriptPath?: string },
): { status: number | null; stdout: string; stderr: string } {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (
      v !== undefined &&
      k !== "BROKER_SIGNING_KEYS_PATH" &&
      k !== "BROKER_PROFILE_DIR" &&
      k !== "BROKER_PROFILE_TEMPLATES_DIR"
    ) {
      env[k] = v;
    }
  }
  for (const [k, v] of Object.entries(envOverrides)) {
    if (v === undefined) delete env[k];
    else env[k] = v;
  }
  const res = spawnSync(process.execPath, [options?.scriptPath ?? SCRIPT_PATH], {
    cwd: options?.cwd ?? BROKER_ROOT,
    env,
    encoding: "utf8",
    timeout: 20_000,
    maxBuffer: 2 * 1024 * 1024,
  });
  return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

async function readRawKeyringSecret(keyringPath: string): Promise<{ secretHex: string; keyId: string }> {
  const raw = JSON.parse(await readFile(keyringPath, "utf8")) as {
    keys: Array<{ key_id: string; secret_hex: string }>;
  };
  return { secretHex: raw.keys[0]!.secret_hex, keyId: raw.keys[0]!.key_id };
}

async function buildSpecForProfile(profile: RunnerProfile, digest: string, runIdSuffix: string) {
  const spec = await loadGoldenRunSpec();
  spec.run_id = `55555555-5555-4555-8555-${runIdSuffix.padStart(12, "0").slice(0, 12)}`;
  spec.idempotency_key = `${spec.idempotency_key}-${profile.profile_id}-${runIdSuffix}`;
  spec.execution_profile = { profile_id: profile.profile_id, version: profile.version, sha256: digest };
  spec.acceptance_profile = { profile_id: profile.profile_id, version: profile.version, sha256: digest };
  spec.runner_image_digest = profile.image.split("@")[1] ?? "";
  spec.environment.egress_policy_ref = profile.network_policy_ref;
  spec.environment.network_isolation = "ISOLATED";
  spec.environment.sandbox_profile = "ISOLATED";
  spec.environment.external_target_approved = false;
  spec.environment.approved_targets = [];
  spec.resources.max_concurrent_shards = 8;
  return spec;
}

async function compileTemplateShard(profile: RunnerProfile) {
  const config = makeTestConfig();
  const loaded = { profile, digest: `sha256:${"a".repeat(64)}` };
  const spec = await buildSpecForProfile(profile, loaded.digest, "42");
  const compiled = compileExecutionRequest(
    { run_spec: spec, attempt: 1, shards: [{ ordinal: 1, total: 1, parameters: {} }] },
    { config, profiles: new Map([[profile.profile_id, loaded]]) },
  );
  return compiled.shards[0]!;
}

test("base templates are unsigned, all parameters have defaults, images match spike pins and pass policy", async () => {
  const dirEntries = (await readdir(TEMPLATES_DIR)).filter((f) => f.endsWith(".json")).sort();
  assert.deepEqual(dirEntries, ["k6.json", "playwright.json", "unit-python.json"]);

  const config = makeTestConfig();
  for (const id of ["unit-python", "playwright", "k6"]) {
    const raw = JSON.parse(await readFile(path.join(TEMPLATES_DIR, `${id}.json`), "utf8")) as Record<string, unknown>;
    assert.equal(raw["signature"], undefined, `${id} template must be unsigned in source control`);
    const profile = parseRunnerProfile(raw);
    assert.equal(profile.image, EXPECTED_IMAGES[id]);
    assert.ok(PINNED_IMAGE_PATTERN.test(profile.image));
    assert.deepEqual(profile.required_evidence, EXPECTED_EVIDENCE[id]);
    assert.ok(profile.required_evidence.includes("result_json"));
    assert.equal(profile.network_isolation, "ISOLATED");
    for (const [pname, spec] of Object.entries(profile.parameters)) {
      assert.equal(spec.required, false, `${id}.${pname} should be optional`);
      assert.notEqual(spec.default, undefined, `${id}.${pname} must have a default`);
    }
    const defaults = validateParameters(profile, {});
    const rendered = renderCommandArgv(profile, defaults);
    assert.ok(rendered.argv.every((token) => !token.includes("${") && token.length <= 1024));

    const loaded = { profile, digest: `sha256:${randomBytes(32).toString("hex")}` };
    const spec = await buildSpecForProfile(profile, loaded.digest, "1");
    const compiled = compileExecutionRequest(
      { run_spec: spec, attempt: 1, shards: [{ ordinal: 1, total: 1, parameters: {} }] },
      { config, profiles: new Map([[profile.profile_id, loaded]]) },
    );
    assert.equal(compiled.shards.length, 1);
    assert.deepEqual(compiled.shards[0]?.argv, rendered.argv);
    assert.equal(compiled.shards[0]?.cwd, "/qaas/work");

    const mutableLoaded = {
      profile: { ...profile, image: profile.image.split("@")[0] ?? profile.image },
      digest: loaded.digest,
    };
    assert.throws(
      () =>
        compileExecutionRequest(
          { run_spec: spec, attempt: 1, shards: [{ ordinal: 1, total: 1, parameters: {} }] },
          { config, profiles: new Map([[profile.profile_id, mutableLoaded]]) },
        ),
      (error: unknown) => error instanceof BrokerError && error.code === "MUTABLE_IMAGE",
    );
  }
});

test("unit-python template command is a real unittest + JUnit XML producer with exact broker-required exit/result contract", async () => {
  const profile = await loadTemplate("unit-python");
  const shard = await compileTemplateShard(profile);
  assert.deepEqual(shard.argv.slice(0, 2), ["python3", "-c"]);
  const py = shard.argv[2] ?? "";
  assert.ok(py.includes("unittest.TextTestRunner"));
  assert.ok(py.includes("r.wasSuccessful()"));
  assert.ok(py.includes("sys.exit(0 if r.wasSuccessful() and n>0 else 1)"));
  assert.ok(py.includes("/qaas/out/junit.xml"));
  assert.ok(shard.runnerCommand.includes('"$OUT_DIR/junit.xml" "$EVIDENCE_DIR/junit.xml"'));
});

test("template argv shq quoting roundtrips byte-for-byte and runner commands pass sh -n and stage required outputs", async () => {
  for (const id of ["unit-python", "playwright", "k6"]) {
    const profile = await loadTemplate(id);
    const rendered = renderCommandArgv(profile, validateParameters(profile, {}));
    const quoted = rendered.argv.map((t) => shq(t)).join(" ");
    const rawRun = spawnSync(
      "/bin/sh",
      ["-c", `set -- ${quoted}; for a do printf '%s\\0' "$a"; done`],
      { maxBuffer: 1024 * 1024 },
    );
    assert.equal(rawRun.status, 0);
    const text = Buffer.from(rawRun.stdout).toString("utf8");
    assert.ok(text.endsWith("\0"));
    const actualTokens = text.slice(0, -1).split("\0");
    assert.deepEqual(actualTokens, rendered.argv, `shq roundtrip mismatch for ${id}`);

    const shard = await compileTemplateShard(profile);
    const syntax = spawnSync("/bin/sh", ["-n"], { input: shard.runnerCommand, encoding: "utf8" });
    assert.equal(syntax.status, 0, `${id} runnerCommand sh -n failed: ${syntax.stderr}`);
    assert.ok(shard.bootstrapScript.includes("setpriv --reuid=10001 --regid=10001 --clear-groups"));
    assert.ok(shard.runnerCommand.includes("/etc/qaas/runner-launch.sh"));
    assert.ok(shard.runnerCommand.includes("env -i"));
    assert.ok(shard.runnerCommand.includes("chown 0:0") || shard.runnerCommand.includes('chown 0:0 "$EVIDENCE_DIR"'));
  }
});

test("playwright and k6 embedded scripts pass node syntax checks and k6 shell wrapper propagates exit codes", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-tpl-syntax-"));
  try {
    const pw = await compileTemplateShard(await loadTemplate("playwright"));
    const pwFile = path.join(dir, "pw.cjs");
    await writeFile(pwFile, pw.argv[1] === "-e" ? pw.argv[2]! : "", "utf8");
    const pwCheck = spawnSync(process.execPath, ["--check", pwFile], { encoding: "utf8" });
    assert.equal(pwCheck.status, 0, pwCheck.stderr);

    const k6 = await compileTemplateShard(await loadTemplate("k6"));
    assert.deepEqual(k6.argv.slice(0, 2), ["/bin/sh", "-c"]);
    const binDir = path.join(dir, "bin");
    await mkdir(binDir, { recursive: true });
    const fakeK6 = path.join(binDir, "k6");
    await writeFile(
      fakeK6,
      [
        "#!/bin/sh",
        'printf "%s\\n" "$@" > "$K6_ARGS_OUT"',
        'printf \'{"metrics":{"checks":{"rate":1}}}\' > "$K6_SUMMARY_PATH"',
        'exit "${K6_FAKE_EXIT:-0}"',
        "",
      ].join("\n"),
      { mode: 0o755 },
    );
    await chmod(fakeK6, 0o755);

    const summaryOut = path.join(dir, "k6-summary.json");
    const scriptOut = path.join(dir, "k6-smoke.mjs");
    const innerSim = (k6.argv[2] ?? "")
      .replaceAll("/qaas/scratch/k6-smoke.js", scriptOut)
      .replaceAll("/qaas/out/k6-summary.json", summaryOut);

    const okRun = spawnSync("/bin/sh", ["-c", innerSim], {
      encoding: "utf8",
      env: {
        PATH: `${binDir}:/usr/bin:/bin`,
        K6_ARGS_OUT: path.join(dir, "k6-args.txt"),
        K6_SUMMARY_PATH: summaryOut,
        K6_FAKE_EXIT: "0",
      },
      timeout: 10_000,
    });
    assert.equal(okRun.status, 0, okRun.stderr);
    const argsText = await readFile(path.join(dir, "k6-args.txt"), "utf8");
    assert.deepEqual(argsText.trim().split("\n"), ["run", "--vus", "1", "--duration", "5s", scriptOut]);

    const mjsCheck = spawnSync(process.execPath, ["--check", scriptOut], { encoding: "utf8" });
    assert.equal(mjsCheck.status, 0, mjsCheck.stderr);

    const failRun = spawnSync("/bin/sh", ["-c", innerSim], {
      encoding: "utf8",
      env: {
        PATH: `${binDir}:/usr/bin:/bin`,
        K6_ARGS_OUT: path.join(dir, "k6-args-fail.txt"),
        K6_SUMMARY_PATH: summaryOut,
        K6_FAKE_EXIT: "7",
      },
      timeout: 10_000,
    });
    assert.equal(failRun.status, 7, "k6 non-zero exit must propagate through wrapper to broker RC");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("signRunnerProfile matches verifyRunnerProfile HMAC/digest and refuses test-only keys", async () => {
  const template = await loadTemplate("unit-python");
  const signingKey = {
    keyId: `hmac_${randomBytes(16).toString("hex")}`,
    secretHex: randomBytes(32).toString("hex"),
    testOnly: false,
  };
  const signed = signRunnerProfile(template, signingKey);
  const keyring = parseKeyring({
    schema_version: "1.0.0",
    keyring_id: "kr_unit_keyring",
    test_only: false,
    warning: "Unit verification keyring descriptor for signature check.",
    keys: [
      {
        key_id: signingKey.keyId,
        algorithm: "HMAC-SHA256",
        test_only: false,
        secret_hex: signingKey.secretHex,
      },
    ],
  });
  const verified = verifyRunnerProfile(signed, keyring, {});
  assert.equal(verified.profile.signature?.key_id, signingKey.keyId);
  assert.equal(verified.profile.signature?.value.length, 64);
  assert.match(verified.profile.signature?.digest ?? "", /^sha256:[0-9a-f]{64}$/);

  assert.throws(
    () => signRunnerProfile(template, { ...signingKey, testOnly: true }),
    (error: unknown) => error instanceof BrokerError && error.code === "PROFILE_SIGNATURE_INVALID",
  );

  const tampered = structuredClone(signed);
  tampered.timeout_sec += 1;
  assert.throws(() => verifyRunnerProfile(tampered, keyring, {}));
});

test("ensure-runtime-assets.mjs provisions strict 0400 keyring and 0600 signed profiles idempotently without leaking secrets", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-runtime-assets-"));
  try {
    const keyringPath = path.join(dir, "keys", "keyring.json");
    const profileDir = path.join(dir, "profiles");

    const first = runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir });
    assert.equal(first.status, 0, first.stderr);
    assert.equal(first.stderr, "");
    const summary1 = JSON.parse(first.stdout.trim()) as {
      event: string;
      ok: boolean;
      keyring_created: boolean;
      profiles_written: number;
      profile_ids: string[];
    };
    assert.equal(summary1.event, "broker_runtime_assets_ready");
    assert.equal(summary1.ok, true);
    assert.equal(summary1.keyring_created, true);
    assert.equal(summary1.profiles_written, 3);
    assert.deepEqual(summary1.profile_ids, ["k6", "playwright", "unit-python"]);

    const keyStat = await lstat(keyringPath);
    assert.ok(keyStat.isFile() && !keyStat.isSymbolicLink());
    assert.equal(keyStat.mode & 0o777, 0o400);
    assert.equal((await lstat(path.dirname(keyringPath))).mode & 0o777, 0o700);
    assert.equal((await lstat(profileDir)).mode & 0o777, 0o700);

    const keyring = await loadKeyring(keyringPath, {});
    assert.equal(keyring.testOnly, false);
    assert.equal(keyring.keys.size, 1);
    for (const k of keyring.keys.values()) {
      assert.equal(k.testOnly, false);
      assert.match(k.secretHex, /^[0-9a-f]{64}$/);
      assert.equal(isSyntheticKeyMaterial(k.keyId, k.secretHex), false);
    }

    const profileFiles = (await readdir(profileDir)).sort();
    assert.deepEqual(profileFiles, ["k6.json", "playwright.json", "unit-python.json"]);
    const secrets = await readRawKeyringSecret(keyringPath);
    const hmacValues: string[] = [];
    for (const file of profileFiles) {
      const fp = path.join(profileDir, file);
      assert.equal((await lstat(fp)).mode & 0o777, 0o600);
      const parsed = JSON.parse(await readFile(fp, "utf8")) as Record<string, unknown>;
      const verified = verifyRunnerProfile(parsed, keyring, {});
      assert.equal(verified.profile.signature?.key_id, secrets.keyId);
      hmacValues.push(verified.profile.signature?.value ?? "");
    }
    const loaded = await loadRunnerProfiles(profileDir, keyring, {});
    assert.equal(loaded.size, 3);
    for (const secretMaterial of [secrets.secretHex, ...hmacValues]) {
      assert.ok(!first.stdout.includes(secretMaterial), "script stdout must never contain key/HMAC bytes");
    }

    // Idempotency: mtimes and inodes unchanged on second run.
    const tracked = [keyringPath, ...profileFiles.map((f) => path.join(profileDir, f))];
    const beforeStats = new Map<string, { mtimeMs: number; ino: number }>();
    for (const p of tracked) {
      const st = await lstat(p);
      beforeStats.set(p, { mtimeMs: st.mtimeMs, ino: st.ino });
    }
    await new Promise((r) => setTimeout(r, 20));
    const second = runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir });
    assert.equal(second.status, 0, second.stderr);
    const summary2 = JSON.parse(second.stdout.trim()) as {
      keyring_created: boolean;
      profiles_written: number;
      profiles_skipped: number;
    };
    assert.equal(summary2.keyring_created, false);
    assert.equal(summary2.profiles_written, 0);
    assert.equal(summary2.profiles_skipped, 3);
    for (const p of tracked) {
      const st = await lstat(p);
      assert.equal(st.mtimeMs, beforeStats.get(p)!.mtimeMs, `mtime changed for ${path.basename(p)}`);
      assert.equal(st.ino, beforeStats.get(p)!.ino, `inode changed for ${path.basename(p)}`);
    }
    assert.equal((await readRawKeyringSecret(keyringPath)).secretHex, secrets.secretHex);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("ensure-runtime-assets.mjs refuses malformed/symlink/synthetic-named keyrings and foreign invalid profile files", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-runtime-refuse-"));
  try {
    const keyringPath = path.join(dir, "keys", "keyring.json");
    const profileDir = path.join(dir, "profiles");
    assert.equal(runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir }).status, 0);

    const goodBytes = await readFile(keyringPath, "utf8");
    await chmod(keyringPath, 0o600);
    await writeFile(keyringPath, "{ not valid json", { mode: 0o600 });
    await chmod(keyringPath, 0o600);
    const badJson = runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir });
    assert.notEqual(badJson.status, 0);
    assert.equal(await readFile(keyringPath, "utf8"), "{ not valid json");

    // Copy-and-flip synthetic test_only keyring is refused by strict parseKeyring/loadKeyring.
    const syntheticDoc = {
      schema_version: "1.0.0",
      keyring_id: "kr_local_copy",
      test_only: true,
      warning: "test-only flip attempt",
      keys: [
        {
          key_id: "hmac_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
          algorithm: "HMAC-SHA256",
          test_only: true,
          secret_hex: randomBytes(32).toString("hex"),
        },
      ],
    };
    const syntheticText = JSON.stringify(syntheticDoc);
    await chmod(keyringPath, 0o600);
    await writeFile(keyringPath, syntheticText, { mode: 0o600 });
    await chmod(keyringPath, 0o400);
    const flipped = runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir });
    assert.notEqual(flipped.status, 0);
    assert.equal(await readFile(keyringPath, "utf8"), syntheticText);

    await chmod(keyringPath, 0o600);
    await writeFile(keyringPath, goodBytes, { mode: 0o600 });
    await chmod(keyringPath, 0o400);

    // Symlink keyring target is refused without touching target.
    const targetFile = path.join(dir, "target-keyring.txt");
    await writeFile(targetFile, goodBytes, { mode: 0o600 });
    const linkKeyring = path.join(dir, "linkkey", "keyring.json");
    await mkdir(path.dirname(linkKeyring), { recursive: true });
    await symlink(targetFile, linkKeyring);
    const linkRun = runScript({ BROKER_SIGNING_KEYS_PATH: linkKeyring, BROKER_PROFILE_DIR: profileDir });
    assert.notEqual(linkRun.status, 0);
    assert.equal(await readFile(targetFile, "utf8"), goodBytes);

    // Synthetic filename forbidden and never created.
    const synthName = path.join(dir, "synthetic-keyring.json");
    const synthRun = runScript({ BROKER_SIGNING_KEYS_PATH: synthName, BROKER_PROFILE_DIR: profileDir });
    assert.notEqual(synthRun.status, 0);
    await assert.rejects(lstat(synthName), /ENOENT/);

    // Foreign invalid .json in profile dir fails closed (never ignored silently by loadRunnerProfiles).
    const foreignPath = path.join(profileDir, "foreign.json");
    await writeFile(foreignPath, "not-json", { mode: 0o600 });
    const foreignRun = runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir });
    assert.notEqual(foreignRun.status, 0);
    await unlink(foreignPath);
    assert.equal(runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir }).status, 0);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("ensure-runtime-assets.mjs re-signs on template change and after keyring loss, and works in simulated /app layout", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-runtime-reissue-"));
  try {
    const keyringPath = path.join(dir, "data", "keyring.json");
    const profileDir = path.join(dir, "data", "profiles");
    assert.equal(runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir }).status, 0);
    const oldSecret = (await readRawKeyringSecret(keyringPath)).secretHex;

    const customTemplates = path.join(dir, "custom-templates");
    await mkdir(customTemplates, { recursive: true });
    for (const name of ["k6.json", "playwright.json", "unit-python.json"]) {
      await copyFile(path.join(TEMPLATES_DIR, name), path.join(customTemplates, name));
    }
    const unitFile = path.join(customTemplates, "unit-python.json");
    const unitDoc = JSON.parse(await readFile(unitFile, "utf8")) as { version: string };
    unitDoc.version = "1.0.1";
    await writeFile(unitFile, JSON.stringify(unitDoc, null, 2) + "\n");

    const k6Before = await lstat(path.join(profileDir, "k6.json"));
    const pwBefore = await lstat(path.join(profileDir, "playwright.json"));
    const unitBefore = await lstat(path.join(profileDir, "unit-python.json"));

    const reSign = runScript({
      BROKER_SIGNING_KEYS_PATH: keyringPath,
      BROKER_PROFILE_DIR: profileDir,
      BROKER_PROFILE_TEMPLATES_DIR: customTemplates,
    });
    assert.equal(reSign.status, 0, reSign.stderr);
    const reSignSummary = JSON.parse(reSign.stdout.trim()) as { profiles_written: number; profiles_skipped: number };
    assert.equal(reSignSummary.profiles_written, 1);
    assert.equal(reSignSummary.profiles_skipped, 2);
    assert.equal(JSON.parse(await readFile(path.join(profileDir, "unit-python.json"), "utf8")).version, "1.0.1");
    assert.equal((await lstat(path.join(profileDir, "k6.json"))).ino, k6Before.ino);
    assert.equal((await lstat(path.join(profileDir, "playwright.json"))).ino, pwBefore.ino);
    assert.notEqual((await lstat(path.join(profileDir, "unit-python.json"))).ino, unitBefore.ino);

    // Keyring lost while profiles remain -> new keyring generated and stale profiles re-signed to new key.
    await unlink(keyringPath);
    const keyRecover = runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir });
    assert.equal(keyRecover.status, 0, keyRecover.stderr);
    const newSecret = (await readRawKeyringSecret(keyringPath)).secretHex;
    assert.notEqual(newSecret, oldSecret);
    const newKeyring = await loadKeyring(keyringPath, {});
    const reloaded = await loadRunnerProfiles(profileDir, newKeyring, {});
    assert.equal(reloaded.size, 3);
    for (const loaded of reloaded.values()) {
      assert.equal(loaded.profile.signature?.key_id, newKeyring.keys.values().next().value?.keyId);
    }

    // Simulated /app layout: default templates path resolves relative to installed script without env override.
    const simApp = path.join(dir, "sim", "app");
    const simBroker = path.join(simApp, "services", "sandbox-broker");
    await mkdir(path.join(simBroker, "scripts"), { recursive: true });
    await mkdir(path.join(simBroker, "profiles", "templates"), { recursive: true });
    await copyFile(SCRIPT_PATH, path.join(simBroker, "scripts", "ensure-runtime-assets.mjs"));
    for (const name of ["k6.json", "playwright.json", "unit-python.json"]) {
      await copyFile(path.join(TEMPLATES_DIR, name), path.join(simBroker, "profiles", "templates", name));
    }
    await symlink(path.join(BROKER_ROOT, "dist"), path.join(simBroker, "dist"), "dir");
    const simData = path.join(dir, "sim", "data");
    const simRun = runScript(
      {
        BROKER_SIGNING_KEYS_PATH: path.join(simData, "keyring.json"),
        BROKER_PROFILE_DIR: path.join(simData, "profiles"),
      },
      { cwd: simApp, scriptPath: path.join(simBroker, "scripts", "ensure-runtime-assets.mjs") },
    );
    assert.equal(simRun.status, 0, simRun.stderr);
    const simProfiles = await loadRunnerProfiles(simData + "/profiles", await loadKeyring(path.join(simData, "keyring.json"), {}), {});
    assert.equal(simProfiles.size, 3);
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("SPI /execution/start with no parameter overrides, /execution/shards download metadata, and /v1/profiles required_evidence", async () => {
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-tpl-integration-"));
  const keyringPath = path.join(dir, "keyring.json");
  const profileDir = path.join(dir, "profiles");
  assert.equal(runScript({ BROKER_SIGNING_KEYS_PATH: keyringPath, BROKER_PROFILE_DIR: profileDir }).status, 0);

  const keyring = await loadKeyring(keyringPath, {});
  const profiles = await loadRunnerProfiles(profileDir, keyring, {});
  const config = makeTestConfig({ profileDir, signingKeysPath: keyringPath, allowSyntheticTestKeys: false });
  const client = new FakeRailwayClient();
  const store = new StateStore();
  const service = new BrokerService({ config, profiles, store, client });
  await service.init();
  const server = createBrokerServer({ service });
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });
  const base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
  const authHeaders = { authorization: `Bearer ${SERVICE_TOKEN}`, "content-type": "application/json" };

  try {
    const unit = profiles.get("unit-python")!;
    const spec = await buildSpecForProfile(unit.profile, unit.digest, "101");
    const spiBody = {
      contract_version: "1.1.0",
      identity: {
        instance_id: config.instanceId,
        run_id: spec.run_id,
        attempt: 1,
        idempotency_key: spec.idempotency_key,
      },
      deadline: { timeout_seconds: 120 },
      payload: { run_spec: spec, shard_keys: ["1/1"] },
    };
    const startRes = await fetch(`${base}/execution/start`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify(spiBody),
    });
    assert.equal(startRes.status, 200, await startRes.clone().text());
    const startJson = (await startRes.json()) as { provider_handle: string | null; state: string };
    assert.ok(startJson.provider_handle);
    const handle = startJson.provider_handle;

    const deadline = Date.now() + 5_000;
    let finalState = "";
    while (Date.now() < deadline) {
      const statusRes = await fetch(`${base}/execution/status`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({ contract_version: "1.1.0", identity: spiBody.identity, provider_handle: handle }),
      });
      assert.equal(statusRes.status, 200);
      const st = (await statusRes.json()) as { state: string; error: unknown };
      if (["succeeded", "failed", "cancelled"].includes(st.state)) {
        finalState = st.state;
        assert.equal(st.error, null);
        break;
      }
      await new Promise((r) => setTimeout(r, 10));
    }
    assert.equal(finalState, "succeeded");
    await service.waitForIdle();

    const execRes = await fetch(`${base}/v1/executions/${handle}`, { headers: { authorization: `Bearer ${SERVICE_TOKEN}` } });
    assert.equal(execRes.status, 200);
    const execBody = (await execRes.json()) as {
      execution: {
        outcome: string;
        complete: boolean;
        missing_required: string[];
        shards: Array<{
          attempts: Array<{
            outcome: string;
            exit_code: number | null;
            missing_evidence: string[];
            provenance: { runner_uid: number; destroyed: boolean } | null;
            artifacts: Array<{
              evidence_kind: string;
              sha256: string;
              size_bytes: number;
              download_path?: string;
              staged_sha256?: string;
              staged_size_bytes?: number;
            }>;
          }>;
        }>;
      };
    };
    const execution = execBody.execution;
    assert.equal(execution.outcome, "passed");
    assert.equal(execution.complete, true);
    assert.deepEqual(execution.missing_required, []);
    const attempt = execution.shards[0]!.attempts[0]!;
    assert.equal(attempt.outcome, "passed");
    assert.equal(attempt.exit_code, 0);
    assert.deepEqual(attempt.missing_evidence, []);
    assert.equal(attempt.provenance?.runner_uid, 10001);
    assert.equal(attempt.provenance?.destroyed, true);
    assert.ok(attempt.artifacts.length >= 4);
    for (const a of attempt.artifacts) {
      const bare = a.sha256.slice(7);
      assert.equal(a.download_path, `/v1/executions/${encodeURIComponent(handle)}/artifacts/${bare}`);
      assert.equal(a.staged_sha256, a.sha256);
      assert.equal(a.staged_size_bytes, a.size_bytes);
      const dl = await fetch(`${base}${a.download_path}`, {
        headers: { authorization: `Bearer ${SERVICE_TOKEN}` },
      });
      assert.equal(dl.status, 200);
      const bytes = Buffer.from(await dl.arrayBuffer());
      assert.equal(bytes.byteLength, a.staged_size_bytes);
      assert.equal(`sha256:${sha256HexOf(bytes)}`, a.staged_sha256);
    }

    const spiShards = await fetch(`${base}/execution/shards`, {
      method: "POST",
      headers: authHeaders,
      body: JSON.stringify({ contract_version: "1.1.0", identity: spiBody.identity, provider_handle: handle }),
    });
    assert.equal(spiShards.status, 200);
    const spiShardsBody = (await spiShards.json()) as {
      shards: Array<{ attempts: Array<{ artifacts: Array<{ download_path?: string }> }> }>;
    };
    assert.ok(spiShardsBody.shards[0]?.attempts[0]?.artifacts.every((a) => typeof a.download_path === "string"));

    const profRes = await fetch(`${base}/v1/profiles`, { headers: { authorization: `Bearer ${SERVICE_TOKEN}` } });
    assert.equal(profRes.status, 200);
    const profBody = (await profRes.json()) as {
      profiles: Array<Record<string, unknown> & { profile_id: string; required_evidence?: string[] }>;
    };
    assert.equal(profBody.profiles.length, 3);
    for (const item of profBody.profiles) {
      assert.deepEqual(Object.keys(item).sort(), [
        "digest",
        "egress_policy_ref",
        "image",
        "network_isolation",
        "profile_id",
        "required_evidence",
        "toolchain",
        "version",
        "workload",
      ]);
      assert.deepEqual(item.required_evidence, profiles.get(item.profile_id)?.profile.required_evidence);
    }

    // Playwright and k6 templates also compile with {} parameters and pass on realistic fake evidence.
    for (const id of ["playwright", "k6"]) {
      const p = profiles.get(id)!;
      client.enqueueScenario({
        kind: "pass",
        artifactFiles: {
          "playwright-results.json": JSON.stringify({
            stats: { expected: 1, unexpected: 0, flaky: 0, skipped: 0 },
            suites: [{ title: "pw-smoke" }],
            errors: [],
          }),
        },
      });
      const pSpec = await buildSpecForProfile(p.profile, p.digest, id === "playwright" ? "102" : "103");
      const restStart = await fetch(`${base}/v1/executions`, {
        method: "POST",
        headers: authHeaders,
        body: JSON.stringify({
          run_spec: pSpec,
          runner_profile: { profile_id: id, version: p.profile.version, digest: p.digest },
          attempt: 1,
          shards: [{ ordinal: 1, total: 1, parameters: {} }],
        }),
      });
      assert.equal(restStart.status, 202, await restStart.clone().text());
      const startedJson = (await restStart.json()) as { execution: { execution_id: string } };
      const id2 = startedJson.execution.execution_id;
      await waitForTerminal(service, id2);
      await service.waitForIdle();
      const done = await service.getExecution(id2);
      assert.equal(done.outcome, "passed", `${id} template failed on fake evidence: ${done.shards[0]?.attempts[0]?.message}`);
      assert.deepEqual(done.missing_required, []);
      const report = await service.getRunReport(id2);
      assert.equal(report.workload, id);
      assert.equal("passed" in report ? report.passed : false, true);
    }
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    await service.close();
    await rm(dir, { recursive: true, force: true });
  }
});

test("Dockerfile, entrypoint, and dockerignore static packaging contract and runtime filename guard", async () => {
  const dockerfile = await readFile(DOCKERFILE_PATH, "utf8");
  const runtimeStage = dockerfile.split(" AS runtime")[1]!;
  assert.equal((dockerfile.match(/^FROM /gm) ?? []).length, 2);
  assert.ok(!runtimeStage.includes("services/sandbox-broker/test"));
  assert.ok(!runtimeStage.includes("signing-keys.synthetic"));
  assert.ok(runtimeStage.includes("--omit=dev"));
  assert.ok(runtimeStage.includes("Forbidden synthetic key or profile material"));
  assert.ok(runtimeStage.includes("*vector*"));
  assert.ok(runtimeStage.includes("WORKDIR /app"));
  assert.ok(runtimeStage.includes("ENV BROKER_PROFILE_DIR=/data/profiles"));
  assert.ok(runtimeStage.includes("ENV BROKER_SIGNING_KEYS_PATH=/data/keyring.json"));
  assert.ok(runtimeStage.includes("COPY services/sandbox-broker/profiles/templates services/sandbox-broker/profiles/templates"));
  assert.ok(runtimeStage.includes("COPY services/sandbox-broker/scripts/ensure-runtime-assets.mjs"));
  assert.ok(runtimeStage.includes("COPY services/sandbox-broker/docker-entrypoint.sh"));
  assert.ok(runtimeStage.includes('ENTRYPOINT ["/app/services/sandbox-broker/docker-entrypoint.sh"]'));
  assert.ok(runtimeStage.includes("USER root"));
  assert.ok(dockerfile.indexOf("COPY services/sandbox-broker/profiles/templates") < dockerfile.indexOf(" AS runtime"));

  const entrypoint = await readFile(ENTRYPOINT_PATH, "utf8");
  assert.equal((await lstat(ENTRYPOINT_PATH)).mode & 0o777, 0o755);
  const shCheck = spawnSync("/bin/sh", ["-n", ENTRYPOINT_PATH], { encoding: "utf8" });
  assert.equal(shCheck.status, 0, shCheck.stderr);
  assert.ok(entrypoint.startsWith("#!/bin/sh\n"));
  assert.ok(entrypoint.includes("set -eu"));
  assert.ok(entrypoint.includes("chown 1000:1000 /data\n"));
  assert.ok(!entrypoint.includes("chown -R 1000:1000 /data"));
  assert.ok(entrypoint.includes('chown 1000:1000 "$KEYRING_PATH"'));
  assert.ok(entrypoint.includes('chown -R 1000:1000 "$PROFILE_DIR"'));
  assert.ok(entrypoint.includes("setpriv --reuid=1000 --regid=1000 --clear-groups node services/sandbox-broker/dist/src/index.js \"$@\""));
  assert.ok(entrypoint.includes("exec node services/sandbox-broker/dist/src/index.js \"$@\""));

  for (const ignorePath of [DOCKERIGNORE_PATH, path.join(BROKER_ROOT, ".dockerignore")]) {
    const lines = (await readFile(ignorePath, "utf8"))
      .split("\n")
      .map((l) => l.trim())
      .filter((l) => l.length > 0 && !l.startsWith("#") && !l.startsWith("!"));
    for (const bad of ["scripts", "scripts/", "**/scripts", "profiles", "profiles/", "profiles/**", "**/profiles/**", "docker-entrypoint.sh"]) {
      assert.ok(!lines.includes(bad), `${path.basename(ignorePath)} must not ignore ${bad}`);
    }
  }

  // Run the exact Dockerfile find guard against a simulated runtime /app tree containing our added files.
  const simDir = await mkdtemp(path.join(tmpdir(), "qaas-image-guard-"));
  try {
    const appDir = path.join(simDir, "app");
    const simBroker = path.join(appDir, "services", "sandbox-broker");
    await cp(TEMPLATES_DIR, path.join(simBroker, "profiles", "templates"), { recursive: true, dereference: true });
    await cp(path.join(BROKER_ROOT, "profiles", "runners", "v1"), path.join(simBroker, "profiles", "runners", "v1"), {
      recursive: true,
      dereference: true,
    });
    await cp(SCRIPT_PATH, path.join(simBroker, "scripts", "ensure-runtime-assets.mjs"), { dereference: true });
    await cp(ENTRYPOINT_PATH, path.join(simBroker, "docker-entrypoint.sh"), { dereference: true });
    await cp(path.join(BROKER_ROOT, "dist", "src"), path.join(simBroker, "dist", "src"), {
      recursive: true,
      dereference: true,
    });
    const findRun = spawnSync(
      "/bin/sh",
      [
        "-c",
        'find "$1" \\( -iname "*synthetic*" -o -iname "*test-only*" -o -iname "*test-vectors*" -o -iname "*vector*" \\) -print',
        "sh",
        appDir,
      ],
      { encoding: "utf8" },
    );
    assert.equal(findRun.status, 0, findRun.stderr);
    assert.equal(findRun.stdout.trim(), "", `forbidden filenames in simulated runtime tree: ${findRun.stdout}`);
  } finally {
    await rm(simDir, { recursive: true, force: true });
  }
});
