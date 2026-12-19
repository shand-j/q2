#!/usr/bin/env node
import { randomBytes } from "node:crypto";
import { constants, existsSync } from "node:fs";
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  link,
  rename,
  unlink,
} from "node:fs/promises";
import path from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import { loadKeyring, parseKeyring } from "../dist/src/keyring.js";
import {
  loadRunnerProfiles,
  parseRunnerProfile,
  signRunnerProfile,
  verifyRunnerProfile,
} from "../dist/src/profiles.js";

const STRICT_KEY_OPTIONS = Object.freeze({ allowSyntheticTestKeys: false });
const REPEATED_BYTE_SECRET = /^([0-9a-f]{2})\1{31}$/;
const HEX_64 = /^[0-9a-f]{64}$/;

function defaultTemplatesDir() {
  const local = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../profiles/templates");
  if (existsSync(local)) return local;
  return "/app/services/sandbox-broker/profiles/templates";
}

function safeFailureText(error) {
  const raw = error instanceof Error ? error.message : String(error);
  return raw.replace(/[0-9a-f]{64}/gi, "[REDACTED_HEX]").slice(0, 300);
}

async function syncDir(dir) {
  const handle = await open(dir, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function writeAtomic(targetPath, content, mode) {
  const dir = path.dirname(targetPath);
  const tmpPath = path.join(dir, `.assets-${randomBytes(12).toString("hex")}.tmp`);
  let handle;
  try {
    handle = await open(
      tmpPath,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      mode,
    );
    await handle.writeFile(content, "utf8");
    await handle.chmod(mode);
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(tmpPath, targetPath);
    await syncDir(dir);
  } catch (error) {
    if (handle) await handle.close().catch(() => undefined);
    await unlink(tmpPath).catch(() => undefined);
    throw error;
  }
}

async function ensureSecureDir(dir, mode = 0o700) {
  await mkdir(dir, { recursive: true, mode });
  const info = await lstat(dir);
  if (info.isSymbolicLink() || !info.isDirectory()) {
    throw new Error(`Directory path is not a non-symlink directory: ${path.basename(dir)}`);
  }
  await chmod(dir, mode);
}

function generateKeyringDocument() {
  for (let attempt = 0; attempt < 16; attempt += 1) {
    const secretHex = randomBytes(32).toString("hex");
    if (secretHex === "0".repeat(64) || REPEATED_BYTE_SECRET.test(secretHex)) continue;
    const keyId = `hmac_${randomBytes(16).toString("hex")}`;
    const keyringId = `kr_${randomBytes(12).toString("hex")}`;
    const doc = {
      schema_version: "1.0.0",
      keyring_id: keyringId,
      test_only: false,
      warning: "Instance-local HMAC-SHA256 profile signing keyring. Generated at runtime; keep confidential.",
      keys: [
        {
          key_id: keyId,
          algorithm: "HMAC-SHA256",
          test_only: false,
          secret_hex: secretHex,
          description: "Runtime-generated 256-bit HMAC-SHA256 profile signing key",
        },
      ],
    };
    parseKeyring(doc, STRICT_KEY_OPTIONS);
    return doc;
  }
  throw new Error("Failed to generate non-degenerate random HMAC key material");
}

async function createNewKeyringExclusive(keyringPath, keyringDir) {
  const doc = generateKeyringDocument();
  const tmpPath = path.join(keyringDir, `.keyring-${randomBytes(12).toString("hex")}.tmp`);
  let handle;
  try {
    handle = await open(
      tmpPath,
      constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW,
      0o400,
    );
    await handle.writeFile(`${JSON.stringify(doc, null, 2)}\n`, "utf8");
    await handle.chmod(0o400);
    await handle.sync();
    await handle.close();
    handle = null;
    try {
      await link(tmpPath, keyringPath);
    } catch (error) {
      if (error && typeof error === "object" && error.code === "EEXIST") {
        await unlink(tmpPath).catch(() => undefined);
        return false;
      }
      throw error;
    }
    await unlink(tmpPath);
    await syncDir(keyringDir);
    return true;
  } catch (error) {
    if (handle) await handle.close().catch(() => undefined);
    await unlink(tmpPath).catch(() => undefined);
    throw error;
  }
}

function pickSigningKey(keyring) {
  const keys = [...keyring.keys.values()]
    .filter((k) => k.testOnly === false)
    .sort((a, b) => (a.keyId < b.keyId ? -1 : a.keyId > b.keyId ? 1 : 0));
  if (keys.length === 0) {
    throw new Error("Keyring contains no non-test HMAC-SHA256 signing key");
  }
  return keys[0];
}

export async function ensureRuntimeAssets(options = {}) {
  const previousUmask = process.umask(0o077);
  try {
    const keyringPath = path.resolve(
      options.keyringPath ?? process.env.BROKER_SIGNING_KEYS_PATH ?? "/data/keyring.json",
    );
    const profileDir = path.resolve(
      options.profileDir ?? process.env.BROKER_PROFILE_DIR ?? "/data/profiles",
    );
    const templatesDir = path.resolve(
      options.templatesDir ??
        process.env.BROKER_PROFILE_TEMPLATES_DIR ??
        defaultTemplatesDir(),
    );

    if (/synthetic|test[-_]?only/i.test(path.basename(keyringPath))) {
      throw new Error("Keyring filename must not reference synthetic or test-only material");
    }

    const keyringDir = path.dirname(keyringPath);
    await ensureSecureDir(keyringDir, 0o700);

    let keyring;
    let keyringCreated = false;
    let keyringStat;
    try {
      keyringStat = await lstat(keyringPath);
    } catch (error) {
      if (!error || typeof error !== "object" || error.code !== "ENOENT") throw error;
      keyringStat = null;
    }

    if (keyringStat) {
      if (keyringStat.isSymbolicLink() || !keyringStat.isFile()) {
        throw new Error("Existing keyring path is not a regular non-symlink file");
      }
      keyring = await loadKeyring(keyringPath, STRICT_KEY_OPTIONS);
      await chmod(keyringPath, 0o400);
    } else {
      const created = await createNewKeyringExclusive(keyringPath, keyringDir);
      keyringCreated = created;
      keyring = await loadKeyring(keyringPath, STRICT_KEY_OPTIONS);
      await chmod(keyringPath, 0o400);
      if (keyringCreated) await syncDir(keyringDir);
    }

    const finalKeyringStat = await lstat(keyringPath);
    if (finalKeyringStat.isSymbolicLink() || !finalKeyringStat.isFile() || (finalKeyringStat.mode & 0o777) !== 0o400) {
      throw new Error("Keyring file must be a regular non-symlink file with mode 0400");
    }

    await ensureSecureDir(profileDir, 0o700);

    const templateFiles = (await readdir(templatesDir))
      .filter((name) => name.endsWith(".json") && !name.startsWith("signing-keys"))
      .sort();
    if (templateFiles.length === 0) {
      throw new Error("No base profile template .json files found");
    }

    const templates = [];
    const seenIds = new Set();
    for (const name of templateFiles) {
      const raw = JSON.parse(await readFile(path.join(templatesDir, name), "utf8"));
      if (raw && typeof raw === "object" && "signature" in raw) {
        throw new Error(`Base profile template ${name} must be unsigned`);
      }
      const parsed = parseRunnerProfile(raw);
      for (const [paramName, spec] of Object.entries(parsed.parameters)) {
        if (spec.default === undefined) {
          throw new Error(`Template ${parsed.profile_id} parameter ${paramName} lacks a default`);
        }
      }
      if (seenIds.has(parsed.profile_id)) {
        throw new Error(`Duplicate base template profile_id ${parsed.profile_id}`);
      }
      seenIds.add(parsed.profile_id);
      templates.push(parsed);
    }

    const key = pickSigningKey(keyring);
    let written = 0;
    let skipped = 0;

    for (const template of templates) {
      const signed = signRunnerProfile(template, key);
      const verified = verifyRunnerProfile(signed, keyring, STRICT_KEY_OPTIONS);
      const targetPath = path.join(profileDir, `${verified.profile.profile_id}.json`);

      let existingRawText = null;
      try {
        const existingStat = await lstat(targetPath);
        if (!existingStat.isSymbolicLink() && existingStat.isFile()) {
          existingRawText = await readFile(targetPath, "utf8");
        }
      } catch (error) {
        if (!error || typeof error !== "object" || error.code !== "ENOENT") throw error;
      }

      if (existingRawText !== null) {
        try {
          const existingParsed = JSON.parse(existingRawText);
          const existingVerified = verifyRunnerProfile(existingParsed, keyring, STRICT_KEY_OPTIONS);
          const keyId = existingParsed?.signature?.key_id;
          if (
            typeof keyId === "string" &&
            keyring.keys.has(keyId) &&
            existingVerified.digest === verified.digest
          ) {
            await chmod(targetPath, 0o600);
            skipped += 1;
            continue;
          }
        } catch {
          // Stale, wrong-key, or corrupted profile at a template-owned filename: atomically re-sign below.
        }
      }

      await writeAtomic(targetPath, `${JSON.stringify(signed, null, 2)}\n`, 0o600);
      await chmod(targetPath, 0o600);
      written += 1;
    }

    // Full directory verification: rejects any foreign invalid/duplicate .json or bad signature before broker start.
    const reloadedKeyring = await loadKeyring(keyringPath, STRICT_KEY_OPTIONS);
    const loadedProfiles = await loadRunnerProfiles(profileDir, reloadedKeyring, STRICT_KEY_OPTIONS);

    return {
      ok: true,
      keyring_created: keyringCreated,
      profiles_written: written,
      profiles_skipped: skipped,
      profile_count: loadedProfiles.size,
      profile_ids: [...loadedProfiles.keys()].sort(),
      keyring_basename: path.basename(keyringPath),
      profile_dir_basename: path.basename(profileDir),
    };
  } finally {
    process.umask(previousUmask);
  }
}

const isDirectRun =
  process.argv[1] !== undefined && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isDirectRun) {
  ensureRuntimeAssets()
    .then((summary) => {
      process.stdout.write(`${JSON.stringify({ event: "broker_runtime_assets_ready", ...summary })}\n`);
    })
    .catch((error) => {
      process.stderr.write(`ensure-runtime-assets: ${safeFailureText(error)}\n`);
      process.exitCode = 1;
    });
}
