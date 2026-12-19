import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { buildBootstrapScript } from "../src/bootstrap.js";
import { buildEgressPlan } from "../src/egress.js";
import type { ResolvedEgressDestination } from "../src/egress.js";
import { shq } from "../src/bootstrap.js";

const RENDER_BEGIN = "# qaas-nft-ruleset-render-v1-begin";
const RENDER_END = "# qaas-nft-ruleset-render-v1-end";

type PlanDest = { host: string; ports: number[]; purpose: ResolvedEgressDestination["purpose"] };

function scriptFor(dests: PlanDest[]): string {
  const plan = buildEgressPlan(dests, { resolverIp: "1.1.1.1", networkIsolation: "ISOLATED" });
  return buildBootstrapScript({ plan });
}

function extractBetween(text: string, begin: string, end: string): string {
  const b = text.indexOf(begin);
  const e = text.indexOf(end);
  assert.ok(b !== -1 && e !== -1 && b < e, `missing markers ${begin} / ${end}`);
  const start = text.indexOf("\n", b) + 1;
  return text.slice(start, e).replace(/\n$/, "");
}

interface RenderRunResult {
  status: number | null;
  stdout: string;
  stderr: string;
  appliedText: string | null;
  nftFileText: string;
  nftEtcEntries: string[];
  loadedSource: string | null;
  activeValue: string | null;
  doneReached: boolean;
  calls: Array<{ args: string[]; stdin: string }>;
  nftPath: string;
  stateDir: string;
  tmpBase: string;
}

async function writeStubNft(stubBin: string): Promise<string> {
  const nftPath = path.join(stubBin, "nft");
  const source = [
    `#!${process.execPath}`,
    'import fs from "node:fs";',
    'import path from "node:path";',
    "const args = process.argv.slice(2);",
    "const stateDir = process.env.NFT_STUB_STATE;",
    "fs.mkdirSync(stateDir, { recursive: true });",
    "let stdinText = '';",
    "if (args[0] === '-f' && args[1] === '-') { try { stdinText = fs.readFileSync(0, 'utf8'); } catch { stdinText = ''; } }",
    "fs.appendFileSync(path.join(stateDir, 'calls.jsonl'), JSON.stringify({ args, stdin: stdinText }) + '\\n');",
    "if (args[0] === 'delete') process.exit(0);",
    "if (args[0] === '-f' && args[1] === '-') {",
    "  if (process.env.NFT_STUB_LOG_SUPPORTED !== '1' && stdinText.includes('log prefix')) {",
    "    process.stderr.write('Error: No such file or directory; did you mean table railway_idle in family inet?\\n');",
    "    process.exit(1);",
    "  }",
    "  process.exit(0);",
    "}",
    "if (args[0] === '-n') {",
    "  const applied = path.join(stateDir, 'applied-table.nft');",
    "  if (fs.existsSync(applied)) { process.stdout.write(fs.readFileSync(applied, 'utf8')); process.exit(0); }",
    "  process.exit(1);",
    "}",
    "if (args[0] === '-c' && args[1] === '-f') {",
    "  const fp = args[2];",
    "  const text = fs.readFileSync(fp, 'utf8');",
    "  if (process.env.NFT_STUB_FORCE_CHECK_FAIL === '1') {",
    "    process.stdout.write('NFT_CHECK_STDOUT_NOISE_MUST_NOT_LEAK\\n');",
    "    if (process.env.NFT_STUB_ERR_SIZE === 'long') process.stderr.write('X'.repeat(500) + 'TAIL_MARK\\n');",
    "    else process.stderr.write('Error: synthetic checker failure on line 17\\nsecond detail line\\n');",
    "    process.exit(2);",
    "  }",
    "  if (text.includes('log prefix') || text.includes('limit rate') || /^\\s*limit\\b/m.test(text)) {",
    "    process.stdout.write('NFT_CHECK_STDOUT_NOISE\\n');",
    "    process.stderr.write(path.basename(fp) + ':17:2-38: Error: Could not process rule: No such file or directory (limit/log kernel module missing)\\n');",
    "    process.exit(1);",
    "  }",
    "  for (const needle of ['chain output', 'hook output', 'policy drop', 'counter drop', 'metadata_v4']) {",
    "    if (!text.includes(needle)) { process.stderr.write('missing ' + needle + '\\n'); process.exit(1); }",
    "  }",
    "  const openCount = (text.match(/\\{/g) || []).length;",
    "  const closeCount = (text.match(/\\}/g) || []).length;",
    "  if (openCount !== closeCount) { process.stderr.write('unbalanced braces\\n'); process.exit(1); }",
    "  process.exit(0);",
    "}",
    "if (args[0] === '-f') {",
    "  const fp = args[1];",
    "  if (process.env.NFT_STUB_FORCE_LOAD_FAIL === '1') {",
    "    process.stdout.write('LOAD_STDOUT_NOISE\\n');",
    "    process.stderr.write('load failed synthetic nft -f error\\n');",
    "    process.exit(1);",
    "  }",
    "  fs.copyFileSync(fp, path.join(stateDir, 'applied-table.nft'));",
    "  fs.writeFileSync(path.join(stateDir, 'loaded-source.txt'), path.basename(fp));",
    "  process.exit(0);",
    "}",
    "process.stderr.write('unexpected nft args: ' + args.join(' ') + '\\n');",
    "process.exit(9);",
    "",
  ].join("\n");
  await writeFile(nftPath, source, { mode: 0o755 });
  await chmod(nftPath, 0o755);
  return nftPath;
}

async function runRenderBlock(opts: {
  dests?: PlanDest[];
  allowRows?: Record<string, string[]>;
  blockIps?: string[];
  logSupported?: boolean;
  forceCheckFail?: boolean;
  forceLoadFail?: boolean;
  longStderr?: boolean;
} = {}): Promise<RenderRunResult> {
  const dests = opts.dests ?? [];
  const script = scriptFor(dests);
  const dir = await mkdtemp(path.join(tmpdir(), "qaas-nft-fallback-r3-"));
  const stubBin = path.join(dir, "bin");
  const qaasEtc = path.join(dir, "qaas-etc");
  const stateDir = path.join(dir, "nft-state");
  await mkdir(stubBin, { recursive: true });
  await mkdir(qaasEtc, { recursive: true });
  await mkdir(stateDir, { recursive: true });
  const nftPath = await writeStubNft(stubBin);

  const allowFile = path.join(dir, "allowed-ips.txt");
  const allowRows = opts.allowRows ?? {};
  const allowContent = Object.entries(allowRows)
    .map(([host, ips]) => `${host} ${ips.join(" ")}`)
    .join("\n") + (Object.keys(allowRows).length ? "\n" : "");
  await writeFile(allowFile, allowContent, "utf8");
  const blockFile = path.join(dir, "blocked-ips.txt");
  await writeFile(blockFile, (opts.blockIps ?? []).join("\n") + ((opts.blockIps ?? []).length ? "\n" : ""), "utf8");

  const fullLines = script.split("\n");
  const trapLines = fullLines.filter(
    (l) => l === "TMP_RULESET=''" || l.startsWith("cleanup_bootstrap()") || l === "trap cleanup_bootstrap EXIT",
  );
  assert.equal(trapLines.length, 3, "expected exact TMP_RULESET cleanup function + EXIT trap lines from bootstrap");

  const renderBlock = extractBetween(script, RENDER_BEGIN, RENDER_END).replaceAll("/etc/qaas", qaasEtc);
  const activeOut = path.join(dir, "nft-active.txt");
  const doneMarker = path.join(dir, "done.marker");
  const harnessPath = path.join(dir, "harness.sh");
  const harness = [
    "#!/bin/sh",
    "set -eu",
    ...trapLines,
    `ALLOW_IPS_FILE=${shq(allowFile)}`,
    `BLOCK_IPS_FILE=${shq(blockFile)}`,
    "RESOLVER='1.1.1.1'",
    renderBlock,
    `printf '%s' "$NFT_ACTIVE" > ${shq(activeOut)}`,
    `touch ${shq(doneMarker)}`,
    "",
  ].join("\n");
  await writeFile(harnessPath, harness, { mode: 0o755 });

  const syntax = spawnSync("/bin/sh", ["-n", harnessPath], { encoding: "utf8" });
  assert.equal(syntax.status, 0, `harness sh -n failed: ${syntax.stderr}`);

  const res = spawnSync("/bin/sh", [harnessPath], {
    env: {
      PATH: `${stubBin}:/usr/bin:/bin`,
      NFT_STUB_STATE: stateDir,
      NFT_STUB_LOG_SUPPORTED: opts.logSupported === true ? "1" : "0",
      NFT_STUB_FORCE_CHECK_FAIL: opts.forceCheckFail ? "1" : "0",
      NFT_STUB_FORCE_LOAD_FAIL: opts.forceLoadFail ? "1" : "0",
      NFT_STUB_ERR_SIZE: opts.longStderr ? "long" : "normal",
    },
    encoding: "utf8",
    timeout: 12_000,
    maxBuffer: 1024 * 1024,
  });

  const readOpt = async (p: string): Promise<string | null> => {
    try {
      return await readFile(p, "utf8");
    } catch {
      return null;
    }
  };

  const callsRaw = (await readOpt(path.join(stateDir, "calls.jsonl"))) ?? "";
  const calls = callsRaw
    .trim()
    .split("\n")
    .filter(Boolean)
    .map((l) => JSON.parse(l) as { args: string[]; stdin: string });
  const nftFileText = (await readOpt(path.join(qaasEtc, "egress.nft"))) ?? "";

  return {
    status: res.status,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
    appliedText: await readOpt(path.join(stateDir, "applied-table.nft")),
    nftFileText,
    nftEtcEntries: (await readdir(qaasEtc)).sort(),
    loadedSource: await readOpt(path.join(stateDir, "loaded-source.txt")),
    activeValue: await readOpt(activeOut),
    doneReached: existsSync(doneMarker),
    calls,
    nftPath,
    stateDir,
    tmpBase: dir,
  };
}

async function cleanupRun(r: RenderRunResult): Promise<void> {
  await rm(r.tmpBase, { recursive: true, force: true });
}

test("static nft ruleset generation: rate limit before log on standalone line before counter drop, fallback sed deletes whole line, sh -n clean", async () => {
  const script = scriptFor([]);
  const syntax = spawnSync("/bin/sh", ["-n"], { input: script, encoding: "utf8" });
  assert.equal(syntax.status, 0, syntax.stderr);

  assert.ok(script.includes('printf "    limit rate 12/minute burst 24 packets log prefix \\"QAAS_EGRESS_DENY: \\"\\n"'));
  assert.ok(script.includes('/log prefix "QAAS_EGRESS_DENY: /d'));
  assert.ok(!script.includes("s/[[:space:]]*log prefix"));
  assert.ok(script.includes('nft -c -f "$TMP_RULESET" 2>&1 1>/dev/null'));
  assert.ok(script.includes("tr '[:space:]' ' '"));
  assert.ok(script.includes("cut -c1-130"));
  assert.ok(script.includes("trap cleanup_bootstrap EXIT"));

  // Verify rendered NFT_FILE line order via fallback harness capture.
  const r = await runRenderBlock({ logSupported: false });
  try {
    const lines = r.nftFileText.split("\n");
    const logIdx = lines.findIndex((l) => l.includes('log prefix "QAAS_EGRESS_DENY: "'));
    assert.ok(logIdx > 0, "log rule line present in NFT_FILE");
    assert.equal(lines[logIdx]!.trim(), 'limit rate 12/minute burst 24 packets log prefix "QAAS_EGRESS_DENY: "');
    assert.ok(lines[logIdx]!.indexOf("limit rate") < lines[logIdx]!.indexOf("log prefix"));
    assert.equal(lines[logIdx + 1]?.trim(), "counter drop", "standalone counter drop verdict line immediately follows log line");
  } finally {
    await cleanupRun(r);
  }
});

test("Railway no-nft_log fallback with empty AND multi-port/multi-IP allowed destinations loads clean counters-only ruleset, zero log/limit remnants, temp cleaned", async () => {
  const cases: Array<{ dests: PlanDest[]; allowRows: Record<string, string[]>; blockIps: string[] }> = [
    { dests: [], allowRows: {}, blockIps: [] },
    { dests: [], allowRows: {}, blockIps: ["198.51.100.50"] },
    {
      dests: [
        { host: "pypi.org", ports: [443], purpose: "package_registry" },
        { host: "files.pythonhosted.org", ports: [80, 443], purpose: "package_registry" },
      ],
      allowRows: {
        "pypi.org": ["203.0.113.11", "203.0.113.12"],
        "files.pythonhosted.org": ["203.0.113.20"],
      },
      blockIps: ["198.51.100.50", "198.51.100.51"],
    },
  ];

  for (const c of cases) {
    const r = await runRenderBlock({ ...c, logSupported: false });
    try {
      assert.equal(r.status, 0, `fallback failed stderr=${r.stderr}`);
      assert.equal(r.doneReached, true);
      assert.equal(r.activeValue, "1");
      assert.ok(r.loadedSource?.startsWith(".egress.counters."), `fallback applied TMP_RULESET, got ${r.loadedSource}`);
      assert.ok(r.appliedText);
      const applied = r.appliedText!;

      assert.ok(!applied.includes("log prefix"), "fallback applied file must contain zero log prefix");
      assert.ok(!applied.includes("limit"), "fallback applied file must contain zero limit remnants");
      assert.ok(!applied.includes("%s"), "no unexpanded printf placeholders in applied ruleset");
      assert.ok(!/^\s*limit\b/m.test(applied));

      for (const required of [
        "table inet qaas_egress",
        "chain output",
        "hook output",
        "policy drop",
        "set metadata_v4",
        "set blocked_v4",
        "set blocked_v6",
        "ct state invalid counter drop",
        "ip daddr @metadata_v4 counter drop",
        "ip6 daddr fd00:ec2::254 counter drop",
        "ip daddr @blocked_v4 counter drop",
        "ip6 daddr @blocked_v6 counter drop",
        "ip daddr 1.1.1.1 udp dport 53 counter accept",
        "ip daddr 1.1.1.1 tcp dport 53 counter accept",
        "ct state established,related counter accept",
      ]) {
        assert.ok(applied.includes(required), `fallback missing '${required}'`);
      }
      const dropLines = applied.split("\n").filter((l) => /\bcounter(?:\s+drop)?\s*$/.test(l.trim()) && l.trim().includes("drop"));
      assert.ok(dropLines.length >= 5, `expected all drop counter rules preserved, got ${dropLines.length}`);
      assert.equal(applied.trim().endsWith("counter drop") || applied.includes("    counter drop"), true);

      if (c.dests.length > 0) {
        for (const expected of [
          "ip daddr 203.0.113.11 tcp dport 443 counter accept",
          "ip daddr 203.0.113.12 tcp dport 443 counter accept",
          "ip daddr 203.0.113.20 tcp dport { 80, 443 } counter accept",
        ]) {
          assert.ok(applied.includes(expected), `allowed loop rule missing: ${expected}`);
        }
        assert.ok(applied.indexOf("ip daddr 203.0.113.11 tcp dport 443 counter accept") < applied.lastIndexOf("counter drop"));
      }
      assert.equal(r.nftEtcEntries.filter((n) => n.startsWith(".egress.counters.")).length, 0, "TMP_RULESET removed after success");
    } finally {
      await cleanupRun(r);
    }
  }
});

test("stub nft reproduces live failure on exact pre-fix sed output (orphan limit line) while new fallback passes", async () => {
  const r = await runRenderBlock({ logSupported: false });
  try {
    const nftFilePath = path.join(r.tmpBase, "qaas-etc", "egress.nft");
    const oldSed = spawnSync(
      "sed",
      ["-E", "-e", 's/[[:space:]]*log prefix "[^"]*"//g', "-e", 's/\\}[[:space:]]*\\}/}\\n}/g', nftFilePath],
      { encoding: "utf8" },
    );
    assert.equal(oldSed.status, 0);
    assert.ok(oldSed.stdout.includes("limit rate 12/minute burst 24 packets"), "old sed leaves orphan limit line");
    assert.ok(!oldSed.stdout.includes("log prefix"), "old sed removed log prefix text only");
    const oldPath = path.join(r.tmpBase, "old-broken-TMP_RULESET.nft");
    await writeFile(oldPath, oldSed.stdout, "utf8");
    const stubCheck = spawnSync(r.nftPath, ["-c", "-f", oldPath], {
      env: {
        PATH: `${path.dirname(r.nftPath)}:/usr/bin:/bin`,
        NFT_STUB_STATE: r.stateDir,
        NFT_STUB_LOG_SUPPORTED: "0",
      },
      encoding: "utf8",
      timeout: 5_000,
    });
    assert.equal(stubCheck.status, 1, "stub must reject old orphan-limit ruleset just like live nft 1.0.9 without nft_log");
    assert.ok(stubCheck.stderr.includes("Could not process rule"));
    assert.ok(stubCheck.stderr.includes("limit/log kernel module missing"));
  } finally {
    await cleanupRun(r);
  }
});

test("forced nft -c failure exits exactly 78 with bounded flattened stderr snippet (no stdout noise), survives slice(0,200), and cleans temp files", async () => {
  for (const longStderr of [false, true]) {
    const r = await runRenderBlock({ logSupported: false, forceCheckFail: true, longStderr });
    try {
      assert.equal(r.status, 78, `expected exit 78 on nft -c failure, got ${r.status}: ${r.stderr}`);
      assert.equal(r.doneReached, false);
      assert.ok(r.stderr.includes("counters-only nft ruleset failed validation"));
      assert.ok(!r.stderr.includes("NFT_CHECK_STDOUT_NOISE_MUST_NOT_LEAK"), "stdout noise must not enter captured diagnostic");
      assert.ok(r.stderr.trim().length <= 200, `diagnostic exceeds broker 200-char slice: len=${r.stderr.trim().length}`);
      assert.ok(!r.stderr.includes("TAIL_MARK"), "500-char tail must be truncated out");
      if (!longStderr) {
        assert.ok(r.stderr.includes("synthetic checker failure on line 17"));
        assert.ok(r.stderr.includes("second detail line"), "multiline stderr flattened onto one line");
      } else {
        assert.ok(r.stderr.trim().length >= 150 && r.stderr.trim().length <= 200);
      }
      // Prove broker slice(0, 200) preserves full snippet.
      assert.equal(r.stderr.slice(0, 200).trim(), r.stderr.trim());
      assert.equal(r.nftEtcEntries.filter((n) => n.startsWith(".egress.counters.")).length, 0, "TMP_RULESET cleaned on nft -c failure");
    } finally {
      await cleanupRun(r);
    }
  }
});

test("forced nft -f load failure on fallback exits 78 with bounded stderr and cleans TMP_RULESET", async () => {
  const r = await runRenderBlock({ logSupported: false, forceLoadFail: true });
  try {
    assert.equal(r.status, 78, r.stderr);
    assert.equal(r.doneReached, false);
    assert.ok(r.stderr.includes("counters-only nft ruleset load failed"));
    assert.ok(r.stderr.includes("load failed synthetic nft -f error"));
    assert.ok(!r.stderr.includes("LOAD_STDOUT_NOISE"));
    assert.ok(r.stderr.trim().length <= 200);
    assert.equal(r.nftEtcEntries.filter((n) => n.startsWith(".egress.counters.")).length, 0);
  } finally {
    await cleanupRun(r);
  }
});

test("NFT_LOG_SUPPORTED=1 branch loads original NFT_FILE with limit-before-log line and never creates TMP_RULESET", async () => {
  const r = await runRenderBlock({
    logSupported: true,
    dests: [{ host: "pypi.org", ports: [443], purpose: "package_registry" }],
    allowRows: { "pypi.org": ["203.0.113.11"] },
  });
  try {
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.doneReached, true);
    assert.equal(r.activeValue, "1");
    assert.equal(r.loadedSource, "egress.nft", "log-supported branch loads original NFT_FILE");
    assert.equal(r.appliedText, r.nftFileText);
    const lines = r.nftFileText.split("\n");
    const logIdx = lines.findIndex((l) => l.includes('log prefix "QAAS_EGRESS_DENY: "'));
    assert.ok(logIdx > 0);
    assert.ok(lines[logIdx]!.includes("limit rate 12/minute burst 24 packets log prefix"));
    assert.equal(lines[logIdx + 1]?.trim(), "counter drop");
    assert.ok(r.appliedText?.includes("ip daddr 1.1.1.1 udp dport 53 counter accept"));
    assert.ok(r.nftFileText.includes("log prefix"), "original NFT_FILE retains log rule in log-supported mode");
    assert.equal(r.nftEtcEntries.filter((n) => n.startsWith(".egress.counters.")).length, 0, "no TMP_RULESET created on log-supported branch");
  } finally {
    await cleanupRun(r);
  }
});

test("optional real host nft dry-run check when nft binary and CAP_NET_ADMIN available (skips gracefully otherwise)", async () => {
  const which = spawnSync("/bin/sh", ["-c", "command -v nft"], { encoding: "utf8" });
  const nftBin = which.stdout.trim();
  if (!nftBin || (await import("node:child_process")).spawnSync("id", ["-u"], { encoding: "utf8" }).stdout.trim() !== "0") {
    return; // nft absent or non-root on this host: hermetic stub tests above cover full matrix
  }
  const r = await runRenderBlock({
    logSupported: false,
    dests: [{ host: "pypi.org", ports: [443], purpose: "package_registry" }],
    allowRows: { "pypi.org": ["203.0.113.11"] },
  });
  try {
    const fallbackApplied = path.join(r.stateDir, "applied-table.nft");
    const check = spawnSync(nftBin, ["-c", "-f", fallbackApplied], { encoding: "utf8", timeout: 5_000 });
    if (check.status !== 0 && /operation not permitted|permission denied/i.test(check.stderr)) {
      return; // container/root without CAP_NET_ADMIN on host netns
    }
    assert.equal(check.status, 0, `real nft -c rejected fallback ruleset: ${check.stderr}`);
  } finally {
    await cleanupRun(r);
  }
});
