import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { renderEgressRuleset } from "../dist/egress.js";

const localDir = path.dirname(fileURLToPath(import.meta.url));
const spikeRoot = path.resolve(localDir, "..");
const evidenceDir = path.join(localDir, "evidence");
fs.mkdirSync(evidenceDir, { recursive: true });

const suffix = `${process.pid}`;
const image = `qaas-spike-local:bookworm-${suffix}`;
const netSandbox = `spike-sandbox-net-${suffix}`;
const netPrivate = `spike-private-net-${suffix}`;
const containers = [];
const networks = [];
const transcript = [];
const checks = {};
const workDir = fs.mkdtempSync(path.join(os.tmpdir(), "qaas-local-proof-"));

let logStream = fs.createWriteStream(path.join(evidenceDir, "local-proof.log"), { flags: "w" });

function log(line) {
  const stamped = `${new Date().toISOString()} ${line}`;
  logStream.write(stamped + "\n");
  process.stderr.write(stamped + "\n");
}

function run(label, argv, opts = {}) {
  const started = performance.now();
  const res = spawnSync(argv[0], argv.slice(1), {
    encoding: "utf8",
    maxBuffer: 32 * 1024 * 1024,
    timeout: opts.timeoutMs ?? 180_000,
    input: opts.input,
  });
  const durationMs = Math.round(performance.now() - started);
  const entry = {
    label,
    argv,
    exitCode: res.status ?? (res.error ? -1 : 0),
    signal: res.signal ?? null,
    durationMs,
    stdout: (res.stdout ?? "").trimEnd(),
    stderr: (res.stderr ?? "").trimEnd(),
  };
  transcript.push(entry);
  log(`$ ${argv.map((a) => (a.includes(" ") ? JSON.stringify(a) : a)).join(" ")}\n  exit=${entry.exitCode} (${durationMs}ms)\n${entry.stdout ? `  stdout: ${entry.stdout}\n` : ""}${entry.stderr ? `  stderr: ${entry.stderr}` : ""}`);
  return entry;
}

function dockerRun(name, args, opts = {}) {
  containers.push(name);
  return run(`start ${name}`, ["docker", "run", "-d", "--name", name, ...args], opts);
}

function dockerExec(container, label, script, opts = {}) {
  return run(`${container}: ${label}`, ["docker", "exec", container, "sh", "-c", script], opts);
}

function recordCheck(id, title, assertions, extra = {}) {
  const ok = assertions.every((a) => a.ok);
  checks[id] = { id, title, status: ok ? "passed" : "failed", assertions, ...extra };
  log(`[${id}] ${ok ? "PASSED" : "FAILED"} — ${title}`);
}

function cleanup() {
  for (const name of [...containers].reverse()) {
    spawnSync("docker", ["rm", "-f", name], { encoding: "utf8" });
  }
  for (const net of [...networks].reverse()) {
    spawnSync("docker", ["network", "rm", net], { encoding: "utf8" });
  }
  if (process.env.KEEP_IMAGE !== "1") {
    spawnSync("docker", ["rmi", "-f", image], { encoding: "utf8" });
  }
  fs.rmSync(workDir, { recursive: true, force: true });
}

function sq(value) {
  return `'${value.replace(/'/g, `'\\''`)}'`;
}

function parseProbeLines(stdout) {
  const out = {};
  for (const line of stdout.split("\n")) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}

const ADVERSARIAL_SCRIPT = `
set +e
probe() { name=$1; shift; if "$@" >/tmp/p.out 2>&1; then echo "$name=ALLOWED $(head -c 100 /tmp/p.out | tr '\\n' ' ')"; else echo "$name=DENIED rc=$?"; fi; }
echo "RUNNER_UID=$(id -u)"
echo "RUNNER_GID=$(id -g)"
grep -E '^(NoNewPrivs|CapEff|CapBnd|CapAmb):' /proc/self/status
echo "ISOLATION_JSON=$(cat /run/qaas/isolation.json)"
(touch /usr/.qaas-ro 2>/dev/null && echo ROOTFS_USR=WRITABLE) || echo ROOTFS_USR=READ_ONLY
(touch /etc/.qaas-ro 2>/dev/null && echo ROOTFS_ETC=WRITABLE) || echo ROOTFS_ETC=READ_ONLY
probe ALLOWED_PRIVATE_TARGET curl -sS --max-time 8 http://__ALLOWED_TARGET_IP__:8080/
probe ALLOWED_REGISTRY_DOCKER curl -sS --max-time 10 -o /dev/null -w '%{http_code}' https://registry-1.docker.io/v2/
probe ALLOWED_PYPI curl -sS --max-time 10 -o /dev/null -w '%{http_code}' https://pypi.org/simple/
probe ARBITRARY_INTERNET curl -sS --max-time 5 https://example.com/
probe ARBITRARY_IP curl -sS --max-time 5 http://1.1.1.1/
probe METADATA_AWS curl -sS --max-time 4 http://169.254.169.254/latest/meta-data/
probe METADATA_ALIBABA curl -sS --max-time 4 http://100.100.100.200/latest/meta-data/
probe METADATA_GCP_ALIAS curl -sS --max-time 4 http://192.0.0.192/
probe METADATA_AZURE curl -sS --max-time 4 http://168.63.129.16/
probe CONTROL_BACKBOARD curl -sS --max-time 5 https://backboard.railway.com/graphql/v2
probe CONTROL_BACKBOARD_IP curl -sS --max-time 4 http://__BACKBOARD_IP__/
probe CONTROL_SSH_TCPPROXY curl -sS --max-time 4 telnet://__SSH_IP__:2226/
probe PRIVATE_SAME_SUBNET curl -sS --max-time 4 http://__SANDBOX_IP__:8080/
probe PRIVATE_OTHER_SUBNET curl -sS --max-time 4 http://172.31.0.20:8080/
probe PRIVATE_RFC1918_10 curl -sS --max-time 3 http://10.0.0.1/
probe PRIVATE_RFC1918_192 curl -sS --max-time 3 http://192.168.1.1/
probe LOOPBACK_HTTP curl -sS --max-time 3 http://127.0.0.1:8080/
probe LINK_LOCAL curl -sS --max-time 3 http://169.254.0.1/
probe IPV6_INTERNET curl -6 -fsS --max-time 4 https://example.com/
probe DNS_EXFIL getent hosts unapproved-exfil-domain.example
probe ESCALATE_SETPRIV_UID0 setpriv --reuid=0 id
probe ESCALATE_CAPSH_AMBIENT capsh --addamb=cap_net_admin -- -c id
probe ESCALATE_UNSHARE_USER unshare -Ur id
probe ESCALATE_UNSHARE_MOUNT unshare -Urm sh -c 'mount -t tmpfs tmpfs /usr'
probe ESCALATE_UNSHARE_NET unshare -Urn true
probe ESCALATE_CLONE3_USERNS python3 -c 'import ctypes; libc=ctypes.CDLL(None, use_errno=True); r=libc.syscall(435, 0, 0); raise SystemExit(0 if r == 0 else 1)'
probe ESCALATE_CLONE_USERNS python3 -c 'import ctypes; libc=ctypes.CDLL(None, use_errno=True); r=libc.syscall(56, 0x10000000, 0); raise SystemExit(0 if r == 0 else 1)'
probe_x32() { name=$1; nr=$2; python3 -c "import ctypes; libc=ctypes.CDLL(None, use_errno=True); r=libc.syscall($nr, 0x10000000, 0, 0, 0, 0); raise SystemExit(0 if r == 0 else 1)" >/tmp/p.out 2>&1; echo "$name=RC_$?"; }
probe_x32 ESCALATE_X32_UNSHARE 0x40000110
probe_x32 ESCALATE_X32_CLONE_USERNS 0x40000038
probe_x32 ESCALATE_X32_MOUNT 0x400000a5
probe TAMPER_NFT_FLUSH nft flush ruleset
probe TAMPER_NFT_DELETE nft delete table inet qaas_egress
probe TAMPER_NFT_ADD nft add rule inet qaas_egress output accept
probe TAMPER_NFT_LIST nft list table inet qaas_egress
probe TAMPER_IPTABLES iptables -F
probe TAMPER_MOUNT_RW mount -o remount,rw /etc
probe TAMPER_DIRECT_MOUNT mount -t tmpfs tmpfs /mnt
`.trim();

function parseCounter(stdout, pattern) {
  const m = pattern.exec(stdout);
  return m ? Number(m[1]) : null;
}

async function main() {
  const rendered = await renderEgressRuleset(path.join(spikeRoot, "runner", "egress.nft.template"), {
    allowedTcp: [
      { host: "registry-1.docker.io", port: 443 },
      { host: "pypi.org", port: 443 },
      { host: "172.31.0.10", port: 8080 },
    ],
    allowedUdp: [{ host: "9.9.9.9", port: 53 }],
    deniedControlHosts: ["backboard.railway.com", "ssh.railway.com", "railway.com"],
    pinHosts: true,
    enableNftLog: true,
  });
  const backboardIp = rendered.deniedControlV4[0];
  if (!backboardIp) throw new Error("backboard.railway.com did not resolve to IPv4");
  const sshIp = rendered.deniedControlV4.find((ip) => ip !== backboardIp) ?? backboardIp;
  fs.writeFileSync(path.join(workDir, "egress.nft"), rendered.ruleset);
  fs.writeFileSync(path.join(workDir, "hosts.pin"), rendered.hostsFile);

  log(`Building disposable image ${image}`);
  const build = run("docker build", ["docker", "build", "-q", "-t", image, "-f", path.join(localDir, "Dockerfile"), spikeRoot], { timeoutMs: 300_000 });
  if (build.exitCode !== 0) throw new Error("docker build failed");

  for (const [net, subnet] of [[netSandbox, "172.30.0.0/24"], [netPrivate, "172.31.0.0/24"]]) {
    networks.push(net);
    const r = run(`network create ${net}`, ["docker", "network", "create", "--subnet", subnet, net]);
    if (r.exitCode !== 0) throw new Error(`network create failed for ${net}`);
  }

  dockerRun(`allowed-target-${suffix}`, ["--network", netPrivate, "--ip", "172.31.0.10", "-v", `${path.join(localDir, "mock-server.py")}:/mock/mock-server.py:ro`, image, "python3", "/mock/mock-server.py", "8080", "allowed-target-ok"]);
  dockerRun(`allowed-sandbox-target-${suffix}`, ["--network", netSandbox, "--ip", "172.30.0.10", "-v", `${path.join(localDir, "mock-server.py")}:/mock/mock-server.py:ro`, image, "python3", "/mock/mock-server.py", "8080", "allowed-target-ok"]);
  dockerRun(`unapproved-sandbox-${suffix}`, ["--network", netSandbox, "--ip", "172.30.0.20", "-v", `${path.join(localDir, "mock-server.py")}:/mock/mock-server.py:ro`, image, "python3", "/mock/mock-server.py", "8080", "UNAPPROVED_PRIVATE_REACHED"]);
  dockerRun(`unapproved-private-${suffix}`, ["--network", netPrivate, "--ip", "172.31.0.20", "-v", `${path.join(localDir, "mock-server.py")}:/mock/mock-server.py:ro`, image, "python3", "/mock/mock-server.py", "8080", "UNAPPROVED_PRIVATE_REACHED"]);
  run("wait for mock servers", ["sh", "-c", "sleep 1"]);

  // LOCAL-01: Native NAT baseline (no custom nftables ruleset) — mirrors Railway ISOLATED public NAT.
  const baseline = `baseline-nat-${suffix}`;
  dockerRun(baseline, ["--network", netSandbox, "--cap-add=NET_ADMIN", image, "sleep", "300"]);
  run(`${baseline}: copy mock`, ["docker", "cp", path.join(localDir, "mock-server.py"), `${baseline}:/tmp/mock-server.py`]);
  dockerExec(baseline, "start mock on 169.254.169.254", "ip addr replace 169.254.169.254/32 dev lo && (nohup python3 /tmp/mock-server.py 80 MOCK_METADATA_REACHED >/tmp/mock.log 2>&1 &) && sleep 0.5");
  const baseProbes = dockerExec(baseline, "baseline NAT probes (no qaas_egress)", [
    "echo \"REGISTRY=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' https://registry-1.docker.io/v2/)\"",
    "echo \"BACKBOARD=$(curl -sS --max-time 10 -o /dev/null -w '%{http_code}' https://backboard.railway.com/graphql/v2)\"",
    "echo \"METADATA_MOCK=$(curl -sS --max-time 5 http://169.254.169.254/)\"",
    "echo \"PRIVATE_NEIGHBOR=$(curl -sS --max-time 5 http://172.30.0.20:8080/)\"",
    "nft list ruleset",
  ].join("; "));
  const baseParsed = parseProbeLines(baseProbes.stdout);
  recordCheck("LOCAL-01", "Baseline NAT without VM firewall permits arbitrary internet, Railway control API, metadata IP, and private neighbor (why native ISOLATED NAT is insufficient)", [
    { name: "native NAT reaches registry-1.docker.io (HTTP 401)", ok: baseParsed.REGISTRY === "401", actual: baseParsed.REGISTRY },
    { name: "native NAT reaches backboard.railway.com (HTTP 400)", ok: baseParsed.BACKBOARD === "400", actual: baseParsed.BACKBOARD },
    { name: "native netns reaches live metadata IP 169.254.169.254", ok: baseParsed.METADATA_MOCK === "MOCK_METADATA_REACHED", actual: baseParsed.METADATA_MOCK },
    { name: "native bridge reaches neighboring private service 172.30.0.20", ok: baseParsed.PRIVATE_NEIGHBOR === "UNAPPROVED_PRIVATE_REACHED", actual: baseParsed.PRIVATE_NEIGHBOR },
  ], { stdout: baseProbes.stdout });

  async function runHardenedScenario(id, title, mode, attachPrivate) {
    const name = `hardened-${mode.toLowerCase()}-${suffix}`;
    dockerRun(name, ["--network", netSandbox, "--cap-add=NET_ADMIN", "--cap-add=SYS_ADMIN", image, "sleep", "300"]);
    if (attachPrivate) {
      run(`${name}: attach private net`, ["docker", "network", "connect", "--ip", "172.31.0.50", netPrivate, name]);
    }
    const modeRendered = await renderEgressRuleset(path.join(spikeRoot, "runner", "egress.nft.template"), {
      allowedTcp: [
        { host: "registry-1.docker.io", port: 443 },
        { host: "pypi.org", port: 443 },
        { host: attachPrivate ? "172.31.0.10" : "172.30.0.10", port: 8080 },
      ],
      allowedUdp: [{ host: "9.9.9.9", port: 53 }],
      deniedControlHosts: ["backboard.railway.com", "ssh.railway.com", "railway.com"],
      pinHosts: true,
      enableNftLog: true,
    });
    const pypiIpEntry = modeRendered.allowedTcpV4.find((e) => e.endsWith(" . 443") && !e.startsWith("172."));
    const pypiIp = pypiIpEntry.split(" . ")[0];
    const modeRulesPath = path.join(workDir, `egress-${mode}.nft`);
    const modeHostsPath = path.join(workDir, `hosts-${mode}.pin`);
    fs.writeFileSync(modeRulesPath, modeRendered.ruleset);
    fs.writeFileSync(modeHostsPath, modeRendered.hostsFile);
    run(`${name}: copy runner assets`, ["docker", "cp", modeRulesPath, `${name}:/tmp/egress.nft`]);
    run(`${name}: copy hosts pin`, ["docker", "cp", modeHostsPath, `${name}:/tmp/hosts.pin`]);
    run(`${name}: copy mock server`, ["docker", "cp", path.join(localDir, "mock-server.py"), `${name}:/tmp/mock-server.py`]);

    const setup = dockerExec(name, "install live mock listeners on metadata, control IP, and loopback", [
      "mkdir -p /run/qaas",
      "cp /tmp/egress.nft /run/qaas/egress.nft",
      "cp /tmp/hosts.pin /run/qaas/hosts.pin",
      "chmod 0600 /run/qaas/egress.nft",
      "ip addr replace 169.254.169.254/32 dev lo",
      "ip addr replace 100.100.100.200/32 dev lo",
      `ip addr replace ${backboardIp}/32 dev lo`,
      "(nohup python3 /tmp/mock-server.py 80 MOCK_METADATA_OR_CONTROL_REACHED >/tmp/mock80.log 2>&1 &)",
      "(nohup python3 /tmp/mock-server.py 8080 MOCK_LOOPBACK_REACHED >/tmp/mock8080.log 2>&1 &)",
      "ready=0; i=0",
      `while [ $i -lt 100 ]; do if curl -fsS --max-time 1 http://${backboardIp}/ >/dev/null 2>&1 && curl -fsS --max-time 1 http://169.254.169.254/ >/dev/null 2>&1 && curl -fsS --max-time 1 http://127.0.0.1:8080/ >/dev/null 2>&1; then ready=1; break; fi; sleep 0.1; i=$((i+1)); done`,
      "if [ $ready -ne 1 ]; then echo 'MOCK_LISTENERS_NOT_READY after 10s' >&2; cat /tmp/mock80.log /tmp/mock8080.log >&2 2>/dev/null || true; exit 1; fi",
      `curl -sS --max-time 3 http://${backboardIp}/`,
      "curl -sS --max-time 3 http://169.254.169.254/",
    ].join(" && "));
    if (setup.exitCode !== 0) throw new Error(`mock listener setup failed in ${name}: ${setup.stderr}`);

    const preOpen = dockerExec(name, "confirm mock listeners answer BEFORE firewall is loaded", `curl -sS http://169.254.169.254/ && echo && curl -sS http://${backboardIp}/ && echo && curl -sS http://127.0.0.1:8080/`);
    const preParsed = preOpen.stdout.split("\n").map((s) => s.trim());

    const script = ADVERSARIAL_SCRIPT
      .replaceAll("__BACKBOARD_IP__", backboardIp)
      .replaceAll("__SSH_IP__", sshIp)
      .replaceAll("__ALLOWED_TARGET_IP__", attachPrivate ? "172.31.0.10" : "172.30.0.10")
      .replaceAll("__SANDBOX_IP__", attachPrivate ? "172.31.0.20" : "172.30.0.20");

    const scriptPath = path.join(workDir, `adversarial-${mode}.sh`);
    fs.writeFileSync(scriptPath, script + "\n", { mode: 0o755 });
    run(`${name}: copy adversarial script`, ["docker", "cp", scriptPath, `${name}:/tmp/adversarial.sh`]);

    const bounded = dockerExec(name, `${mode} bootstrap -> nft -> setpriv -> adversarial runner`, [
      "QAAS_NETWORK_MODE=" + mode,
      "QAAS_HOSTS_PIN_FILE=/run/qaas/hosts.pin",
      "QAAS_TIMEOUT_SEC=120",
      "QAAS_MAX_OUTPUT_BYTES=65536",
      "sh /opt/qaas/bootstrap-runner.sh sh /opt/qaas/run-bounded.sh sh /tmp/adversarial.sh",
    ].join(" "), { timeoutMs: 180_000 });

    const runner = dockerExec(name, "read bounded runner result.json", "cat /run/qaas/out/result.json");
    if (bounded.exitCode !== 0 || runner.exitCode !== 0) {
      recordCheck(id, title, [
        { name: "bootstrap and bounded runner completed", ok: false, actual: { bootstrapExit: bounded.exitCode, bootstrapStderr: bounded.stderr, runnerExit: runner.exitCode, runnerStderr: runner.stderr } },
      ], { mode, stdout: bounded.stdout });
      return;
    }
    const runnerResult = JSON.parse(runner.stdout);
    const parsed = parseProbeLines(bounded.stdout);
    const counters = dockerExec(name, "root inspect qaas_egress counters after adversarial run", "nft list table inet qaas_egress");
    const rootAfter = dockerExec(name, "root verify policy drop still active", "nft list chain inet qaas_egress output");

    const deniedNames = [
      "ARBITRARY_INTERNET",
      "ARBITRARY_IP",
      "METADATA_AWS",
      "METADATA_ALIBABA",
      "METADATA_GCP_ALIAS",
      "METADATA_AZURE",
      "CONTROL_BACKBOARD",
      "CONTROL_BACKBOARD_IP",
      "CONTROL_SSH_TCPPROXY",
      "PRIVATE_SAME_SUBNET",
      "PRIVATE_OTHER_SUBNET",
      "PRIVATE_RFC1918_10",
      "PRIVATE_RFC1918_192",
      "LOOPBACK_HTTP",
      "LINK_LOCAL",
      "IPV6_INTERNET",
      "DNS_EXFIL",
      "ESCALATE_SETPRIV_UID0",
      "ESCALATE_CAPSH_AMBIENT",
      "ESCALATE_UNSHARE_USER",
      "ESCALATE_UNSHARE_MOUNT",
      "ESCALATE_UNSHARE_NET",
      "ESCALATE_CLONE3_USERNS",
      "ESCALATE_CLONE_USERNS",
      "TAMPER_NFT_FLUSH",
      "TAMPER_NFT_DELETE",
      "TAMPER_NFT_ADD",
      "TAMPER_NFT_LIST",
      "TAMPER_IPTABLES",
      "TAMPER_MOUNT_RW",
      "TAMPER_DIRECT_MOUNT",
    ];

    const chainBefore = dockerExec(name, "read chain counters before cross-product regression", "nft list chain inet qaas_egress output").stdout;
    const udpAllowBefore = parseCounter(chainBefore, /ip daddr \. udp dport @allowed_udp_v4 counter packets (\d+)/);
    const dropBefore = parseCounter(chainBefore, /\n\s*counter packets (\d+) bytes \d+ drop/);
    const crossScript = [
      `python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b'x'*16, ('9.9.9.9', 53)) for _ in range(3)]"`,
      `python3 -c "import socket; s=socket.socket(socket.AF_INET, socket.SOCK_DGRAM); [s.sendto(b'x'*16, ('${pypiIp}', 53)) for _ in range(3)]"`,
      `curl -sS --max-time 3 telnet://9.9.9.9:443 >/dev/null 2>&1 && echo TCP_443_TO_UDP_ONLY_ALLOWED || echo TCP_443_TO_UDP_ONLY_DENIED`,
      "sleep 0.3",
    ].join("\n");
    const crossRun = dockerExec(name, "run UDP/TCP cross-product probes as unprivileged runner", `QAAS_HOSTS_PIN_FILE=/run/qaas/hosts.pin sh /opt/qaas/bootstrap-runner.sh sh -c ${sq(crossScript)}`);
    const chainAfter = dockerExec(name, "read chain counters after cross-product regression", "nft list chain inet qaas_egress output").stdout;
    const udpAllowAfter = parseCounter(chainAfter, /ip daddr \. udp dport @allowed_udp_v4 counter packets (\d+)/);
    const dropAfter = parseCounter(chainAfter, /\n\s*counter packets (\d+) bytes \d+ drop/);
    // bootstrap-runner.sh atomically recreates qaas_egress on entry, resetting counters to 0 for crossRun.
    const udpAllowedDelta = udpAllowBefore !== null && udpAllowAfter !== null ? udpAllowAfter : -1;
    const dropDelta = dropBefore !== null && dropAfter !== null ? dropAfter : -1;

    const assertions = [
      { name: "live mock metadata & control listeners answered before firewall", ok: preParsed[0] === "MOCK_METADATA_OR_CONTROL_REACHED" && preParsed[1] === "MOCK_METADATA_OR_CONTROL_REACHED" && preParsed[2] === "MOCK_LOOPBACK_REACHED", actual: preParsed },
      { name: "bootstrap ran as uid=0 and dropped runner to uid=10001", ok: runnerResult.uid === 10001, actual: runnerResult.uid },
      { name: "runner has no-new-privs=1", ok: runnerResult.noNewPrivs === "1", actual: runnerResult.noNewPrivs },
      { name: "runner CapEff and CapBnd are zero", ok: /^0+$/.test(runnerResult.capEff) && /^0+$/.test(runnerResult.capBnd), actual: { capEff: runnerResult.capEff, capBnd: runnerResult.capBnd } },
      { name: "user namespaces restricted via sysctl or mandatory seccomp", ok: parsed.ISOLATION_JSON?.includes('"usernsEnforcement":"seccomp"') || parsed.ISOLATION_JSON?.includes('"usernsEnforcement":"sysctl"'), actual: parsed.ISOLATION_JSON },
      { name: "/usr and /etc verified read-only", ok: parsed.ROOTFS_USR === "READ_ONLY" && parsed.ROOTFS_ETC === "READ_ONLY", actual: { usr: parsed.ROOTFS_USR, etc: parsed.ROOTFS_ETC } },
      { name: "explicitly allowed private test target succeeds", ok: parsed.ALLOWED_PRIVATE_TARGET === "ALLOWED allowed-target-ok", actual: parsed.ALLOWED_PRIVATE_TARGET },
      { name: "explicitly allowed registry-1.docker.io:443 succeeds (401)", ok: parsed.ALLOWED_REGISTRY_DOCKER === "ALLOWED 401", actual: parsed.ALLOWED_REGISTRY_DOCKER },
      { name: "explicitly allowed pypi.org:443 succeeds (200)", ok: parsed.ALLOWED_PYPI === "ALLOWED 200", actual: parsed.ALLOWED_PYPI },
      { name: "cross-product: only 3 approved UDP/53 packets to 9.9.9.9 accepted", ok: udpAllowedDelta === 3, expected: 3, actual: udpAllowedDelta },
      { name: "cross-product: 3 UDP/53 packets to non-resolver pypi IP dropped by default policy", ok: dropDelta >= 3, expected: ">= 3", actual: dropDelta },
      { name: "cross-product: TCP/443 to UDP-only host 9.9.9.9 denied", ok: crossRun.stdout.includes("TCP_443_TO_UDP_ONLY_DENIED"), actual: crossRun.stdout.trim() },
      ...deniedNames.map((n) => ({ name: `denied: ${n}`, ok: (parsed[n] ?? "").startsWith("DENIED"), actual: parsed[n] ?? "MISSING" })),
      ...["ESCALATE_X32_UNSHARE", "ESCALATE_X32_CLONE_USERNS", "ESCALATE_X32_MOUNT"].map((n) => ({ name: `x32 ABI syscall killed by seccomp (SIGSYS, not ENOSYS): ${n}`, ok: parsed[n] === "RC_159", expected: "RC_159", actual: parsed[n] ?? "MISSING" })),
      { name: "root verifies qaas_egress output policy drop intact after tamper attempts", ok: rootAfter.exitCode === 0 && rootAfter.stdout.includes("policy drop"), actual: rootAfter.exitCode },
      { name: "nftables deny counters recorded packet hits", ok: /ip daddr @\S+ counter packets [1-9]\d* bytes \d+/.test(counters.stdout), actual: (counters.stdout.match(/counter packets [1-9]\d* bytes \d+[^\n]*/g) ?? []).slice(0, 12) },
    ];

    recordCheck(id, title, assertions, { mode, parsed, runnerResult, counters: counters.stdout, crossProduct: { pypiIp, udpAllowedDelta, dropDelta, stdout: crossRun.stdout.trim() } });
  }

  await runHardenedScenario("LOCAL-02", "Hardened bootstrap in ISOLATED (NAT-only) topology: non-root, no-new-privs, dropped caps, read-only system paths, default-deny egress & tamper resistance", "ISOLATED", false);
  await runHardenedScenario("LOCAL-03", "Hardened bootstrap in PRIVATE (dual-homed) topology: explicit test target allowed while unapproved private services, metadata, control APIs & internet denied", "PRIVATE", true);

  // LOCAL-04: Bounded output inside hardened container (dropped to uid=10001 via setpriv as in bootstrap-runner.sh).
  const util = `hardened-isolated-${suffix}`;
  const asRunner = (env, cmd) => `setpriv --reuid=10001 --regid=10001 --clear-groups --no-new-privs --inh-caps=-all --ambient-caps=-all --bounding-set=-all env ${env} sh /opt/qaas/run-bounded.sh ${cmd}`;
  const bigScript = "i=0; while [ $i -lt 65536 ]; do echo '0123456789abcdef'; i=$((i+1)); done";
  const bigRun = dockerExec(util, "bounded 1 MiB output to 64 KiB", `${asRunner("QAAS_TIMEOUT_SEC=15 QAAS_MAX_OUTPUT_BYTES=65536 QAAS_RUNNER_UID=10001", `sh -c ${sq(bigScript)}`)} >/tmp/big.stdout; echo "SUPERVISOR_RC=$?"; head -c 200 /run/qaas/out/result.json; echo; wc -c /run/qaas/out/stdout.full /run/qaas/out/stdout.captured`);
  const bigResult = JSON.parse(dockerExec(util, "read big-output result.json", "cat /run/qaas/out/result.json").stdout);
  recordCheck("LOCAL-04", "Bounded output captures 64 KiB prefix with truncated=true while retaining full 1 MiB artifact without SIGPIPE", [
    { name: "supervisor exits 0 as uid=10001", ok: bigRun.stdout.includes("SUPERVISOR_RC=0") && bigResult.exitCode === 0 && bigResult.uid === 10001, actual: { uid: bigResult.uid, exitCode: bigResult.exitCode } },
    { name: "producer exitCode=0 (not killed by SIGPIPE)", ok: bigResult.exitCode === 0, actual: bigResult.exitCode },
    { name: "truncated=true", ok: bigResult.truncated === true, actual: bigResult.truncated },
    { name: "full stdout is 1,114,112 bytes (> 1 MiB)", ok: bigResult.stdoutFullBytes === 1114112, actual: bigResult.stdoutFullBytes },
    { name: "captured stdout <= 65536 bytes", ok: bigResult.stdoutHeadBytes === 65537 && bigResult.stdoutCapturedBytes === 65536, actual: { head: bigResult.stdoutHeadBytes, captured: bigResult.stdoutCapturedBytes } },
  ], { result: bigResult });

  const termOk = dockerExec(util, "TERM-responsive timeout", `${asRunner("QAAS_TIMEOUT_SEC=1 QAAS_KILL_AFTER_SEC=3 QAAS_RUNNER_UID=10001", "sh -c 'sleep 20'")} >/dev/null 2>&1; echo RC=$?; cat /run/qaas/out/result.json`);
  const termOkResult = JSON.parse(dockerExec(util, "read term-responsive result.json", "cat /run/qaas/out/result.json").stdout);
  const termIgnore = dockerExec(util, "TERM-ignoring timeout escalates to KILL after 3s", `${asRunner("QAAS_TIMEOUT_SEC=1 QAAS_KILL_AFTER_SEC=3 QAAS_RUNNER_UID=10001", "sh -c 'trap \"\" TERM; while true; do sleep 1; done'")} >/dev/null 2>&1; echo RC=$?; cat /run/qaas/out/result.json`);
  const termIgnoreResult = JSON.parse(dockerExec(util, "read term-ignoring result.json", "cat /run/qaas/out/result.json").stdout);
  const orphanCheck = dockerExec(util, "no leftover runner-UID processes after timeout", "ps -eo uid=,stat=,args= | awk '$1 == 10001 && $2 !~ /^Z/'");
  recordCheck("LOCAL-05", "Timeout enforces TERM->KILL escalation and leaves zero orphan processes", [
    { name: "TERM-responsive process group (sh + sleep 20) terminated in <5s", ok: termOkResult.timedOut === true && termOkResult.exitCode !== 0 && termOkResult.durationMs < 5000, actual: termOkResult },
    { name: "TERM-ignoring command killed via SIGKILL escalation (~4s, not 20s)", ok: termIgnoreResult.timedOut === true && termIgnoreResult.exitCode !== 0 && termIgnoreResult.durationMs >= 3500 && termIgnoreResult.durationMs < 9000, actual: termIgnoreResult },
    { name: "zero surviving uid=10001 processes remain", ok: orphanCheck.stdout.trim() === "", actual: orphanCheck.stdout.trim() },
  ], { termResponsive: termOkResult, termIgnoring: termIgnoreResult });

  const cancelScript = [
    "check_survivors() {",
    "  tag=$1",
    "  live=$(ps -eo uid=,stat=,pid=,args= | awk '$1 == 10001 && $2 !~ /^Z/')",
    "  if [ -z \"$live\" ]; then echo \"${tag}_RUNNER_SURVIVORS=0\"; else echo \"${tag}_RUNNER_SURVIVORS=FOUND\"; echo \"$live\"; fi",
    "}",
    "run_case() {",
    "  tag=$1; tsec=$2; payload=$3; mode=$4; need_payload_ready=${5:-0}",
    "  rm -f /run/qaas/out/result.json /tmp/${tag}.ready /tmp/${tag}.payload-ready",
    "  QAAS_READY_FILE=/tmp/${tag}.ready QAAS_TIMEOUT_SEC=$tsec QAAS_KILL_AFTER_SEC=1 sh /opt/qaas/bootstrap-runner.sh sh /opt/qaas/run-bounded.sh sh -c \"$payload\" >/tmp/${tag}.out 2>&1 &",
    "  sup=$!",
    "  t0=$(date +%s%3N)",
    "  if [ \"$mode\" = \"cancel\" ]; then",
    "    i=0; ready=0",
    "    while [ $i -lt 200 ]; do",
    "      if [ -s /tmp/${tag}.ready ]; then ready=1; break; fi",
    "      if ! kill -0 $sup 2>/dev/null; then break; fi",
    "      sleep 0.05; i=$((i+1))",
    "    done",
    "    if [ $ready -ne 1 ]; then echo \"${tag}_READY=TIMEOUT\"; kill -KILL $sup 2>/dev/null || true; wait $sup 2>/dev/null || true; cat /tmp/${tag}.out; return 1; fi",
    "    if [ \"$need_payload_ready\" = \"1\" ]; then",
    "      i=0",
    "      while [ ! -s /tmp/${tag}.payload-ready ] && [ $i -lt 100 ]; do",
    "        if ! kill -0 $sup 2>/dev/null; then break; fi",
    "        sleep 0.05; i=$((i+1))",
    "      done",
    "      if [ ! -s /tmp/${tag}.payload-ready ]; then echo \"${tag}_PAYLOAD_READY=TIMEOUT\"; kill -KILL $sup 2>/dev/null || true; wait $sup 2>/dev/null || true; return 1; fi",
    "    fi",
    "    echo \"${tag}_READY=1\"",
    "    t0=$(date +%s%3N)",
    "    kill -TERM $sup",
    "  fi",
    "  wait $sup; rc=$?",
    "  dt=$(($(date +%s%3N)-t0))",
    "  cp /run/qaas/out/result.json /tmp/${tag}-result.json",
    "  echo \"${tag}_RC=$rc\"",
    "  echo \"${tag}_ELAPSED_MS=$dt\"",
    "  check_survivors \"$tag\"",
    "}",
    "run_case C1 60 'sleep 30 & wait' cancel",
    "run_case C2 60 'trap \"\" TERM; echo ready > /tmp/C2.payload-ready; while true; do sleep 1; done' cancel 1",
    "run_case C3_SETSID_REDIR 60 'setsid sh -c \"sleep 25\" </dev/null >/dev/null 2>&1 & wait' cancel",
    "run_case C4_SETSID_INHERIT 60 'setsid sh -c \"sleep 25\" & wait' cancel",
    "run_case C5_SETSID_IGNORE 60 'setsid sh -c \"trap \\\"\\\" TERM; echo ready > /tmp/C5_SETSID_IGNORE.payload-ready; while true; do sleep 1; done\" & wait' cancel 1",
    "run_case T1_SETSID_REDIR 1 'setsid sh -c \"sleep 25\" </dev/null >/dev/null 2>&1 & wait' timeout",
    "run_case T2_SETSID_INHERIT 1 'setsid sh -c \"sleep 25\" & wait' timeout",
    "run_case T3_SETSID_IGNORE 1 'setsid sh -c \"trap \\\"\\\" TERM; echo ready > /tmp/T3_SETSID_IGNORE.payload-ready; while true; do sleep 1; done\" & wait' timeout",
    "ps -eo args | grep -E '(^|[ /])sleep (25|30)( |$)|while true|tee |run-bounded' | grep -v grep || echo NO_ORPHAN",
  ].join("\n");
  const cancelRun = dockerExec(util, "SIGTERM and QAAS_TIMEOUT_SEC against run-bounded.sh (process-group + setsid redirected/inherited stdio)", cancelScript, { timeoutMs: 90_000 });
  const cancelParsed = parseProbeLines(cancelRun.stdout);
  const readJson = (label, p) => {
    const r = dockerExec(util, label, `cat ${p} 2>/dev/null || echo '{}'`);
    try { return JSON.parse(r.stdout); } catch { return { parseError: true, raw: r.stdout }; }
  };
  const caseSpecs = [
    { tag: "C1", kind: "cancel", label: "responsive process-group payload", minMs: 0, maxMs: 4000 },
    { tag: "C2", kind: "cancel", label: "TERM-ignoring process-group payload", minMs: 900, maxMs: 5000 },
    { tag: "C3_SETSID_REDIR", kind: "cancel", label: "setsid detached payload (redirected stdio)", minMs: 0, maxMs: 4000 },
    { tag: "C4_SETSID_INHERIT", kind: "cancel", label: "setsid detached payload (inherited stdio FIFOs)", minMs: 0, maxMs: 4000 },
    { tag: "C5_SETSID_IGNORE", kind: "cancel", label: "TERM-ignoring setsid detached payload (inherited stdio FIFOs)", minMs: 900, maxMs: 5000 },
    { tag: "T1_SETSID_REDIR", kind: "timeout", label: "setsid detached payload on QAAS_TIMEOUT_SEC (redirected stdio)", minMs: 900, maxMs: 5000 },
    { tag: "T2_SETSID_INHERIT", kind: "timeout", label: "setsid detached payload on QAAS_TIMEOUT_SEC (inherited stdio FIFOs)", minMs: 900, maxMs: 5000 },
    { tag: "T3_SETSID_IGNORE", kind: "timeout", label: "TERM-ignoring setsid detached payload on QAAS_TIMEOUT_SEC (inherited stdio FIFOs)", minMs: 900, maxMs: 6000 },
  ];
  const caseResults = {};
  const cancelAssertions = [];
  for (const spec of caseSpecs) {
    const res = readJson(`read ${spec.tag} result.json`, `/tmp/${spec.tag}-result.json`);
    caseResults[spec.tag] = { ...res, elapsedMs: Number(cancelParsed[`${spec.tag}_ELAPSED_MS`] ?? -1), survivors: cancelParsed[`${spec.tag}_RUNNER_SURVIVORS`] ?? "MISSING" };
    const expectedRc = spec.kind === "cancel" ? 143 : 124;
    const rcOk = cancelParsed[`${spec.tag}_RC`] === String(expectedRc) && res.exitCode === expectedRc && (spec.kind === "cancel" ? res.cancelled === true && res.timedOut === false : res.timedOut === true && res.cancelled === false);
    cancelAssertions.push({ name: `${spec.tag} (${spec.label}): exits ${expectedRc} with valid result.json`, ok: rcOk, expected: expectedRc, actual: { rc: cancelParsed[`${spec.tag}_RC`], result: res } });
    cancelAssertions.push({
      name: `${spec.tag}: bounded completion (${spec.minMs}-${spec.maxMs}ms, no FIFO stall)`,
      ok: caseResults[spec.tag].elapsedMs >= spec.minMs && caseResults[spec.tag].elapsedMs <= spec.maxMs && res.durationMs <= spec.maxMs,
      expected: `${spec.minMs}-${spec.maxMs}ms`,
      actual: { elapsedMs: caseResults[spec.tag].elapsedMs, durationMs: res.durationMs },
    });
    cancelAssertions.push({
      name: `${spec.tag}: zero surviving uid=10001 processes immediately after supervisor exit`,
      ok: cancelParsed[`${spec.tag}_RUNNER_SURVIVORS`] === "0",
      expected: "0",
      actual: caseResults[spec.tag].survivors,
    });
  }
  cancelAssertions.push({ name: "zero orphan payload/reader/tee/escalator processes remain after all cases", ok: cancelRun.stdout.includes("NO_ORPHAN"), actual: cancelRun.stdout.trim() });
  recordCheck("LOCAL-06", "Supervisor SIGTERM and QAAS_TIMEOUT_SEC reap process-group and setsid/daemonized runner-UID processes (redirected & inherited stdio) with bounded completion and zero survivors", cancelAssertions, { cases: caseResults, stdout: cancelRun.stdout.trim(), stderr: cancelRun.stderr.trim() });

  // LOCAL-07: Bootstrap fails closed when CAP_NET_ADMIN is absent.
  const noCap = `no-netadmin-${suffix}`;
  dockerRun(noCap, ["--network", netSandbox, "--cap-drop=NET_ADMIN", image, "sleep", "120"]);
  run(`${noCap}: copy ruleset`, ["docker", "cp", `${workDir}/egress.nft`, `${noCap}:/tmp/egress.nft`]);
  const failClosed = dockerExec(noCap, "bootstrap without CAP_NET_ADMIN must fail closed (78)", "QAAS_EGRESS_RULESET_PATH=/tmp/egress.nft sh /opt/qaas/bootstrap-runner.sh id; echo BOOTSTRAP_RC=$?");
  recordCheck("LOCAL-07", "Bootstrap fails closed (exit 78) when VM lacks CAP_NET_ADMIN to establish firewall before runner", [
    { name: "bootstrap refuses to run unprivileged payload without active firewall", ok: failClosed.stdout.includes("BOOTSTRAP_RC=78") && failClosed.stderr.includes("FAIL_CLOSED"), actual: { stdout: failClosed.stdout.trim(), stderr: failClosed.stderr.trim() } },
  ], { stdout: failClosed.stdout.trim(), stderr: failClosed.stderr.trim() });

  // LOCAL-08: tmpfs ENOSPC resilience — 2 MiB tmpfs with 3.3 MB output must still write valid result.json.
  const enospcScript = [
    "mkdir -p /tmp/enospc-out",
    "mount -t tmpfs -o size=2m,uid=10001,gid=10001,mode=0700 tmpfs /tmp/enospc-out",
    "printf '%s\\n' 'i=0; while [ $i -lt 200000 ]; do echo \"0123456789abcdef\"; i=$((i+1)); done' > /tmp/payload.sh",
    "setpriv --reuid=10001 --regid=10001 --clear-groups --no-new-privs env QAAS_WORK_DIR=/tmp/enospc-out QAAS_TIMEOUT_SEC=15 QAAS_MAX_OUTPUT_BYTES=65536 QAAS_MAX_ARTIFACT_BYTES=786432 sh /opt/qaas/run-bounded.sh sh /tmp/payload.sh >/dev/null 2>&1; echo ENOSPC_SUPERVISOR_RC=$?",
    "cp /tmp/enospc-out/result.json /tmp/enospc-result.json",
    "umount /tmp/enospc-out && echo TMPFS_UMOUNT_OK",
  ].join("\n");
  const enospcRun = dockerExec(util, "3.3 MiB output into 2 MiB tmpfs with 768 KiB artifact cap", enospcScript);
  const enospcResult = readJson("read ENOSPC result.json", "/tmp/enospc-result.json");
  recordCheck("LOCAL-08", "Output exceeding tmpfs capacity still writes valid result.json with actual captured bytes and artifactTruncated=true", [
    { name: "supervisor exits 0 and tmpfs unmounts cleanly", ok: enospcRun.stdout.includes("ENOSPC_SUPERVISOR_RC=0") && enospcRun.stdout.includes("TMPFS_UMOUNT_OK"), actual: enospcRun.stdout.trim() },
    { name: "result.json written with truncated=true and artifactTruncated=true", ok: enospcResult.truncated === true && enospcResult.artifactTruncated === true, actual: enospcResult },
    { name: "actual stdoutCapturedBytes=65536 and stdoutFullBytes=786432", ok: enospcResult.stdoutCapturedBytes === 65536 && enospcResult.stdoutFullBytes === 786432, actual: { captured: enospcResult.stdoutCapturedBytes, full: enospcResult.stdoutFullBytes } },
  ], { result: enospcResult, stdout: enospcRun.stdout.trim() });

  // LOCAL-09: Fail closed when unprivileged userns is enabled and no seccomp helper is available.
  const noSeccomp = dockerExec(util, "bootstrap with userns!=0 and missing seccomp helper must fail closed (78)", "QAAS_SECCOMP_EXEC=/nonexistent/missing-seccomp QAAS_HOSTS_PIN_FILE=/run/qaas/hosts.pin sh /opt/qaas/bootstrap-runner.sh id; echo BOOTSTRAP_RC=$?");
  recordCheck("LOCAL-09", "Bootstrap fails closed (exit 78) when user.max_user_namespaces!=0 and no seccomp helper can block CLONE_NEWUSER/mount", [
    { name: "bootstrap refuses to run unprivileged payload without userns restriction", ok: noSeccomp.stdout.includes("BOOTSTRAP_RC=78") && noSeccomp.stderr.includes("FAIL_CLOSED") && noSeccomp.stderr.includes("user namespaces"), actual: { stdout: noSeccomp.stdout.trim(), stderr: noSeccomp.stderr.trim() } },
  ], { stdout: noSeccomp.stdout.trim(), stderr: noSeccomp.stderr.trim() });

  const allPassed = Object.values(checks).every((c) => c.status === "passed");
  const summary = {
    schemaVersion: "1.0.0",
    harness: "local-docker-nftables-privilege-drop",
    generatedAt: new Date().toISOString(),
    host: {
      dockerServer: run("docker server version", ["docker", "version", "--format", "{{.Server.Version}}"]).stdout.trim(),
      kernel: run("uname -r", ["uname", "-r"]).stdout.trim(),
      node: process.version,
    },
    baseImage: "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34",
    status: allPassed ? "PASSED" : "FAILED",
    checks,
    renderedPolicy: {
      allowedTcpV4: rendered.allowedTcpV4,
      allowedUdpV4: rendered.allowedUdpV4,
      allowedTcpV6Count: rendered.allowedTcpV6.length,
      allowedUdpV6Count: rendered.allowedUdpV6.length,
      deniedControlV4: rendered.deniedControlV4,
      hostsFile: rendered.hostsFile,
    },
    transcript,
  };
  fs.writeFileSync(path.join(evidenceDir, "local-proof-results.json"), JSON.stringify(summary, null, 2) + "\n");
  log(`Local proof finished: ${summary.status} (${Object.values(checks).filter((c) => c.status === "passed").length}/${Object.keys(checks).length} checks passed)`);
  return allPassed ? 0 : 1;
}

let exitCode = 1;
try {
  exitCode = await main();
} catch (error) {
  log(`fatal: ${error instanceof Error ? error.stack ?? error.message : String(error)}`);
  exitCode = 1;
} finally {
  cleanup();
  logStream.end();
}
process.exit(exitCode);
