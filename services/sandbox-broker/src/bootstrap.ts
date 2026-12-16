import { computeEgressPolicyDigest, type EgressPlan } from "./egress.js";
import { BrokerError } from "./errors.js";

export const RUNNER_UID = 10001;
export const RUNNER_GID = 10001;
export const RUNNER_USER = "qaas-runner";
export const RUNNER_HOME = "/home/qaas-runner";
export const LAUNCHER_PATH = "/etc/qaas/runner-launch.sh";

export function shq(value: string | number | boolean): string {
  const text = String(value);
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

export interface BootstrapOptions {
  plan: EgressPlan;
}

export function buildBootstrapScript(options: BootstrapOptions): string {
  const { plan } = options;
  const policyDigest = computeEgressPolicyDigest(plan);
  const allowedHosts = plan.allowedDestinations.map((d) => d.host);
  const lines: string[] = [
    "#!/bin/sh",
    "# qaas-bootstrap-v1",
    "set -eu",
    'if [ "$(id -u)" != "0" ]; then',
    '  echo "qaas-bootstrap: root is required for firewall and user setup" >&2',
    "  exit 77",
    "fi",
    "export DEBIAN_FRONTEND=noninteractive",
    "need_tools=0",
    'if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then need_tools=1; fi',
    'if ! command -v setpriv >/dev/null 2>&1; then need_tools=1; fi',
    'if ! command -v getent >/dev/null 2>&1 || ! command -v awk >/dev/null 2>&1; then need_tools=1; fi',
    'if [ "$need_tools" = "1" ]; then',
    "  if command -v apt-get >/dev/null 2>&1; then",
    "    apt-get update -qq",
    "    apt-get install -y --no-install-recommends nftables iptables util-linux libc-bin ca-certificates iproute2 >/dev/null",
    "  elif command -v apk >/dev/null 2>&1; then",
    "    apk add --no-cache nftables iptables util-linux busybox-extras ca-certificates iproute2 >/dev/null",
    "  elif command -v dnf >/dev/null 2>&1; then",
    "    dnf install -y -q nftables iptables util-linux glibc-common ca-certificates iproute >/dev/null",
    "  else",
    '    echo "qaas-bootstrap: unsupported package manager" >&2',
    "    exit 78",
    "  fi",
    "fi",
    'if ! command -v nft >/dev/null 2>&1 && ! command -v iptables >/dev/null 2>&1; then',
    '  echo "qaas-bootstrap: no packet filter available; refusing to run without default-deny egress" >&2',
    "  exit 78",
    "fi",
    'if ! command -v setpriv >/dev/null 2>&1; then',
    '  echo "qaas-bootstrap: setpriv is required to drop privileges; refusing to run as root" >&2',
    "  exit 78",
    "fi",
    "mkdir -p /etc/qaas /qaas/work /qaas/out",
    "chmod 0755 /etc/qaas",
    "if ! grep -q '# qaas-sinkhole-v1' /etc/hosts 2>/dev/null; then",
    `  for blocked in ${plan.blockedHosts.map(shq).join(" ")}; do`,
    '    printf "0.0.0.0 %s\\n:: %s # qaas-sinkhole-v1\\n" "$blocked" "$blocked" >> /etc/hosts',
    "  done",
    "fi",
    `RESOLVER=${shq(plan.resolverIp)}`,
    'printf "nameserver %s\\noptions ndots:1 timeout:3 attempts:2\\n" "$RESOLVER" > /etc/resolv.conf',
    `ALLOWED_HOSTS=${shq(allowedHosts.join(" "))}`,
    `BLOCKED_HOSTS=${shq(plan.blockedHosts.join(" "))}`,
    `BLOCKED_V4=${shq(plan.blockedCidrsV4.join(" "))}`,
    "ALLOW_IPS_FILE=/etc/qaas/allowed-ips.txt",
    "BLOCK_IPS_FILE=/etc/qaas/blocked-ips.txt",
    ': > "$ALLOW_IPS_FILE"',
    ': > "$BLOCK_IPS_FILE"',
    "ipv4_in_cidr() {",
    '  awk -v ip="$1" -v cidr="$2" \'BEGIN {',
    '    split(cidr, parts, "/"); split(parts[1], b, "."); split(ip, i, ".");',
    '    p = parts[2] + 0; if (p == 0) { exit 0 }',
    '    mask = 0; for (k = 0; k < 32; k++) { mask = mask * 2 + (k < p ? 1 : 0) }',
    '    bi = (b[1]*16777216 + b[2]*65536 + b[3]*256 + b[4]) * 1;',
    '    ii = (i[1]*16777216 + i[2]*65536 + i[3]*256 + i[4]) * 1;',
    '    bits = 4294967296; base = int(bi / bits * 4294967296);',
    '    shift = 32 - p;',
    '    if (int(bi / (2 ^ shift)) == int(ii / (2 ^ shift))) exit 0; else exit 1;',
    "  }'",
    "}",
    "is_blocked_ip() {",
    '  for cidr in $BLOCKED_V4; do',
    '    if ipv4_in_cidr "$1" "$cidr"; then return 0; fi',
    "  done",
    "  return 1",
    "}",
    "for host in $BLOCKED_HOSTS; do",
    '  getent ahostsv4 "$host" 2>/dev/null | awk \'{print $1}\' | sort -u >> "$BLOCK_IPS_FILE" || true',
    "done",
    "for host in $ALLOWED_HOSTS; do",
    '  ips="$(getent ahostsv4 "$host" 2>/dev/null | awk \'{print $1}\' | sort -u | tr \'\\n\' \' \' || true)"',
    '  if [ -z "$ips" ]; then',
    '    echo "qaas-bootstrap: failed to resolve approved host $host" >&2',
    "    exit 79",
    "  fi",
    '  for ip in $ips; do',
    '    if is_blocked_ip "$ip"; then',
    '      echo "qaas-bootstrap: approved host $host resolved to forbidden address $ip" >&2',
    "      exit 79",
    "    fi",
    "  done",
    '  printf "%s %s\\n" "$host" "$ips" >> "$ALLOW_IPS_FILE"',
    "done",
    "chmod 0644 \"$ALLOW_IPS_FILE\" \"$BLOCK_IPS_FILE\"",
    'NFT_FILE=/etc/qaas/egress.nft',
    "{",
    '  printf "table inet qaas_egress {\\n"',
    '  printf "  set blocked_v4 { type ipv4_addr; flags interval; auto-merge; elements = { "',
    `  printf "%s" ${shq(plan.blockedCidrsV4.join(", "))}`,
    '  if [ -s "$BLOCK_IPS_FILE" ]; then',
    '    printf ", "',
    "    awk '{printf \"%s, \", $1}' \"$BLOCK_IPS_FILE\"",
    "  fi",
    '  printf " }; }\\n"',
    '  printf "  set blocked_v6 { type ipv6_addr; flags interval; auto-merge; elements = { %s }; }\\n" ' +
      shq(plan.blockedCidrsV6.join(", ")),
    '  printf "  chain output {\\n"',
    '  printf "    type filter hook output priority 0; policy drop;\\n"',
    '  printf "    oifname \\"lo\\" counter accept\\n"',
    '  printf "    ct state established,related counter accept\\n"',
    '  printf "    ct state invalid counter drop\\n"',
    '  printf "    ip daddr @blocked_v4 counter drop\\n"',
    '  printf "    ip6 daddr @blocked_v6 counter drop\\n"',
    '  printf "    ip daddr %s udp dport 53 counter accept\\n" "$RESOLVER"',
    '  printf "    ip daddr %s tcp dport 53 counter accept\\n" "$RESOLVER"',
  ];

  for (const dest of plan.allowedDestinations) {
    const portExpr = dest.ports.length === 1 ? String(dest.ports[0]) : `{ ${dest.ports.join(", ")} }`;
    lines.push(
      `  awk -v h=${shq(dest.host)} '$1 == h { for (i = 2; i <= NF; i++) print $i }' "$ALLOW_IPS_FILE" | while read -r ip; do`,
      `    printf "    ip daddr %%s tcp dport %s counter accept\\n" "$ip"`,
      "  done",
    );
  }

  lines.push(
    '  printf "    log prefix \\"QAAS_EGRESS_DENY: \\" limit rate 12/minute burst 24 packets\\n"',
    '  printf "    counter drop\\n"',
    '  printf "  }\\n"',
    '  printf "  chain forward { type filter hook forward priority 0; policy drop; }\\n"',
    '  printf "}\\n"',
    '} > "$NFT_FILE"',
    "chmod 0644 \"$NFT_FILE\"",
    'if command -v nft >/dev/null 2>&1; then',
    '  nft delete table inet qaas_egress 2>/dev/null || true',
    '  nft -f "$NFT_FILE"',
    "  NFT_ACTIVE=1",
    "else",
    "  NFT_ACTIVE=0",
    "  iptables -F OUTPUT",
    "  iptables -P OUTPUT DROP",
    "  iptables -P FORWARD DROP",
    "  iptables -A OUTPUT -o lo -j ACCEPT",
    "  iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT",
    "  iptables -A OUTPUT -m conntrack --ctstate INVALID -j DROP",
    '  awk \'{print $1}\' "$BLOCK_IPS_FILE" | while read -r ip; do iptables -A OUTPUT -d "$ip" -j DROP; done',
  );
  for (const cidr of plan.blockedCidrsV4) {
    lines.push(`  iptables -A OUTPUT -d ${shq(cidr)} -j DROP`);
  }
  lines.push(
    '  iptables -A OUTPUT -d "$RESOLVER" -p udp --dport 53 -j ACCEPT',
    '  iptables -A OUTPUT -d "$RESOLVER" -p tcp --dport 53 -j ACCEPT',
  );
  for (const dest of plan.allowedDestinations) {
    const ports = dest.ports.join(",");
    lines.push(
      `  awk -v h=${shq(dest.host)} '$1 == h { for (i = 2; i <= NF; i++) print $i }' "$ALLOW_IPS_FILE" | while read -r ip; do`,
      `    iptables -A OUTPUT -d "$ip" -p tcp -m multiport --dports ${shq(ports)} -j ACCEPT`,
      "  done",
    );
  }
  lines.push(
    '  iptables -A OUTPUT -m limit --limit 12/minute --limit-burst 24 -j LOG --log-prefix "QAAS_EGRESS_DENY: "',
    "  iptables -A OUTPUT -j DROP",
    "  ip6tables -F OUTPUT 2>/dev/null || true",
    "  ip6tables -P OUTPUT DROP 2>/dev/null || true",
    "  ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true",
    "  ip6tables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true",
    "  ip6tables -A OUTPUT -j DROP 2>/dev/null || true",
    "fi",
    `if ! getent group ${RUNNER_GID} >/dev/null 2>&1; then`,
    "  if command -v groupadd >/dev/null 2>&1; then",
    `    groupadd -g ${RUNNER_GID} ${RUNNER_USER}`,
    "  else",
    `    addgroup -g ${RUNNER_GID} ${RUNNER_USER}`,
    "  fi",
    "fi",
    `if ! id -u ${RUNNER_USER} >/dev/null 2>&1; then`,
    "  if command -v useradd >/dev/null 2>&1; then",
    `    useradd -u ${RUNNER_UID} -g ${RUNNER_GID} -m -d ${RUNNER_HOME} -s /usr/sbin/nologin ${RUNNER_USER}`,
    "  else",
    `    adduser -D -H -u ${RUNNER_UID} -G ${RUNNER_USER} -h ${RUNNER_HOME} -s /sbin/nologin ${RUNNER_USER}`,
    "  fi",
    "fi",
    `chown -R ${RUNNER_UID}:${RUNNER_GID} /qaas ${RUNNER_HOME}`,
    "chmod 0755 /qaas /qaas/work",
    "chmod 0700 /qaas/out",
    "rm -f /qaas/out/result.json /qaas/out/runner-started.json /qaas/out/runner-identity /qaas/out/stdout.log /qaas/out/stderr.log",
    `LAUNCHER=${shq(LAUNCHER_PATH)}`,
    "cat > \"$LAUNCHER\" <<'QAAS_LAUNCHER_EOF'",
    "#!/bin/sh",
    "# qaas-runner-launcher-v1",
    "set -eu",
    'if [ "$(id -u)" = "0" ]; then',
    `  exec setpriv --reuid=${RUNNER_UID} --regid=${RUNNER_GID} --clear-groups --no-new-privs --bounding-set=-all "$0" --dropped "$@"`,
    "fi",
    'if [ "${1:-}" != "--dropped" ]; then',
    '  echo "qaas-launcher: expected --dropped marker" >&2',
    "  exit 78",
    "fi",
    "shift",
    'if [ "$(id -u)" = "0" ] || [ "$(id -g)" = "0" ]; then',
    '  echo "qaas-launcher: privilege drop verification failed" >&2',
    "  exit 78",
    "fi",
    'printf "%s %s\\n" "$(id -u)" "$(id -g)" > /qaas/out/runner-identity',
    'exec env -i "$@"',
    "QAAS_LAUNCHER_EOF",
    'chown 0:0 "$LAUNCHER"',
    'chmod 0755 "$LAUNCHER"',
    "NFT_ACTIVE_VALUE=\"$NFT_ACTIVE\"",
    'RULESET_SHA="$(sha256sum "$NFT_FILE" 2>/dev/null | awk \'{print $1}\' || shasum -a 256 "$NFT_FILE" | awk \'{print $1}\')"',
    "{",
    '  printf "{\\"policy_sha256\\":\\"%s\\",\\"ruleset_sha256\\":\\"sha256:%s\\",\\"nft_active\\":%s,\\"default_policy\\":\\"drop\\",\\"runner_uid\\":%s,\\"runner_gid\\":%s,\\"applied_at\\":\\"%s\\"}\\n" ' +
      `${shq(policyDigest)} "$RULESET_SHA" "$NFT_ACTIVE_VALUE" ${RUNNER_UID} ${RUNNER_GID} "$(date -u +%Y-%m-%dT%H:%M:%SZ)"`,
    '} > /etc/qaas/egress-proof.json.tmp',
    "mv /etc/qaas/egress-proof.json.tmp /etc/qaas/egress-proof.json",
    "chmod 0644 /etc/qaas/egress-proof.json",
    'echo "qaas-bootstrap: ok uid=$(id -u) policy=' + policyDigest + '"',
    "",
  );
  return lines.join("\n");
}

export interface RunnerExecOptions {
  argv: string[];
  cwd: string;
  env: Record<string, string>;
  baseEnv: Record<string, string>;
  maxReplayBytes: number;
  sessionName: string;
}

const FORBIDDEN_RUNNER_ENV = /^(RAILWAY_|AWS_|GOOGLE_|AZURE_|DOCKER_|KUBERNETES_|QAAS_SIGNING_)/i;

export function buildRunnerExecCommand(options: RunnerExecOptions): string {
  const mergedEnv: Record<string, string> = {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: RUNNER_HOME,
    USER: RUNNER_USER,
    LOGNAME: RUNNER_USER,
    SHELL: "/bin/sh",
    ...options.baseEnv,
    ...options.env,
  };
  for (const [key, value] of Object.entries(mergedEnv)) {
    if (!/^[A-Z][A-Z0-9_]*$/.test(key) || FORBIDDEN_RUNNER_ENV.test(key)) {
      throw new BrokerError("POLICY_REJECTED", `Forbidden environment variable in runner: ${key}`);
    }
    if (/^[A-Z0-9_]*(TOKEN|SECRET|PASSWORD|PRIVATE_KEY|CREDENTIAL)[A-Z0-9_]*$/.test(key)) {
      if (!/^(secret|vault|env-ref):\/\//.test(value) && !key.endsWith("_REF")) {
        throw new BrokerError(
          "PLAINTEXT_CREDENTIAL",
          `Plaintext credential environment variable ${key} is forbidden in runner`,
        );
      }
    }
  }
  const maxReplay = Math.max(4096, Math.min(options.maxReplayBytes, 16 * 1024 * 1024));
  const envArgs = Object.entries(mergedEnv).map(([k, v]) => shq(`${k}=${v}`));
  const argv = options.argv.map(shq);
  return [
    "#!/bin/sh",
    "# qaas-runner-exec-v1",
    "set -u",
    "rm -f /qaas/out/runner-identity /qaas/out/result.json /qaas/out/runner-started.json",
    `SESSION_NAME=${shq(options.sessionName)}`,
    'START_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
    'printf \'{"schema_version":"1.0.0","session_name":"%s","started_at":"%s"}\\n\' "$SESSION_NAME" "$START_TS" > /qaas/out/.runner-started.tmp',
    "mv /qaas/out/.runner-started.tmp /qaas/out/runner-started.json",
    `cd ${shq(options.cwd)} || exit 79`,
    "set +e",
    `${shq(LAUNCHER_PATH)} env -i ${envArgs.join(" ")} ${argv.join(" ")} > /qaas/out/stdout.log 2> /qaas/out/stderr.log`,
    "RC=$?",
    "set -e",
    'END_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
    `head -c ${maxReplay} /qaas/out/stdout.log`,
    `head -c ${maxReplay} /qaas/out/stderr.log >&2`,
    'IDENTITY="$(cat /qaas/out/runner-identity 2>/dev/null || printf "missing missing")"',
    'RUN_UID="$(printf "%s" "$IDENTITY" | awk \'{print $1}\')"',
    'RUN_GID="$(printf "%s" "$IDENTITY" | awk \'{print $2}\')"',
    'case "$RUN_UID:$RUN_GID" in',
    '  *[!0-9:]*|0:*|*:0|missing:missing)',
    '    echo "qaas-runner: non-root execution proof missing or invalid" >&2',
    "    exit 78 ;;",
    "esac",
    'printf \'{"schema_version":"1.0.0","exit_code":%s,"uid":%s,"gid":%s,"session_name":"%s","started_at":"%s","ended_at":"%s"}\\n\' "$RC" "$RUN_UID" "$RUN_GID" "$SESSION_NAME" "$START_TS" "$END_TS" > /qaas/out/.result.json.tmp',
    "mv /qaas/out/.result.json.tmp /qaas/out/result.json",
    'exit "$RC"',
    "",
  ].join("\n");
}

export function buildEgressDenialProbeCommand(): string {
  return [
    "# qaas-egress-denial-probe-v1",
    "set +e",
    'if command -v nft >/dev/null 2>&1; then',
    '  nft list chain inet qaas_egress output 2>/dev/null | grep -c "QAAS_EGRESS_DENY\\|counter" || true',
    "fi",
    'dmesg 2>/dev/null | grep -c "QAAS_EGRESS_DENY" || true',
    "",
  ].join("\n");
}
