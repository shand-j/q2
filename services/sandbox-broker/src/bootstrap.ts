import { computeEgressPolicyDigest, type EgressPlan } from "./egress.js";
import { BrokerError } from "./errors.js";

export const RUNNER_UID = 10001;
export const RUNNER_GID = 10001;
export const RUNNER_USER = "qaas-runner";
export const RUNNER_HOME = "/home/qaas-runner";
export const LAUNCHER_PATH = "/etc/qaas/runner-launch.sh";
export const EVIDENCE_DIR = "/qaas/evidence";
export const OUT_DIR = "/qaas/out";
export const SCRATCH_DIR = "/qaas/scratch";
export const DEFAULT_MAX_ARTIFACT_BYTES = 64 * 1024 * 1024;

export function shq(value: string | number | boolean): string {
  const text = String(value);
  return `'${text.replace(/'/g, `'\\''`)}'`;
}

export interface BootstrapOptions {
  plan: EgressPlan;
}

export function validateEvidenceRelativePath(relativePath: string): string {
  if (
    !/^[A-Za-z0-9_][A-Za-z0-9_./-]{0,220}$/.test(relativePath) ||
    relativePath.split("/").includes("..") ||
    relativePath.includes("//")
  ) {
    throw new BrokerError("POLICY_REJECTED", `Unsafe evidence relative path: ${relativePath}`);
  }
  return relativePath;
}

export function buildBootstrapScript(options: BootstrapOptions): string {
  const { plan } = options;
  const policyDigest = computeEgressPolicyDigest(plan);
  const allowedHosts = plan.allowedDestinations.map((d) => d.host);
  const metadataV4 = [
    "169.254.169.254/32",
    "169.254.170.2/32",
    "100.100.100.200/32",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "100.64.0.0/10",
  ];
  const privateAndBlockedV4 = plan.blockedCidrsV4.filter((cidr) => !metadataV4.includes(cidr));
  const lines: string[] = [
    "#!/bin/sh",
    "# qaas-bootstrap-v1",
    "set -eu",
    'if [ "$(id -u)" != "0" ]; then',
    '  echo "qaas-bootstrap: root is required for firewall and user setup" >&2',
    "  exit 77",
    "fi",
    "missing_tools=''",
    "for tool in nft setpriv prlimit getent awk readlink sha256sum mktemp stat cat; do",
    '  if ! command -v "$tool" >/dev/null 2>&1; then missing_tools="$missing_tools $tool"; fi',
    "done",
    'if [ -n "$missing_tools" ]; then',
    '  echo "qaas-bootstrap: runner image is missing required pre-installed tools:$missing_tools; refusing pre-firewall package installation" >&2',
    "  exit 78",
    "fi",
    "umask 077",
    "TMP_RULESET=''",
    'cleanup_bootstrap() { if [ -n "$TMP_RULESET" ]; then rm -f "$TMP_RULESET" 2>/dev/null || true; TMP_RULESET=""; fi; }',
    "trap cleanup_bootstrap EXIT",
    "trap 'exit 78' HUP INT TERM",
    "mkdir -p /etc/qaas /qaas/work /qaas/out /qaas/evidence /qaas/scratch",
    "chown 0:0 /qaas /qaas/evidence /etc/qaas",
    "chmod 0755 /qaas /etc/qaas",
    "chmod 0700 /qaas/evidence",
    `if ! grep -q '# qaas-sinkhole-v1' /etc/hosts 2>/dev/null; then`,
    `  for blocked in ${plan.blockedHosts.map(shq).join(" ")}; do`,
    '    printf "0.0.0.0 %s\\n:: %s # qaas-sinkhole-v1\\n" "$blocked" "$blocked" >> /etc/hosts',
    "  done",
    "fi",
    `RESOLVER=${shq(plan.resolverIp)}`,
    'printf "nameserver %s\\noptions ndots:1 timeout:3 attempts:2\\n" "$RESOLVER" > /etc/resolv.conf',
    `ALLOWED_HOSTS=${shq(allowedHosts.join(" "))}`,
    `BLOCKED_HOSTS=${shq(plan.blockedHosts.join(" "))}`,
    `BLOCKED_V4=${shq(privateAndBlockedV4.join(" "))}`,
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
    'chmod 0644 "$ALLOW_IPS_FILE" "$BLOCK_IPS_FILE"',
    "# Pin validated IPv4 addresses for approved hosts before external DNS is restricted.",
    'while read -r host ips; do',
    '  [ -n "$host" ] || continue',
    '  first_ip=${ips%% *}',
    '  if ! grep -q "[[:space:]]$host\\([[:space:]]\\|$\\)" /etc/hosts 2>/dev/null; then',
    '    printf "%s %s # qaas-allowed-pin-v1\\n" "$first_ip" "$host" >> /etc/hosts',
    "  fi",
    'done < "$ALLOW_IPS_FILE"',
    'NFT_FILE=/etc/qaas/egress.nft',
    "{",
    '  printf "table inet qaas_egress {\\n"',
    '  printf "  set metadata_v4 { type ipv4_addr; flags interval; auto-merge; elements = { %s }; }\\n" ' +
      shq(metadataV4.join(", ")),
    '  printf "  set blocked_v4 { type ipv4_addr; flags interval; auto-merge; elements = { "',
    `  printf "%s" ${shq(privateAndBlockedV4.join(", "))}`,
    '  if [ -s "$BLOCK_IPS_FILE" ]; then',
    '    printf ", "',
    "    awk '{printf \"%s, \", $1}' \"$BLOCK_IPS_FILE\"",
    "  fi",
    '  printf " }; }\\n"',
    '  printf "  set blocked_v6 { type ipv6_addr; flags interval; auto-merge; elements = { %s }; }\\n" ' +
      shq(plan.blockedCidrsV6.join(", ")),
    '  printf "  chain output {\\n"',
    '  printf "    type filter hook output priority 0; policy drop;\\n"',
    '  printf "    ct state invalid counter drop\\n"',
    '  printf "    ip daddr @metadata_v4 counter drop\\n"',
    '  printf "    ip6 daddr fd00:ec2::254 counter drop\\n"',
    '  printf "    oifname \\"lo\\" counter accept\\n"',
    '  printf "    meta skuid 0 oifname \\"eth0\\" counter accept\\n"',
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
    '  printf "    ct state established,related counter accept\\n"',
    '  printf "    log prefix \\"QAAS_EGRESS_DENY: \\" limit rate 12/minute burst 24 packets\\n"',
    '  printf "    counter drop\\n"',
    '  printf "  }\\n"',
    '  printf "  chain forward { type filter hook forward priority 0; policy drop; }\\n"',
    '  printf "}\\n"',
    '} > "$NFT_FILE"',
    "chmod 0644 \"$NFT_FILE\"",
    "nft delete table inet qaas_egress 2>/dev/null || true",
    "NFT_LOG_SUPPORTED=0",
    "if printf 'add table inet qaas_probe\\nadd chain inet qaas_probe c { type filter hook output priority 0; }\\nadd rule inet qaas_probe c log prefix \"probe: \" drop\\ndelete table inet qaas_probe\\n' | nft -f - >/dev/null 2>&1; then",
    "  NFT_LOG_SUPPORTED=1",
    "else",
    "  nft delete table inet qaas_probe >/dev/null 2>&1 || true",
    "fi",
    "if [ \"$NFT_LOG_SUPPORTED\" = \"1\" ]; then",
    '  nft -f "$NFT_FILE"',
    "else",
    '  TMP_RULESET="$(mktemp /etc/qaas/.egress.counters.XXXXXX)"',
    '  chmod 0600 "$TMP_RULESET"',
    '  sed -E -e \'s/[[:space:]]*log prefix "[^"]*"//g\' -e \'s/\\}[[:space:]]*\\}/}\\n}/g\' "$NFT_FILE" > "$TMP_RULESET"',
    '  nft -c -f "$TMP_RULESET" >/dev/null 2>&1 || { echo "qaas-bootstrap: counters-only nft ruleset failed validation" >&2; exit 78; }',
    '  nft -f "$TMP_RULESET"',
    '  rm -f "$TMP_RULESET"',
    '  TMP_RULESET=""',
    "fi",
    'LOADED_NFT="$(nft -n list table inet qaas_egress 2>/dev/null || true)"',
    'case "$LOADED_NFT" in *"hook output"*) ;; *) echo "qaas-bootstrap: qaas_egress output hook missing" >&2; exit 78 ;; esac',
    'case "$LOADED_NFT" in *"policy drop"*) ;; *) echo "qaas-bootstrap: qaas_egress policy is not drop" >&2; exit 78 ;; esac',
    "NFT_ACTIVE=1",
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
    `chown 0:0 /qaas ${RUNNER_HOME}`,
    `chown ${RUNNER_UID}:${RUNNER_GID} /qaas/work /qaas/out /qaas/scratch`,
    "chmod 0755 /qaas /qaas/work",
    "chmod 0700 /qaas/out /qaas/evidence",
    "# OUT_DIR stays on the VM root filesystem so host-side SFTP (/writeable/merged) can read artifacts.",
    'SCRATCH_MAX_MB="${QAAS_SCRATCH_MAX_MB:-64}"',
    'if ! grep -q "[[:space:]]/qaas/scratch[[:space:]]" /proc/mounts 2>/dev/null; then',
    `  mount -t tmpfs -o "size=\${SCRATCH_MAX_MB}m,nosuid,nodev,noexec,uid=${RUNNER_UID},gid=${RUNNER_GID},mode=0700" tmpfs /qaas/scratch 2>/dev/null || true`,
    "fi",
    'if ! grep -q "[[:space:]]/qaas/scratch[[:space:]]" /proc/mounts 2>/dev/null; then',
    "  rm -rf /qaas/scratch && mkdir -p /qaas/scratch && chown 10001:10001 /qaas/scratch && chmod 0700 /qaas/scratch",
    "fi",
    "rm -rf /qaas/evidence/* /qaas/evidence/.[!.]* 2>/dev/null || true",
    "rm -f /qaas/out/result.json /qaas/out/runner-started.json /qaas/out/runner-identity /qaas/out/stdout.log /qaas/out/stderr.log /etc/qaas/.egress-proof.json.tmp",
    `LAUNCHER=${shq(LAUNCHER_PATH)}`,
    "cat > \"$LAUNCHER\" <<'QAAS_LAUNCHER_EOF'",
    "#!/bin/sh",
    "# qaas-runner-launcher-v1",
    "set -eu",
    'if [ "$(id -u)" = "0" ]; then',
    `  exec setpriv --reuid=${RUNNER_UID} --regid=${RUNNER_GID} --clear-groups --no-new-privs --inh-caps=-all --ambient-caps=-all --bounding-set=-all "$0" --dropped "$@"`,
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
    'RULESET_SHA="$(sha256sum "$NFT_FILE" 2>/dev/null | awk \'{print $1}\')"',
    "{",
    '  printf "{\\"policy_sha256\\":\\"%s\\",\\"ruleset_sha256\\":\\"sha256:%s\\",\\"nft_active\\":1,\\"nft_log_supported\\":%s,\\"default_policy\\":\\"drop\\",\\"platform_agent_preserved\\":1,\\"runner_uid\\":%s,\\"runner_gid\\":%s,\\"applied_at\\":\\"%s\\"}\\n" ' +
      `${shq(policyDigest)} "$RULESET_SHA" "$NFT_LOG_SUPPORTED" ${RUNNER_UID} ${RUNNER_GID} "$(date -u +%Y-%m-%dT%H:%M:%SZ)"`,
    '} > /etc/qaas/.egress-proof.json.tmp',
    "mv /etc/qaas/.egress-proof.json.tmp /etc/qaas/egress-proof.json",
    "chown 0:0 /etc/qaas/egress-proof.json",
    "chmod 0644 /etc/qaas/egress-proof.json",
    "for ro_path in /etc /usr /bin /sbin /lib /lib64; do",
    '  if [ -d "$ro_path" ]; then',
    '    if mount --rbind "$ro_path" "$ro_path" 2>/dev/null && mount -o remount,bind,ro "$ro_path" 2>/dev/null; then',
    '      if [ "$ro_path" = "/etc" ]; then',
    '        for sub in /etc/hosts /etc/resolv.conf /etc/hostname; do',
    '          [ -e "$sub" ] && mount -o remount,bind,ro "$sub" 2>/dev/null || true',
    "        done",
    "      fi",
    "    fi",
    "  fi",
    "done",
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
  maxArtifactBytes?: number;
  evidencePaths?: string[];
  sessionName: string;
}

const FORBIDDEN_RUNNER_ENV = /^(RAILWAY_|AWS_|GOOGLE_|AZURE_|DOCKER_|KUBERNETES_|QAAS_SIGNING_)/i;
const DEFAULT_EVIDENCE_PATHS = [
  "/qaas/out/junit.xml",
  "/qaas/out/k6-summary.json",
  "/qaas/out/playwright-results.json",
  "/qaas/out/egress-denials.json",
];

export function buildRunnerExecCommand(options: RunnerExecOptions): string {
  const mergedEnv: Record<string, string> = {
    PATH: "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    HOME: RUNNER_HOME,
    USER: RUNNER_USER,
    LOGNAME: RUNNER_USER,
    SHELL: "/bin/sh",
    TMPDIR: SCRATCH_DIR,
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
  const maxArtifactBytes = Math.max(
    4096,
    Math.floor(options.maxArtifactBytes ?? DEFAULT_MAX_ARTIFACT_BYTES),
  );
  const evidencePaths = [...new Set([...(options.evidencePaths ?? DEFAULT_EVIDENCE_PATHS)])].map((p) => {
    if (!p.startsWith(`${OUT_DIR}/`)) {
      throw new BrokerError("POLICY_REJECTED", `Evidence path must be under ${OUT_DIR}: ${p}`);
    }
    return validateEvidenceRelativePath(p.slice(OUT_DIR.length + 1));
  });
  const envArgs = Object.entries(mergedEnv).map(([k, v]) => shq(`${k}=${v}`));
  const argv = options.argv.map(shq);
  return [
    "#!/bin/sh",
    "# qaas-runner-exec-v1",
    "set -u",
    'EVIDENCE_DIR=/qaas/evidence',
    'OUT_DIR=/qaas/out',
    '[ -d "$EVIDENCE_DIR" ] && [ ! -L "$EVIDENCE_DIR" ] || { echo "qaas-runner: evidence dir unsafe" >&2; exit 78; }',
    '[ -d "$OUT_DIR" ] && [ ! -L "$OUT_DIR" ] || { echo "qaas-runner: out dir unsafe" >&2; exit 78; }',
    'rm -rf "$EVIDENCE_DIR"/* "$EVIDENCE_DIR"/.[!.]* 2>/dev/null || true',
    'rm -f "$OUT_DIR"/runner-identity "$OUT_DIR"/result.json "$OUT_DIR"/runner-started.json "$OUT_DIR"/.result.json.tmp',
    `SESSION_NAME=${shq(options.sessionName)}`,
    'START_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
    'umask 077',
    'printf \'{"schema_version":"1.0.0","session_name":"%s","started_at":"%s"}\\n\' "$SESSION_NAME" "$START_TS" > "$EVIDENCE_DIR/.runner-started.tmp"',
    'mv "$EVIDENCE_DIR/.runner-started.tmp" "$EVIDENCE_DIR/runner-started.json"',
    'cp "$EVIDENCE_DIR/runner-started.json" "$OUT_DIR/runner-started.json" 2>/dev/null || true',
    `cd ${shq(options.cwd)} || exit 79`,
    "set +e",
    `prlimit --fsize=${maxArtifactBytes} --core=0 ${shq(LAUNCHER_PATH)} env -i ${envArgs.join(" ")} ${argv.join(" ")} > "$OUT_DIR/stdout.log" 2> "$OUT_DIR/stderr.log"`,
    "RC=$?",
    "set -e",
    'END_TS="$(date -u +%Y-%m-%dT%H:%M:%SZ)"',
    "reap_term_sent=0",
    'for reap_proc in /proc/[0-9]*; do',
    '  reap_pid="${reap_proc#/proc/}"',
    '  case "$reap_pid" in ""|*[!0-9]*) continue ;; esac',
    '  [ "$reap_pid" != "$$" ] || continue',
    '  reap_uid="$(awk \'/^Uid:/ {print $2}\' "$reap_proc/status" 2>/dev/null || true)"',
    '  if [ "$reap_uid" = "10001" ]; then',
    '    if kill -TERM "$reap_pid" 2>/dev/null; then reap_term_sent=1; fi',
    "  fi",
    "done",
    'if [ "$reap_term_sent" = "1" ]; then sleep 1; fi',
    'for reap_proc in /proc/[0-9]*; do',
    '  reap_pid="${reap_proc#/proc/}"',
    '  case "$reap_pid" in ""|*[!0-9]*) continue ;; esac',
    '  [ "$reap_pid" != "$$" ] || continue',
    '  reap_uid="$(awk \'/^Uid:/ {print $2}\' "$reap_proc/status" 2>/dev/null || true)"',
    '  if [ "$reap_uid" = "10001" ]; then',
    '    kill -KILL "$reap_pid" 2>/dev/null || true',
    "  fi",
    "done",
    "stage_file() {",
    '  src="$1"; dst="$2"',
    '  out_root="/qaas/out/"',
    '  out_root="${out_root%/}"',
    '  ev_root="/qaas/evidence/"',
    '  ev_root="${ev_root%/}"',
    '  case "$src" in "$out_root"/*) ;; *) return 1 ;; esac',
    '  case "$src" in *..*) return 1 ;; esac',
    '  case "$dst" in "$ev_root"/*) ;; *) return 1 ;; esac',
    '  case "$dst" in *..*) return 1 ;; esac',
    '  [ -f "$src" ] && [ ! -L "$src" ] || return 1',
    '  parent_dir="$(dirname -- "$src")"',
    '  while [ "$parent_dir" != "$out_root" ]; do',
    '    case "$parent_dir" in "$out_root"/*) ;; *) return 1 ;; esac',
    '    [ -d "$parent_dir" ] && [ ! -L "$parent_dir" ] || return 1',
    '    [ "$(stat -c \'%F\' -- "$parent_dir" 2>/dev/null || true)" = "directory" ] || return 1',
    '    next_parent="$(dirname -- "$parent_dir")"',
    '    [ "$next_parent" != "$parent_dir" ] || return 1',
    '    parent_dir="$next_parent"',
    "  done",
    '  dst_dir="$(dirname -- "$dst")"',
    '  mkdir -p "$dst_dir" || return 1',
    '  [ "$(stat -c \'%F\' -- "$dst_dir" 2>/dev/null || true)" = "directory" ] || return 1',
    '  tmp="$(mktemp "$dst_dir/.stage.XXXXXX")" || return 1',
    '  if (',
    '    set -eu',
    '    pre_meta="$(stat -c \'%F|%d|%i|%h|%u|%g|%s|%Y\' -- "$src" 2>/dev/null)"',
    '    case "$pre_meta" in "regular file|"*) ;; *) exit 1 ;; esac',
    '    [ ! -L "$src" ] || exit 1',
    '    exec 3< "$src"',
    '    post_meta="$(stat -L -c \'%F|%d|%i|%h|%u|%g|%s|%Y\' -- /proc/self/fd/3 2>/dev/null)"',
    '    [ "$pre_meta" = "$post_meta" ] || exit 1',
    '    old_ifs="$IFS"; IFS="|"; set -f',
    '    set -- $post_meta',
    '    IFS="$old_ifs"; set +f',
    '    [ "${4:-0}" = "1" ] || exit 1',
    '    local_euid="$(id -u)"',
    '    if [ "${5:-}" != "0" ] && [ "${5:-}" != "10001" ] && [ "${5:-}" != "$local_euid" ]; then exit 1; fi',
    '    cat <&3 > "$tmp"',
    '    exec 3<&-',
    '    final_meta="$(stat -c \'%F|%d|%i|%h|%u|%g|%s|%Y\' -- "$src" 2>/dev/null || true)"',
    '    [ "$final_meta" = "$post_meta" ] || exit 1',
    '  ); then',
    '    chown 0:0 "$tmp" 2>/dev/null || true',
    '    chmod 0600 "$tmp" || { rm -f -- "$tmp"; return 1; }',
    '    mv -f -- "$tmp" "$dst" || { rm -f -- "$tmp"; return 1; }',
    '    return 0',
    "  fi",
    '  rm -f -- "$tmp" 2>/dev/null || true',
    '  return 1',
    "}",
    'stage_file "$OUT_DIR/runner-identity" "$EVIDENCE_DIR/runner-identity" || true',
    'stage_file "$OUT_DIR/stdout.log" "$EVIDENCE_DIR/stdout.log" || true',
    'stage_file "$OUT_DIR/stderr.log" "$EVIDENCE_DIR/stderr.log" || true',
    ...evidencePaths.map((rel) => `stage_file "$OUT_DIR/${rel}" "$EVIDENCE_DIR/${rel}" || true`),
    'if [ -d "$OUT_DIR/blob-report" ] && [ ! -L "$OUT_DIR/blob-report" ]; then',
    '  for zip in "$OUT_DIR"/blob-report/*.zip; do',
    '    [ -e "$zip" ] || continue',
    '    base="$(basename -- "$zip")"',
    '    case "$base" in *.zip) ;; *) continue ;; esac',
    '    case "$base" in *..*|*/*|.*) continue ;; esac',
    '    stage_file "$zip" "$EVIDENCE_DIR/blob-report/$base" || true',
    "  done",
    "fi",
    'STAGED_STDOUT="$EVIDENCE_DIR/stdout.log"',
    '[ -f "$STAGED_STDOUT" ] || STAGED_STDOUT="$OUT_DIR/stdout.log"',
    'STAGED_STDERR="$EVIDENCE_DIR/stderr.log"',
    '[ -f "$STAGED_STDERR" ] || STAGED_STDERR="$OUT_DIR/stderr.log"',
    `head -c ${maxReplay} "$STAGED_STDOUT" 2>/dev/null || true`,
    `head -c ${maxReplay} "$STAGED_STDERR" >&2 2>/dev/null || true`,
    'STAGED_IDENTITY="$EVIDENCE_DIR/runner-identity"',
    '[ -f "$STAGED_IDENTITY" ] || STAGED_IDENTITY="$OUT_DIR/runner-identity"',
    'IDENTITY="$(cat "$STAGED_IDENTITY" 2>/dev/null || printf "missing missing")"',
    'RUN_UID="$(printf "%s" "$IDENTITY" | awk \'{print $1}\')"',
    'RUN_GID="$(printf "%s" "$IDENTITY" | awk \'{print $2}\')"',
    'case "$RUN_UID:$RUN_GID" in',
    '  *[!0-9:]*|0:*|*:0|missing:missing)',
    '    echo "qaas-runner: non-root execution proof missing or invalid" >&2',
    "    exit 78 ;;",
    "esac",
    'rm -f "$EVIDENCE_DIR/.result.json.tmp"',
    'printf \'{"schema_version":"1.0.0","exit_code":%s,"uid":%s,"gid":%s,"session_name":"%s","started_at":"%s","ended_at":"%s"}\\n\' "$RC" "$RUN_UID" "$RUN_GID" "$SESSION_NAME" "$START_TS" "$END_TS" > "$EVIDENCE_DIR/.result.json.tmp"',
    'mv "$EVIDENCE_DIR/.result.json.tmp" "$EVIDENCE_DIR/result.json"',
    'chown -R 0:0 "$EVIDENCE_DIR" 2>/dev/null || true',
    'find "$EVIDENCE_DIR" -type d -exec chmod 0700 {} + 2>/dev/null || true',
    'find "$EVIDENCE_DIR" -type f -exec chmod 0600 {} + 2>/dev/null || true',
    'rm -f "$OUT_DIR/.result.json.tmp" 2>/dev/null || true',
    'cp "$EVIDENCE_DIR/result.json" "$OUT_DIR/.result.json.tmp" 2>/dev/null && mv "$OUT_DIR/.result.json.tmp" "$OUT_DIR/result.json" 2>/dev/null || true',
    'exit "$RC"',
    "",
  ].join("\n");
}

export function buildEgressDenialProbeCommand(): string {
  return [
    "# qaas-egress-denial-probe-v1",
    "set -u",
    '[ "$(id -u)" = "0" ] || exit 4',
    "command -v nft >/dev/null 2>&1 || exit 2",
    'NFT_OUT="$(nft -n list chain inet qaas_egress output 2>/dev/null)" || exit 5',
    'case "$NFT_OUT" in',
    '  *"table inet qaas_egress"*"chain output"*"policy drop"*) ;;',
    "  *) exit 3 ;;",
    "esac",
    "printf '%s\\n' \"$NFT_OUT\" | awk '",
    "{",
    "  line = $0",
    '  gsub(/comment "[^"]*"/, "", line)',
    "  $0 = line",
    "  is_drop = 0",
    "  for (i = 1; i <= NF; i++) {",
    '    if ($i == "drop" && (i == 1 || $(i - 1) != "policy")) { is_drop = 1; break }',
    "  }",
    "  if (!is_drop) next",
    "  has_counter = 0",
    "  for (i = 1; i <= NF; i++) {",
    '    if ($i != "counter") continue',
    "    has_counter = 1",
    '    if ((i + 1) <= NF && $(i + 1) == "packets") {',
    '      if ((i + 2) > NF || $(i + 2) !~ /^[0-9]+$/) { bad = 1; next }',
    "      sum += ($(i + 2) + 0)",
    "      i += 4",
    "    }",
    "  }",
    "  if (has_counter) found++",
    "}",
    "END {",
    "  if (bad || found == 0) exit 3",
    '  printf "%.0f\\n", sum',
    "}'",
    "",
  ].join("\n");
}
