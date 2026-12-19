import { isIP } from "node:net";
import { canonicalSha256 } from "./canonical.js";
import type { NetworkIsolation } from "./contracts.js";
import { BrokerError } from "./errors.js";

export const METADATA_HOSTS: ReadonlySet<string> = new Set([
  "169.254.169.254",
  "169.254.170.2",
  "100.100.100.200",
  "168.63.129.16",
  "fd00:ec2::254",
  "metadata.google.internal",
  "metadata.google",
  "instance-data",
  "instance-data.ec2.internal",
  "metadata",
]);

export const PROVIDER_CONTROL_HOSTS: ReadonlySet<string> = new Set([
  "api.railway.app",
  "backboard.railway.app",
  "backboard.railway.com",
  "railway.app",
  "railway.com",
  "ssh.railway.app",
  "ssh.railway.com",
  "kubernetes.default",
  "kubernetes.default.svc",
  "kubernetes.default.svc.cluster.local",
  "host.docker.internal",
  "gateway.docker.internal",
]);

const PROVIDER_CONTROL_SUFFIXES = [".railway.app", ".railway.com", ".rlwy.net", ".railway-registry.com"];

export const METADATA_CIDRS = [
  "169.254.169.254/32",
  "169.254.170.2/32",
  "100.100.100.200/32",
  "168.63.129.16/32",
] as const;

export const DENY_V4_CIDRS = [
  ...METADATA_CIDRS,
  "0.0.0.0/8",
  "10.0.0.0/8",
  "127.0.0.0/8",
  "169.254.0.0/16",
  "172.16.0.0/12",
  "192.0.0.0/24",
  "192.168.0.0/16",
  "198.18.0.0/15",
  "224.0.0.0/4",
  "240.0.0.0/4",
] as const;

export const CGNAT_CIDR = "100.64.0.0/10";

export const DENY_V6_CIDRS = [
  "::/96",
  "::1/128",
  "::ffff:0:0/96",
  "64:ff9b::/96",
  "100::/64",
  "2001:db8::/32",
  "fc00::/7",
  "fe80::/10",
  "ff00::/8",
  "fd00:ec2::254/128",
] as const;

export function isForbiddenControlOrMetadataHost(host: string): boolean {
  const normalized = host.trim().toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  if (METADATA_HOSTS.has(normalized) || PROVIDER_CONTROL_HOSTS.has(normalized)) {
    return true;
  }
  if (normalized.startsWith("metadata.") && normalized.endsWith(".google.internal")) {
    return true;
  }
  if (PROVIDER_CONTROL_SUFFIXES.some((suffix) => normalized.endsWith(suffix))) {
    return true;
  }
  if (isIP(normalized) !== 0 && isBlockedIpv4OrMetadata(normalized)) {
    return true;
  }
  return false;
}

function ipv4ToInt(ip: string): number {
  return ip.split(".").reduce((acc, octet) => (acc << 8) + Number(octet), 0) >>> 0;
}

function cidrContainsV4(cidr: string, ip: string): boolean {
  const [base, prefixText] = cidr.split("/");
  const prefix = Number(prefixText);
  if (prefix === 0) return true;
  const mask = prefix === 32 ? 0xffffffff : (~0 << (32 - prefix)) >>> 0;
  return (ipv4ToInt(ip) & mask) === (ipv4ToInt(base ?? "0.0.0.0") & mask);
}

export function isBlockedIpv4OrMetadata(ip: string): boolean {
  if (isIP(ip) !== 4) {
    return ip.toLowerCase() === "fd00:ec2::254";
  }
  return (
    DENY_V4_CIDRS.some((cidr) => cidrContainsV4(cidr, ip)) || cidrContainsV4(CGNAT_CIDR, ip)
  );
}

export interface ResolvedEgressDestination {
  host: string;
  ports: number[];
  purpose: string;
}

export interface EgressPlan {
  resolverIp: string;
  networkIsolation: NetworkIsolation;
  allowedDestinations: ResolvedEgressDestination[];
  blockedHosts: string[];
  blockedCidrsV4: string[];
  blockedCidrsV6: string[];
}

export function buildEgressPlan(
  destinations: ResolvedEgressDestination[],
  options: {
    resolverIp: string;
    networkIsolation: NetworkIsolation;
    extraBlockedHosts?: string[];
  },
): EgressPlan {
  if (isIP(options.resolverIp) !== 4 || isBlockedIpv4OrMetadata(options.resolverIp)) {
    throw new BrokerError("POLICY_REJECTED", "DNS resolver must be a non-internal public IPv4 address");
  }
  const byHost = new Map<string, ResolvedEgressDestination>();
  for (const dest of destinations) {
    const host = dest.host.trim().toLowerCase().replace(/\.$/, "");
    if (!/^[a-z0-9][a-z0-9.-]*$/.test(host) || isIP(host) !== 0) {
      throw new BrokerError("POLICY_REJECTED", `Egress destination must be a DNS hostname: ${dest.host}`);
    }
    if (isForbiddenControlOrMetadataHost(host)) {
      throw new BrokerError(
        "UNAPPROVED_TARGET",
        `Egress destination ${host} is a forbidden cloud metadata or provider control API host`,
      );
    }
    if (dest.ports.length === 0 || dest.ports.length > 16) {
      throw new BrokerError("POLICY_REJECTED", `Invalid port list for ${host}`);
    }
    for (const port of dest.ports) {
      if (!Number.isInteger(port) || port < 1 || port > 65535) {
        throw new BrokerError("POLICY_REJECTED", `Invalid egress port for ${host}`);
      }
    }
    const existing = byHost.get(host);
    if (existing) {
      existing.ports = [...new Set([...existing.ports, ...dest.ports])].sort((a, b) => a - b);
    } else {
      byHost.set(host, {
        host,
        ports: [...new Set(dest.ports)].sort((a, b) => a - b),
        purpose: dest.purpose,
      });
    }
  }
  const blockedCidrsV4 = [
    ...DENY_V4_CIDRS,
    ...(options.networkIsolation === "ISOLATED" ? [CGNAT_CIDR] : []),
  ];
  return {
    resolverIp: options.resolverIp,
    networkIsolation: options.networkIsolation,
    allowedDestinations: [...byHost.values()].sort((a, b) => a.host.localeCompare(b.host)),
    blockedHosts: [
      ...new Set([
        ...METADATA_HOSTS,
        ...PROVIDER_CONTROL_HOSTS,
        ...(options.extraBlockedHosts ?? []).map((h) => h.toLowerCase()),
      ]),
    ].sort(),
    blockedCidrsV4,
    blockedCidrsV6: [...DENY_V6_CIDRS],
  };
}

export const PLATFORM_AGENT_EXEMPTION = 'meta skuid 0 oifname "eth0" counter accept';

export function renderNftablesRuleset(
  plan: EgressPlan,
  resolvedAllowed: Record<string, string[]>,
  resolvedBlocked: string[],
): string {
  const allowedIps = Object.values(resolvedAllowed)
    .flat()
    .filter((ip) => isIP(ip) === 4 && !isBlockedIpv4OrMetadata(ip));
  const blockedIps = resolvedBlocked.filter((ip) => isIP(ip) === 4);
  const metadataV4 = [
    "169.254.169.254/32",
    "169.254.170.2/32",
    "100.100.100.200/32",
    "168.63.129.16/32",
    "169.254.0.0/16",
    "100.64.0.0/10",
  ];
  const privateV4 = plan.blockedCidrsV4.filter((cidr) => !metadataV4.includes(cidr));
  const lines = [
    "table inet qaas_egress {",
    "  set metadata_v4 { type ipv4_addr; flags interval; auto-merge;",
    `    elements = { ${metadataV4.join(", ")} }; }`,
    "  set private_v4 { type ipv4_addr; flags interval; auto-merge;",
    `    elements = { ${[...privateV4, ...blockedIps].join(", ")} }; }`,
    "  set blocked_v6 { type ipv6_addr; flags interval; auto-merge;",
    `    elements = { ${plan.blockedCidrsV6.join(", ")} }; }`,
    "  chain output {",
    "    type filter hook output priority 0; policy drop;",
    "    ct state invalid counter drop",
    "    ip daddr @metadata_v4 counter drop",
    "    ip6 daddr fd00:ec2::254 counter drop",
    '    oifname "lo" counter accept',
    `    ${PLATFORM_AGENT_EXEMPTION}`,
    "    ip daddr @private_v4 counter drop",
    "    ip6 daddr @blocked_v6 counter drop",
    `    ip daddr ${plan.resolverIp} udp dport 53 counter accept`,
    `    ip daddr ${plan.resolverIp} tcp dport 53 counter accept`,
  ];
  for (const dest of plan.allowedDestinations) {
    const portSet = dest.ports.length === 1 ? String(dest.ports[0]) : `{ ${dest.ports.join(", ")} }`;
    for (const ip of (resolvedAllowed[dest.host] ?? []).filter((a) => isIP(a) === 4)) {
      if (!allowedIps.includes(ip)) {
        throw new BrokerError(
          "POLICY_REJECTED",
          `Approved host ${dest.host} resolved to forbidden address ${ip}`,
        );
      }
      lines.push(`    ip daddr ${ip} tcp dport ${portSet} counter accept`);
    }
  }
  lines.push(
    "    ct state established,related counter accept",
    '    log prefix "QAAS_EGRESS_DENY: " limit rate 12/minute burst 24 packets',
    "    counter drop",
    "  }",
    "  chain forward { type filter hook forward priority 0; policy drop; }",
    "}",
    "",
  );
  return lines.join("\n");
}

export function computeEgressPolicyDigest(plan: EgressPlan): string {
  return canonicalSha256({
    resolverIp: plan.resolverIp,
    networkIsolation: plan.networkIsolation,
    allowedDestinations: plan.allowedDestinations,
    blockedHosts: plan.blockedHosts,
    blockedCidrsV4: plan.blockedCidrsV4,
    blockedCidrsV6: plan.blockedCidrsV6,
  });
}
