import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

export interface DestinationPort {
  host: string;
  port: number;
}

export interface EgressPolicy {
  allowedTcp: DestinationPort[];
  allowedUdp?: DestinationPort[];
  deniedControlHosts: string[];
  pinHosts: boolean;
  enableNftLog?: boolean;
  preservePlatformAgent?: boolean;
}

export interface RenderedEgress {
  ruleset: string;
  hostsFile: string;
  allowedTcpV4: string[];
  allowedUdpV4: string[];
  allowedTcpV6: string[];
  allowedUdpV6: string[];
  deniedControlV4: string[];
  deniedControlV6: string[];
}

const IPV4_RE = /^(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\/(?:3[0-2]|[12]?\d))?$/;
const IPV6_RE = /^[0-9a-fA-F:]+(?:\/(?:12[0-8]|1[01]?\d|\d?\d))?$/;
const HOSTNAME_RE = /^(?=.{1,253}$)(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/;

function assertValidPort(port: number): void {
  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error(`Invalid port in egress policy: ${port}`);
  }
}

function assertValidIpOrCidr(value: string, family: 4 | 6): void {
  const ok = family === 4 ? IPV4_RE.test(value) : IPV6_RE.test(value);
  if (!ok) throw new Error(`Invalid IPv${family} literal in egress policy: ${value}`);
}

function ipv4CidrRange(cidr: string): [bigint, bigint] {
  const [ip, prefixStr] = cidr.split("/");
  const prefix = prefixStr === undefined ? 32 : Number(prefixStr);
  const parts = ip!.split(".").map((p) => Number(p));
  let base = 0n;
  for (const part of parts) base = (base << 8n) | BigInt(part);
  const hostBits = BigInt(32 - prefix);
  const mask = prefix === 0 ? 0n : (0xffffffffn << hostBits) & 0xffffffffn;
  const network = base & mask;
  const broadcast = network | ((1n << hostBits) - 1n);
  return [network, broadcast];
}

function assertNoOverlappingIpv4Cidrs(entries: string[]): void {
  const byPort = new Map<number, Array<{ cidr: string; start: bigint; end: bigint }>>();
  for (const entry of entries) {
    const idx = entry.lastIndexOf(" . ");
    const cidr = entry.slice(0, idx);
    const port = Number(entry.slice(idx + 3));
    const [start, end] = ipv4CidrRange(cidr);
    const list = byPort.get(port) ?? [];
    for (const prev of list) {
      if (start <= prev.end && end >= prev.start && (start !== prev.start || end !== prev.end)) {
        throw new Error(`Overlapping IPv4 CIDRs for port ${port} (${prev.cidr} vs ${cidr}) would conflict in nft interval set`);
      }
    }
    list.push({ cidr, start, end });
    byPort.set(port, list);
  }
}

async function resolveHost(host: string): Promise<{ v4: string[]; v6: string[] }> {
  if (net.isIP(host)) {
    return net.isIPv4(host) ? { v4: [host], v6: [] } : { v4: [], v6: [host] };
  }
  if (IPV4_RE.test(host)) return { v4: [host], v6: [] };
  if (IPV6_RE.test(host)) return { v4: [], v6: [host] };
  if (!HOSTNAME_RE.test(host)) {
    throw new Error(`Invalid hostname in egress policy: ${host}`);
  }
  const [v4, v6] = await Promise.all([
    dns.resolve4(host).catch(() => [] as string[]),
    dns.resolve6(host).catch(() => [] as string[]),
  ]);
  return { v4, v6 };
}

function nftSetLiteral(items: string[], fallback: string): string {
  return items.length > 0 ? [...new Set(items)].join(", ") : fallback;
}

export async function renderEgressRuleset(templatePath: string, policy: EgressPolicy): Promise<RenderedEgress> {
  const allowedTcpV4 = new Set<string>();
  const allowedTcpV6 = new Set<string>();
  const allowedUdpV4 = new Set<string>();
  const allowedUdpV6 = new Set<string>();
  const deniedControlV4 = new Set<string>();
  const deniedControlV6 = new Set<string>();
  const hostsLines: string[] = [];

  const addDestinations = async (items: DestinationPort[], v4Set: Set<string>, v6Set: Set<string>, pinHosts: boolean): Promise<void> => {
    for (const item of items) {
      assertValidPort(item.port);
      const ips = await resolveHost(item.host);
      if (ips.v4.length === 0 && ips.v6.length === 0) {
        throw new Error(`Destination ${item.host} did not resolve to any IP`);
      }
      for (const ip of ips.v4) {
        assertValidIpOrCidr(ip, 4);
        v4Set.add(`${ip} . ${item.port}`);
        if (pinHosts && !net.isIP(item.host) && !IPV4_RE.test(item.host)) hostsLines.push(`${ip} ${item.host}`);
      }
      for (const ip of ips.v6) {
        assertValidIpOrCidr(ip, 6);
        v6Set.add(`${ip} . ${item.port}`);
        if (pinHosts && !net.isIP(item.host) && !IPV6_RE.test(item.host)) hostsLines.push(`${ip} ${item.host}`);
      }
    }
  };

  await addDestinations(policy.allowedTcp, allowedTcpV4, allowedTcpV6, policy.pinHosts);
  await addDestinations(policy.allowedUdp ?? [], allowedUdpV4, allowedUdpV6, false);
  await addDestinations(policy.deniedControlHosts.map((host) => ({ host, port: 9 })), deniedControlV4, deniedControlV6, false);

  const deniedV4 = [...deniedControlV4].map((e) => e.slice(0, e.lastIndexOf(" . ")));
  const deniedV6 = [...deniedControlV6].map((e) => e.slice(0, e.lastIndexOf(" . ")));
  for (const ip of deniedV4) assertValidIpOrCidr(ip, 4);
  for (const ip of deniedV6) assertValidIpOrCidr(ip, 6);

  assertNoOverlappingIpv4Cidrs([...allowedTcpV4]);
  assertNoOverlappingIpv4Cidrs([...allowedUdpV4]);

  const template = fs.readFileSync(templatePath, "utf8");
  const logStmt = (prefix: string): string => (policy.enableNftLog ? `log prefix "${prefix}"` : "");
  const platformAgentExemption = policy.preservePlatformAgent
    ? [
        "",
        "        # Railway microVM core agent (rlwy-init, uid=0 in init_user_ns) health/control/DNS channel.",
        "        # Mirrors Railway's built-in railway_idle \"core\" exemption; guest cgroupv2 path lookup is unavailable.",
        "        # Scope: placed AFTER IPv4 metadata denies but BEFORE IPv6 ULA (fc00::/7, incl. fd00:ec2::254 and fd12::10),",
        "        # Railway control-plane, and private_v4 denies — so uid=0 on eth0 (rlwy-init AND raw sandbox.exec()) bypasses",
        "        # those later denies. Untrusted payloads must never run as raw uid=0 exec; bootstrap-runner.sh + setpriv",
        "        # runs them as uid=10001 with no_new_privs and max_user_namespaces=0, so uid=10001 never matches skuid=0.",
        "        meta skuid 0 oifname \"eth0\" counter accept comment \"railway core init (rlwy-init)\"",
        "",
      ].join("\n")
    : "";
  const replacements: Record<string, string> = {
    "{{PLATFORM_AGENT_EXEMPTION}}": platformAgentExemption,
    "{{ALLOWED_TCP_V4}}": nftSetLiteral([...allowedTcpV4], "192.0.2.254 . 9"),
    "{{ALLOWED_UDP_V4}}": nftSetLiteral([...allowedUdpV4], "192.0.2.254 . 9"),
    "{{ALLOWED_TCP_V6}}": nftSetLiteral([...allowedTcpV6], "2001:db8::254 . 9"),
    "{{ALLOWED_UDP_V6}}": nftSetLiteral([...allowedUdpV6], "2001:db8::254 . 9"),
    "{{DENIED_CONTROL_V4}}": nftSetLiteral(deniedV4, "192.0.2.253"),
    "{{DENIED_CONTROL_V6}}": nftSetLiteral(deniedV6, "2001:db8::253"),
    "{{LOG_INVALID}}": logStmt("qaas-egress-invalid: "),
    "{{LOG_METADATA}}": logStmt("qaas-egress-deny-metadata: "),
    "{{LOG_METADATA_NET}}": logStmt("qaas-egress-deny-metadata-net: "),
    "{{LOG_PRIVATE6}}": logStmt("qaas-egress-deny-private6: "),
    "{{LOG_CONTROL}}": logStmt("qaas-egress-deny-control: "),
    "{{LOG_CONTROL6}}": logStmt("qaas-egress-deny-control6: "),
    "{{LOG_ALLOW}}": logStmt("qaas-egress-allow: "),
    "{{LOG_ALLOW6}}": logStmt("qaas-egress-allow6: "),
    "{{LOG_ALLOW_UDP}}": logStmt("qaas-egress-allow-udp: "),
    "{{LOG_ALLOW_UDP6}}": logStmt("qaas-egress-allow-udp6: "),
    "{{LOG_PRIVATE}}": logStmt("qaas-egress-deny-private: "),
    "{{LOG_LOOPBACK}}": logStmt("qaas-egress-deny-loopback: "),
    "{{LOG_DEFAULT}}": logStmt("qaas-egress-deny-default: "),
  };

  let ruleset = template;
  for (const [token, value] of Object.entries(replacements)) {
    ruleset = ruleset.split(token).join(value);
  }
  if (/\{\{[A-Z0-9_]+\}\}/.test(ruleset)) {
    throw new Error("Unexpanded placeholder remaining in rendered nftables ruleset");
  }

  return {
    ruleset,
    hostsFile: [...new Set(hostsLines)].join("\n") + (hostsLines.length > 0 ? "\n" : ""),
    allowedTcpV4: [...allowedTcpV4],
    allowedUdpV4: [...allowedUdpV4],
    allowedTcpV6: [...allowedTcpV6],
    allowedUdpV6: [...allowedUdpV6],
    deniedControlV4: deniedV4,
    deniedControlV6: deniedV6,
  };
}

export function renderCountersOnlyRuleset(ruleset: string): string {
  return ruleset
    .replace(/[ \t]*log prefix "[^"]*"/g, "")
    .replace(/\}[ \t]*\}/g, "}\n}");
}

export function parseHostPort(value: string, defaultPort: number): DestinationPort {
  const trimmed = value.trim();
  const m = /^(.+):(\d{1,5})$/.exec(trimmed);
  const host = m ? m[1]! : trimmed;
  const port = m ? Number(m[2]) : defaultPort;
  assertValidPort(port);
  if (!net.isIP(host) && !IPV4_RE.test(host) && !IPV6_RE.test(host) && !HOSTNAME_RE.test(host)) {
    throw new Error(`Invalid host in target: ${host}`);
  }
  return { host, port };
}

export function runnerAssetPaths(): { bootstrap: string; bounded: string; template: string; seccompSource: string } {
  const here = path.dirname(new URL(import.meta.url).pathname);
  const root = path.resolve(here, "..");
  return {
    bootstrap: path.join(root, "runner", "bootstrap-runner.sh"),
    bounded: path.join(root, "runner", "run-bounded.sh"),
    template: path.join(root, "runner", "egress.nft.template"),
    seccompSource: path.join(root, "runner", "seccomp-exec.c"),
  };
}
