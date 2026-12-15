import dns from "node:dns/promises";
import fs from "node:fs";
import net from "node:net";
import path from "node:path";

export interface EgressPolicy {
  allowedTcp: Array<{ host: string; port: number }>;
  allowedUdp?: Array<{ host: string; port: number }>;
  deniedControlHosts: string[];
  pinHosts: boolean;
  extraAllowedV4?: string[];
  enableNftLog?: boolean;
}

export interface RenderedEgress {
  ruleset: string;
  hostsFile: string;
  allowedV4: string[];
  allowedV6: string[];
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

async function resolveHost(host: string): Promise<{ v4: string[]; v6: string[] }> {
  if (net.isIP(host)) {
    return net.isIPv4(host) ? { v4: [host], v6: [] } : { v4: [], v6: [host] };
  }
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
  return items.length > 0 ? items.join(", ") : fallback;
}

export async function renderEgressRuleset(templatePath: string, policy: EgressPolicy): Promise<RenderedEgress> {
  const allowedV4 = new Set<string>(policy.extraAllowedV4 ?? []);
  const allowedV6 = new Set<string>();
  const deniedControlV4 = new Set<string>();
  const deniedControlV6 = new Set<string>();
  const tcpPorts = new Set<number>();
  const udpPorts = new Set<number>();
  const hostsLines: string[] = [];

  for (const item of policy.allowedTcp) {
    assertValidPort(item.port);
    tcpPorts.add(item.port);
    const ips = await resolveHost(item.host);
    if (ips.v4.length === 0 && ips.v6.length === 0) {
      throw new Error(`Allowed destination ${item.host} did not resolve to any IP`);
    }
    for (const ip of ips.v4) {
      assertValidIpOrCidr(ip, 4);
      allowedV4.add(ip);
      if (policy.pinHosts && !net.isIP(item.host)) hostsLines.push(`${ip} ${item.host}`);
    }
    for (const ip of ips.v6) {
      assertValidIpOrCidr(ip, 6);
      allowedV6.add(ip);
      if (policy.pinHosts && !net.isIP(item.host)) hostsLines.push(`${ip} ${item.host}`);
    }
  }

  for (const item of policy.allowedUdp ?? []) {
    assertValidPort(item.port);
    udpPorts.add(item.port);
    const ips = await resolveHost(item.host);
    for (const ip of ips.v4) {
      assertValidIpOrCidr(ip, 4);
      allowedV4.add(ip);
    }
    for (const ip of ips.v6) {
      assertValidIpOrCidr(ip, 6);
      allowedV6.add(ip);
    }
  }

  for (const host of policy.deniedControlHosts) {
    const ips = await resolveHost(host);
    for (const ip of ips.v4) {
      assertValidIpOrCidr(ip, 4);
      deniedControlV4.add(ip);
    }
    for (const ip of ips.v6) {
      assertValidIpOrCidr(ip, 6);
      deniedControlV6.add(ip);
    }
  }

  for (const extra of policy.extraAllowedV4 ?? []) assertValidIpOrCidr(extra, 4);
  if (tcpPorts.size === 0) tcpPorts.add(9);
  if (udpPorts.size === 0) udpPorts.add(9);

  const template = fs.readFileSync(templatePath, "utf8");
  const logStmt = (prefix: string): string => (policy.enableNftLog ? `log prefix "${prefix}"` : "");
  const replacements: Record<string, string> = {
    "{{ALLOWED_V4}}": nftSetLiteral([...allowedV4], "192.0.2.254"),
    "{{ALLOWED_V6}}": nftSetLiteral([...allowedV6], "2001:db8::254"),
    "{{ALLOWED_TCP_PORTS}}": [...tcpPorts].join(", "),
    "{{ALLOWED_UDP_PORTS}}": [...udpPorts].join(", "),
    "{{DENIED_CONTROL_V4}}": nftSetLiteral([...deniedControlV4], "192.0.2.253"),
    "{{DENIED_CONTROL_V6}}": nftSetLiteral([...deniedControlV6], "2001:db8::253"),
    "{{LOG_INVALID}}": logStmt("qaas-egress-invalid: "),
    "{{LOG_METADATA}}": logStmt("qaas-egress-deny-metadata: "),
    "{{LOG_METADATA_NET}}": logStmt("qaas-egress-deny-metadata-net: "),
    "{{LOG_PRIVATE6}}": logStmt("qaas-egress-deny-private6: "),
    "{{LOG_CONTROL}}": logStmt("qaas-egress-deny-control: "),
    "{{LOG_CONTROL6}}": logStmt("qaas-egress-deny-control6: "),
    "{{LOG_ALLOW}}": logStmt("qaas-egress-allow: "),
    "{{LOG_ALLOW6}}": logStmt("qaas-egress-allow6: "),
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
    allowedV4: [...allowedV4],
    allowedV6: [...allowedV6],
    deniedControlV4: [...deniedControlV4],
    deniedControlV6: [...deniedControlV6],
  };
}

export function runnerAssetPaths(): { bootstrap: string; bounded: string; template: string } {
  const here = path.dirname(new URL(import.meta.url).pathname);
  const root = path.resolve(here, "..");
  return {
    bootstrap: path.join(root, "runner", "bootstrap-runner.sh"),
    bounded: path.join(root, "runner", "run-bounded.sh"),
    template: path.join(root, "runner", "egress.nft.template"),
  };
}
