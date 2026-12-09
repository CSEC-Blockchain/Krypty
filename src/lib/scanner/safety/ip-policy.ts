import net from "node:net";

/**
 * IP destination policy. Krypty must never reach loopback, private, link-local,
 * CGNAT, multicast, reserved, documentation or cloud-metadata addresses.
 * Anything we cannot parse is treated as prohibited (fail closed).
 */

type Cidr = { base: bigint; bits: number; size: 32 | 128; label: string };

function v4ToBigInt(ip: string): bigint {
  const parts = ip.split(".").map((p) => Number(p));
  if (parts.length !== 4 || parts.some((p) => !Number.isInteger(p) || p < 0 || p > 255)) {
    throw new Error(`invalid IPv4: ${ip}`);
  }
  return parts.reduce((acc, p) => (acc << 8n) + BigInt(p), 0n);
}

function v6ToBigInt(ip: string): bigint {
  let addr = ip.toLowerCase();
  const zone = addr.indexOf("%");
  if (zone !== -1) addr = addr.slice(0, zone);
  // Embedded IPv4 tail (e.g. ::ffff:1.2.3.4)
  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    const v4 = v4ToBigInt(tail);
    addr = `${addr.slice(0, lastColon + 1)}${(v4 >> 16n).toString(16)}:${(v4 & 0xffffn).toString(16)}`;
  }
  const [head, rest] = addr.split("::");
  const headParts = head ? head.split(":") : [];
  const restParts = rest !== undefined && rest !== "" ? rest.split(":") : [];
  const missing = addr.includes("::") ? 8 - headParts.length - restParts.length : 0;
  const groups = [...headParts, ...Array<string>(missing).fill("0"), ...restParts];
  if (groups.length !== 8) throw new Error(`invalid IPv6: ${ip}`);
  return groups.reduce((acc, g) => {
    if (!/^[0-9a-f]{1,4}$/.test(g)) throw new Error(`invalid IPv6: ${ip}`);
    return (acc << 16n) + BigInt(parseInt(g, 16));
  }, 0n);
}

function cidr(spec: string, label: string): Cidr {
  const [addr, bitsStr] = spec.split("/") as [string, string];
  const v = net.isIP(addr);
  if (v === 4) return { base: v4ToBigInt(addr), bits: Number(bitsStr), size: 32, label };
  return { base: v6ToBigInt(addr), bits: Number(bitsStr), size: 128, label };
}

const BLOCKED: Cidr[] = [
  cidr("0.0.0.0/8", "this-network"),
  cidr("10.0.0.0/8", "private"),
  cidr("100.64.0.0/10", "carrier-grade NAT"),
  cidr("127.0.0.0/8", "loopback"),
  cidr("169.254.0.0/16", "link-local / cloud metadata"),
  cidr("172.16.0.0/12", "private"),
  cidr("192.0.0.0/24", "IETF protocol assignments"),
  cidr("192.0.2.0/24", "documentation"),
  cidr("192.88.99.0/24", "6to4 relay"),
  cidr("192.168.0.0/16", "private"),
  cidr("198.18.0.0/15", "benchmarking"),
  cidr("198.51.100.0/24", "documentation"),
  cidr("203.0.113.0/24", "documentation"),
  cidr("224.0.0.0/4", "multicast"),
  cidr("240.0.0.0/4", "reserved"),
  cidr("255.255.255.255/32", "broadcast"),
  cidr("::/128", "unspecified"),
  cidr("::1/128", "loopback"),
  cidr("64:ff9b::/96", "NAT64"),
  cidr("64:ff9b:1::/48", "NAT64 local"),
  cidr("100::/64", "discard"),
  cidr("2001::/23", "IETF protocol assignments"),
  cidr("2001:db8::/32", "documentation"),
  cidr("2002::/16", "6to4"),
  cidr("fc00::/7", "unique local"),
  cidr("fe80::/10", "link-local"),
  cidr("fec0::/10", "site-local"),
  cidr("ff00::/8", "multicast"),
];

function inCidr(value: bigint, size: 32 | 128, c: Cidr): boolean {
  if (size !== c.size) return false;
  const shift = BigInt(c.size - c.bits);
  return value >> shift === c.base >> shift;
}

export type IpVerdict = { allowed: true } | { allowed: false; reason: string };

/** Returns whether an IP literal is a permitted public destination. */
export function checkIp(ip: string): IpVerdict {
  const version = net.isIP(ip.replace(/^\[|\]$/g, "").split("%")[0] ?? "");
  if (version === 0) return { allowed: false, reason: "not a valid IP address" };
  const clean = ip.replace(/^\[|\]$/g, "");
  try {
    if (version === 4) {
      const v = v4ToBigInt(clean);
      const hit = BLOCKED.find((c) => inCidr(v, 32, c));
      return hit ? { allowed: false, reason: `${hit.label} address (${clean})` } : { allowed: true };
    }
    const v = v6ToBigInt(clean);
    // IPv4-mapped (::ffff:0:0/96) and IPv4-compatible (::/96) — evaluate the embedded IPv4.
    if (v >> 32n === 0xffffn || v >> 32n === 0n) {
      const v4 = v & 0xffffffffn;
      const dotted = [24n, 16n, 8n, 0n].map((s) => ((v4 >> s) & 0xffn).toString()).join(".");
      const inner = checkIp(dotted);
      return inner.allowed ? inner : { allowed: false, reason: `IPv4-embedded IPv6: ${inner.reason}` };
    }
    const hit = BLOCKED.find((c) => inCidr(v, 128, c));
    return hit ? { allowed: false, reason: `${hit.label} address (${clean})` } : { allowed: true };
  } catch {
    return { allowed: false, reason: "unparseable IP address" };
  }
}
