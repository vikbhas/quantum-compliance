import { isIP } from "node:net";

/**
 * Client IP for rate limiting only (never stored or logged raw). X-Forwarded-For is trusted
 * only through `trustedHops` proxies: the client is the entry the outermost trusted proxy
 * appended, i.e. the `trustedHops`-th from the right. Anything the client prepends is ignored.
 * An `IP:port` or `[IPv6]:port` entry counts as its IP (SEC-tls-checker-17).
 * Returns null when no proxy is trusted or the header is missing or malformed; the caller
 * then applies the separate global ceiling for unidentified clients (SEC-tls-checker-1).
 */
export function clientIp(headers: Headers, trustedHops: number): string | null {
  if (trustedHops <= 0) return null;
  const xff = headers.get("x-forwarded-for");
  if (!xff) return null;
  const parts = xff.split(",").map((p) => p.trim());
  if (parts.length < trustedHops) return null;
  const candidate = stripPort(parts[parts.length - trustedHops] ?? "");
  return isIP(candidate) ? candidate : null;
}

const IPV4_WITH_PORT = /^(\d{1,3}(?:\.\d{1,3}){3}):(\d{1,5})$/;
const BRACKETED_WITH_PORT = /^\[([0-9A-Fa-f:.]+)\]:(\d{1,5})$/;

/**
 * Removes a port only from the two unambiguous forms some proxies append (SEC-tls-checker-17):
 * `a.b.c.d:port` and `[v6]:port`, port 1-65535. A bare IPv6 address is never touched: its
 * last group can look like a port. Anything else is returned unchanged for isIP to judge.
 */
function stripPort(entry: string): string {
  const m = IPV4_WITH_PORT.exec(entry) ?? BRACKETED_WITH_PORT.exec(entry);
  if (!m) return entry;
  const port = Number(m[2]);
  return port >= 1 && port <= 65535 ? (m[1] as string) : entry;
}

/** Expands an IPv6 literal (optionally with an embedded IPv4 tail) to 8 hextets. */
function ipv6Hextets(ip: string): number[] {
  let s = ip.toLowerCase();
  const zone = s.indexOf("%");
  if (zone >= 0) s = s.slice(0, zone);
  const v4 = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(s);
  if (v4) {
    const [a, b, c, d] = v4.slice(1).map(Number) as [number, number, number, number];
    s = `${s.slice(0, v4.index)}${((a << 8) | b).toString(16)}:${((c << 8) | d).toString(16)}`;
  }
  const [head = "", tail] = s.split("::");
  const left = head ? head.split(":") : [];
  const right = tail ? tail.split(":") : [];
  const fill = tail === undefined ? [] : Array<string>(8 - left.length - right.length).fill("0");
  const all = [...left, ...fill, ...right].map((h) => parseInt(h, 16));
  if (all.length !== 8 || all.some((n) => Number.isNaN(n))) throw new Error("clientIdentity: bad IPv6");
  return all;
}

/**
 * Rate-limit identity of a client IP (SEC-tls-checker-2): IPv4 stays /32, IPv4-mapped IPv6
 * is unmapped to IPv4, and every other IPv6 address is masked to its /64 (one subscriber
 * line usually owns a whole /64). The result is only ever used as HMAC input.
 */
export function clientIdentity(ip: string): string {
  const family = isIP(ip.split("%")[0] ?? "");
  if (family === 4) return ip;
  if (family !== 6) throw new Error("clientIdentity: not an IP address");
  const h = ipv6Hextets(ip);
  if (h.slice(0, 5).every((x) => x === 0) && h[5] === 0xffff) {
    return [h[6]! >> 8, h[6]! & 0xff, h[7]! >> 8, h[7]! & 0xff].join(".");
  }
  return `${h.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`;
}
