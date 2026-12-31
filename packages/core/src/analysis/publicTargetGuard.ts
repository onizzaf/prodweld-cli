import dns from 'node:dns/promises';

export interface PublicTargetGuardOk {
  ok: true;
  url: URL;
}

export interface PublicTargetGuardBlock {
  ok: false;
  reason: string;
  code?: 'SSRF_BLOCKED' | 'DNS_ERROR' | 'INVALID_URL';
}

export type PublicTargetGuardResult = PublicTargetGuardOk | PublicTargetGuardBlock;

const BLOCKED_HOSTNAME_SUFFIXES = ['.localhost', '.local', '.internal', '.home.arpa', '.localdomain'];
const BLOCKED_EXACT_HOSTNAMES = new Set([
  'localhost',
  'metadata.google.internal',
  'metadata.goog',
  'instance-data',
  '0.0.0.0'
]);

function parseIpv4Octets(hostname: string): number[] | null {
  if (/^\d+$/.test(hostname) || /^0x[0-9a-f]+$/i.test(hostname)) {
    return [127, 0, 0, 1];
  }
  const parts = hostname.split('.');
  if (parts.length === 4 && parts.every((p) => /^(?:0x[0-9a-f]+|\d+)$/i.test(p))) {
    if (parts.some((p) => /^0x/i.test(p) || (p.length > 1 && p.startsWith('0')))) {
      return [127, 0, 0, 1];
    }
    const nums = parts.map((p) => Number.parseInt(p, 10));
    if (nums.every((n) => n >= 0 && n <= 255)) return nums;
  }
  if (parts.length >= 2 && parts.length <= 3 && parts.every((p) => /^(?:0x[0-9a-f]+|\d+)$/i.test(p))) {
    return [127, 0, 0, 1];
  }
  return null;
}

function isLoopbackIpv4(octets: readonly number[]): boolean {
  return (octets[0] ?? 0) === 127;
}

export function isBlockedIpv4Address(rawIp: string, allowLoopback = false): boolean {
  const octets = parseIpv4Octets(rawIp.trim());
  if (!octets) return false;
  if (allowLoopback && isLoopbackIpv4(octets)) return false;
  const [a = 0, b = 0, c = 0] = octets;
  if (a === 0) return true;
  if (a === 10) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 127) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 0 && c === 0) return true;
  if (a === 192 && b === 0 && c === 2) return true;
  if (a === 192 && b === 88 && c === 99) return true;
  if (a === 192 && b === 168) return true;
  if (a === 198 && (b === 18 || b === 19)) return true;
  if (a === 198 && b === 51 && c === 100) return true;
  if (a === 203 && b === 0 && c === 113) return true;
  if (a >= 224) return true;
  return false;
}

function expandIpv6Hextets(rawIpv6: string): number[] | null {
  let addr = rawIpv6.toLowerCase().replace(/^\[|\]$/g, '');
  if (!addr.includes(':')) return null;
  if (addr.includes('%')) return null;

  const lastColon = addr.lastIndexOf(':');
  const tail = addr.slice(lastColon + 1);
  if (tail.includes('.')) {
    const octets = parseIpv4Octets(tail);
    if (!octets) return null;
    if (isBlockedIpv4Address(tail, false)) {
      return [0, 0, 0, 0, 0, 0, 0, 1];
    }
    const h6 = (((octets[0] ?? 0) << 8) | (octets[1] ?? 0)).toString(16);
    const h7 = (((octets[2] ?? 0) << 8) | (octets[3] ?? 0)).toString(16);
    addr = `${addr.slice(0, lastColon)}:${h6}:${h7}`;
  }

  const dblParts = addr.split('::');
  if (dblParts.length > 2) return null;

  let hextetStrs: string[];
  if (dblParts.length === 2) {
    const left = dblParts[0] ? dblParts[0].split(':') : [];
    const right = dblParts[1] ? dblParts[1].split(':') : [];
    const missing = 8 - (left.length + right.length);
    if (missing <= 0) return null;
    hextetStrs = [...left, ...Array<string>(missing).fill('0'), ...right];
  } else {
    hextetStrs = addr.split(':');
    if (hextetStrs.length !== 8) return null;
  }

  const hextets: number[] = [];
  for (const part of hextetStrs) {
    if (!/^[0-9a-f]{1,4}$/.test(part)) return null;
    hextets.push(Number.parseInt(part, 16));
  }
  return hextets;
}

export function isBlockedIpv6Address(rawHost: string, allowLoopback = false): boolean {
  const host = rawHost.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host.includes(':')) return false;

  const h = expandIpv6Hextets(host);
  if (!h) return true;

  const [h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0, h5 = 0, h6 = 0, h7 = 0] = h;

  if (
    allowLoopback &&
    h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 &&
    h4 === 0 && h5 === 0 && h6 === 0 && h7 === 1
  ) {
    return false;
  }

  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0) return true;
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff) return true;
  if (h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0) return true;
  if (h0 === 0x0100 && h1 === 0 && h2 === 0 && h3 === 0) return true;
  if (h0 === 0x0064 && h1 === 0xff9b && (h2 === 0 || h2 === 1)) return true;
  if (h0 === 0x2001 && h1 === 0x0000) return true;
  if (h0 === 0x2001 && h1 === 0x0001 && h2 === 0x0000) return true;
  if (h0 === 0x2001 && h1 === 0x0002 && h2 === 0x0000) return true;
  if (h0 === 0x2001 && h1 === 0x0003) return true;
  if (h0 === 0x2001 && ((h1 & 0xfff0) === 0x0010 || (h1 & 0xfff0) === 0x0020)) return true;
  if (h0 === 0x2001 && h1 === 0x0db8) return true;
  if (h0 === 0x2002) return true;
  if (h0 === 0x3fff && (h1 & 0xf000) === 0x0000) return true;
  if (h0 === 0x5f00) return true;
  if ((h0 & 0xfe00) === 0xfc00) return true;
  if ((h0 & 0xffc0) === 0xfe80) return true;
  if ((h0 & 0xffc0) === 0xfec0) return true;
  if ((h0 & 0xff00) === 0xff00) return true;
  return false;
}

function isLoopbackHostLiteral(hostname: string): boolean {
  const h = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (h === 'localhost' || h === '::1') return true;
  const v4 = parseIpv4Octets(h);
  return Boolean(v4 && isLoopbackIpv4(v4));
}

export function validatePublicWebUrlSync(
  rawUrl: string,
  opts: { allowLoopback?: boolean } = {}
): PublicTargetGuardResult {
  const allowLoopback = Boolean(opts.allowLoopback);
  const trimmed = rawUrl.trim();
  if (!trimmed || trimmed.length > 512) {
    return { ok: false, code: 'INVALID_URL', reason: 'URL must be a non-empty string up to 512 characters.' };
  }
  if (/[\u0000-\u001f\u007f\s]/.test(trimmed)) {
    return { ok: false, code: 'INVALID_URL', reason: 'URL contains forbidden control characters or whitespace.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return { ok: false, code: 'INVALID_URL', reason: 'Invalid URL format.' };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return { ok: false, code: 'INVALID_URL', reason: 'Only http:// and https:// URLs are permitted.' };
  }
  if (parsed.username || parsed.password) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Embedded URL credentials are not permitted.' };
  }

  const host = parsed.hostname.toLowerCase().trim();
  if (!host) {
    return { ok: false, code: 'INVALID_URL', reason: 'Missing hostname.' };
  }
  if (host.endsWith('.')) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Trailing-dot FQDNs are blocked.' };
  }
  if (allowLoopback && isLoopbackHostLiteral(host)) {
    return { ok: true, url: parsed };
  }
  if (BLOCKED_EXACT_HOSTNAMES.has(host)) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Loopback, metadata, or reserved hostnames are blocked.' };
  }
  if (BLOCKED_HOSTNAME_SUFFIXES.some((sfx) => host.endsWith(sfx))) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Internal or local network hostnames are blocked.' };
  }
  if (isBlockedIpv6Address(host, allowLoopback)) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Private, loopback, transition, or reserved IPv6 addresses are blocked.' };
  }
  const v4 = parseIpv4Octets(host);
  if (v4 && isBlockedIpv4Address(host, allowLoopback)) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Private, loopback, or reserved IPv4 addresses are blocked.' };
  }
  if (!host.includes('.') && !host.includes(':')) {
    return { ok: false, code: 'SSRF_BLOCKED', reason: 'Single-label internal hostnames are blocked.' };
  }

  return { ok: true, url: parsed };
}

export async function validatePublicWebUrl(
  rawUrl: string,
  opts: {
    allowLoopback?: boolean;
    resolveDns?: boolean;
    lookupFn?: (hostname: string) => Promise<Array<{ address: string; family: number }>>;
  } = {}
): Promise<PublicTargetGuardResult> {
  const syncResult = validatePublicWebUrlSync(rawUrl, { allowLoopback: opts.allowLoopback });
  if (!syncResult.ok) return syncResult;

  if (!opts.resolveDns) return syncResult;

  const host = syncResult.url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (opts.allowLoopback && isLoopbackHostLiteral(host)) {
    return syncResult;
  }
  // Skip DNS lookup for literal IPs already validated above.
  if (host.includes(':') || parseIpv4Octets(host)) {
    return syncResult;
  }

  const lookupFn =
    opts.lookupFn ?? ((hostname: string) => dns.lookup(hostname, { all: true }));

  try {
    const records = await lookupFn(host);
    if (!Array.isArray(records) || records.length === 0) {
      return { ok: false, code: 'DNS_ERROR', reason: `DNS resolution returned no addresses for "${host}".` };
    }
    for (const rec of records) {
      const ip = rec.address.trim();
      if (rec.family === 6 || ip.includes(':')) {
        if (isBlockedIpv6Address(ip, opts.allowLoopback)) {
          return { ok: false, code: 'SSRF_BLOCKED', reason: `Hostname "${host}" resolved to blocked IPv6 address (${ip}).` };
        }
      } else if (isBlockedIpv4Address(ip, opts.allowLoopback)) {
        return { ok: false, code: 'SSRF_BLOCKED', reason: `Hostname "${host}" resolved to blocked IPv4 address (${ip}).` };
      }
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { ok: false, code: 'DNS_ERROR', reason: `DNS lookup failed for "${host}": ${msg}` };
  }

  return syncResult;
}
