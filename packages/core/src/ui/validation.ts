import dns from 'node:dns';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { ALLOWED_ARTIFACT_FILES, DashboardHttpError, PACK_ID_RE, RUN_ID_RE } from './contract.js';

const MAX_PATH_LENGTH = 1024;
const UNC_OR_DEVICE_PATH_RE = /^(?:\\\\|\/\/|\\\\\?\\|\\\\\.\\)/;
const CONTROL_CHAR_RE = /[\u0000-\u001f\u007f]/;

const DANGEROUS_PORTS = new Set([22, 25, 445, 3306, 5432, 6379, 27017]);

const SYSTEM_ROOTS_POSIX = ['/etc', '/proc', '/sys', '/dev'] as const;
const SYSTEM_ROOTS_WIN = [
  'c:\\windows',
  'c:\\program files',
  'c:\\program files (x86)'
] as const;

export type DnsLookupResult = { address: string; family: number };
export type DnsLookupFn = (hostname: string) => Promise<DnsLookupResult[]>;

function isSubPath(candidate: string, root: string, caseInsensitive: boolean): boolean {
  const c = caseInsensitive ? candidate.toLowerCase() : candidate;
  const r = caseInsensitive ? root.toLowerCase() : root;
  const normalizedRoot = r.endsWith(path.sep) ? r.slice(0, -1) : r;
  return c === normalizedRoot || c.startsWith(`${normalizedRoot}${path.sep}`);
}

function isBlockedSystemPath(candidate: string): boolean {
  const normalizedWin = candidate.replaceAll('/', '\\').toLowerCase();
  for (const winRoot of SYSTEM_ROOTS_WIN) {
    if (normalizedWin === winRoot || normalizedWin.startsWith(`${winRoot}\\`)) {
      return true;
    }
  }

  const normalizedPosix = candidate.replaceAll('\\', '/').toLowerCase();
  for (const posixRoot of SYSTEM_ROOTS_POSIX) {
    if (normalizedPosix === posixRoot || normalizedPosix.startsWith(`${posixRoot}/`)) {
      return true;
    }
  }

  const sshDir = path.join(os.homedir(), '.ssh');
  const caseInsensitive = process.platform === 'win32';
  if (isSubPath(candidate, sshDir, caseInsensitive)) {
    return true;
  }

  // Also reject explicit ~/.ssh or user .ssh directory segments
  if (/(?:^|[\\/])\.ssh(?:$|[\\/])/i.test(candidate)) {
    return true;
  }

  return false;
}

export function validateOperatorPath(
  raw: string | undefined,
  kind: 'dir' | 'json-file',
  workspaceRoot?: string
): string {
  if (typeof raw !== 'string') {
    throw new DashboardHttpError(400, 'Path must be a non-empty string.');
  }
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new DashboardHttpError(400, 'Path cannot be empty.');
  }
  if (trimmed.length > MAX_PATH_LENGTH) {
    throw new DashboardHttpError(400, `Path exceeds maximum length of ${MAX_PATH_LENGTH} characters.`);
  }
  if (CONTROL_CHAR_RE.test(trimmed)) {
    throw new DashboardHttpError(400, 'Path contains forbidden control or NUL characters.');
  }
  if (UNC_OR_DEVICE_PATH_RE.test(trimmed)) {
    throw new DashboardHttpError(400, 'UNC and device paths are forbidden.');
  }
  if (isBlockedSystemPath(trimmed)) {
    throw new DashboardHttpError(403, 'Access to OS system or SSH directories is forbidden.');
  }

  const resolved = path.resolve(trimmed);
  if (isBlockedSystemPath(resolved)) {
    throw new DashboardHttpError(403, 'Access to OS system or SSH directories is forbidden.');
  }

  if (!fs.existsSync(resolved)) {
    throw new DashboardHttpError(400, `Path does not exist: ${trimmed}`);
  }

  let canonical: string;
  try {
    canonical = fs.realpathSync(resolved);
  } catch {
    throw new DashboardHttpError(400, `Unable to resolve path: ${trimmed}`);
  }

  if (isBlockedSystemPath(canonical)) {
    throw new DashboardHttpError(403, 'Access to OS system or SSH directories is forbidden.');
  }

  const stat = fs.statSync(canonical);
  if (kind === 'dir') {
    if (!stat.isDirectory()) {
      throw new DashboardHttpError(400, 'Expected a directory path.');
    }
  } else {
    if (!stat.isFile() || path.extname(canonical).toLowerCase() !== '.json') {
      throw new DashboardHttpError(400, 'Expected an existing .json file path.');
    }
  }

  if (workspaceRoot && workspaceRoot.trim()) {
    let wsReal: string;
    try {
      wsReal = fs.realpathSync(path.resolve(workspaceRoot));
    } catch {
      throw new DashboardHttpError(500, 'Configured workspaceRoot does not exist.');
    }
    const caseInsensitive = process.platform === 'win32';
    if (!isSubPath(canonical, wsReal, caseInsensitive)) {
      throw new DashboardHttpError(403, 'Path is outside the allowed workspace root.');
    }
  }

  return canonical;
}

export function validateContainedArtifactPath(
  dataDir: string,
  subDir: 'runs' | 'packs',
  safeId: string,
  fileName: string
): string {
  const idPattern = subDir === 'runs' ? RUN_ID_RE : PACK_ID_RE;
  if (!idPattern.test(safeId)) {
    throw new DashboardHttpError(400, `Invalid ${subDir === 'runs' ? 'runId' : 'packId'} format.`);
  }
  const baseName = path.basename(fileName);
  if (
    !baseName ||
    baseName !== fileName ||
    CONTROL_CHAR_RE.test(baseName) ||
    !ALLOWED_ARTIFACT_FILES.has(baseName)
  ) {
    throw new DashboardHttpError(400, 'Artifact file name is not permitted.');
  }

  const resolvedDataRoot = path.resolve(dataDir);
  if (!fs.existsSync(resolvedDataRoot)) {
    throw new DashboardHttpError(404, 'Artifact root directory not found.');
  }
  const realDataRoot = fs.realpathSync(resolvedDataRoot);
  const itemDir = path.resolve(realDataRoot, subDir, safeId);
  if (!fs.existsSync(itemDir)) {
    throw new DashboardHttpError(404, 'Requested artifact directory not found.');
  }
  const resolvedRoot = fs.realpathSync(itemDir);
  if (!resolvedRoot.startsWith(realDataRoot + path.sep)) {
    throw new DashboardHttpError(403, 'Artifact directory escapes data root.');
  }

  const candidate = path.resolve(resolvedRoot, baseName);
  if (!fs.existsSync(candidate)) {
    throw new DashboardHttpError(404, 'Requested artifact file not found.');
  }
  const realCandidate = fs.realpathSync(candidate);
  if (!realCandidate.startsWith(resolvedRoot + path.sep)) {
    throw new DashboardHttpError(403, 'Artifact path traversal blocked.');
  }
  if (!fs.statSync(realCandidate).isFile()) {
    throw new DashboardHttpError(404, 'Requested artifact is not a regular file.');
  }

  return realCandidate;
}

function parseIpv4Octets(ip: string): [number, number, number, number] | undefined {
  const parts = ip.split('.');
  if (parts.length !== 4) return undefined;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return undefined;
    const n = Number(part);
    if (n < 0 || n > 255) return undefined;
    nums.push(n);
  }
  return [nums[0]!, nums[1]!, nums[2]!, nums[3]!];
}

function expandIpv6(ip: string): number[] | undefined {
  const clean = ip.toLowerCase().split('%')[0] ?? '';
  let normalized = clean;
  // Handle embedded IPv4 suffix (e.g. ::ffff:169.254.169.254)
  const lastColon = normalized.lastIndexOf(':');
  if (lastColon !== -1 && normalized.includes('.')) {
    const v4Part = normalized.slice(lastColon + 1);
    const octets = parseIpv4Octets(v4Part);
    if (!octets) return undefined;
    const hi = ((octets[0] << 8) | octets[1]).toString(16);
    const lo = ((octets[2] << 8) | octets[3]).toString(16);
    normalized = `${normalized.slice(0, lastColon + 1)}${hi}:${lo}`;
  }

  const halves = normalized.split('::');
  if (halves.length > 2) return undefined;
  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return undefined;
  if (halves.length === 2 && missing < 1) return undefined;

  const groups = [...left, ...Array.from({ length: Math.max(0, missing) }, () => '0'), ...right];
  if (groups.length !== 8) return undefined;
  const out: number[] = [];
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return undefined;
    out.push(parseInt(g, 16));
  }
  return out;
}

function extractMappedIpv4(groups: readonly number[]): [number, number, number, number] | undefined {
  if (
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0xffff
  ) {
    return [
      (groups[6]! >> 8) & 0xff,
      groups[6]! & 0xff,
      (groups[7]! >> 8) & 0xff,
      groups[7]! & 0xff
    ];
  }
  return undefined;
}

function isAlwaysBlockedIpv4(o: readonly [number, number, number, number]): boolean {
  const [a, b, c, d] = o;
  // 0.0.0.0/8 (unspecified / "this" network)
  if (a === 0) return true;
  // 169.254.0.0/16 (link-local / cloud metadata)
  if (a === 169 && b === 254) return true;
  // 100.100.100.200 (Alibaba cloud metadata)
  if (a === 100 && b === 100 && c === 100 && d === 200) return true;
  // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved
  if (a >= 224) return true;
  return false;
}

function isPrivateOrLoopbackIpv4(o: readonly [number, number, number, number]): boolean {
  const [a, b] = o;
  if (a === 127) return true;
  if (a === 10) return true;
  // 100.64.0.0/10 (RFC 6598 CGNAT / shared address space)
  if (a === 100 && b >= 64 && b <= 127) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  return false;
}

function isBlockedIp(rawIp: string, blockPrivateTargets: boolean): string | undefined {
  const trimmed = rawIp.trim().replace(/^\[|\]$/g, '');
  const family = net.isIP(trimmed);
  if (family === 4) {
    const octets = parseIpv4Octets(trimmed);
    if (!octets) return 'Malformed IPv4 address.';
    if (isAlwaysBlockedIpv4(octets)) {
      return `Target IP ${trimmed} is unconditionally blocked.`;
    }
    if (blockPrivateTargets && isPrivateOrLoopbackIpv4(octets)) {
      return `Private/loopback target IP ${trimmed} is blocked by policy.`;
    }
    return undefined;
  }

  if (family === 6) {
    const groups = expandIpv6(trimmed);
    if (!groups) return 'Malformed IPv6 address.';

    const mapped = extractMappedIpv4(groups);
    if (mapped) {
      if (isAlwaysBlockedIpv4(mapped)) {
        return `IPv4-mapped target ${trimmed} is unconditionally blocked.`;
      }
      if (blockPrivateTargets && isPrivateOrLoopbackIpv4(mapped)) {
        return `IPv4-mapped private/loopback target ${trimmed} is blocked by policy.`;
      }
      return undefined;
    }

    // :: (unspecified)
    if (groups.every((g) => g === 0)) {
      return `Target IP ${trimmed} is unconditionally blocked.`;
    }
    // Deprecated IPv4-compatible IPv6 (::a.b.c.d, excluding :: and ::1)
    const isIpv6Loopback = groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1;
    if (
      !isIpv6Loopback &&
      groups[0] === 0 &&
      groups[1] === 0 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0
    ) {
      return `IPv4-compatible IPv6 target ${trimmed} is unconditionally blocked.`;
    }
    // NAT64 well-known (64:ff9b::/96) and local-use (64:ff9b:1::/48)
    if (
      groups[0] === 0x0064 &&
      groups[1] === 0xff9b &&
      ((groups[2] === 0 && groups[3] === 0 && groups[4] === 0 && groups[5] === 0) ||
        groups[2] === 0x0001)
    ) {
      return `NAT64 target IP ${trimmed} is unconditionally blocked.`;
    }
    // Teredo tunneling (2001:0000::/32)
    if (groups[0] === 0x2001 && groups[1] === 0x0000) {
      return `Teredo IPv6 target ${trimmed} is unconditionally blocked.`;
    }
    // 6to4 tunneling (2002::/16)
    if (groups[0] === 0x2002) {
      return `6to4 IPv6 target ${trimmed} is unconditionally blocked.`;
    }
    // fe80::/10 (link-local)
    if ((groups[0]! & 0xffc0) === 0xfe80) {
      return `Link-local target IP ${trimmed} is unconditionally blocked.`;
    }
    // fd00:ec2::254 (AWS IMDSv6)
    if (
      groups[0] === 0xfd00 &&
      groups[1] === 0x0ec2 &&
      groups[2] === 0 &&
      groups[3] === 0 &&
      groups[4] === 0 &&
      groups[5] === 0 &&
      groups[6] === 0 &&
      groups[7] === 0x0254
    ) {
      return `Cloud metadata IP ${trimmed} is unconditionally blocked.`;
    }
    // Multicast ff00::/8
    if ((groups[0]! & 0xff00) === 0xff00) {
      return `Multicast target IP ${trimmed} is unconditionally blocked.`;
    }

    if (blockPrivateTargets) {
      // ::1 (loopback)
      if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) {
        return `Loopback target IP ${trimmed} is blocked by policy.`;
      }
      // fc00::/7 (unique local address)
      if ((groups[0]! & 0xfe00) === 0xfc00) {
        return `Private target IP ${trimmed} is blocked by policy.`;
      }
    }
    return undefined;
  }

  return undefined;
}

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  return dns.promises.lookup(hostname, { all: true });
};

export async function validateTargetUrl(
  rawUrl: string | undefined,
  boundPort: number,
  blockPrivateTargets: boolean,
  lookupFn: DnsLookupFn = defaultDnsLookup
): Promise<string> {
  if (typeof rawUrl !== 'string' || !rawUrl.trim()) {
    throw new DashboardHttpError(400, 'Target URL must be a non-empty string.');
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl.trim());
  } catch {
    throw new DashboardHttpError(400, 'Target URL is malformed.');
  }

  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new DashboardHttpError(400, 'Only http: and https: target URLs are permitted.');
  }

  const authority = rawUrl.trim().replace(/^https?:\/\//i, '').split(/[/?#]/, 1)[0] ?? '';
  if (parsed.username || authority.includes('@')) {
    throw new DashboardHttpError(400, 'Target URL must not contain embedded userinfo credentials.');
  }

  const effectivePort = parsed.port
    ? Number(parsed.port)
    : parsed.protocol === 'https:'
      ? 443
      : 80;

  if (!Number.isInteger(effectivePort) || effectivePort < 1 || effectivePort > 65535) {
    throw new DashboardHttpError(400, 'Target URL has an invalid port.');
  }
  if (DANGEROUS_PORTS.has(effectivePort)) {
    throw new DashboardHttpError(403, `Target port ${effectivePort} is forbidden.`);
  }

  const rawHostname = parsed.hostname.toLowerCase();
  const bareHostname = rawHostname.replace(/^\[|\]$/g, '').replace(/\.+$/, '');

  // Unconditionally block cloud metadata hostnames (with or without trailing dot)
  if (bareHostname === 'metadata.google.internal') {
    throw new DashboardHttpError(403, 'Cloud metadata hostname is unconditionally blocked.');
  }

  // Unconditionally block targeting the dashboard server itself
  const isSelfMappedLoopback = (() => {
    if (net.isIP(bareHostname) !== 6) return false;
    const g = expandIpv6(bareHostname);
    if (!g) return false;
    const mapped = extractMappedIpv4(g);
    return Boolean(mapped && mapped[0] === 127 && mapped[1] === 0 && mapped[2] === 0 && mapped[3] === 1);
  })();
  const isSelfHost =
    bareHostname === '127.0.0.1' ||
    bareHostname === 'localhost' ||
    bareHostname === '::1' ||
    isSelfMappedLoopback;
  if (isSelfHost && effectivePort === boundPort) {
    throw new DashboardHttpError(403, 'Scanning the ProdWeld dashboard server itself is forbidden.');
  }

  if (net.isIP(bareHostname) !== 0) {
    const blockedReason = isBlockedIp(bareHostname, blockPrivateTargets);
    if (blockedReason) {
      throw new DashboardHttpError(403, blockedReason);
    }
    return parsed.href;
  }

  if (blockPrivateTargets && (bareHostname === 'localhost' || bareHostname.endsWith('.localhost'))) {
    throw new DashboardHttpError(403, 'Loopback localhost targets are blocked by policy.');
  }

  let resolvedAddresses: DnsLookupResult[];
  try {
    resolvedAddresses = await lookupFn(bareHostname);
  } catch {
    throw new DashboardHttpError(400, `Unable to resolve target hostname "${bareHostname}".`);
  }

  if (!resolvedAddresses || resolvedAddresses.length === 0) {
    throw new DashboardHttpError(400, `Target hostname "${bareHostname}" did not resolve to any IP address.`);
  }

  for (const record of resolvedAddresses) {
    const addr = record.address.trim().replace(/^\[|\]$/g, '');
    if ((addr === '127.0.0.1' || addr === '::1') && effectivePort === boundPort) {
      throw new DashboardHttpError(403, 'Target hostname resolves to the ProdWeld dashboard itself.');
    }
    const blockedReason = isBlockedIp(addr, blockPrivateTargets);
    if (blockedReason) {
      throw new DashboardHttpError(403, blockedReason);
    }
  }

  return parsed.href;
}
