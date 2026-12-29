/**
 * Zero-Node-dependency Preview-URL Resolver, SSRF/Loopback Guard & Same-Origin Bypass Header Sanitizer.
 * Safe for Node CLI, Vite browser bundles (Desktop / Cloud PWA / prodweld.com), and Cloudflare Workers.
 * Explicitly registered in P7 BROWSER_WORKER_SAFE_MODULES.
 */

export type PreviewProvider =
  | 'vercel'
  | 'cloudflare-pages'
  | 'netlify'
  | 'custom-https'
  | 'local-loopback';

export const ALLOWED_PREVIEW_BYPASS_HEADERS = [
  'x-vercel-protection-bypass',
  'cf-access-client-id',
  'cf-access-client-secret',
  'x-preview-bypass'
] as const;

export type AllowedPreviewBypassHeaderName = (typeof ALLOWED_PREVIEW_BYPASS_HEADERS)[number];

export interface PreviewBypassHeader {
  name: string;
  value: string;
}

export interface PreviewProvenance {
  previewProvider: PreviewProvider;
  previewUrlSanitized: string;
  bypassHeaderNames: string[];
}

export interface ResolvePreviewTargetOptions {
  previewUrl: string;
  bypassHeaderName?: string;
  bypassHeaderValue?: string;
  extraBypassHeaders?: readonly PreviewBypassHeader[];
  /** Strictly for local ephemeral HTTP tests — disabled by default to prevent SSRF to loopback. */
  allowLoopbackForTest?: boolean;
}

export interface ResolvedPreviewTarget {
  ok: boolean;
  url?: string;
  origin?: string;
  provider?: PreviewProvider;
  bypassHeaders: PreviewBypassHeader[];
  provenance?: PreviewProvenance;
  error?: string;
}

const ALLOWED_HEADER_SET = new Set<string>(ALLOWED_PREVIEW_BYPASS_HEADERS);
const CONTROL_CHAR_RE = /[\r\n\u0000-\u001f\u007f]/;

function normalizeHost(hostname: string): string {
  return hostname.toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
}

function isPrivateOrLoopbackIpv4(a: number, b: number, c: number, d: number): boolean {
  if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) {
    return true;
  }
  if (a === 10) return true;
  if (a === 127) return true;
  if (a === 0) return true;
  if (a === 169 && b === 254) return true;
  if (a === 172 && b >= 16 && b <= 31) return true;
  if (a === 192 && b === 168) return true;
  if (a === 100 && b >= 64 && b <= 127) return true;
  return false;
}

function isLoopbackHostname(hostname: string): boolean {
  const lower = normalizeHost(hostname);
  return (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower === '127.0.0.1' ||
    lower === '::1' ||
    /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(lower)
  );
}

function isPrivateOrMetadataIp(hostname: string): boolean {
  const lower = normalizeHost(hostname);
  if (
    lower === '0.0.0.0' ||
    lower === '::' ||
    lower === 'metadata.google.internal' ||
    lower === 'metadata' ||
    lower === 'instance-data'
  ) {
    return true;
  }
  // IPv4 private / link-local / carrier-grade NAT / metadata ranges
  const ipv4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4) {
    return isPrivateOrLoopbackIpv4(
      Number(ipv4[1]),
      Number(ipv4[2]),
      Number(ipv4[3]),
      Number(ipv4[4])
    );
  }
  // IPv6 ULA (fc00::/7), link-local (fe80::/10)
  if (/^(?:fc|fd|fe[89ab])[0-9a-f]{0,2}:/i.test(lower)) return true;
  // IPv4-mapped IPv6 in dotted form (::ffff:a.b.c.d)
  const mappedDotted = /^::ffff:(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/i.exec(lower);
  if (mappedDotted) {
    return isPrivateOrLoopbackIpv4(
      Number(mappedDotted[1]),
      Number(mappedDotted[2]),
      Number(mappedDotted[3]),
      Number(mappedDotted[4])
    );
  }
  // IPv4-mapped IPv6 in WHATWG canonical hex form (::ffff:XXXX:XXXX, e.g. ::ffff:a9fe:a9fe or ::ffff:7f00:1)
  const mappedHex = /^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/i.exec(lower);
  if (mappedHex) {
    const hi = Number.parseInt(mappedHex[1]!, 16);
    const lo = Number.parseInt(mappedHex[2]!, 16);
    return isPrivateOrLoopbackIpv4((hi >> 8) & 0xff, hi & 0xff, (lo >> 8) & 0xff, lo & 0xff);
  }
  return false;
}

export function detectPreviewProvider(hostname: string): PreviewProvider {
  const lower = hostname.toLowerCase();
  if (isLoopbackHostname(lower)) return 'local-loopback';
  if (lower.endsWith('.vercel.app') || lower.endsWith('.vercel.sh')) return 'vercel';
  if (lower.endsWith('.pages.dev')) return 'cloudflare-pages';
  if (lower.endsWith('.netlify.app') || lower.endsWith('.netlify.live')) return 'netlify';
  return 'custom-https';
}

export function isPreviewDeploymentUrl(rawUrl: string | undefined): boolean {
  if (!rawUrl) return false;
  try {
    const u = new URL(rawUrl);
    const provider = detectPreviewProvider(u.hostname);
    return provider === 'vercel' || provider === 'cloudflare-pages' || provider === 'netlify';
  } catch {
    return false;
  }
}

export function resolvePreviewTarget(opts: ResolvePreviewTargetOptions): ResolvedPreviewTarget {
  const raw = (opts.previewUrl ?? '').trim();
  if (!raw) {
    return { ok: false, bypassHeaders: [], error: 'Preview URL cannot be empty.' };
  }
  if (CONTROL_CHAR_RE.test(raw)) {
    return { ok: false, bypassHeaders: [], error: 'Preview URL contains illegal control characters.' };
  }

  let parsed: URL;
  try {
    parsed = new URL(raw);
  } catch {
    return { ok: false, bypassHeaders: [], error: `Invalid preview URL: "${raw}".` };
  }

  if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
    return {
      ok: false,
      bypassHeaders: [],
      error: `Unsupported preview URL scheme "${parsed.protocol}" — only https:// is allowed.`
    };
  }

  if (parsed.username || parsed.password) {
    return {
      ok: false,
      bypassHeaders: [],
      error: 'Preview URL must not embed basic-auth credentials in the URL.'
    };
  }

  const loopback = isLoopbackHostname(parsed.hostname);
  if (loopback) {
    if (!opts.allowLoopbackForTest) {
      return {
        ok: false,
        bypassHeaders: [],
        error: `Refused loopback preview URL "${parsed.origin}" (SSRF guard).`
      };
    }
  } else {
    if (isPrivateOrMetadataIp(parsed.hostname)) {
      return {
        ok: false,
        bypassHeaders: [],
        error: `Refused private/metadata IP preview URL "${parsed.origin}" (SSRF guard).`
      };
    }
    if (parsed.protocol !== 'https:') {
      return {
        ok: false,
        bypassHeaders: [],
        error: `Remote preview URLs must use https:// (received "${parsed.protocol}").`
      };
    }
  }

  const rawHeaders: PreviewBypassHeader[] = [];
  if (opts.bypassHeaderName && opts.bypassHeaderValue) {
    rawHeaders.push({ name: opts.bypassHeaderName, value: opts.bypassHeaderValue });
  }
  if (opts.extraBypassHeaders) {
    for (const h of opts.extraBypassHeaders) {
      rawHeaders.push(h);
    }
  }

  const validatedHeaders: PreviewBypassHeader[] = [];
  const seenNames = new Set<string>();
  for (const h of rawHeaders) {
    const cleanName = h.name.trim();
    const lowerName = cleanName.toLowerCase();
    const cleanVal = h.value.trim();
    if (!cleanName || !cleanVal) continue;
    if (!ALLOWED_HEADER_SET.has(lowerName)) {
      return {
        ok: false,
        bypassHeaders: [],
        error: `Disallowed preview bypass header "${cleanName}". Allowed: ${ALLOWED_PREVIEW_BYPASS_HEADERS.join(', ')}.`
      };
    }
    if (CONTROL_CHAR_RE.test(cleanName) || CONTROL_CHAR_RE.test(cleanVal)) {
      return {
        ok: false,
        bypassHeaders: [],
        error: `Preview bypass header "${cleanName}" contains illegal newline/control characters.`
      };
    }
    if (!seenNames.has(lowerName)) {
      seenNames.add(lowerName);
      validatedHeaders.push({ name: cleanName, value: cleanVal });
    }
  }

  const provider = detectPreviewProvider(parsed.hostname);
  const sanitizedUrl = `${parsed.origin}${parsed.pathname}`;

  return {
    ok: true,
    url: parsed.href,
    origin: parsed.origin,
    provider,
    bypassHeaders: validatedHeaders,
    provenance: {
      previewProvider: provider,
      previewUrlSanitized: sanitizedUrl,
      bypassHeaderNames: validatedHeaders.map((h) => h.name)
    }
  };
}

/**
 * Strips preview bypass header names and secret token values from recorded HTTP headers
 * so preview secrets NEVER leak into NetworkRecord.headers, logs, or scorecard.json.
 */
export function stripPreviewSecretsFromHeaders(
  headers: Readonly<Record<string, string>>,
  bypassHeaders: readonly PreviewBypassHeader[]
): Record<string, string> {
  if (bypassHeaders.length === 0) return { ...headers };
  const secretNameSet = new Set<string>(bypassHeaders.map((h) => h.name.toLowerCase()));
  const secretValues = bypassHeaders.map((h) => h.value).filter((v) => v.length >= 4);

  const sanitized: Record<string, string> = {};
  for (const [key, val] of Object.entries(headers)) {
    const lowerKey = key.toLowerCase();
    if (secretNameSet.has(lowerKey) || ALLOWED_HEADER_SET.has(lowerKey)) {
      continue;
    }
    let cleanVal = val;
    for (const secret of secretValues) {
      if (cleanVal.includes(secret)) {
        cleanVal = cleanVal.split(secret).join('[REDACTED_PREVIEW_BYPASS]');
      }
    }
    sanitized[key] = cleanVal;
  }
  return sanitized;
}

/**
 * Builds a plain header record ONLY when the target request URL strictly matches `previewOrigin`.
 * Returns `null` for any cross-origin/third-party URL (preventing secret leakage to CDNs/analytics/Stripe).
 */
export function getSameOriginBypassHeaders(
  requestUrl: string,
  previewOrigin: string | undefined,
  bypassHeaders: readonly PreviewBypassHeader[]
): Record<string, string> | null {
  if (!previewOrigin || bypassHeaders.length === 0) return null;
  try {
    const reqOrigin = new URL(requestUrl).origin;
    if (reqOrigin !== previewOrigin) return null;
  } catch {
    return null;
  }
  const map: Record<string, string> = {};
  for (const h of bypassHeaders) {
    map[h.name] = h.value;
  }
  return map;
}
