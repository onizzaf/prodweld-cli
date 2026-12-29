const DEFAULT_MAX_PAGES = 5;
const MIN_MAX_PAGES = 1;
const MAX_MAX_PAGES = 15;
const DEFAULT_TIMEOUT_MS = 5000;

const PRIORITY_PATHS = [
  '/pricing',
  '/signup',
  '/register',
  '/login',
  '/checkout',
  '/billing',
  '/docs',
  '/contact',
  '/dashboard',
  '/app'
] as const;

const BINARY_OR_ASSET_EXTENSIONS = new Set([
  '.pdf',
  '.png',
  '.jpg',
  '.jpeg',
  '.gif',
  '.webp',
  '.svg',
  '.ico',
  '.zip',
  '.tar',
  '.gz',
  '.xml',
  '.json',
  '.txt',
  '.css',
  '.js',
  '.mjs',
  '.woff',
  '.woff2',
  '.ttf',
  '.eot',
  '.mp4',
  '.mp3',
  '.wav',
  '.csv'
]);

const SKIPPED_SCHEMES = ['mailto:', 'tel:', 'javascript:', 'data:', 'blob:'] as const;

export interface DiscoverCrawlRoutesOptions {
  /** Maximum pages to return (default 5, clamped 1..15). */
  maxPages?: number;
  /** Per-fetch timeout in ms (default 5000). */
  timeoutMs?: number;
  /** Optional explicit routes to preserve ahead of discovered links. */
  seedRoutes?: readonly string[];
  /** Injectable fetch implementation for unit tests (defaults to globalThis.fetch). */
  fetchImpl?: typeof fetch;
}

export function clampMaxPages(maxPages?: number): number {
  if (maxPages === undefined || !Number.isFinite(maxPages)) {
    return DEFAULT_MAX_PAGES;
  }
  return Math.max(MIN_MAX_PAGES, Math.min(MAX_MAX_PAGES, Math.floor(maxPages)));
}

function decodeBasicEntities(raw: string): string {
  return raw
    .replaceAll('&amp;', '&')
    .replaceAll('&lt;', '<')
    .replaceAll('&gt;', '>')
    .replaceAll('&quot;', '"')
    .replaceAll('&#39;', "'")
    .replaceAll('&apos;', "'");
}

function hasBinaryOrAssetExtension(pathname: string): boolean {
  const lastSegment = pathname.split('/').pop() ?? '';
  const dotIdx = lastSegment.lastIndexOf('.');
  if (dotIdx <= 0 && lastSegment.startsWith('.')) {
    // Dotfile without extension? Check if the dotfile itself ends with a known ext
  }
  if (dotIdx === -1) return false;
  const ext = lastSegment.slice(dotIdx).toLowerCase();
  return BINARY_OR_ASSET_EXTENSIONS.has(ext);
}

function normalizeCandidateRoute(rawHref: string, resolveBase: string, expectedOrigin: string): string | undefined {
  const trimmed = decodeBasicEntities(rawHref).trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return undefined;
  }

  const lower = trimmed.toLowerCase();
  for (const scheme of SKIPPED_SCHEMES) {
    if (lower.startsWith(scheme)) {
      return undefined;
    }
  }

  let resolved: URL;
  try {
    resolved = new URL(trimmed, resolveBase);
  } catch {
    return undefined;
  }

  if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') {
    return undefined;
  }
  if (resolved.origin !== expectedOrigin) {
    return undefined;
  }

  const normalizedPath = resolved.pathname.replace(/\/+$/, '') || '/';
  if (hasBinaryOrAssetExtension(normalizedPath)) {
    return undefined;
  }

  return normalizedPath;
}

function isHtmlOrTextContentType(contentType: string): boolean {
  const ct = contentType.trim().toLowerCase();
  if (!ct) return true;
  return ct.includes('text/html') || ct.includes('application/xhtml') || ct.includes('text/plain');
}

function isValidSitemapResponse(status: number, contentType: string, body: string): boolean {
  if (status !== 200) return false;
  const ct = contentType.trim().toLowerCase();
  if (ct.includes('text/html')) return false;

  const trimmedBody = body.replace(/^\uFEFF/, '').trimStart().toLowerCase();
  if (!trimmedBody) return false;
  if (trimmedBody.startsWith('<!doctype html') || trimmedBody.startsWith('<html')) {
    return false;
  }

  const looksLikeXml =
    ct.includes('xml') ||
    trimmedBody.startsWith('<?xml') ||
    trimmedBody.startsWith('<urlset') ||
    trimmedBody.startsWith('<sitemapindex');

  return looksLikeXml && /<loc\b/i.test(body);
}

function extractSitemapLocations(xmlBody: string): string[] {
  const out: string[] = [];
  const locRe = /<loc\b[^>]*>([\s\S]*?)<\/loc>/gi;
  let match: RegExpExecArray | null;
  while ((match = locRe.exec(xmlBody)) !== null) {
    let raw = (match[1] ?? '').trim();
    const cdataMatch = raw.match(/^<!\[CDATA\[([\s\S]*?)\]\]>$/i);
    if (cdataMatch?.[1] !== undefined) {
      raw = cdataMatch[1].trim();
    }
    if (raw) {
      out.push(raw);
    }
  }
  return out;
}

function extractAnchorHrefs(htmlBody: string): string[] {
  const out: string[] = [];
  const tagRe = /<a\b((?:[^>"']|"[^"]*"|'[^']*')*)>/gi;
  const attrRe = /([^\s=/>]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+)))?/g;

  let tagMatch: RegExpExecArray | null;
  while ((tagMatch = tagRe.exec(htmlBody)) !== null) {
    const attrs = tagMatch[1] ?? '';
    attrRe.lastIndex = 0;
    let attrMatch: RegExpExecArray | null;
    while ((attrMatch = attrRe.exec(attrs)) !== null) {
      const name = (attrMatch[1] ?? '').toLowerCase();
      if (name !== 'href') continue;
      const href = attrMatch[2] ?? attrMatch[3] ?? attrMatch[4] ?? '';
      if (href) {
        out.push(href);
      }
      break;
    }
  }
  return out;
}

function prioritizeDiscoveredRoutes(discovered: readonly string[]): string[] {
  const exactBucket = new Map<string, string[]>();
  const prefixBucket = new Map<string, string[]>();
  for (const prio of PRIORITY_PATHS) {
    exactBucket.set(prio, []);
    prefixBucket.set(prio, []);
  }
  const remaining: string[] = [];

  for (const route of discovered) {
    let matched = false;
    for (const prio of PRIORITY_PATHS) {
      if (route === prio) {
        exactBucket.get(prio)!.push(route);
        matched = true;
        break;
      }
    }
    if (matched) continue;

    for (const prio of PRIORITY_PATHS) {
      if (route.startsWith(`${prio}/`)) {
        prefixBucket.get(prio)!.push(route);
        matched = true;
        break;
      }
    }
    if (!matched) {
      remaining.push(route);
    }
  }

  const ordered: string[] = [];
  for (const prio of PRIORITY_PATHS) {
    ordered.push(...exactBucket.get(prio)!);
  }
  for (const prio of PRIORITY_PATHS) {
    ordered.push(...prefixBucket.get(prio)!);
  }
  ordered.push(...remaining);
  return ordered;
}

export async function discoverCrawlRoutes(
  baseUrl: string,
  opts: DiscoverCrawlRoutesOptions = {}
): Promise<string[]> {
  const base = new URL(baseUrl);
  const origin = base.origin;
  const maxPages = clampMaxPages(opts.maxPages);
  const timeoutMs =
    opts.timeoutMs !== undefined && Number.isFinite(opts.timeoutMs) && opts.timeoutMs > 0
      ? opts.timeoutMs
      : DEFAULT_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? globalThis.fetch;

  const seen = new Set<string>(['/']);
  const orderedSeeds: string[] = ['/'];

  if (opts.seedRoutes) {
    for (const rawSeed of opts.seedRoutes) {
      const trimmed = rawSeed.trim();
      if (!trimmed) continue;
      const candidateInput =
        trimmed.startsWith('http://') || trimmed.startsWith('https://') || trimmed.startsWith('/')
          ? trimmed
          : `/${trimmed}`;
      const normalized = normalizeCandidateRoute(candidateInput, base.href, origin);
      if (normalized && !seen.has(normalized)) {
        seen.add(normalized);
        orderedSeeds.push(normalized);
      }
    }
  }

  if (maxPages === 1) {
    return ['/'];
  }

  const discovered: string[] = [];
  const addDiscovered = (rawHref: string, resolveAgainst: string): void => {
    const normalized = normalizeCandidateRoute(rawHref, resolveAgainst, origin);
    if (normalized && !seen.has(normalized)) {
      seen.add(normalized);
      discovered.push(normalized);
    }
  };

  // Source 1: /sitemap.xml
  try {
    const sitemapUrl = new URL('/sitemap.xml', origin).href;
    const res = await fetchImpl(sitemapUrl, {
      signal: AbortSignal.timeout(timeoutMs)
    });
    const contentType = res.headers.get('content-type') ?? '';
    if (res.status === 200 && !contentType.toLowerCase().includes('text/html')) {
      const body = await res.text();
      if (isValidSitemapResponse(res.status, contentType, body)) {
        for (const loc of extractSitemapLocations(body)) {
          addDiscovered(loc, origin);
        }
      }
    }
  } catch {
    // Best-effort sitemap discovery: fall back cleanly to root HTML links.
  }

  // Source 2: Root page <a href> links
  try {
    const res = await fetchImpl(base.href, {
      signal: AbortSignal.timeout(timeoutMs)
    });
    const contentType = res.headers.get('content-type') ?? '';
    if (res.ok && isHtmlOrTextContentType(contentType)) {
      const html = await res.text();
      for (const href of extractAnchorHrefs(html)) {
        addDiscovered(href, base.href);
      }
    }
  } catch {
    // Best-effort anchor discovery: keep root and any seed/sitemap routes.
  }

  const prioritized = prioritizeDiscoveredRoutes(discovered);
  return [...orderedSeeds, ...prioritized].slice(0, maxPages);
}
