import { parseOriginSafe } from '../analysis/urlParseSafe.js';
import { extractHtmlAssetRefs } from '../auditors/url/launchExposure.auditor.js';
import { verifySriIntegrityBytes } from '../auditors/url/securityAndPerf.auditor.js';

export interface CanaryCheckItem {
  name: string;
  ok: boolean;
  detail: string;
}

export interface CanaryCheckOptions {
  url: string;
  wwwRedirect?: boolean;
  expectCorp?: readonly string[];
  allowedOrigins?: readonly string[];
  corsProbePaths?: readonly string[];
  stripePaymentLinks?: readonly string[];
  fetchFn?: typeof fetch;
  timeoutMs?: number;
}

export interface CanaryCheckResult {
  ok: boolean;
  baseUrl: string;
  checkedAt: string;
  checks: CanaryCheckItem[];
}

const DEFAULT_TIMEOUT_MS = 10_000;

function normalizeBaseUrl(raw: string): string {
  const parsed = new URL(raw.trim());
  if ((parsed.protocol !== 'http:' && parsed.protocol !== 'https:') || !parsed.hostname) {
    throw new Error(`Invalid canary target URL "${raw}". Expected http:// or https:// origin.`);
  }
  return parsed.origin;
}

function withTimeout(timeoutMs: number): { signal?: AbortSignal } {
  return typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
    ? { signal: AbortSignal.timeout(timeoutMs) }
    : {};
}

function extractExternalSubresourcesFromHtml(
  html: string,
  baseUrl: string
): Array<{ tag: 'script' | 'link'; url: string; integrity: string }> {
  const out: Array<{ tag: 'script' | 'link'; url: string; integrity: string }> = [];
  for (const m of html.matchAll(/<script\b([^>]+)>/gi)) {
    const attrs = m[1] ?? '';
    const src = /\bsrc\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim();
    if (!src) continue;
    const integrity = /\bintegrity\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim() ?? '';
    try {
      out.push({ tag: 'script', url: new URL(src, baseUrl).href, integrity });
    } catch {
      // ignore unparseable URL
    }
  }
  for (const m of html.matchAll(/<link\b([^>]+)>/gi)) {
    const attrs = m[1] ?? '';
    const rel = /\brel\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.toLowerCase() ?? '';
    if (!rel.split(/\s+/).includes('stylesheet')) continue;
    const href = /\bhref\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim();
    if (!href) continue;
    const integrity = /\bintegrity\s*=\s*["']([^"']+)["']/i.exec(attrs)?.[1]?.trim() ?? '';
    try {
      out.push({ tag: 'link', url: new URL(href, baseUrl).href, integrity });
    } catch {
      // ignore
    }
  }
  return out;
}

function extractStripePaymentLinksFromHtml(html: string): string[] {
  const seen = new Set<string>();
  for (const m of html.matchAll(/https:\/\/buy\.stripe\.com\/[A-Za-z0-9_-]+/g)) {
    seen.add(m[0]);
  }
  return [...seen];
}

export async function runCanaryCheck(opts: CanaryCheckOptions): Promise<CanaryCheckResult> {
  const baseUrl = normalizeBaseUrl(opts.url);
  const parsedBase = new URL(baseUrl);
  const isHttps = parsedBase.protocol === 'https:';
  const baseOrigin = parsedBase.origin.toLowerCase();
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const checks: CanaryCheckItem[] = [];

  const runCheck = async (name: string, fn: () => Promise<{ ok: boolean; detail: string }>) => {
    try {
      const res = await fn();
      checks.push({ name, ok: res.ok, detail: res.detail });
    } catch (err) {
      checks.push({
        name,
        ok: false,
        detail: err instanceof Error ? err.message : String(err)
      });
    }
  };

  let rootHtml = '';
  let rootFetchOk = false;

  // 1. GET / security headers
  await runCheck('GET / security headers', async () => {
    const res = await fetchFn(`${baseUrl}/`, { method: 'GET', ...withTimeout(timeoutMs) });
    if (res.status !== 200) {
      return { ok: false, detail: `Expected HTTP 200, got ${res.status}` };
    }
    rootHtml = await res.text();
    rootFetchOk = true;
    const missing: string[] = [];
    const csp = res.headers.get('content-security-policy');
    if (!csp) missing.push('Content-Security-Policy');
    if (isHttps && !res.headers.get('strict-transport-security')) {
      missing.push('Strict-Transport-Security');
    }
    if ((res.headers.get('x-content-type-options') ?? '').toLowerCase() !== 'nosniff') {
      missing.push('X-Content-Type-Options: nosniff');
    }
    const xfo = (res.headers.get('x-frame-options') ?? '').toUpperCase();
    if (!xfo && !(csp && /frame-ancestors/i.test(csp))) {
      missing.push('X-Frame-Options (or CSP frame-ancestors)');
    }
    if (!res.headers.get('referrer-policy')) missing.push('Referrer-Policy');
    if (!res.headers.get('cross-origin-opener-policy')) missing.push('Cross-Origin-Opener-Policy');
    if (!res.headers.get('cross-origin-resource-policy')) missing.push('Cross-Origin-Resource-Policy');
    if (missing.length > 0) {
      return { ok: false, detail: `Missing/invalid header(s): ${missing.join(', ')}` };
    }
    return { ok: true, detail: 'HTTP 200 with CSP, HSTS, nosniff, XFO/frame-ancestors, Referrer-Policy, COOP, CORP' };
  });

  // 2. Live SRI & zero unexpected third-party subresources on /
  await runCheck('Live SRI & third-party subresource integrity', async () => {
    if (!rootFetchOk) {
      return {
        ok: false,
        detail: 'Cannot verify subresource integrity because GET / did not return HTTP 200'
      };
    }
    const allowedSet = new Set(
      (opts.allowedOrigins ?? [])
        .map((o) => parseOriginSafe(o) ?? o.trim().toLowerCase().replace(/\/+$/, ''))
        .filter(Boolean)
    );
    const subresources = extractExternalSubresourcesFromHtml(rootHtml, `${baseUrl}/`);
    const external = subresources.filter((s) => {
      const orig = parseOriginSafe(s.url);
      return Boolean(orig && orig !== baseOrigin);
    });

    const issues: string[] = [];
    for (const sub of external) {
      const orig = parseOriginSafe(sub.url)!;
      if (!allowedSet.has(orig)) {
        issues.push(`unexpected 3rd-party origin ${orig} (${sub.url})`);
      }
      if (!sub.integrity) {
        issues.push(`missing SRI integrity on <${sub.tag}> ${sub.url}`);
        continue;
      }
      const assetRes = await fetchFn(sub.url, { method: 'GET', ...withTimeout(timeoutMs) });
      if (!assetRes.ok) {
        issues.push(`SRI fetch HTTP ${assetRes.status} for ${sub.url}`);
        continue;
      }
      const bytes = new Uint8Array(await assetRes.arrayBuffer());
      const sri = verifySriIntegrityBytes(sub.integrity, bytes);
      if (!sri.ok) {
        issues.push(`SRI mismatch on ${sub.url}: ${sri.reason ?? 'digest mismatch'}`);
      }
    }

    if (issues.length > 0) {
      return { ok: false, detail: issues.join('; ') };
    }
    return {
      ok: true,
      detail:
        external.length === 0
          ? 'Zero unexpected third-party subresources detected on /'
          : `${external.length} external subresource(s) verified with valid SRI and allowlisted origins`
    };
  });

  // 3. Nested 2-segment 404 check (/prodweld-probe/nested-404)
  await runCheck('GET nested 2-segment 404 route', async () => {
    const nestedUrl = `${baseUrl}/prodweld-probe/nested-404`;
    const res = await fetchFn(nestedUrl, { method: 'GET', ...withTimeout(timeoutMs) });
    if (res.status !== 404) {
      return { ok: false, detail: `Expected HTTP 404 on nested probe, got ${res.status}` };
    }
    const ct = (res.headers.get('content-type') ?? '').toLowerCase();
    const body = await res.text();
    const isHtml = ct.includes('text/html') || /^\s*(?:<!doctype\s+html|<html\b)/i.test(body);
    if (isHtml) {
      const refs = extractHtmlAssetRefs(body);
      const problems: string[] = [];
      for (const ref of refs) {
        if (!ref.rawUrl.startsWith('/') && !/^https?:\/\//i.test(ref.rawUrl) && !/^data:/i.test(ref.rawUrl)) {
          problems.push(`relative ${ref.kind} "${ref.rawUrl}"`);
        }
        const resolved = new URL(ref.rawUrl, nestedUrl).href;
        const assetRes = await fetchFn(resolved, { method: 'GET', ...withTimeout(timeoutMs) });
        const assetCt = (assetRes.headers.get('content-type') ?? '').toLowerCase();
        const assetSnippet = assetRes.ok ? (await assetRes.text()).slice(0, 200) : '';
        const looksLikeHtmlFallback =
          assetCt.includes('text/html') || /^\s*(?:<!doctype\s+html|<html\b)/i.test(assetSnippet);
        if (!assetRes.ok || looksLikeHtmlFallback) {
          problems.push(
            `${ref.kind} ${ref.rawUrl} -> HTTP ${assetRes.status}${looksLikeHtmlFallback ? ' (HTML fallback)' : ''}`
          );
        }
      }
      if (problems.length > 0) {
        return { ok: false, detail: `Broken nested 404 assets: ${problems.join(', ')}` };
      }
    }
    return { ok: true, detail: 'HTTP 404 returned cleanly with valid root-absolute assets' };
  });

  // 4. CORS preflight non-wildcard safety
  const corsPaths = opts.corsProbePaths && opts.corsProbePaths.length > 0 ? opts.corsProbePaths : ['/'];
  for (const cPath of corsPaths) {
    const normalizedPath = cPath.startsWith('/') ? cPath : `/${cPath}`;
    await runCheck(`OPTIONS ${normalizedPath} CORS safety`, async () => {
      const res = await fetchFn(`${baseUrl}${normalizedPath}`, {
        method: 'OPTIONS',
        headers: { Origin: 'https://untrusted-canary-probe.invalid' },
        ...withTimeout(timeoutMs)
      });
      const acao = (res.headers.get('access-control-allow-origin') ?? '').trim();
      const acac = (res.headers.get('access-control-allow-credentials') ?? '').trim().toLowerCase();
      if (acao === '*') {
        return { ok: false, detail: 'Forbidden wildcard Access-Control-Allow-Origin: *' };
      }
      if (acao === 'https://untrusted-canary-probe.invalid' && acac === 'true') {
        return { ok: false, detail: 'Reflected untrusted Origin with Access-Control-Allow-Credentials: true' };
      }
      return { ok: true, detail: `HTTP ${res.status} with non-wildcard, non-reflecting CORS` };
    });
  }

  // 5. Optional www -> apex 301 redirect check
  if (opts.wwwRedirect) {
    await runCheck('Canonical www -> apex 301 redirect', async () => {
      const host = parsedBase.hostname.toLowerCase();
      const apexHost = host.startsWith('www.') ? host.slice(4) : host;
      const wwwOrigin = `${parsedBase.protocol}//www.${apexHost}${parsedBase.port ? `:${parsedBase.port}` : ''}`;
      const expectedApexOrigin = `${parsedBase.protocol}//${apexHost}${parsedBase.port ? `:${parsedBase.port}` : ''}`;
      const res = await fetchFn(`${wwwOrigin}/`, {
        method: 'GET',
        redirect: 'manual',
        ...withTimeout(timeoutMs)
      });
      const location = res.headers.get('location') ?? '';
      if (res.status !== 301) {
        return {
          ok: false,
          detail: `Expected HTTP 301 from ${wwwOrigin}/, got HTTP ${res.status}${location ? ` (Location: ${location})` : ''}`
        };
      }
      const normalizedLoc = location.replace(/\/+$/, '').toLowerCase();
      if (normalizedLoc !== expectedApexOrigin.toLowerCase()) {
        return {
          ok: false,
          detail: `Expected 301 Location "${expectedApexOrigin}/", got "${location || '(missing)'}"`
        };
      }
      return { ok: true, detail: `HTTP 301 ${wwwOrigin}/ -> ${location}` };
    });
  }

  // 6. Optional exact CORP: cross-origin embed checks (+ stale CF-Cache-Status drift diagnostic)
  for (const rawPath of opts.expectCorp ?? []) {
    const cleanPath = rawPath.trim();
    if (!cleanPath) continue;
    const normPath = cleanPath.startsWith('/') ? cleanPath : `/${cleanPath}`;
    await runCheck(`CORP cross-origin check: ${normPath}`, async () => {
      const target = `${baseUrl}${normPath}`;
      const res = await fetchFn(target, { method: 'GET', ...withTimeout(timeoutMs) });
      if (res.status !== 200) {
        return { ok: false, detail: `Expected HTTP 200, got ${res.status}` };
      }
      const corp = (res.headers.get('cross-origin-resource-policy') ?? '').trim().toLowerCase();
      const cfCache = (res.headers.get('cf-cache-status') ?? '').trim();
      if (corp !== 'cross-origin') {
        const cacheHint =
          cfCache && /^(?:REVALIDATED|HIT|STALE)$/i.test(cfCache)
            ? ` (stale edge cache detected: CF-Cache-Status: ${cfCache} — purge Cloudflare cache for ${target})`
            : cfCache
              ? ` (CF-Cache-Status: ${cfCache})`
              : '';
        return {
          ok: false,
          detail: `Expected exact Cross-Origin-Resource-Policy: cross-origin, got "${corp || '(missing)'}"${cacheHint}`
        };
      }
      return {
        ok: true,
        detail: `HTTP 200 with exact CORP: cross-origin${cfCache ? ` (CF-Cache-Status: ${cfCache})` : ''}`
      };
    });
  }

  // 7. Edge metadata (/robots.txt) & /404.html cache-control hygiene
  await runCheck('GET /robots.txt and /404.html edge header hygiene', async () => {
    const issues: string[] = [];
    const robotsRes = await fetchFn(`${baseUrl}/robots.txt`, { method: 'GET', ...withTimeout(timeoutMs) });
    const robotsPp = robotsRes.headers.get('permissions-policy') ?? '';
    if (/\binterest-cohort\s*=\s*\(\s*\)/i.test(robotsPp)) {
      issues.push('/robots.txt serves deprecated Permissions-Policy interest-cohort=()');
    }
    const notFoundRes = await fetchFn(`${baseUrl}/404.html`, {
      method: 'GET',
      redirect: 'follow',
      ...withTimeout(timeoutMs)
    });
    const nfCache = (notFoundRes.headers.get('cache-control') ?? '').toLowerCase();
    if (nfCache && /max-age\s*=\s*[1-9]\d*/.test(nfCache) && !nfCache.includes('no-store')) {
      issues.push(`/404.html returned cacheable Cache-Control: ${nfCache}`);
    }
    if (issues.length > 0) {
      return { ok: false, detail: issues.join('; ') };
    }
    return { ok: true, detail: '/robots.txt and /404.html passed edge header hygiene checks' };
  });

  // 8. Live hosted Stripe Payment Links check (discovered on / + explicitly configured)
  const discoveredStripeLinks = extractStripePaymentLinksFromHtml(rootHtml);
  const configuredStripeLinks = (opts.stripePaymentLinks ?? [])
    .map((u) => u.trim())
    .filter((u) => /^https?:\/\//i.test(u));
  const allStripeLinks = [...new Set([...discoveredStripeLinks, ...configuredStripeLinks])];

  for (const link of allStripeLinks) {
    await runCheck(`Stripe Payment Link live check: ${link}`, async () => {
      if (/^https:\/\/buy\.stripe\.com\/test_/i.test(link)) {
        return { ok: false, detail: `Test-mode Stripe Payment Link detected in production: ${link}` };
      }
      const res = await fetchFn(link, {
        method: 'GET',
        redirect: 'follow',
        ...withTimeout(timeoutMs)
      });
      if (res.status !== 200) {
        return { ok: false, detail: `Expected HTTP 200 from Stripe Payment Link, got ${res.status}` };
      }
      const body = (await res.text()).slice(0, 8000);
      if (/no longer active|link has expired|page not found/i.test(body)) {
        return { ok: false, detail: 'Stripe Payment Link appears inactive or expired' };
      }
      return { ok: true, detail: 'HTTP 200 live-mode Stripe Payment Link verified' };
    });
  }

  return {
    ok: checks.every((c) => c.ok),
    baseUrl,
    checkedAt: new Date().toISOString(),
    checks
  };
}
