import crypto from 'node:crypto';
import {
  analyzeHeaderVsMetaCspDrift,
  analyzeMetaCsp,
  analyzeReportToHeader,
  parseCspDirectives,
  parseCspDirectivesRaw,
  splitHttpCspPolicies,
  type MetaCspTag
} from '../../analysis/cspPolicyAnalyzer.js';
import { findDeprecatedPermissionsPolicyTokens } from '../../feeds/deprecatedWebFeatures.js';
import { getOrRunOriginProbe, parseOriginSafe, parseUrlSafe } from '../../analysis/urlParseSafe.js';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const HSTS_MIN_MAX_AGE_SECONDS = 15_552_000; // 180 days
const AUTH_COOKIE_NAME_RE = /(?:session|token|auth|sid|jwt|refresh|connect\.sid|^__host-|^__secure-)/i;
const DEFAULT_MAX_INITIAL_PAYLOAD_KB = 1500;
const CRITICAL_INITIAL_PAYLOAD_KB = 3000;

export interface DomSecurityMetaPayload {
  title: string;
  hasViewport: boolean;
  hasDescription: boolean;
  descriptionLength?: number;
  metaCspPolicies?: string[];
  metaCspReportOnlyPolicies?: string[];
  metaPermissionsPolicies?: string[];
  inlineScripts?: Array<{ type: string; content: string; rawContent?: string; nonce?: string }>;
  externalSubresources?: Array<{ tag: 'script' | 'link'; url: string; integrity: string }>;
  hasPasswordInput?: boolean;
  insecurePasswordFormActions?: string[];
}

const COLLECT_DOM_SECURITY_META_SCRIPT = `(() => {
  const title = (document.title || '').trim();
  const hasViewport = Boolean(document.querySelector('meta[name="viewport"]'));
  const descEl = document.querySelector('meta[name="description"]');
  const descText = descEl && descEl.getAttribute('content') ? descEl.getAttribute('content').trim() : '';
  const hasDescription = Boolean(descText);
  const descriptionLength = descText.length;

  const metaCspPolicies = [...document.querySelectorAll('meta[http-equiv]')]
    .filter((m) => (m.getAttribute('http-equiv') || '').toLowerCase() === 'content-security-policy')
    .map((m) => (m.getAttribute('content') || '').trim())
    .filter(Boolean);

  const metaCspReportOnlyPolicies = [...document.querySelectorAll('meta[http-equiv]')]
    .filter((m) => (m.getAttribute('http-equiv') || '').toLowerCase() === 'content-security-policy-report-only')
    .map((m) => (m.getAttribute('content') || '').trim())
    .filter(Boolean);

  const metaPermissionsPolicies = [...document.querySelectorAll('meta[http-equiv]')]
    .filter((m) => (m.getAttribute('http-equiv') || '').toLowerCase() === 'permissions-policy')
    .map((m) => (m.getAttribute('content') || '').trim())
    .filter(Boolean);

  const inlineScripts = [];
  for (const s of document.querySelectorAll('script:not([src])')) {
    const rawContent = (s.textContent || '').slice(0, 40000);
    const content = rawContent.trim();
    if (!content) continue;
    const nonce = ((s.nonce || s.getAttribute('nonce') || '')).trim();
    inlineScripts.push({
      type: (s.getAttribute('type') || '').trim(),
      content,
      rawContent,
      ...(nonce ? { nonce } : {})
    });
  }

  const externalSubresources = [];
  for (const s of document.querySelectorAll('script[src]')) {
    const raw = (s.getAttribute('src') || '').trim();
    if (!raw) continue;
    try {
      const resolved = new URL(raw, window.location.href).href;
      externalSubresources.push({
        tag: 'script',
        url: resolved,
        integrity: (s.getAttribute('integrity') || '').trim()
      });
    } catch {}
  }
  for (const l of document.querySelectorAll('link[rel~="stylesheet"][href]')) {
    const raw = (l.getAttribute('href') || '').trim();
    if (!raw) continue;
    try {
      const resolved = new URL(raw, window.location.href).href;
      externalSubresources.push({
        tag: 'link',
        url: resolved,
        integrity: (l.getAttribute('integrity') || '').trim()
      });
    } catch {}
  }

  const hasPasswordInput = Boolean(document.querySelector('input[type="password" i]'));
  const insecurePasswordFormActions = [];
  const baseHref = document.baseURI || window.location.href;
  const checkAction = (raw) => {
    const trimmed = (raw || '').trim();
    if (!trimmed) return;
    try {
      const resolved = new URL(trimmed, baseHref);
      const h = resolved.hostname.toLowerCase();
      const isLoop = h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]';
      if (resolved.protocol === 'http:' && !isLoop && !insecurePasswordFormActions.includes(resolved.href)) {
        insecurePasswordFormActions.push(resolved.href);
      }
    } catch {}
  };
  const passwordForms = new Set();
  for (const form of document.querySelectorAll('form')) {
    if (form.querySelector('input[type="password" i]')) {
      passwordForms.add(form);
    }
  }
  for (const pw of document.querySelectorAll('input[type="password" i][form]')) {
    const targetFormId = (pw.getAttribute('form') || '').trim();
    if (!targetFormId) continue;
    const targetForm = document.getElementById(targetFormId);
    if (targetForm && targetForm.tagName.toLowerCase() === 'form') {
      passwordForms.add(targetForm);
    }
  }
  for (const form of passwordForms) {
    checkAction(form.getAttribute('action') || baseHref);
    for (const submitter of form.querySelectorAll('button[formaction], input[formaction]')) {
      checkAction(submitter.getAttribute('formaction'));
    }
  }
  for (const submitter of document.querySelectorAll('button[form][formaction], input[form][formaction]')) {
    const targetFormId = (submitter.getAttribute('form') || '').trim();
    if (!targetFormId) continue;
    const targetForm = document.getElementById(targetFormId);
    if (targetForm && passwordForms.has(targetForm)) {
      checkAction(submitter.getAttribute('formaction'));
    }
  }

  return {
    title,
    hasViewport,
    hasDescription,
    descriptionLength,
    metaCspPolicies,
    metaCspReportOnlyPolicies,
    metaPermissionsPolicies,
    inlineScripts,
    externalSubresources,
    hasPasswordInput,
    insecurePasswordFormActions
  };
})()`;

function getHeader(headers: Record<string, string>, name: string): string | undefined {
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function extractCspNonces(csp: string): string[] {
  const nonces = new Set<string>();
  for (const singlePolicy of splitHttpCspPolicies(csp)) {
    const directives = parseCspDirectivesRaw(singlePolicy);
    for (const dirName of ['script-src', 'script-src-elem', 'default-src'] as const) {
      const tokens = directives.get(dirName);
      if (!tokens) continue;
      for (const t of tokens) {
        const m = /^'nonce-([^']+)'$/i.exec(t);
        if (m?.[1]) nonces.add(m[1]);
      }
    }
  }
  return [...nonces];
}

function hasNonceOrHashToken(tokens: readonly string[]): boolean {
  return tokens.some((t) => /^'(?:nonce-|sha(?:256|384|512)-)[^']+'$/i.test(t));
}

function isInlineScriptAuthorizedByStrictCsp(
  csp: string | undefined,
  script: { nonce?: string; content: string; rawContent?: string }
): boolean {
  if (!csp || !csp.trim()) return false;
  const policies = splitHttpCspPolicies(csp);
  const governingDirectives: string[][] = [];

  for (const singlePolicy of policies) {
    const directives = parseCspDirectivesRaw(singlePolicy);
    const effective =
      directives.get('script-src-elem') ??
      directives.get('script-src') ??
      directives.get('default-src');
    if (effective && effective.length > 0) {
      governingDirectives.push(effective);
    }
  }

  if (governingDirectives.length === 0) return false;

  const scriptNonce = (script.nonce ?? '').trim();
  const contentCandidates: string[] = [];
  if (typeof script.rawContent === 'string' && script.rawContent.length > 0) {
    contentCandidates.push(script.rawContent);
  }
  if (script.content && !contentCandidates.includes(script.content)) {
    contentCandidates.push(script.content);
  }

  for (const tokens of governingDirectives) {
    // Wildcard script-src is never a strict CSP authorizing inline scripts.
    if (tokens.includes('*')) return false;

    const allowedNonces = new Set<string>();
    const allowedHashes: Array<{ alg: 'sha256' | 'sha384' | 'sha512'; digest: string }> = [];
    for (const tok of tokens) {
      const nonceMatch = /^'nonce-([^']+)'$/i.exec(tok);
      if (nonceMatch?.[1]) {
        allowedNonces.add(nonceMatch[1]);
        continue;
      }
      const hashMatch = /^'(sha256|sha384|sha512)-([A-Za-z0-9+/=_-]+)'$/i.exec(tok);
      if (hashMatch?.[1] && hashMatch[2]) {
        allowedHashes.push({
          alg: hashMatch[1].toLowerCase() as 'sha256' | 'sha384' | 'sha512',
          digest: hashMatch[2]
        });
      }
    }

    // Must actually use nonce or hash authorization (bare 'unsafe-inline' without nonce/hash is not strict).
    if (allowedNonces.size === 0 && allowedHashes.length === 0) return false;

    let authorized = Boolean(scriptNonce && allowedNonces.has(scriptNonce));
    if (!authorized && allowedHashes.length > 0 && contentCandidates.length > 0) {
      for (const { alg, digest } of allowedHashes) {
        const normalizedExpected = digest.replace(/-/g, '+').replace(/_/g, '/').replace(/=+$/, '');
        for (const candidate of contentCandidates) {
          const computed = crypto.createHash(alg).update(candidate, 'utf8').digest('base64');
          const normalizedComputed = computed.replace(/=+$/, '');
          if (computed === digest || normalizedComputed === normalizedExpected) {
            authorized = true;
            break;
          }
        }
        if (authorized) break;
      }
    }

    if (!authorized) return false;
  }

  return true;
}

function findWeakCspReasons(csp: string): string[] {
  const reasons: string[] = [];
  const pushReason = (msg: string): void => {
    if (!reasons.includes(msg)) reasons.push(msg);
  };

  for (const singlePolicy of splitHttpCspPolicies(csp)) {
    const directives = parseCspDirectives(singlePolicy);
    const scriptSrc = directives.get('script-src');
    const scriptSrcElem = directives.get('script-src-elem');
    const defaultSrc = directives.get('default-src');
    const baseUri = directives.get('base-uri');
    const objectSrc = directives.get('object-src');

    const checkScriptDirective = (dirName: 'script-src' | 'script-src-elem', tokens: string[]): void => {
      const hasStrictDynamic = tokens.includes("'strict-dynamic'");
      const hasNonceOrHash = hasNonceOrHashToken(tokens);

      if (tokens.includes("'unsafe-eval'")) {
        pushReason(`${dirName} contains 'unsafe-eval'`);
      }
      if (tokens.includes('*')) {
        pushReason(`${dirName} contains *`);
      }
      // In CSP Level 3, 'unsafe-inline' is ignored when paired with 'strict-dynamic' + nonce/hash.
      if (tokens.includes("'unsafe-inline'") && !(hasStrictDynamic && hasNonceOrHash)) {
        pushReason(`${dirName} contains 'unsafe-inline'`);
      }

      if (hasStrictDynamic) {
        if (!hasNonceOrHash) {
          pushReason(`${dirName} uses 'strict-dynamic' without a nonce or hash`);
        }
        if (!baseUri || baseUri.length === 0 || baseUri.includes('*') || (!baseUri.includes("'none'") && !baseUri.includes("'self'"))) {
          pushReason("CSP3 'strict-dynamic' missing restrictive base-uri ('none' or 'self')");
        }
        const effectiveObjectNone =
          (objectSrc && objectSrc.includes("'none'")) ||
          (!objectSrc && defaultSrc && defaultSrc.includes("'none'"));
        if (!effectiveObjectNone) {
          pushReason("CSP3 'strict-dynamic' missing object-src 'none'");
        }
      }
    };

    if (scriptSrc) checkScriptDirective('script-src', scriptSrc);
    if (scriptSrcElem) checkScriptDirective('script-src-elem', scriptSrcElem);

    if (defaultSrc) {
      if (defaultSrc.includes('*')) {
        pushReason('default-src contains *');
      }
      if (!scriptSrc && !scriptSrcElem) {
        if (defaultSrc.includes("'unsafe-eval'")) {
          pushReason("default-src contains 'unsafe-eval' without script-src override");
        }
        if (defaultSrc.includes("'unsafe-inline'")) {
          pushReason("default-src contains 'unsafe-inline' without script-src override");
        }
      }
    }
  }

  return reasons;
}

function parseHstsMaxAge(headerValue: string): number | null {
  for (const part of headerValue.split(';')) {
    const trimmed = part.trim();
    const match = /^max-age\s*=\s*"?(\d+)"?$/i.exec(trimmed);
    if (match && match[1] !== undefined) {
      const parsed = Number.parseInt(match[1], 10);
      return Number.isFinite(parsed) ? parsed : null;
    }
  }
  return null;
}

function isHttpsUrl(urlStr: string): boolean {
  try {
    return new URL(urlStr).protocol === 'https:';
  } catch {
    return false;
  }
}

export function verifySriIntegrityBytes(
  integrityAttr: string,
  bytes: Buffer | Uint8Array
): { ok: boolean; reason?: string } {
  const tokens = integrityAttr
    .trim()
    .split(/\s+/)
    .filter(Boolean);
  if (tokens.length === 0) {
    return { ok: false, reason: 'empty integrity attribute' };
  }
  const supportedHashes: Array<{ alg: 'sha256' | 'sha384' | 'sha512'; expected: string }> = [];
  for (const tok of tokens) {
    const m = /^(sha256|sha384|sha512)-([A-Za-z0-9+/=]+)$/i.exec(tok);
    if (m && m[1] && m[2]) {
      supportedHashes.push({
        alg: m[1].toLowerCase() as 'sha256' | 'sha384' | 'sha512',
        expected: m[2]
      });
    }
  }
  if (supportedHashes.length === 0) {
    return { ok: false, reason: `invalid SRI format "${integrityAttr}" (expected sha384-...)` };
  }
  const buf = Buffer.isBuffer(bytes) ? bytes : Buffer.from(bytes);
  for (const { alg, expected } of supportedHashes) {
    const computed = crypto.createHash(alg).update(buf).digest('base64');
    if (computed === expected) {
      return { ok: true };
    }
  }
  return {
    ok: false,
    reason: `SHA digest mismatch for integrity="${integrityAttr.slice(0, 64)}"`
  };
}

export function createSecurityAndPerfAuditor(deps?: {
  fetchFn?: typeof fetch;
}): ProdWeldUrlAuditor {
  const fetchFn = deps?.fetchFn ?? fetch;

  return {
    id: 'security-perf',
    scope: 'url',
    tier: 'release',
    displayName: 'WeldEdge — Security Headers, CSP, SRI, Cookie & Payload Budget Auditor',
    description:
      'Audits CSP strength & meta drift, inline scripts, third-party SRI integrity, unexpected external requests, HSTS, cookie flags, SEO meta, oversized assets, total initial payload cap, load timing, and Core Web Vitals.',
    bugClasses: [
      'missing-security-headers',
      'weak-csp-policy',
      'missing-hsts',
      'insecure-cookie-flags',
      'missing-seo-meta',
      'oversized-asset',
      'slow-page-load',
      'poor-core-web-vitals',
      'missing-or-invalid-sri',
      'unsafe-inline-script-or-csp-drift',
      'unexpected-third-party-request',
      'excessive-initial-payload',
      'live-deprecated-permissions-policy-header',
      'live-meta-csp-ignored-directive',
      'live-deprecated-report-to-header',
      'live-api-html-404-fallback',
      'csp-static-nonce-reuse'
    ],
    async run(ctx) {
      const findings: AuditFinding[] = [];
      const skippedBugClasses: string[] = [];
      let checksEvaluated = 0;
      const effectiveUrl = ctx.telemetry.finalUrl || ctx.url;
      const httpsTarget = isHttpsUrl(effectiveUrl);
      const isLocalDesktop = ctx.capabilities?.isLocalDesktopApp === true;
      const LOOPBACK_HTTP_RE = /^http:\/\/(?:127\.0\.0\.1|localhost|\[::1\])(?::|\/|$)/i;
      const isLoopbackHttp = LOOPBACK_HTTP_RE.test(effectiveUrl);
      const pageOrigin = parseOriginSafe(effectiveUrl) ?? parseOriginSafe(ctx.url);

      // 1. Security headers & CSP strength (each missing lock emitted individually for accurate scoring & remediation)
      checksEvaluated++;
      const csp = getHeader(ctx.telemetry.mainHeaders, 'content-security-policy');
      const nosniff = getHeader(ctx.telemetry.mainHeaders, 'x-content-type-options');
      const xfo = getHeader(ctx.telemetry.mainHeaders, 'x-frame-options');
      const referrer = getHeader(ctx.telemetry.mainHeaders, 'referrer-policy');

      if (!csp) {
        findings.push({
          id: 'sec-missing-csp',
          auditorId: 'security-perf',
          bugClass: 'missing-security-headers',
          severity: 'P1',
          title: 'Missing Content-Security-Policy (CSP) HTTP header',
          detail: 'Without Content-Security-Policy, any reflected or stored XSS injection can execute arbitrary scripts and exfiltrate session tokens.',
          evidence: 'Missing: Content-Security-Policy',
          url: ctx.url,
          recommendation: "Configure a strict Content-Security-Policy header at the host/CDN (_headers, next.config, or Worker) restricting script-src, base-uri, and object-src."
        });
      }
      if (!xfo && !(csp && /frame-ancestors/i.test(csp))) {
        findings.push({
          id: 'sec-missing-xfo',
          auditorId: 'security-perf',
          bugClass: 'missing-security-headers',
          severity: 'P1',
          title: 'Missing clickjacking defense (X-Frame-Options or CSP frame-ancestors)',
          detail: 'Without X-Frame-Options or CSP frame-ancestors, attackers can embed the site in an invisible iframe for clickjacking attacks.',
          evidence: 'Missing: X-Frame-Options (or CSP frame-ancestors)',
          url: ctx.url,
          recommendation: "Set Content-Security-Policy: frame-ancestors 'none' (or 'self') and/or X-Frame-Options: DENY."
        });
      }
      if (!nosniff || !/nosniff/i.test(nosniff)) {
        findings.push({
          id: 'sec-missing-nosniff',
          auditorId: 'security-perf',
          bugClass: 'missing-security-headers',
          severity: 'P1',
          title: 'Missing X-Content-Type-Options: nosniff header',
          detail: 'Without X-Content-Type-Options: nosniff, browsers may MIME-sniff user uploads or text responses into executable scripts.',
          evidence: 'Missing: X-Content-Type-Options: nosniff',
          url: ctx.url,
          recommendation: 'Set X-Content-Type-Options: nosniff on all HTTP responses.'
        });
      }
      if (!referrer) {
        findings.push({
          id: 'sec-missing-referrer-policy',
          auditorId: 'security-perf',
          bugClass: 'missing-security-headers',
          severity: 'P2',
          title: 'Missing Referrer-Policy HTTP header',
          detail: 'Without Referrer-Policy, sensitive URL query parameters or paths may leak to third-party origins in Referer headers.',
          evidence: 'Missing: Referrer-Policy',
          url: ctx.url,
          recommendation: 'Set Referrer-Policy: strict-origin-when-cross-origin (or no-referrer) at the host/CDN.'
        });
      }

      // P3-4: Dynamic/varied Access-Control-Allow-Origin without Vary: Origin risks CDN cache poisoning
      const mainAcao = (getHeader(ctx.telemetry.mainHeaders, 'access-control-allow-origin') ?? '').trim();
      if (mainAcao && mainAcao !== '*') {
        const mainVary = getHeader(ctx.telemetry.mainHeaders, 'vary') ?? '';
        if (!/\borigin\b/i.test(mainVary)) {
          findings.push({
            id: 'sec-cors-missing-vary-origin',
            auditorId: 'security-perf',
            bugClass: 'missing-security-headers',
            severity: 'P2',
            title: 'Dynamic CORS Access-Control-Allow-Origin missing Vary: Origin header',
            detail:
              'Returning a specific or reflected Access-Control-Allow-Origin value without Vary: Origin allows shared CDNs or proxies to serve cross-origin CORS headers to cached responses for other origins.',
            evidence: `Access-Control-Allow-Origin: ${mainAcao}; Vary: ${mainVary || '(missing)'}`,
            url: ctx.url,
            recommendation: 'Set Vary: Origin on every response whose Access-Control-Allow-Origin varies by request Origin.'
          });
        }
      }

      checksEvaluated++;
      if (csp && csp.trim().length > 0) {
        const weakCspReasons = findWeakCspReasons(csp);
        if (weakCspReasons.length > 0) {
          findings.push({
            id: 'sec-weak-csp',
            auditorId: 'security-perf',
            bugClass: 'weak-csp-policy',
            severity: 'P1',
            title: `Weak Content-Security-Policy (${weakCspReasons.join('; ')})`,
            detail: 'Permissive script/eval directives or missing CSP Level 3 base-uri/object-src protections weaken XSS mitigation.',
            evidence: weakCspReasons.join('; '),
            url: ctx.url,
            recommendation: "Remove 'unsafe-eval', 'unsafe-inline' (unless paired with 'strict-dynamic' + per-request nonce/hash), and '*'; enforce base-uri 'none'/'self' and object-src 'none'."
          });
        }

        // 1b. CSP static nonce reuse check (via runtimeMitigation telemetry or second independent GET)
        const firstNonces = extractCspNonces(csp);
        let staticNonceReused = ctx.runtimeMitigation?.staticNonceReused === true;
        let reusedCount = 0;

        if (!staticNonceReused && firstNonces.length > 0 && pageOrigin && (Boolean(deps?.fetchFn) || httpsTarget || isLoopbackHttp)) {
          checksEvaluated++;
          try {
            const secondRes = await fetchFn(effectiveUrl, {
              method: 'GET',
              redirect: 'manual',
              signal: AbortSignal.timeout(3000)
            });
            const secondCsp = secondRes.headers.get('content-security-policy');
            if (secondCsp) {
              const secondNonces = new Set(extractCspNonces(secondCsp));
              const repeated = firstNonces.filter((n) => secondNonces.has(n));
              if (repeated.length > 0) {
                staticNonceReused = true;
                reusedCount = repeated.length;
              }
            }
          } catch {
            // Non-fatal if target rejects secondary fetch in offline/mocked tests
          }
        }

        if (staticNonceReused) {
          const cacheControl = (getHeader(ctx.telemetry.mainHeaders, 'cache-control') ?? '').toLowerCase();
          const xCache = (getHeader(ctx.telemetry.mainHeaders, 'x-cache') ?? '').toLowerCase();
          const cfCache = (getHeader(ctx.telemetry.mainHeaders, 'cf-cache-status') ?? '').toLowerCase();
          const viaHeader = (getHeader(ctx.telemetry.mainHeaders, 'via') ?? '').toLowerCase();
          const ageRaw = Number.parseInt(getHeader(ctx.telemetry.mainHeaders, 'age') ?? '', 10);
          const candidateCookies = [
            ...(Array.isArray(ctx.telemetry.setCookieHeaders) ? ctx.telemetry.setCookieHeaders : []),
            ...(getHeader(ctx.telemetry.mainHeaders, 'set-cookie') ? [getHeader(ctx.telemetry.mainHeaders, 'set-cookie')!] : [])
          ];
          const hasAuthSetCookie = candidateCookies.some((raw) => {
            const name = raw.split('=')[0]?.trim() ?? '';
            return Boolean(name && AUTH_COOKIE_NAME_RE.test(name));
          });
          const isPublicCdnCachedPage =
            !hasAuthSetCookie &&
            /\bpublic\b/.test(cacheControl) &&
            /\bmax-age=\d+/.test(cacheControl) &&
            (/\bhit\b/.test(xCache) ||
              cfCache === 'hit' ||
              (Number.isFinite(ageRaw) && ageRaw > 0) ||
              /\b(?:varnish|fastly|cloudfront)\b/.test(viaHeader));

          findings.push({
            id: 'sec-csp-static-nonce-reuse',
            auditorId: 'security-perf',
            bugClass: 'csp-static-nonce-reuse',
            severity: isPublicCdnCachedPage ? 'P2' : 'P1',
            title: isPublicCdnCachedPage
              ? 'CDN-cached public page reuses CSP nonce during cache TTL'
              : 'Static CSP nonce reused across independent requests',
            detail: isPublicCdnCachedPage
              ? 'Content-Security-Policy nonce is served from a public CDN cache window across requests; prefer CSP SHA-256 script hashes over nonces on publicly cached HTML.'
              : 'Content-Security-Policy returned the exact same cryptographic nonce across multiple GET requests (likely cached at CDN/SSG build time), allowing attackers who learn one nonce to bypass CSP script restrictions.',
            evidence: `Repeated CSP nonce count=${Math.max(1, reusedCount)} on ${effectiveUrl}${isPublicCdnCachedPage ? ' (public CDN cache HIT)' : ''}`,
            url: ctx.url,
            recommendation: isPublicCdnCachedPage
              ? "Replace CSP nonces with immutable 'sha256-...' script hashes on CDN-cached static/public pages, or rotate nonces per request at the edge."
              : 'Generate a fresh cryptographic random nonce (crypto.randomBytes(16)) per HTTP response in SSR/middleware and mark nonced HTML responses Cache-Control: private, no-store.'
          });
        }
      }

      // 2. HSTS on HTTPS origins
      if (isLocalDesktop && !httpsTarget && isLoopbackHttp) {
        skippedBugClasses.push('missing-hsts');
      } else {
        checksEvaluated++;
        if (httpsTarget) {
          const hsts = getHeader(ctx.telemetry.mainHeaders, 'strict-transport-security');
          if (!hsts || hsts.trim().length === 0) {
            findings.push({
              id: 'sec-missing-hsts',
              auditorId: 'security-perf',
              bugClass: 'missing-hsts',
              severity: 'P1',
              title: 'Missing Strict-Transport-Security (HSTS) header on HTTPS origin',
              detail: 'Without HSTS, browsers may fall back to insecure HTTP on initial navigation or downgrade attacks.',
              evidence: `No Strict-Transport-Security header returned for ${effectiveUrl}`,
              url: ctx.url,
              recommendation: 'Set Strict-Transport-Security: max-age=31536000; includeSubDomains at your CDN or edge proxy.'
            });
          } else {
            const maxAge = parseHstsMaxAge(hsts);
            if (maxAge === null || maxAge < HSTS_MIN_MAX_AGE_SECONDS) {
              findings.push({
                id: 'sec-short-hsts',
                auditorId: 'security-perf',
                bugClass: 'missing-hsts',
                severity: 'P2',
                title:
                  maxAge === null
                    ? 'Invalid Strict-Transport-Security (HSTS) header missing max-age'
                    : `Short Strict-Transport-Security max-age (${maxAge}s < ${HSTS_MIN_MAX_AGE_SECONDS}s)`,
                detail: 'HSTS should enforce HTTPS for at least 180 days (max-age >= 15552000).',
                evidence: `Strict-Transport-Security: ${hsts}`,
                url: ctx.url,
                recommendation: 'Increase Strict-Transport-Security max-age to at least 15552000 (recommended 31536000).'
              });
            }
          }
        }
      }

      // 3. Session/auth cookie security flags
      checksEvaluated++;
      const rawSetCookies =
        ctx.telemetry.setCookieHeaders !== undefined
          ? ctx.telemetry.setCookieHeaders
          : (() => {
              const fallback = getHeader(ctx.telemetry.mainHeaders, 'set-cookie');
              return fallback ? fallback.split(/\r?\n/) : [];
            })();

      for (const [idx, rawCookie] of rawSetCookies.entries()) {
        const trimmed = rawCookie.trim();
        if (!trimmed) continue;
        const parts = trimmed
          .split(';')
          .map((part) => part.trim())
          .filter(Boolean);
        if (parts.length === 0) continue;

        const firstPart = parts[0];
        if (!firstPart) continue;

        const eqIdx = firstPart.indexOf('=');
        const cookieName = (eqIdx >= 0 ? firstPart.slice(0, eqIdx) : firstPart).trim();
        if (!cookieName || !AUTH_COOKIE_NAME_RE.test(cookieName)) continue;

        const attrs = parts.slice(1).map((attr) => attr.toLowerCase());
        const hasHttpOnly = attrs.includes('httponly');
        const hasSecure = attrs.includes('secure');
        const hasSameSite = attrs.some((attr) => /^samesite\s*=\s*(?:strict|lax|none)$/.test(attr));
        const isSameSiteNone = attrs.some((attr) => /^samesite\s*=\s*none$/.test(attr));
        const mainAcac = (getHeader(ctx.telemetry.mainHeaders, 'access-control-allow-credentials') ?? '')
          .trim()
          .toLowerCase();

        const missingFlags: string[] = [];
        if (!hasHttpOnly) missingFlags.push('HttpOnly');
        if ((httpsTarget || isSameSiteNone) && !hasSecure) missingFlags.push('Secure');
        if (!hasSameSite) missingFlags.push('SameSite');

        if (missingFlags.length > 0) {
          const severity = !hasHttpOnly || ((httpsTarget || isSameSiteNone) && !hasSecure) ? 'P1' : 'P2';
          const safeName = cookieName
            .toLowerCase()
            .replace(/[^a-z0-9_-]+/g, '-')
            .replace(/^-+|-+$/g, '') || 'cookie';
          findings.push({
            id: `sec-cookie-${safeName}-${idx}`,
            auditorId: 'security-perf',
            bugClass: 'insecure-cookie-flags',
            severity,
            title: `Insecure cookie flags on "${cookieName}" (missing ${missingFlags.join(', ')})`,
            detail: 'Session and authentication cookies without HttpOnly, Secure, and SameSite flags are exposed to XSS theft, network interception, or CSRF.',
            evidence: `Cookie "${cookieName}" missing: ${missingFlags.join(', ')}`,
            url: ctx.url,
            recommendation: 'Set HttpOnly, Secure (on HTTPS or SameSite=None), and SameSite=Lax or SameSite=Strict on all session and authentication cookies.'
          });
        } else if (isSameSiteNone && mainAcao && mainAcao !== '*' && mainAcac === 'true') {
          // P3-3b CSRF matrix escalation: SameSite=None + credentialed cross-origin CORS
          const safeName = cookieName
            .toLowerCase()
            .replace(/[^a-z0-9_-]+/g, '-')
            .replace(/^-+|-+$/g, '') || 'cookie';
          findings.push({
            id: `sec-csrf-matrix-${safeName}-${idx}`,
            auditorId: 'security-perf',
            bugClass: 'insecure-cookie-flags',
            severity: 'P1',
            title: `Cross-site CSRF exposure on "${cookieName}" (SameSite=None + credentialed CORS)`,
            detail:
              'Combining SameSite=None session cookies with credentialed cross-origin CORS headers exposes state-changing endpoints to cross-site request forgery unless strict anti-CSRF tokens are enforced.',
            evidence: `Cookie "${cookieName}" has SameSite=None with ACAO=${mainAcao} and ACAC=true`,
            url: ctx.url,
            recommendation:
              'Use SameSite=Lax or SameSite=Strict on session cookies and validate Origin/CSRF tokens on mutations.'
          });
        }
      }

      // 4. SEO / viewport meta + CSP meta drift + inline scripts + third-party SRI
      const meta = await ctx.page.evaluate<DomSecurityMetaPayload>(COLLECT_DOM_SECURITY_META_SCRIPT);

      // 4a. Plaintext HTTP password exposure & HTTPS -> HTTP downgrade
      const initialUrl = ctx.telemetry.initialUrl || ctx.url;
      const downgradedToHttp = isHttpsUrl(initialUrl) && /^http:\/\//i.test(effectiveUrl) && !isLoopbackHttp;
      let emittedHttpsDowngrade = false;
      if (downgradedToHttp) {
        emittedHttpsDowngrade = true;
        findings.push({
          id: 'sec-https-downgrade',
          auditorId: 'security-perf',
          bugClass: 'missing-hsts',
          severity: 'P0',
          title: 'Insecure HTTPS-to-HTTP downgrade redirect detected',
          detail:
            'Navigation started on https:// and redirected to unencrypted http://, exposing session traffic, credentials, and page content to interception and tampering.',
          evidence: `${initialUrl} -> ${effectiveUrl}`,
          url: effectiveUrl,
          recommendation:
            'Serve the page exclusively over HTTPS, replace HTTP redirect targets with HTTPS, and enable HSTS (Strict-Transport-Security).'
        });
      }
      if (!httpsTarget && !isLoopbackHttp && !isLocalDesktop && meta.hasPasswordInput) {
        findings.push({
          id: 'sec-http-password-input',
          auditorId: 'security-perf',
          bugClass: 'missing-hsts',
          severity: 'P0',
          title: 'Password input served over unencrypted HTTP',
          detail:
            'Serving a password input (<input type="password">) over plaintext http:// allows network attackers to steal user credentials in transit or inject keylogging scripts.',
          evidence: `Password input detected on ${effectiveUrl}`,
          url: effectiveUrl,
          recommendation:
            'Redirect login and password pages to HTTPS with HSTS enabled so credentials are never rendered or transmitted over plaintext HTTP.'
        });
      } else if (Array.isArray(meta.insecurePasswordFormActions) && meta.insecurePasswordFormActions.length > 0) {
        const actionUrl = meta.insecurePasswordFormActions[0]!;
        findings.push({
          id: 'sec-http-password-form-action',
          auditorId: 'security-perf',
          bugClass: 'missing-hsts',
          severity: 'P0',
          title: 'Password form submits credentials over unencrypted HTTP',
          detail:
            'A <form> containing a password input targets a plaintext http:// action URL, transmitting user credentials without transport encryption.',
          evidence: `form action=${actionUrl} (page=${effectiveUrl})`,
          url: actionUrl,
          recommendation:
            'Update the form action URL to HTTPS and enforce Content-Security-Policy: form-action \'self\' https:.'
        });
      }

      if (isLocalDesktop) {
        skippedBugClasses.push('missing-seo-meta');
      } else {
        checksEvaluated++;
        if (!meta.hasViewport) {
          findings.push({
            id: 'meta-missing-viewport',
            auditorId: 'security-perf',
            bugClass: 'missing-seo-meta',
            severity: 'P1',
            title: 'Missing mobile <meta name="viewport"> tag',
            detail: 'Without a viewport meta tag, mobile browsers zoom out to a desktop layout.',
            evidence: 'No meta[name="viewport"] in <head>',
            url: ctx.url,
            recommendation: 'Add <meta name="viewport" content="width=device-width, initial-scale=1.0" />.'
          });
        }
        if (!meta.title || !meta.hasDescription) {
          findings.push({
            id: 'meta-missing-seo',
            auditorId: 'security-perf',
            bugClass: 'missing-seo-meta',
            severity: 'P2',
            title: 'Missing document <title> or meta description',
            detail: 'Pages without clear title and description tags perform poorly in search and link previews.',
            evidence: `title=${meta.title ? 'present' : 'missing'}, description=${meta.hasDescription ? 'present' : 'missing'}`,
            url: ctx.url,
            recommendation: 'Add a concise <title> and <meta name="description" content="..." />.'
          });
        } else if (typeof meta.descriptionLength === 'number' && meta.descriptionLength > 160) {
          findings.push({
            id: 'meta-long-description',
            auditorId: 'security-perf',
            bugClass: 'missing-seo-meta',
            severity: 'P2',
            title: `Meta description exceeds 160 characters (${meta.descriptionLength} chars)`,
            detail: 'Long meta descriptions get truncated mid-sentence in search snippets and link previews.',
            evidence: `meta[name="description"] length=${meta.descriptionLength} chars (> 160)`,
            url: ctx.url,
            recommendation: 'Trim <meta name="description"> to <= 155 characters so the full value proposition displays cleanly.'
          });
        }
      }

      // 4b. CSP <meta> ignored directives + HTTP-vs-<meta> drift + unvalidated inline <script> blocks
      checksEvaluated++;
      const metaCsps = Array.isArray(meta.metaCspPolicies) ? meta.metaCspPolicies : [];
      const metaCspReportOnlys = Array.isArray(meta.metaCspReportOnlyPolicies)
        ? meta.metaCspReportOnlyPolicies
        : [];

      // Always inspect <meta> CSP ignored directives & Report-Only tags whether or not HTTP CSP exists
      const liveMetaTags: MetaCspTag[] = [
        ...metaCsps.map((content, idx) => ({
          mode: 'enforce' as const,
          content,
          line: idx + 1,
          rawTag: `<meta http-equiv="Content-Security-Policy" content="${content}">`
        })),
        ...metaCspReportOnlys.map((content, idx) => ({
          mode: 'report-only' as const,
          content,
          line: idx + 1,
          rawTag: `<meta http-equiv="Content-Security-Policy-Report-Only" content="${content}">`
        }))
      ];
      if (liveMetaTags.length > 0) {
        const metaAnalysis = analyzeMetaCsp(liveMetaTags, ctx.telemetry.mainHeaders, { mode: 'live' });
        for (const [idx, issue] of metaAnalysis.issues.entries()) {
          const label = issue.isReportOnly
            ? 'Content-Security-Policy-Report-Only'
            : issue.ignoredDirectives.join(', ');
          findings.push({
            id: `sec-live-meta-csp-ignored-${idx}`,
            auditorId: 'security-perf',
            bugClass: 'live-meta-csp-ignored-directive',
            severity: issue.severity,
            title: issue.isReportOnly
              ? 'Unsupported <meta http-equiv="Content-Security-Policy-Report-Only"> ignored by browsers'
              : `Live <meta> CSP contains ignored directive(s): ${label}`,
            detail: issue.detail,
            evidence: issue.isReportOnly
              ? '<meta http-equiv="Content-Security-Policy-Report-Only"> present in DOM'
              : `Ignored <meta> CSP directives: ${label}`,
            url: ctx.url,
            recommendation: issue.recommendation
          });
        }
      }

      if (metaCsps.length > 0) {
        if (csp && csp.trim().length > 0) {
          const drift = analyzeHeaderVsMetaCspDrift(csp, metaCsps);
          if (drift.divergentDrifts.length > 0) {
            findings.push({
              id: 'sec-csp-meta-drift-0',
              auditorId: 'security-perf',
              bugClass: 'unsafe-inline-script-or-csp-drift',
              severity: 'P1',
              title: 'CSP drift between HTTP header and <meta http-equiv="Content-Security-Policy">',
              detail: 'Conflicting HTTP and <meta> CSP policies create unpredictable enforcement and hidden policy drift.',
              evidence: drift.divergentDrifts.join('; '),
              url: ctx.url,
              recommendation: 'Serve a single canonical Content-Security-Policy via HTTP response headers and remove conflicting <meta> CSP tags.'
            });
          } else if (drift.redundantDuplicate) {
            findings.push({
              id: 'sec-csp-meta-duplicate-0',
              auditorId: 'security-perf',
              bugClass: 'unsafe-inline-script-or-csp-drift',
              severity: 'P2',
              title: 'Redundant duplicate <meta> Content-Security-Policy alongside HTTP CSP header',
              detail: 'Duplicating the HTTP CSP inside a <meta> tag risks silent drift on future header updates.',
              evidence: 'Active <meta> CSP directives duplicate the HTTP Content-Security-Policy header.',
              url: ctx.url,
              recommendation: 'Keep Content-Security-Policy solely in HTTP response headers and remove the duplicate <meta> tag.'
            });
          }
        } else {
          for (const [idx, metaPolicy] of metaCsps.entries()) {
            const weakMeta = findWeakCspReasons(metaPolicy);
            if (weakMeta.length > 0) {
              findings.push({
                id: `sec-csp-meta-weak-${idx}`,
                auditorId: 'security-perf',
                bugClass: 'unsafe-inline-script-or-csp-drift',
                severity: 'P1',
                title: `Weak <meta> Content-Security-Policy (${weakMeta.join('; ')})`,
                detail: 'Meta CSP allows unsafe inline/eval script execution or wildcard origins.',
                evidence: weakMeta.join('; '),
                url: ctx.url,
                recommendation: 'Move to a strict HTTP Content-Security-Policy header without unsafe-inline, unsafe-eval, or wildcard script sources.'
              });
            }
          }
        }
      }

      // 4b-ii. Live deprecated non-NEL Report-To header check (strictly exempts Cloudflare cf-nel & W3C NEL)
      checksEvaluated++;
      const liveReportTo = getHeader(ctx.telemetry.mainHeaders, 'report-to');
      if (liveReportTo) {
        const liveNel = getHeader(ctx.telemetry.mainHeaders, 'nel');
        const rtAnalysis = analyzeReportToHeader(liveReportTo, liveNel, ctx.telemetry.mainHeaders);
        if (rtAnalysis.shouldFlag) {
          const groupList = rtAnalysis.deprecatedGroups.map((g) => g.group).join(', ');
          findings.push({
            id: 'sec-live-deprecated-report-to',
            auditorId: 'security-perf',
            bugClass: 'live-deprecated-report-to-header',
            severity: 'P2',
            title: 'Live response emits deprecated Reporting API v1 Report-To header',
            detail: `Non-NEL Report-To group(s) (${groupList}) use the deprecated Reporting API v1 header instead of Reporting-Endpoints.`,
            evidence: `Deprecated Report-To group(s): ${groupList}`,
            url: ctx.url,
            recommendation:
              'Migrate non-NEL security reporting groups to W3C Reporting-Endpoints: <group>="https://..." (Cloudflare cf-nel and W3C NEL groups are automatically exempted).'
          });
        }
      }

      const inlineScripts = Array.isArray(meta.inlineScripts) ? meta.inlineScripts : [];
      for (const [idx, script] of inlineScripts.entries()) {
        const lowerType = script.type.toLowerCase();
        if (lowerType === 'application/ld+json') {
          try {
            JSON.parse(script.content);
            continue;
          } catch {
            findings.push({
              id: `sec-invalid-jsonld-${idx}`,
              auditorId: 'security-perf',
              bugClass: 'unsafe-inline-script-or-csp-drift',
              severity: 'P1',
              title: 'Malformed inline <script type="application/ld+json"> block',
              detail: 'JSON-LD structured data failed strict JSON parsing and may indicate corrupt output or injection risk.',
              evidence: `JSON-LD snippet: ${script.content.slice(0, 80)}`,
              url: ctx.url,
              recommendation: 'Ensure every <script type="application/ld+json"> block contains strictly valid JSON.'
            });
            continue;
          }
        }
        // Exempt inline scripts explicitly authorized by a strict HTTP CSP nonce or SHA-256/384/512 hash
        if (isInlineScriptAuthorizedByStrictCsp(csp, script)) {
          continue;
        }
        findings.push({
          id: `sec-inline-script-${idx}`,
          auditorId: 'security-perf',
          bugClass: 'unsafe-inline-script-or-csp-drift',
          severity: 'P1',
          title: `Unvalidated inline <script> block detected${lowerType ? ` (type="${lowerType}")` : ''}`,
          detail: 'Inline executable <script> blocks violate strict script-src \'self\' CSP and expand XSS blast radius.',
          evidence: `Inline script (${script.content.length} chars): ${script.content.slice(0, 60)}`,
          url: ctx.url,
          recommendation: 'Move executable scripts into external same-origin ES modules bundled by your build tool, or authorize inline scripts via per-request CSP nonces/SHA-256 hashes under a strict CSP.'
        });
      }

      // 4c. Third-party SRI verification
      checksEvaluated++;
      const subresources = Array.isArray(meta.externalSubresources) ? meta.externalSubresources : [];
      const seenSriUrls = new Set<string>();
      for (const [idx, sub] of subresources.entries()) {
        const subOrigin = parseOriginSafe(sub.url);
        if (!subOrigin || (pageOrigin && subOrigin === pageOrigin)) continue;
        if (seenSriUrls.has(sub.url)) continue;
        seenSriUrls.add(sub.url);

        if (!sub.integrity) {
          findings.push({
            id: `sec-missing-sri-${idx}`,
            auditorId: 'security-perf',
            bugClass: 'missing-or-invalid-sri',
            severity: 'P1',
            title: `Third-party <${sub.tag}> missing Subresource Integrity (SRI) hash`,
            detail: 'External scripts and stylesheets loaded without integrity="sha384-..." allow compromised CDNs to inject arbitrary code.',
            evidence: `<${sub.tag}> ${sub.url} has no integrity attribute`,
            url: sub.url,
            recommendation: 'Add integrity="sha384-..." and crossorigin="anonymous" to third-party scripts/stylesheets, or self-host the asset.'
          });
          continue;
        }

        const sriFetchRes = await getOrRunOriginProbe(
          ctx.originProbeCache,
          `${pageOrigin ?? 'global'}::sec-sri::${sub.url}`,
          async (): Promise<
            | { ok: true; bytes: Uint8Array }
            | { ok: false; status: number }
            | { ok: false; error: string }
          > => {
            try {
              const res = await fetchFn(sub.url, {
                method: 'GET',
                redirect: 'follow',
                signal: AbortSignal.timeout(5000)
              });
              if (!res.ok) {
                return { ok: false, status: res.status };
              }
              const bytes = new Uint8Array(await res.arrayBuffer());
              return { ok: true, bytes };
            } catch (err) {
              return { ok: false, error: err instanceof Error ? err.message : String(err) };
            }
          }
        );

        const makeSriKey = (rawUrl: string): string => {
          let h = 0x811c9dc5;
          for (let i = 0; i < rawUrl.length; i++) {
            h ^= rawUrl.charCodeAt(i);
            h = Math.imul(h, 0x01000193) >>> 0;
          }
          return `${encodeURIComponent(rawUrl).slice(0, 32)}-${h.toString(16).padStart(8, '0')}`;
        };

        if (!sriFetchRes.ok) {
          const sriKey = makeSriKey(sub.url);
          if ('status' in sriFetchRes) {
            findings.push({
              id: `sec-invalid-sri-fetch-${sriKey}`,
              auditorId: 'security-perf',
              bugClass: 'missing-or-invalid-sri',
              severity: 'P1',
              findingScope: 'origin',
              title: `Third-party <${sub.tag}> failed SRI byte fetch (HTTP ${sriFetchRes.status})`,
              detail: 'Could not retrieve third-party resource bytes to verify its Subresource Integrity digest.',
              evidence: `HTTP ${sriFetchRes.status} fetching ${sub.url}`,
              url: sub.url,
              recommendation: 'Verify the external asset URL and pin an accurate sha384 SRI hash.'
            });
          } else {
            findings.push({
              id: `sec-invalid-sri-err-${sriKey}`,
              auditorId: 'security-perf',
              bugClass: 'missing-or-invalid-sri',
              severity: 'P1',
              findingScope: 'origin',
              title: `Third-party <${sub.tag}> unreachable during SRI verification`,
              detail: 'Subresource Integrity verification could not fetch the remote asset.',
              evidence: `${sub.url} — ${sriFetchRes.error}`,
              url: sub.url,
              recommendation: 'Self-host third-party assets or verify CDN availability and SRI hashes.'
            });
          }
          continue;
        }

        const check = verifySriIntegrityBytes(sub.integrity, sriFetchRes.bytes);
        if (!check.ok) {
          const sriKey = makeSriKey(sub.url);
          findings.push({
            id: `sec-invalid-sri-digest-${sriKey}`,
            auditorId: 'security-perf',
            bugClass: 'missing-or-invalid-sri',
            severity: 'P1',
            findingScope: 'origin',
            title: `Third-party <${sub.tag}> Subresource Integrity (SRI) digest mismatch`,
            detail: 'Recomputed SHA digest of fetched bytes did not match the declared integrity attribute.',
            evidence: `${sub.url} — ${check.reason ?? 'digest mismatch'}`,
            url: sub.url,
            recommendation: 'Regenerate the sha384 SRI hash from the exact pinned asset version or self-host the asset.'
          });
        }
      }

      // 4d. Unexpected third-party network origins
      checksEvaluated++;
      const allowedOrigins = new Set(
        (ctx.capabilities?.allowedExternalOrigins ?? [])
          .map((o) => parseOriginSafe(o) ?? o.trim().toLowerCase().replace(/\/+$/, ''))
          .filter(Boolean)
      );
      const strictThirdParty =
        ctx.capabilities?.isZeroData === true || ctx.capabilities?.allowedExternalOrigins !== undefined;
      const unexpectedOrigins = new Map<string, string>();
      const pageParsed = parseUrlSafe(effectiveUrl) ?? parseUrlSafe(ctx.url);
      const initialParsed = parseUrlSafe(initialUrl);
      for (const rec of ctx.telemetry.networkRecords) {
        const recParsed = parseUrlSafe(rec.url);
        // Check HTTPS -> HTTP downgrade via Location header BEFORE same-origin skip!
        if (
          !emittedHttpsDowngrade &&
          recParsed &&
          recParsed.protocol === 'https:' &&
          rec.resourceType === 'document' &&
          rec.status >= 300 &&
          rec.status < 400
        ) {
          const locHeader = getHeader(rec.headers ?? {}, 'location');
          if (locHeader) {
            try {
              const locParsed = new URL(locHeader.trim(), rec.url);
              if (locParsed.protocol === 'http:' && !LOOPBACK_HTTP_RE.test(locParsed.href)) {
                emittedHttpsDowngrade = true;
                findings.push({
                  id: 'sec-https-downgrade',
                  auditorId: 'security-perf',
                  bugClass: 'missing-hsts',
                  severity: 'P0',
                  title: 'Insecure HTTPS-to-HTTP downgrade redirect detected',
                  detail:
                    'An HTTPS document response redirected to unencrypted http://, exposing traffic to interception and tampering.',
                  evidence: `${rec.url} -> ${locParsed.href}`,
                  url: locParsed.href,
                  recommendation:
                    'Keep all document redirects on HTTPS and enable HSTS (Strict-Transport-Security).'
                });
              }
            } catch {
              // ignore malformed Location header
            }
          }
        }
        const recOrigin = parseOriginSafe(rec.url);
        if (!recOrigin || (pageOrigin && recOrigin === pageOrigin)) continue;
        const defaultPort = (protocol: string): string =>
          protocol === 'https:' ? '443' : protocol === 'http:' ? '80' : '';
        const sameHostDefaultPort =
          recParsed && pageParsed
            ? (recParsed.port === '' || recParsed.port === defaultPort(recParsed.protocol)) &&
              (pageParsed.port === '' || pageParsed.port === defaultPort(pageParsed.protocol))
            : false;
        // Same hostname on the opposite scheme with matching/default ports (e.g., https://host -> http://host) is a scheme transition/downgrade, NOT a third-party origin.
        if (
          recParsed &&
          pageParsed &&
          recParsed.hostname.toLowerCase() === pageParsed.hostname.toLowerCase() &&
          recParsed.protocol !== pageParsed.protocol &&
          (sameHostDefaultPort || recParsed.port === pageParsed.port)
        ) {
          if (
            !emittedHttpsDowngrade &&
            !LOOPBACK_HTTP_RE.test(rec.url) &&
            rec.resourceType === 'document' &&
            recParsed.protocol === 'http:' &&
            initialParsed?.protocol === 'https:'
          ) {
            emittedHttpsDowngrade = true;
            findings.push({
              id: 'sec-https-downgrade',
              auditorId: 'security-perf',
              bugClass: 'missing-hsts',
              severity: 'P0',
              title: 'Insecure HTTPS-to-HTTP downgrade redirect detected',
              detail:
                'Navigation switched from https:// to unencrypted http:// on the same hostname, exposing traffic to interception and tampering.',
              evidence: `${initialUrl} -> ${rec.url}`,
              url: rec.url,
              recommendation:
                'Keep all same-origin document navigations on HTTPS and enable HSTS (Strict-Transport-Security).'
            });
          }
          continue;
        }
        if (allowedOrigins.has(recOrigin)) continue;
        if (!unexpectedOrigins.has(recOrigin)) {
          unexpectedOrigins.set(recOrigin, rec.url);
        }
      }
      for (const [origin, sampleUrl] of unexpectedOrigins.entries()) {
        const safeOrigin = origin.replace(/[^a-z0-9-]+/gi, '-').slice(0, 48);
        findings.push({
          id: `sec-unexpected-3p-${safeOrigin}`,
          auditorId: 'security-perf',
          bugClass: 'unexpected-third-party-request',
          severity: strictThirdParty ? 'P1' : 'P2',
          title: `Unexpected third-party network origin: ${origin}`,
          detail: strictThirdParty
            ? 'Page contacted an external origin not listed in capabilities.allowedExternalOrigins (or violated zero-data policy).'
            : 'Page contacted an unpinned third-party origin during initial load (potential tracker or external dependency leak).',
          evidence: `External request observed: ${sampleUrl}`,
          url: sampleUrl,
          recommendation:
            'Self-host third-party fonts/scripts or explicitly allowlist trusted origins in prodweld.config.ts capabilities.allowedExternalOrigins.'
        });
      }

      // 4e. Deprecated Permissions-Policy header or meta tag
      checksEvaluated++;
      const ppSources: Array<{ label: string; value: string }> = [];
      const httpPp = getHeader(ctx.telemetry.mainHeaders, 'permissions-policy');
      if (httpPp && httpPp.trim().length > 0) {
        ppSources.push({ label: 'HTTP Permissions-Policy header', value: httpPp });
      }
      const metaPps = Array.isArray(meta.metaPermissionsPolicies) ? meta.metaPermissionsPolicies : [];
      for (const metaPp of metaPps) {
        if (metaPp && metaPp.trim().length > 0) {
          ppSources.push({ label: '<meta http-equiv="Permissions-Policy">', value: metaPp });
        }
      }
      const seenDeprecatedPpTokens = new Set<string>();
      for (const src of ppSources) {
        for (const entry of findDeprecatedPermissionsPolicyTokens(src.value)) {
          if (seenDeprecatedPpTokens.has(entry.token)) continue;
          seenDeprecatedPpTokens.add(entry.token);
          findings.push({
            id: `sec-deprecated-permissions-policy-${entry.token}`,
            auditorId: 'security-perf',
            bugClass: 'live-deprecated-permissions-policy-header',
            severity: entry.severity,
            title: `Deprecated Permissions-Policy directive "${entry.token}" in ${src.label}`,
            detail: entry.reason,
            evidence: `${src.label} contains deprecated token "${entry.token}"`,
            url: ctx.url,
            recommendation: entry.replacement
          });
        }
      }

      // 5. Oversized individual assets (> 512 KB) + total initial payload cap
      checksEvaluated++;
      let totalInitialBytes = 0;
      for (const [idx, rec] of ctx.telemetry.networkRecords.entries()) {
        totalInitialBytes += Math.max(0, rec.sizeBytes);
        if (rec.sizeBytes > 512_000) {
          const kb = Math.round(rec.sizeBytes / 1024);
          findings.push({
            id: `perf-oversized-${idx}`,
            auditorId: 'security-perf',
            bugClass: 'oversized-asset',
            severity: 'P2',
            title: `Oversized asset downloaded (${kb} KB)`,
            detail: 'Large initial-load assets hurt Core Web Vitals (LCP) on mobile connections.',
            evidence: `${kb} KB — ${rec.url}`,
            url: rec.url,
            recommendation: 'Compress images (WebP/AVIF), enable minification/tree-shaking, or lazy-load non-critical bundles.'
          });
        }
      }

      checksEvaluated++;
      const totalInitialKb = Math.round(totalInitialBytes / 1024);
      const warnCapKb = ctx.capabilities?.maxInitialPayloadKb ?? DEFAULT_MAX_INITIAL_PAYLOAD_KB;
      const criticalCapKb =
        warnCapKb > CRITICAL_INITIAL_PAYLOAD_KB ? warnCapKb * 2 : CRITICAL_INITIAL_PAYLOAD_KB;
      if (totalInitialKb > criticalCapKb) {
        findings.push({
          id: 'perf-excessive-initial-payload',
          auditorId: 'security-perf',
          bugClass: 'excessive-initial-payload',
          severity: 'P1',
          title: `Excessive total initial page payload (${totalInitialKb} KB > ${criticalCapKb} KB)`,
          detail: `Total initial transfer payload exceeds the ${criticalCapKb.toLocaleString('en-US')} KB critical ceiling, degrading mobile load performance and conversion.`,
          evidence: `totalInitialPayload=${totalInitialKb} KB across ${ctx.telemetry.networkRecords.length} request(s)`,
          url: ctx.url,
          recommendation: 'Code-split JS bundles, compress images (WebP/AVIF), and lazy-load below-the-fold assets.'
        });
      } else if (totalInitialKb > warnCapKb) {
        findings.push({
          id: 'perf-excessive-initial-payload',
          auditorId: 'security-perf',
          bugClass: 'excessive-initial-payload',
          severity: 'P2',
          title: `Elevated total initial page payload (${totalInitialKb} KB > ${warnCapKb} KB)`,
          detail: `Total initial transfer payload exceeded the ${warnCapKb} KB budget.`,
          evidence: `totalInitialPayload=${totalInitialKb} KB (cap ${warnCapKb} KB) across ${ctx.telemetry.networkRecords.length} request(s)`,
          url: ctx.url,
          recommendation: 'Trim bundle size, compress hero media, and defer non-critical scripts.'
        });
      }

      // 6. Slow initial page load (> 4000ms DCL)
      checksEvaluated++;
      if (ctx.telemetry.domContentLoadedMs > 4000) {
        findings.push({
          id: 'perf-slow-dcl',
          auditorId: 'security-perf',
          bugClass: 'slow-page-load',
          severity: 'P1',
          title: `Slow initial page load (${ctx.telemetry.domContentLoadedMs}ms DOMContentLoaded)`,
          detail: 'Pages taking over 4 seconds to reach DOMContentLoaded suffer high mobile bounce rates.',
          evidence: `domContentLoadedMs=${ctx.telemetry.domContentLoadedMs}ms`,
          url: ctx.url,
          recommendation: 'Trim render-blocking scripts, optimize server response time, and compress hero media.'
        });
      }

      // 7. Core Web Vitals (CLS & LCP)
      checksEvaluated++;
      const cwv = ctx.telemetry.coreWebVitals;
      if (cwv) {
        if (typeof cwv.cls === 'number' && Number.isFinite(cwv.cls)) {
          if (cwv.cls > 0.25) {
            findings.push({
              id: 'perf-poor-cls',
              auditorId: 'security-perf',
              bugClass: 'poor-core-web-vitals',
              severity: 'P1',
              title: 'Poor Cumulative Layout Shift (CLS > 0.25)',
              detail: 'Unexpected layout shifts degrade usability and fail Core Web Vitals.',
              evidence: `CLS=${cwv.cls.toFixed(3)}`,
              url: ctx.url,
              recommendation: 'Reserve explicit width/height or aspect-ratio on images, ads, and dynamic containers.'
            });
          } else if (cwv.cls > 0.1) {
            findings.push({
              id: 'perf-poor-cls',
              auditorId: 'security-perf',
              bugClass: 'poor-core-web-vitals',
              severity: 'P2',
              title: 'Elevated Cumulative Layout Shift (CLS > 0.10)',
              detail: 'Layout shifts above 0.10 put the page outside the Core Web Vitals Good threshold.',
              evidence: `CLS=${cwv.cls.toFixed(3)}`,
              url: ctx.url,
              recommendation: 'Reserve explicit dimensions for media and avoid injecting content above existing elements.'
            });
          }
        }

        if (typeof cwv.lcpMs === 'number' && Number.isFinite(cwv.lcpMs)) {
          const roundedLcp = Math.round(cwv.lcpMs);
          if (cwv.lcpMs > 4000) {
            findings.push({
              id: 'perf-poor-lcp',
              auditorId: 'security-perf',
              bugClass: 'poor-core-web-vitals',
              severity: 'P1',
              title: `Poor Largest Contentful Paint (${roundedLcp}ms)`,
              detail: 'LCP over 4000ms causes sluggish perceived load performance.',
              evidence: `LCP=${roundedLcp}ms`,
              url: ctx.url,
              recommendation: 'Preload the LCP image/font, inline critical CSS, and reduce render-blocking JavaScript.'
            });
          } else if (cwv.lcpMs > 2500) {
            findings.push({
              id: 'perf-poor-lcp',
              auditorId: 'security-perf',
              bugClass: 'poor-core-web-vitals',
              severity: 'P2',
              title: `Needs-improvement Largest Contentful Paint (${roundedLcp}ms)`,
              detail: 'LCP above 2500ms falls outside the Core Web Vitals Good threshold.',
              evidence: `LCP=${roundedLcp}ms`,
              url: ctx.url,
              recommendation: 'Optimize hero image delivery, reduce server TTFB, and defer non-critical scripts.'
            });
          }
        }
      }

      // 8. Live /api/* HTML 404 / SPA catch-all fallback probe
      const hasApiTraffic = ctx.telemetry.networkRecords.some((rec) => {
        try {
          const u = new URL(rec.url);
          return (
            (!pageOrigin || u.origin.toLowerCase() === pageOrigin) &&
            /^\/api(?:\/|$)/i.test(u.pathname)
          );
        } catch {
          return false;
        }
      });
      const mainPoweredBy = (getHeader(ctx.telemetry.mainHeaders, 'x-powered-by') ?? '').toLowerCase();
      const hasBackendFrameworkHeader =
        mainPoweredBy.includes('express') ||
        mainPoweredBy.includes('next.js') ||
        mainPoweredBy.includes('fastify') ||
        mainPoweredBy.includes('hono');
      const shouldProbeApi404 =
        Boolean(pageOrigin) &&
        !isLocalDesktop &&
        !ctx.passiveOnly &&
        (Boolean(deps?.fetchFn) || hasApiTraffic || hasBackendFrameworkHeader);

      if (shouldProbeApi404 && pageOrigin) {
        checksEvaluated++;
        const probeUrl = `${pageOrigin}/api/__prodweld_nonexistent__`;
        const apiProbeRes = await getOrRunOriginProbe(
          ctx.originProbeCache,
          `${pageOrigin}::sec-api-html-404`,
          async () => {
            try {
              const apiRes = await fetchFn(probeUrl, {
                method: 'GET',
                redirect: 'manual',
                signal: AbortSignal.timeout(3000)
              });
              const ct = (apiRes.headers.get('content-type') ?? '').toLowerCase();
              const poweredBy = (apiRes.headers.get('x-powered-by') ?? '').toLowerCase();
              const bodySnippet = ct.includes('text/html')
                ? (await apiRes.text().catch(() => '')).slice(0, 600)
                : '';
              return { status: apiRes.status, ct, poweredBy, bodySnippet };
            } catch {
              return null;
            }
          }
        );
        if (apiProbeRes && apiProbeRes.ct.includes('text/html')) {
          const isSpa200CatchAll = apiProbeRes.status === 200;
          const isExpressDefaultHtml =
            /cannot\s+get\s+\/api\/__prodweld_nonexistent__/i.test(apiProbeRes.bodySnippet) ||
            apiProbeRes.poweredBy.includes('express') ||
            apiProbeRes.poweredBy.includes('next.js');
          if (isSpa200CatchAll || isExpressDefaultHtml || hasApiTraffic || Boolean(deps?.fetchFn)) {
            findings.push({
              id: 'sec-live-api-html-404-fallback',
              auditorId: 'security-perf',
              bugClass: 'live-api-html-404-fallback',
              severity: isSpa200CatchAll ? 'P1' : 'P2',
              findingScope: 'origin',
              title: `Unmatched /api/* route returns HTML (HTTP ${apiProbeRes.status} text/html) instead of JSON 404`,
              detail:
                'Probing an unknown /api/* route returned text/html (SPA fallback or Express default HTML error page) instead of a structured JSON 404 payload.',
              evidence: `GET ${probeUrl} -> HTTP ${apiProbeRes.status} Content-Type: ${apiProbeRes.ct}`,
              url: probeUrl,
              recommendation:
                'Add an explicit JSON 404 handler for unmatched /api/* routes returning HTTP 404 with Content-Type: application/json and Cache-Control: no-store.'
            });
          }
        }
      }

      // 9. P3-3b benign reflection canary (pwprobe<pw>'") & P3-4 protocol-relative redirect (//evil.example) over queryParams
      let parsedEffective: URL | null = null;
      try {
        parsedEffective = new URL(effectiveUrl);
      } catch {
        parsedEffective = null;
      }
      const hasQueryParams = Boolean(parsedEffective && [...parsedEffective.searchParams.keys()].length > 0);
      const forceCanaryProbes =
        (ctx as { probeActiveCanaries?: boolean }).probeActiveCanaries === true;

      if (!ctx.passiveOnly && parsedEffective && !isLocalDesktop && (hasQueryParams || forceCanaryProbes)) {
        const REDIRECT_PARAM_RE = /^(?:next|redirect|redirect_to|returnto|callback|continue|url|to)$/i;
        const firstParam = [...parsedEffective.searchParams.keys()][0] ?? 'q';
        const redirectParam =
          [...parsedEffective.searchParams.keys()].find((k) => REDIRECT_PARAM_RE.test(k)) ??
          (forceCanaryProbes ? 'next' : undefined);

        // P3-3b: benign reflection canary (`pwprobe<pw>'"`)
        checksEvaluated++;
        const reflectionUrl = new URL(parsedEffective.href);
        const BENIGN_CANARY = `pwprobe<pw>'"`;
        reflectionUrl.searchParams.set(firstParam, BENIGN_CANARY);
        try {
          const reflRes = await fetchFn(reflectionUrl.href, {
            method: 'GET',
            redirect: 'manual',
            signal: AbortSignal.timeout(3000)
          });
          const reflCt = (reflRes.headers.get('content-type') ?? '').toLowerCase();
          if (reflRes.status === 200 && reflCt.includes('text/html')) {
            const html = await reflRes.text().catch(() => '');
            if (html.includes(BENIGN_CANARY)) {
              findings.push({
                id: 'sec-unescaped-reflection-canary',
                auditorId: 'security-perf',
                bugClass: 'unsafe-inline-script-or-csp-drift',
                severity: 'P1',
                title: `Unescaped HTML reflection of query parameter "${firstParam}"`,
                detail:
                  'A benign probe canary containing angle brackets and quotes was echoed verbatim into an HTTP 200 text/html response without HTML entity encoding, indicating reflected XSS exposure.',
                evidence: `GET ?${firstParam}=pwprobe<pw>'" reflected unescaped in text/html`,
                url: reflectionUrl.href,
                recommendation:
                  'HTML-encode all query-derived values before rendering in HTML/attributes and enforce a strict nonced CSP.'
              });
            }
          }
        } catch {
          // Non-fatal in offline runs
        }

        // P3-4: protocol-relative redirect (`//evil.example`) over queryParams
        if (redirectParam) {
          checksEvaluated++;
          const redirUrl = new URL(parsedEffective.href);
          redirUrl.searchParams.set(redirectParam, '//evil.example');
          try {
            const redirRes = await fetchFn(redirUrl.href, {
              method: 'GET',
              redirect: 'manual',
              signal: AbortSignal.timeout(3000)
            });
            if (redirRes.status >= 300 && redirRes.status < 400) {
              const loc = (redirRes.headers.get('location') ?? '').trim();
              let externalHost = false;
              if (loc.startsWith('//evil.example')) {
                externalHost = true;
              } else {
                try {
                  const locParsed = new URL(loc, parsedEffective.origin);
                  if (locParsed.hostname.toLowerCase() === 'evil.example') {
                    externalHost = true;
                  }
                } catch {
                  // ignore malformed Location
                }
              }
              if (externalHost) {
                findings.push({
                  id: 'sec-protocol-relative-open-redirect',
                  auditorId: 'security-perf',
                  bugClass: 'missing-security-headers',
                  severity: 'P1',
                  title: `Protocol-relative open redirect (//evil.example) via query param "${redirectParam}"`,
                  detail:
                    'Passing a protocol-relative target (//evil.example) in a redirect query parameter caused the server to emit a cross-origin HTTP redirect Location header instead of rejecting or clamping to same-origin.',
                  evidence: `GET ?${redirectParam}=//evil.example -> HTTP ${redirRes.status} Location: ${loc}`,
                  url: redirUrl.href,
                  recommendation:
                    'Reject protocol-relative URLs (starting with "//") and non-relative redirect targets; only allow single-leading-slash relative paths.'
                });
              }
            }
          } catch {
            // Non-fatal in offline runs
          }
        }
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated,
        ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
        findings
      };
    }
  };
}

export const auditor: ProdWeldUrlAuditor = createSecurityAndPerfAuditor();
