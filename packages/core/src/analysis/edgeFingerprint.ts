/**
 * Shared, strictly zero-node:* Edge/CDN/WAF & STRICT_SEMVER_RE Stack Fingerprinting.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 *
 * Hard Honesty Guarantees:
 * - Never claims "No WAF detected" on passive scans; always emits transparent passive caveat.
 * - Never regex-scrapes minified .js bundles for framework versions (prevents "React m.el.l").
 * - Emits version numbers strictly when validated by STRICT_SEMVER_RE from verified sources.
 */

export const STRICT_SEMVER_RE =
  /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/;

export type EdgeProviderName =
  | 'Cloudflare'
  | 'Vercel'
  | 'Netlify'
  | 'AWS CloudFront'
  | 'Fastly'
  | 'Akamai'
  | 'Google Cloud / Firebase';

export type StackVersionSource =
  | 'EXACT_LOCKFILE'
  | 'MANIFEST_EXACT'
  | 'EXPLICIT_HEADER_OR_META'
  | 'VERIFIED_RUNTIME_GLOBAL'
  | 'DETECTED_VERSION_CONCEALED';

export interface StackFingerprintItem {
  name: string;
  version: string | null;
  versionSource: StackVersionSource;
  displayLabel: string;
}

export interface EdgeFingerprintReport {
  edgeProvider: EdgeProviderName | null;
  popCode?: string;
  evidenceHeaders: string[];
  wafPassiveSummary: string;
  stack: StackFingerprintItem[];
}

export interface RuntimeStackSignal {
  framework: string;
  rawVersion?: string | null;
  source: 'VERIFIED_RUNTIME_GLOBAL' | 'DETECTED_VERSION_CONCEALED';
}

export interface EdgeFingerprintInput {
  headers?: Record<string, string>;
  html?: string;
  runtimeSignals?: readonly RuntimeStackSignal[];
  manifestDeps?: Record<string, string>;
  lockfileExactVersions?: Record<string, string>;
}

function getHeaderCI(headers: Record<string, string> | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

export function isValidStrictSemver(raw: string | null | undefined): raw is string {
  if (typeof raw !== 'string') return false;
  return STRICT_SEMVER_RE.test(raw.trim());
}

function normalizeSemverCandidate(raw: string | null | undefined): string | null {
  if (typeof raw !== 'string') return null;
  const trimmed = raw.trim().replace(/^v(?=\d)/i, '');
  return STRICT_SEMVER_RE.test(trimmed) ? trimmed : null;
}

function detectEdgeProvider(headers?: Record<string, string>): {
  provider: EdgeProviderName | null;
  popCode?: string;
  evidenceHeaders: string[];
} {
  if (!headers) return { provider: null, evidenceHeaders: [] };

  const server = (getHeaderCI(headers, 'server') ?? '').toLowerCase();
  const via = (getHeaderCI(headers, 'via') ?? '').toLowerCase();

  // Cloudflare
  const cfRay = getHeaderCI(headers, 'cf-ray');
  if (cfRay || server.includes('cloudflare')) {
    const evidenceHeaders: string[] = [];
    if (cfRay) evidenceHeaders.push('cf-ray');
    if (server.includes('cloudflare')) evidenceHeaders.push('server: cloudflare');
    let popCode: string | undefined;
    if (cfRay) {
      const m = /-([A-Za-z]{3})$/.exec(cfRay.trim());
      if (m?.[1]) popCode = m[1].toUpperCase();
    }
    return { provider: 'Cloudflare', ...(popCode ? { popCode } : {}), evidenceHeaders };
  }

  // Vercel
  const vercelId = getHeaderCI(headers, 'x-vercel-id');
  if (vercelId || server === 'vercel' || server.includes('vercel')) {
    const evidenceHeaders: string[] = [];
    if (vercelId) evidenceHeaders.push('x-vercel-id');
    if (server.includes('vercel')) evidenceHeaders.push('server: vercel');
    return { provider: 'Vercel', evidenceHeaders };
  }

  // Netlify
  const nfId = getHeaderCI(headers, 'x-nf-request-id');
  if (nfId || server.includes('netlify')) {
    const evidenceHeaders: string[] = [];
    if (nfId) evidenceHeaders.push('x-nf-request-id');
    if (server.includes('netlify')) evidenceHeaders.push('server: netlify');
    return { provider: 'Netlify', evidenceHeaders };
  }

  // AWS CloudFront
  const cfId = getHeaderCI(headers, 'x-amz-cf-id');
  const cfPop = getHeaderCI(headers, 'x-amz-cf-pop');
  if (cfId || cfPop || via.includes('cloudfront')) {
    const evidenceHeaders: string[] = [];
    if (cfId) evidenceHeaders.push('x-amz-cf-id');
    if (cfPop) evidenceHeaders.push('x-amz-cf-pop');
    if (via.includes('cloudfront')) evidenceHeaders.push('via: cloudfront');
    const popMatch = cfPop ? /^([A-Za-z]{3})/.exec(cfPop.trim()) : null;
    return {
      provider: 'AWS CloudFront',
      ...(popMatch?.[1] ? { popCode: popMatch[1].toUpperCase() } : {}),
      evidenceHeaders
    };
  }

  // Fastly
  const fastlyId = getHeaderCI(headers, 'x-fastly-request-id');
  const servedBy = getHeaderCI(headers, 'x-served-by') ?? '';
  const xCache = getHeaderCI(headers, 'x-cache');
  if (fastlyId || (/cache-/i.test(servedBy) && Boolean(xCache))) {
    const evidenceHeaders: string[] = [];
    if (fastlyId) evidenceHeaders.push('x-fastly-request-id');
    if (/cache-/i.test(servedBy)) evidenceHeaders.push('x-served-by');
    if (xCache) evidenceHeaders.push('x-cache');
    return { provider: 'Fastly', evidenceHeaders };
  }

  // Akamai
  const akamaiTx = getHeaderCI(headers, 'x-akamai-transformed');
  const akamaiGrn = getHeaderCI(headers, 'akamai-grn');
  if (akamaiTx || akamaiGrn || server.includes('akamai')) {
    const evidenceHeaders: string[] = [];
    if (akamaiTx) evidenceHeaders.push('x-akamai-transformed');
    if (akamaiGrn) evidenceHeaders.push('akamai-grn');
    if (server.includes('akamai')) evidenceHeaders.push('server: akamai');
    return { provider: 'Akamai', evidenceHeaders };
  }

  // Google Cloud / Firebase
  const gcpTrace = getHeaderCI(headers, 'x-cloud-trace-context');
  if (via.includes('google') || Boolean(gcpTrace)) {
    const evidenceHeaders: string[] = [];
    if (via.includes('google')) evidenceHeaders.push('via: google');
    if (gcpTrace) evidenceHeaders.push('x-cloud-trace-context');
    return { provider: 'Google Cloud / Firebase', evidenceHeaders };
  }

  return { provider: null, evidenceHeaders: [] };
}

const SOURCE_PRIORITY: Record<StackVersionSource, number> = {
  EXACT_LOCKFILE: 5,
  MANIFEST_EXACT: 4,
  VERIFIED_RUNTIME_GLOBAL: 3,
  EXPLICIT_HEADER_OR_META: 2,
  DETECTED_VERSION_CONCEALED: 1
};

const KNOWN_MANIFEST_PACKAGES: ReadonlyArray<readonly [string, string]> = [
  ['react', 'React'],
  ['next', 'Next.js'],
  ['vite', 'Vite'],
  ['vue', 'Vue'],
  ['@angular/core', 'Angular'],
  ['astro', 'Astro'],
  ['@sveltejs/kit', 'SvelteKit'],
  ['svelte', 'Svelte'],
  ['hono', 'Hono']
];

function extractMetaGenerator(html?: string): string | undefined {
  if (!html) return undefined;
  for (const m of html.matchAll(/<meta\b([^>]*)>/gi)) {
    const attrs = m[1] ?? '';
    const nameMatch = /(?:^|[\s/])name\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrs);
    const name = (nameMatch?.[1] ?? nameMatch?.[2] ?? nameMatch?.[3] ?? '').trim().toLowerCase();
    if (name !== 'generator') continue;
    const contentMatch = /(?:^|[\s/])content\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))/i.exec(attrs);
    const content = (contentMatch?.[1] ?? contentMatch?.[2] ?? contentMatch?.[3] ?? '').trim();
    if (content) return content;
  }
  return undefined;
}

export function buildEdgeAndStackFingerprint(input: EdgeFingerprintInput): EdgeFingerprintReport {
  const edge = detectEdgeProvider(input.headers);
  const wafPassiveSummary = edge.provider
    ? `Edge Proxy / ${edge.provider} Detected (passive scan cannot confirm custom WAF ruleset or Bot Fight Mode)`
    : 'No public Edge/CDN signature headers observed (passive scan cannot confirm origin-side or stripped-header WAF)';

  const stackMap = new Map<string, StackFingerprintItem>();

  const upsert = (name: string, version: string | null, source: StackVersionSource): void => {
    const validVersion = version ? normalizeSemverCandidate(version) : null;
    const effectiveSource: StackVersionSource =
      validVersion !== null ? source : 'DETECTED_VERSION_CONCEALED';
    const existing = stackMap.get(name);
    if (existing && SOURCE_PRIORITY[existing.versionSource] >= SOURCE_PRIORITY[effectiveSource]) {
      return;
    }
    const displayLabel = validVersion
      ? `${name} ${validVersion}`
      : `${name} (detected — version concealed)`;
    stackMap.set(name, {
      name,
      version: validVersion,
      versionSource: effectiveSource,
      displayLabel
    });
  };

  // 1. Lockfile exact versions
  if (input.lockfileExactVersions) {
    for (const [pkg, label] of KNOWN_MANIFEST_PACKAGES) {
      const v = input.lockfileExactVersions[pkg];
      if (v) upsert(label, v, 'EXACT_LOCKFILE');
    }
  }

  // 2. Manifest exact versions (or concealed if range like ^19.0.0)
  if (input.manifestDeps) {
    for (const [pkg, label] of KNOWN_MANIFEST_PACKAGES) {
      const v = input.manifestDeps[pkg];
      if (v !== undefined) {
        const exact = normalizeSemverCandidate(v);
        upsert(label, exact, exact ? 'MANIFEST_EXACT' : 'DETECTED_VERSION_CONCEALED');
      }
    }
  }

  // 3. Verified runtime globals / DOM structural signals
  if (input.runtimeSignals) {
    for (const sig of input.runtimeSignals) {
      const valid = normalizeSemverCandidate(sig.rawVersion);
      upsert(
        sig.framework,
        valid,
        valid && sig.source === 'VERIFIED_RUNTIME_GLOBAL'
          ? 'VERIFIED_RUNTIME_GLOBAL'
          : 'DETECTED_VERSION_CONCEALED'
      );
    }
  }

  // 4. Explicit HTTP headers (X-Powered-By / Server) & <meta name="generator">
  const xPoweredBy = getHeaderCI(input.headers, 'x-powered-by') ?? '';
  if (xPoweredBy) {
    if (/\bnext\.js\b/i.test(xPoweredBy)) {
      const m = /next\.js[\s/v]+([^\s;]+)/i.exec(xPoweredBy);
      upsert('Next.js', m?.[1] ?? null, 'EXPLICIT_HEADER_OR_META');
    } else if (/\bhono\b/i.test(xPoweredBy)) {
      const m = /hono[\s/v]+([^\s;]+)/i.exec(xPoweredBy);
      upsert('Hono', m?.[1] ?? null, 'EXPLICIT_HEADER_OR_META');
    } else if (/\bexpress\b/i.test(xPoweredBy)) {
      const m = /express[\s/v]+([^\s;]+)/i.exec(xPoweredBy);
      upsert('Express', m?.[1] ?? null, 'EXPLICIT_HEADER_OR_META');
    } else if (/\bastro\b/i.test(xPoweredBy)) {
      const m = /astro[\s/v]+([^\s;]+)/i.exec(xPoweredBy);
      upsert('Astro', m?.[1] ?? null, 'EXPLICIT_HEADER_OR_META');
    }
  }

  const generator = extractMetaGenerator(input.html);
  if (generator) {
    const genPatterns: ReadonlyArray<readonly [RegExp, string]> = [
      [/\bastro\b(?:[\s/v]+([^\s;]+))?/i, 'Astro'],
      [/\bnext\.?js\b(?:[\s/v]+([^\s;]+))?/i, 'Next.js'],
      [/\bsveltekit\b(?:[\s/v]+([^\s;]+))?/i, 'SvelteKit'],
      [/\bvite\b(?:[\s/v]+([^\s;]+))?/i, 'Vite'],
      [/\bwordpress\b(?:[\s/v]+([^\s;]+))?/i, 'WordPress']
    ];
    for (const [re, label] of genPatterns) {
      const m = re.exec(generator);
      if (m) {
        upsert(label, m[1] ?? null, 'EXPLICIT_HEADER_OR_META');
      }
    }
  }

  // 5. Structural HTML/DOM markers (strictly zero minified-JS scraping -> version concealed)
  if (input.html) {
    const html = input.html;
    if (/__NEXT_DATA__|\/_next\/static\//i.test(html)) {
      upsert('Next.js', null, 'DETECTED_VERSION_CONCEALED');
    }
    if (/astro-island|data-astro-cid-|\/_astro\//i.test(html)) {
      upsert('Astro', null, 'DETECTED_VERSION_CONCEALED');
    }
    if (/__sveltekit_|data-sveltekit-|\/_app\/immutable\//i.test(html)) {
      upsert('SvelteKit', null, 'DETECTED_VERSION_CONCEALED');
    }
    if (/data-reactroot\b|__reactContainer\$/i.test(html)) {
      upsert('React', null, 'DETECTED_VERSION_CONCEALED');
    }
    if (/data-v-[0-9a-f]{6,}|__VUE__/i.test(html)) {
      upsert('Vue', null, 'DETECTED_VERSION_CONCEALED');
    }
    if (/\bng-version="([^"]+)"/i.test(html)) {
      const m = /\bng-version="([^"]+)"/i.exec(html);
      upsert('Angular', m?.[1] ?? null, 'EXPLICIT_HEADER_OR_META');
    } else if (/\b_nghost-|\b_ngcontent-/i.test(html)) {
      upsert('Angular', null, 'DETECTED_VERSION_CONCEALED');
    }
    if (/\/@vite\/client|type="module"[^>]+src="\/assets\/index-[A-Za-z0-9_-]+\.js"/i.test(html)) {
      upsert('Vite', null, 'DETECTED_VERSION_CONCEALED');
    }
  }

  return {
    edgeProvider: edge.provider,
    ...(edge.popCode ? { popCode: edge.popCode } : {}),
    evidenceHeaders: edge.evidenceHeaders,
    wafPassiveSummary,
    stack: [...stackMap.values()]
  };
}
