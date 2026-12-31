/**
 * Pure, zero-`node:*` (Cloudflare Worker P7-safe) passive inspector for
 * same-origin client-shipped HTML hydration payloads and JavaScript bundles.
 *
 * Strictly read-only passive analysis:
 * - Never performs network requests or active database probing.
 * - Never returns raw secret tokens (always emits redacted masks).
 */

export interface PassiveSecretFinding {
  kind: string;
  severity: 'FAIL' | 'WARN';
  location: string;
  redacted: string;
  summary: string;
}

export interface PassiveBrowserAiFinding {
  provider: string;
  location: string;
  evidenceKind: 'dangerously-allow-browser' | 'direct-api-fetch';
  summary: string;
}

export interface PassiveBundleScanResult {
  scriptsScanned: number;
  secrets: PassiveSecretFinding[];
  geminiWarnings: PassiveSecretFinding[];
  browserAiCalls: PassiveBrowserAiFinding[];
  supabasePublicClientDetected: boolean;
}

const PREFILTER_MARKERS = [
  'sk_live_',
  'rk_live_',
  'whsec_',
  'sb_secret_',
  'sb_publishable_',
  'sk-proj-',
  'sk-svcacct-',
  'T3BlbkFJ',
  'sk-ant-',
  'ghp_',
  'AKIA',
  'eyJ',
  '://',
  'AIza',
  'dangerouslyAllowBrowser',
  'api.openai.com',
  'api.anthropic.com',
  'generativelanguage.googleapis.com',
  'openrouter.ai',
  'supabase.co'
] as const;

const PRIORITY_CHUNK_PREFIXES = [
  '/assets/',
  '/_next/static/chunks/',
  '/_astro/',
  '/_app/immutable/',
  '/build/'
] as const;

const PLACEHOLDER_TOKENS = [
  'example',
  'placeholder',
  'your_key',
  'your-key',
  'your_secret',
  'your-secret',
  'xxxx',
  '0000',
  '1234',
  'demo',
  'test_key',
  'dummy',
  'fake',
  'sample',
  'redact',
  'replace_me',
  'changeme',
  'insert_'
] as const;

const LOCAL_OR_FAKE_DB_HOSTS = [
  'localhost',
  '127.0.0.1',
  '0.0.0.0',
  '::1',
  'example.com',
  'example.org',
  'your-host',
  'host',
  'hostname',
  'db.example'
] as const;

const DB_PLACEHOLDER_CREDS = ['user', 'username', 'pass', 'password', 'secret', 'xxx', 'placeholder'] as const;

const AI_PROVIDERS: ReadonlyArray<{ host: string; label: string }> = [
  { host: 'api.openai.com', label: 'OpenAI' },
  { host: 'api.anthropic.com', label: 'Anthropic' },
  { host: 'generativelanguage.googleapis.com', label: 'Google Gemini' },
  { host: 'openrouter.ai', label: 'OpenRouter' }
];

interface SecretRule {
  kind: string;
  marker: string;
  pattern: RegExp;
  prefixLen: number;
}

const SERVER_SECRET_RULES: readonly SecretRule[] = [
  {
    kind: 'Stripe Live Secret Key',
    marker: 'sk_live_',
    pattern: /(?<![A-Za-z0-9_])sk_live_[0-9A-Za-z]{20,}(?![A-Za-z0-9_])/g,
    prefixLen: 8
  },
  {
    kind: 'Stripe Live Restricted Key',
    marker: 'rk_live_',
    pattern: /(?<![A-Za-z0-9_])rk_live_[0-9A-Za-z]{20,}(?![A-Za-z0-9_])/g,
    prefixLen: 8
  },
  {
    kind: 'Stripe Webhook Secret',
    marker: 'whsec_',
    pattern: /(?<![A-Za-z0-9_])whsec_[0-9A-Za-z]{24,}(?![A-Za-z0-9_])/g,
    prefixLen: 6
  },
  {
    kind: 'Supabase Secret Key',
    marker: 'sb_secret_',
    pattern: /(?<![A-Za-z0-9_-])sb_secret_[0-9A-Za-z_-]{20,}(?![A-Za-z0-9_-])/g,
    prefixLen: 10
  },
  {
    kind: 'OpenAI Project API Key',
    marker: 'sk-proj-',
    pattern: /(?<![A-Za-z0-9_-])sk-proj-[0-9A-Za-z_-]{24,}(?![A-Za-z0-9_-])/g,
    prefixLen: 8
  },
  {
    kind: 'OpenAI Service Account Key',
    marker: 'sk-svcacct-',
    pattern: /(?<![A-Za-z0-9_-])sk-svcacct-[0-9A-Za-z_-]{24,}(?![A-Za-z0-9_-])/g,
    prefixLen: 11
  },
  {
    kind: 'OpenAI Legacy API Key',
    marker: 'T3BlbkFJ',
    pattern: /(?<![A-Za-z0-9_-])sk-[0-9A-Za-z]{20}T3BlbkFJ[0-9A-Za-z]{20}(?![A-Za-z0-9_-])/g,
    prefixLen: 3
  },
  {
    kind: 'Anthropic API Key',
    marker: 'sk-ant-',
    pattern: /(?<![A-Za-z0-9_-])sk-ant-(?:api\d{2}-)?[0-9A-Za-z_-]{24,}(?![A-Za-z0-9_-])/g,
    prefixLen: 7
  },
  {
    kind: 'GitHub Personal Access Token',
    marker: 'ghp_',
    pattern: /(?<![A-Za-z0-9_])ghp_[0-9A-Za-z]{30,}(?![A-Za-z0-9_])/g,
    prefixLen: 4
  },
  {
    kind: 'AWS Access Key ID',
    marker: 'AKIA',
    pattern: /(?<![A-Za-z0-9_])AKIA[0-9A-Z]{16}(?![A-Za-z0-9_])/g,
    prefixLen: 4
  }
];

function hasAnyPrefilterMarker(text: string): boolean {
  for (let i = 0; i < PREFILTER_MARKERS.length; i += 1) {
    const marker = PREFILTER_MARKERS[i];
    if (marker && text.indexOf(marker) !== -1) return true;
  }
  return false;
}

function isJsPath(pathname: string): boolean {
  const lower = pathname.toLowerCase();
  return lower.endsWith('.js') || lower.endsWith('.mjs');
}

function chunkPriority(pathname: string): number {
  for (let i = 0; i < PRIORITY_CHUNK_PREFIXES.length; i += 1) {
    const prefix = PRIORITY_CHUNK_PREFIXES[i];
    if (prefix && pathname.startsWith(prefix)) return i;
  }
  return PRIORITY_CHUNK_PREFIXES.length;
}

/**
 * Extracts up to `maxScripts` unique, strictly same-origin JS/MJS URLs from HTML.
 * Supports Vite (`/assets/`), Next.js (`/_next/static/chunks/`), Astro (`/_astro/`),
 * SvelteKit (`/_app/immutable/`), standard `<script src>`, and `<link rel="modulepreload">`.
 */
export function extractSameOriginScriptUrls(
  html: string,
  origin: string,
  maxScripts = 4
): string[] {
  if (!html || !origin || maxScripts <= 0) return [];
  let baseOrigin: string;
  try {
    baseOrigin = new URL(origin).origin;
  } catch {
    return [];
  }

  const rawCandidates: string[] = [];

  // <script ... src="...">
  const scriptSrcRe = /<script\b[^>]*\bsrc\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/gi;
  for (const m of html.matchAll(scriptSrcRe)) {
    const val = (m[1] ?? m[2] ?? m[3] ?? '').trim();
    if (val) rawCandidates.push(val);
  }

  // <link ... rel="modulepreload" ... href="..."> in any attribute order
  const linkTagRe = /<link\b[^>]*>/gi;
  for (const m of html.matchAll(linkTagRe)) {
    const tag = m[0];
    if (!/\brel\s*=\s*(?:"[^"]*\bmodulepreload\b[^"]*"|'[^']*\bmodulepreload\b[^']*'|modulepreload\b)/i.test(tag)) {
      continue;
    }
    const hrefMatch = /\bhref\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'=<>`]+))/i.exec(tag);
    const val = (hrefMatch?.[1] ?? hrefMatch?.[2] ?? hrefMatch?.[3] ?? '').trim();
    if (val) rawCandidates.push(val);
  }

  // Framework lazy-chunk path references inside inline scripts / RSC payloads
  const lazyChunkRe = /\/(?:_next\/static\/chunks|assets|_astro|_app\/immutable|build)\/[A-Za-z0-9._\-/]+\.m?js(?:\?[^"'\s<>\\)]*)?/g;
  for (const m of html.matchAll(lazyChunkRe)) {
    rawCandidates.push(m[0]);
  }

  const seen = new Set<string>();
  const resolved: Array<{ url: string; pathname: string; priority: number }> = [];

  for (const raw of rawCandidates) {
    if (/^(?:data:|javascript:|blob:|mailto:)/i.test(raw)) continue;
    let parsed: URL;
    try {
      parsed = new URL(raw, baseOrigin);
    } catch {
      continue;
    }
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') continue;
    if (parsed.origin !== baseOrigin) continue;
    if (!isJsPath(parsed.pathname)) continue;
    const normalized = parsed.href;
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    resolved.push({
      url: normalized,
      pathname: parsed.pathname,
      priority: chunkPriority(parsed.pathname)
    });
  }

  resolved.sort((a, b) => a.priority - b.priority);
  return resolved.slice(0, maxScripts).map((r) => r.url);
}

function redactToken(token: string, prefixLen: number): string {
  const safePrefix = token.slice(0, Math.min(prefixLen, token.length));
  const tail = token.length >= prefixLen + 4 ? token.slice(-4) : '';
  return tail ? `${safePrefix}****...${tail}` : `${safePrefix}****`;
}

function countUniqueChars(value: string): number {
  const set = new Set<string>();
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i];
    if (ch !== undefined) set.add(ch);
    if (set.size >= 8) return set.size;
  }
  return set.size;
}

function isPlaceholderOrLowEntropy(token: string, prefixLen: number): boolean {
  const lower = token.toLowerCase();
  for (let i = 0; i < PLACEHOLDER_TOKENS.length; i += 1) {
    const ph = PLACEHOLDER_TOKENS[i];
    if (ph && lower.indexOf(ph) !== -1) return true;
  }
  const suffix = token.slice(prefixLen);
  if (suffix.length < 10) return true;
  if (countUniqueChars(suffix) < 6) return true;
  // Repeated single character runs like AAAAAAAAAA
  if (/(.)\1{7,}/.test(suffix)) return true;
  return false;
}

function isRegexPatternContext(text: string, start: number, end: number): boolean {
  const before = text.slice(Math.max(0, start - 60), start);
  const after = text.slice(end, Math.min(text.length, end + 60));
  const nextChar = text[end] ?? '';
  const nextTwo = text.slice(end, end + 2);
  // Escaped quotes (\" or \') occur routinely inside Next.js RSC hydration payloads — NOT regexes.
  const isEscapedQuote = nextTwo === '\\"' || nextTwo === "\\'";
  if (
    nextChar === '[' ||
    nextChar === '(' ||
    (nextChar === '\\' && !isEscapedQuote) ||
    nextChar === '{' ||
    nextChar === '?' ||
    nextChar === '*'
  ) {
    return true;
  }
  if (/new\s+RegExp\s*\(/.test(before)) return true;
  if (/\/\\b$/.test(before) || /\\b\/[gimsuy]*/.test(after)) return true;
  if (/\(\?<[=!]/.test(before) || /\(\?!/.test(before)) return true;
  // Immediately adjacent regex literal escapes, e.g. /sk_live_.../g (exclude escaped JSON quotes \")
  if (/\\[bBdwWsS]/.test(before.slice(-6)) || /\\[bBdwWsS]/.test(after.slice(0, 6))) return true;
  if (/^\[(?:0-9|A-Z|a-z)/.test(after) || /^\{\d+,/.test(after)) return true;
  return false;
}

function decodeBase64UrlJson(segment: string): Record<string, unknown> | null {
  try {
    if (typeof atob !== 'function') return null;
    const normalized = segment.replace(/-/g, '+').replace(/_/g, '/');
    const padded = normalized + '='.repeat((4 - (normalized.length % 4)) % 4);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    const jsonStr = new TextDecoder().decode(bytes);
    const parsed = JSON.parse(jsonStr);
    if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function extractHtmlPayloads(html: string): Array<{ location: string; body: string }> {
  if (!html) return [];
  const payloads: Array<{ location: string; body: string }> = [];

  // Inline <script> blocks (skip external src= and pure JSON-LD SEO markup unless needed)
  const scriptBlockRe = /<script\b([^>]*)>([\s\S]*?)<\/script>/gi;
  let inlineIdx = 0;
  for (const m of html.matchAll(scriptBlockRe)) {
    const attrs = m[1] ?? '';
    const body = m[2] ?? '';
    if (!body || !hasAnyPrefilterMarker(body)) continue;
    if (/\bsrc\s*=/i.test(attrs)) continue;
    if (/application\/ld\+json/i.test(attrs)) continue;
    inlineIdx += 1;
    const isNextData = /id\s*=\s*["']__NEXT_DATA__["']/i.test(attrs);
    const isNextRsc = body.includes('self.__next_f.push') || body.includes('__next_f.push');
    const isRemix = body.includes('__remixContext');
    const isSvelteKit = body.includes('__sveltekit_');
    const label = isNextData
      ? 'HTML __NEXT_DATA__'
      : isNextRsc
        ? 'HTML RSC payload'
        : isRemix
          ? 'HTML Remix context'
          : isSvelteKit
            ? 'HTML SvelteKit payload'
            : `HTML inline script #${inlineIdx}`;
    payloads.push({ location: label, body });
  }

  // <astro-island ... props="..."> attributes
  const astroPropsRe = /<astro-island\b[^>]*\bprops\s*=\s*(?:"([^"]+)"|'([^']+)')/gi;
  let astroIdx = 0;
  for (const m of html.matchAll(astroPropsRe)) {
    const rawProps = m[1] ?? m[2] ?? '';
    if (!rawProps) continue;
    const unescaped = rawProps
      .replace(/&quot;/g, '"')
      .replace(/&#39;/g, "'")
      .replace(/&amp;/g, '&');
    if (!hasAnyPrefilterMarker(unescaped)) continue;
    astroIdx += 1;
    payloads.push({ location: `HTML Astro island #${astroIdx}`, body: unescaped });
  }

  return payloads;
}

function scanDbUris(text: string, location: string, out: PassiveSecretFinding[], seen: Set<string>): void {
  if (text.indexOf('://') === -1) return;
  const dbRe = /\b(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/([^:\s"'/@\\]{1,64}):([^@\s"'\\]{6,128})@([A-Za-z0-9.-]+(?::\d+)?)/gi;
  for (const m of text.matchAll(dbRe)) {
    const full = m[0];
    const user = (m[1] ?? '').toLowerCase();
    const pass = (m[2] ?? '').toLowerCase();
    const host = (m[3] ?? '').toLowerCase().split(':')[0] ?? '';
    const idx = m.index ?? 0;
    if (isRegexPatternContext(text, idx, idx + full.length)) continue;
    if (LOCAL_OR_FAKE_DB_HOSTS.some((h) => host === h || host.endsWith(`.${h}`))) continue;
    if (DB_PLACEHOLDER_CREDS.includes(user as (typeof DB_PLACEHOLDER_CREDS)[number])) continue;
    if (
      DB_PLACEHOLDER_CREDS.includes(pass as (typeof DB_PLACEHOLDER_CREDS)[number]) ||
      pass.includes('placeholder') ||
      pass.includes('your_') ||
      pass.includes('your-') ||
      pass.includes('example') ||
      pass.includes('changeme') ||
      pass.includes('${') ||
      pass.includes('<')
    ) {
      continue;
    }
    const scheme = full.slice(0, full.indexOf('://') + 3);
    const dedupeKey = `db:${host}:${location}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    out.push({
      kind: 'Database Connection URI',
      severity: 'FAIL',
      location,
      redacted: `${scheme}****:****@${host}`,
      summary: `Credentialed database URI (${scheme}****:****@${host}) exposed in ${location}.`
    });
  }
}

function scanJwtRoles(
  text: string,
  location: string,
  secretsOut: PassiveSecretFinding[],
  seen: Set<string>
): { hasAnonJwt: boolean; hasServiceRoleJwt: boolean } {
  let hasAnonJwt = false;
  let hasServiceRoleJwt = false;
  if (text.indexOf('eyJ') === -1) return { hasAnonJwt, hasServiceRoleJwt };
  const jwtRe = /(?<![A-Za-z0-9_-])(eyJ[A-Za-z0-9_-]{8,})\.(eyJ[A-Za-z0-9_-]{10,})\.([A-Za-z0-9_-]{10,})(?![A-Za-z0-9_-])/g;
  for (const m of text.matchAll(jwtRe)) {
    const token = m[0];
    const header = decodeBase64UrlJson(m[1] ?? '');
    const payload = decodeBase64UrlJson(m[2] ?? '');
    if (!header || !payload) continue;
    const role = typeof payload.role === 'string' ? payload.role : '';
    if (role === 'service_role') {
      hasServiceRoleJwt = true;
      const redacted = redactToken(token, 6);
      const dedupeKey = `jwt-sr:${redacted}:${location}`;
      if (!seen.has(dedupeKey)) {
        seen.add(dedupeKey);
        secretsOut.push({
          kind: 'Supabase service_role JWT',
          severity: 'FAIL',
          location,
          redacted,
          summary: `Supabase service_role JWT (${redacted}) exposed in ${location}.`
        });
      }
    } else if (role === 'anon') {
      hasAnonJwt = true;
    }
  }
  return { hasAnonJwt, hasServiceRoleJwt };
}

function scanGoogleAizaWarnings(
  sources: Array<{ location: string; body: string }>,
  out: PassiveSecretFinding[],
  seen: Set<string>
): void {
  const combined = sources.map((s) => s.body).join('\n');
  if (combined.indexOf('AIza') === -1) return;
  const hasGeminiEndpoint = combined.indexOf('generativelanguage.googleapis.com') !== -1;
  const isFirebaseOrMaps =
    combined.indexOf('firebaseConfig') !== -1 ||
    combined.indexOf('firebaseapp.com') !== -1 ||
    combined.indexOf('firebaseio.com') !== -1 ||
    combined.indexOf('maps.googleapis.com') !== -1;
  // Zero-Cry-Wolf rule: public Firebase/Maps AIza keys are normal and never trigger warnings.
  if (!hasGeminiEndpoint || isFirebaseOrMaps) return;

  const aizaRe = /(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{35}(?![A-Za-z0-9_-])/g;
  for (const src of sources) {
    if (src.body.indexOf('AIza') === -1) continue;
    for (const m of src.body.matchAll(aizaRe)) {
      const token = m[0];
      const idx = m.index ?? 0;
      if (isPlaceholderOrLowEntropy(token, 4)) continue;
      if (isRegexPatternContext(src.body, idx, idx + token.length)) continue;
      const redacted = redactToken(token, 6);
      const key = `aiza-gemini:${redacted}:${src.location}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({
        kind: 'Google API Key near Gemini Endpoint',
        severity: 'WARN',
        location: src.location,
        redacted,
        summary: `Public Google API key (${redacted}) appears alongside a Gemini API endpoint in ${src.location}. Verify strict HTTP referrer & API restrictions in Google Cloud Console.`
      });
    }
  }
}

function scanBrowserAiCalls(
  scripts: Array<{ path: string; body: string }>,
  out: PassiveBrowserAiFinding[],
  seen: Set<string>
): void {
  for (const script of scripts) {
    const body = script.body;
    if (!body) continue;

    // 1. dangerouslyAllowBrowser: true / !0 (ignore SDK warning prose like "set dangerouslyAllowBrowser: true")
    if (body.indexOf('dangerouslyAllowBrowser') !== -1) {
      const dabRe = /dangerouslyAllowBrowser["']?\s*:\s*(?:true|!0)\b/g;
      for (const m of body.matchAll(dabRe)) {
        const idx = m.index ?? 0;
        if (isRegexPatternContext(body, idx, idx + m[0].length)) continue;
        const before = body.slice(Math.max(0, idx - 40), idx);
        // Ignore documentation/error strings explaining the flag
        if (/(?:set|pass|passing|enable|option|without|like|e\.g\.)\s+["'`]?$/i.test(before)) continue;
        if (/(?:error|warning|throw|running in a browser)/i.test(before)) continue;
        // Must look like an object literal property (preceded by { or ,)
        if (!/[{,]\s*["']?$/.test(before)) continue;
        const key = `dab:${script.path}`;
        if (seen.has(key)) continue;
        seen.add(key);
        out.push({
          provider: 'AI SDK',
          location: script.path,
          evidenceKind: 'dangerously-allow-browser',
          summary: `Browser AI SDK initialized with dangerouslyAllowBrowser: true in ${script.path}.`
        });
      }
    }

    // 2. Active fetch/axios/auth calls targeting AI provider hosts (ignore bare SDK baseURL constants)
    for (const provider of AI_PROVIDERS) {
      let searchFrom = 0;
      while (searchFrom < body.length) {
        const hit = body.indexOf(provider.host, searchFrom);
        if (hit === -1) break;
        searchFrom = hit + provider.host.length;

        const winStart = Math.max(0, hit - 220);
        const winEnd = Math.min(body.length, hit + provider.host.length + 220);
        const windowText = body.slice(winStart, winEnd);
        const before = body.slice(Math.max(0, hit - 45), hit);

        // Skip bare SDK constructor defaults such as baseURL: "https://api.openai.com/v1"
        if (/base(?:_)?url["']?\s*[:=]\s*["'`]?(?:https?:\/\/)?$/i.test(before)) continue;
        if (/(?:default(?:_)?host|endpoint_doc|documentation)/i.test(before)) continue;
        if (isRegexPatternContext(body, hit, hit + provider.host.length)) continue;

        const hasActiveCall = /\bfetch\s*\(|axios\s*(?:\.\w+\s*\(|\()/.test(windowText);
        const hasAuthHeader = /(?:Authorization|x-api-key|x-goog-api-key|Bearer\s+)/i.test(windowText);
        if (!hasActiveCall && !hasAuthHeader) continue;
        // Require at least one call marker alongside the host (or auth header right next to fetch)
        if (!hasActiveCall) continue;

        const key = `ai:${provider.host}:${script.path}`;
        if (seen.has(key)) break;
        seen.add(key);
        out.push({
          provider: provider.label,
          location: script.path,
          evidenceKind: 'direct-api-fetch',
          summary: `Direct browser call to ${provider.label} (${provider.host}) detected in ${script.path}.`
        });
        break;
      }
    }
  }
}

export function scanPassiveBundleSurface(input: {
  html: string;
  scripts: Array<{ path: string; body: string }>;
}): PassiveBundleScanResult {
  const htmlPayloads = extractHtmlPayloads(input.html);
  const sources: Array<{ location: string; body: string }> = [
    ...htmlPayloads,
    ...input.scripts.map((s) => ({ location: s.path, body: s.body }))
  ];

  const secrets: PassiveSecretFinding[] = [];
  const geminiWarnings: PassiveSecretFinding[] = [];
  const browserAiCalls: PassiveBrowserAiFinding[] = [];
  const seenSecrets = new Set<string>();
  const seenAi = new Set<string>();

  let hasSupabaseUrl = false;
  let hasSupabasePublicKey = false;
  let hasSupabaseSecretLeak = false;

  for (const src of sources) {
    const body = src.body;
    if (!body || !hasAnyPrefilterMarker(body)) continue;

    if (!hasSupabaseUrl && /https:\/\/[a-z0-9-]{6,40}\.supabase\.co\b/i.test(body)) {
      hasSupabaseUrl = true;
    }
    if (!hasSupabasePublicKey && body.indexOf('sb_publishable_') !== -1) {
      hasSupabasePublicKey = true;
    }

    for (const rule of SERVER_SECRET_RULES) {
      if (body.indexOf(rule.marker) === -1) continue;
      rule.pattern.lastIndex = 0;
      for (const m of body.matchAll(rule.pattern)) {
        const token = m[0];
        const idx = m.index ?? 0;
        if (isPlaceholderOrLowEntropy(token, rule.prefixLen)) continue;
        if (isRegexPatternContext(body, idx, idx + token.length)) continue;
        const redacted = redactToken(token, rule.prefixLen);
        const dedupeKey = `${rule.kind}:${redacted}:${src.location}`;
        if (seenSecrets.has(dedupeKey)) continue;
        seenSecrets.add(dedupeKey);
        if (rule.marker === 'sb_secret_') hasSupabaseSecretLeak = true;
        secrets.push({
          kind: rule.kind,
          severity: 'FAIL',
          location: src.location,
          redacted,
          summary: `${rule.kind} (${redacted}) exposed in ${src.location}.`
        });
      }
    }

    scanDbUris(body, src.location, secrets, seenSecrets);
    const jwtState = scanJwtRoles(body, src.location, secrets, seenSecrets);
    if (jwtState.hasAnonJwt) hasSupabasePublicKey = true;
    if (jwtState.hasServiceRoleJwt) hasSupabaseSecretLeak = true;
  }

  scanGoogleAizaWarnings(sources, geminiWarnings, seenSecrets);
  scanBrowserAiCalls(input.scripts, browserAiCalls, seenAi);

  return {
    scriptsScanned: input.scripts.length,
    secrets,
    geminiWarnings,
    browserAiCalls,
    supabasePublicClientDetected: hasSupabaseUrl && hasSupabasePublicKey && !hasSupabaseSecretLeak
  };
}
