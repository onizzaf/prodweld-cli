import crypto from 'node:crypto';
import { getOrRunOriginProbe } from '../../analysis/urlParseSafe.js';
import type {
  AuditFinding,
  EphemeralScanHints,
  NetworkRecord,
  ProdWeldUrlAuditor,
  UrlAuditContext
} from '../../types.js';

const BUILD_CONFIG_BASENAME_RE =
  /^(?:next|vite|webpack|rollup|astro|svelte|tailwind|postcss|eslint|prettier|vitest|jest|babel|nuxt)\.config\.(?:js|mjs|cjs|ts)$/i;

function isShippedJsBundlePath(rawPath: string, origin: string): boolean {
  if (!rawPath || typeof rawPath !== 'string') return false;
  try {
    const parsed = new URL(rawPath.trim(), origin);
    if (parsed.origin !== origin) return false;
    if (!/\.(?:js|mjs)$/i.test(parsed.pathname)) return false;
    const baseName = parsed.pathname.split('/').pop() ?? '';
    if (BUILD_CONFIG_BASENAME_RE.test(baseName)) return false;
    return true;
  } catch {
    return false;
  }
}

const MAX_SCRIPTS = 12;
const MAX_SCRIPT_BYTES = 1_500_000;
const MAX_CORS_TARGETS = 4;
const PROBE_TIMEOUT_MS = 4_000;
const UNTRUSTED_ORIGIN = 'https://untrusted-origin.invalid';

const STRIPE_LIVE_PREFIX = ['sk', 'live'].join('_');
const GH_PAT_PREFIX = ['gh', 'p'].join('_');
const AWS_KEY_PREFIX = ['AK', 'IA'].join('');
const SUPABASE_SECRET_PREFIX = ['sb', 'secret'].join('_');

const BUNDLE_SECRET_PATTERNS: ReadonlyArray<{ name: string; regex: RegExp; hint: string }> = [
  {
    name: 'Stripe Live Secret Key',
    regex: new RegExp(`${STRIPE_LIVE_PREFIX}_[0-9A-Za-z]{20,}`),
    hint: 'Move Stripe secret operations strictly to server-side endpoints and rotate the exposed key.'
  },
  {
    name: 'Supabase Secret Key',
    regex: new RegExp(`${SUPABASE_SECRET_PREFIX}_[A-Za-z0-9_-]{24,}`),
    hint: 'Rotate this Supabase secret key immediately and move privileged database operations to server-side endpoints.'
  },
  {
    name: 'Google/Gemini API Key',
    regex: /AIza[0-9A-Za-z_-]{35}/,
    hint: 'Proxy AI/API calls through a backend route or apply strict HTTP referrer restrictions if intentionally public.'
  },
  {
    name: 'GitHub Personal Access Token',
    regex: new RegExp(`${GH_PAT_PREFIX}_[0-9A-Za-z]{36}`),
    hint: 'Revoke this GitHub token immediately and move API access to server-side secrets.'
  },
  {
    name: 'AWS Access Key ID',
    regex: new RegExp(`${AWS_KEY_PREFIX}[0-9A-Z]{16}`),
    hint: 'Revoke this AWS key and use short-lived server-side IAM credentials instead.'
  },
  {
    name: 'Embedded Database Credential URI',
    regex: /(?:postgres(?:ql)?|mongodb(?:\+srv)?|mysql|redis):\/\/[^:\s"'`]+:[^@\s"'`]+@(?!(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1\])\b)[^\s"'`]+/i,
    hint: 'Remove database credentials from client bundles immediately and rotate database passwords.'
  }
];

const JWT_RE = /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;

const API_DOCS_PROBES: ReadonlyArray<{
  path: string;
  label: string;
  signature: RegExp;
}> = [
  {
    path: '/openapi.json',
    label: 'OpenAPI specification',
    signature: /"openapi"\s*:\s*"[23]\./i
  },
  {
    path: '/swagger',
    label: 'Swagger UI',
    signature: /swagger-ui|"swagger"\s*:\s*"2\./i
  },
  {
    path: '/swagger-ui',
    label: 'Swagger UI',
    signature: /swagger-ui|SwaggerUIBundle/i
  },
  {
    path: '/api-docs',
    label: 'API documentation portal',
    signature: /swagger-ui|"openapi"\s*:\s*"[23]\.|"swagger"\s*:\s*"2\./i
  },
  {
    path: '/graphql',
    label: 'GraphQL IDE / open endpoint',
    signature: /GraphiQL|__schema|Apollo\s+Sandbox|graphql-playground/i
  },
  {
    path: '/phpinfo.php',
    label: 'PHP runtime info page',
    signature: /phpinfo\(\)|PHP\s+Version\s*<\/td>/i
  },
  {
    path: '/server-status',
    label: 'Apache server-status page',
    signature: /Apache\s+Server\s+Status/i
  }
];

export interface LiveBundleAndApiProbeOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  webhookPaths?: readonly string[];
  ephemeralHints?: EphemeralScanHints;
  scanSalt?: Buffer;
  manifestPaths?: readonly string[];
  originProbeCache?: Map<string, Promise<unknown>>;
  passiveOnly?: boolean;
}

export interface LiveBundleAndApiProbeResult {
  findings: AuditFinding[];
  checksEvaluated: number;
  truncated: boolean;
  crawlStatus: 'COMPLETE' | 'INCONCLUSIVE';
}

export function computeEphemeralSecretFingerprint(secret: string, scanSalt: Buffer): string {
  return crypto.createHmac('sha256', scanSalt).update(secret).digest('hex').slice(0, 16);
}

const RSC_OR_HYDRATION_PATTERNS: ReadonlyArray<{ framework: string; re: RegExp }> = [
  { framework: 'Next.js RSC Flight', re: /self\.__next_f\.push\(([\s\S]{1,16000}?)\)\s*;?/g },
  { framework: 'Astro Island', re: /<astro-island\b[^>]*\bprops\s*=\s*(?:"([^"]*)"|'([^']*)')/gi },
  { framework: 'SvelteKit Hydration', re: /(?:__sveltekit_|\bdata\s*:\s*\[)([\s\S]{1,16000}?)(?:<\/script>|$)/gi },
  { framework: 'Remix Context', re: /window\.__remixContext\s*=\s*(\{[\s\S]{1,16000}?\})\s*;?/gi }
];

const DEFAULT_SENSITIVE_HYDRATION_KEYS = new Set<string>([
  'passwordhash',
  'hashedpassword',
  'password',
  'ssn',
  'socialsecurity',
  'accesstoken',
  'refreshtoken',
  'privatekey',
  'secretkey',
  'apikey',
  'signingsecret',
  'service_role_key',
  'servicerolekey'
]);

function extractLazyChunkPathsFromHtml(html: string): string[] {
  const paths = new Set<string>();
  for (const m of html.matchAll(
    /(?:src|href)\s*=\s*["']([^"']*(?:\/_next\/static\/chunks\/|\/_astro\/|\/_app\/immutable\/|\/build\/)[^"']*\.m?js(?:\?[^"']*)?)["']/gi
  )) {
    if (m[1]) paths.add(m[1]);
  }
  for (const m of html.matchAll(/["'](\/_next\/static\/chunks\/[^"'\s]+\.m?js)["']/g)) {
    if (m[1]) paths.add(m[1]);
  }
  return [...paths];
}

function checkEphemeralHmacMatch(
  text: string,
  ephemeralHints: EphemeralScanHints | undefined,
  scanSalt: Buffer
): { findingId: string; redactedHint: string } | null {
  if (!ephemeralHints || ephemeralHints.staticSecretFingerprints.length === 0) return null;
  const byDigest = new Map<string, { findingId: string; redactedHint: string }>();
  for (const fp of ephemeralHints.staticSecretFingerprints) {
    byDigest.set(fp.hmacSha256Prefix16, {
      findingId: fp.findingId,
      redactedHint: fp.redactedHint
    });
  }
  const seen = new Set<string>();
  const testToken = (tok: string): { findingId: string; redactedHint: string } | null => {
    if (tok.length <= 12 || seen.has(tok)) return null;
    seen.add(tok);
    const digest = computeEphemeralSecretFingerprint(tok, scanSalt);
    return byDigest.get(digest) ?? null;
  };
  const testTokenWithSubparts = (rawTok: string): { findingId: string; redactedHint: string } | null => {
    const directHit = testToken(rawTok);
    if (directHit) return directHit;
    const eqIdx = rawTok.indexOf('=');
    if (eqIdx > 0 && eqIdx < rawTok.length - 13) {
      const rhsHit = testToken(rawTok.slice(eqIdx + 1));
      if (rhsHit) return rhsHit;
    }
    if (rawTok.includes('/')) {
      for (const seg of rawTok.split('/')) {
        const segHit = testToken(seg);
        if (segHit) return segHit;
        const segEq = seg.indexOf('=');
        if (segEq > 0 && segEq < seg.length - 13) {
          const segRhsHit = testToken(seg.slice(segEq + 1));
          if (segRhsHit) return segRhsHit;
        }
      }
    }
    return null;
  };
  // Scan quoted string literals first (handles secrets with punctuation/special chars and full DB URIs)
  const quotedRe = /(['"`])([^\s'"`\r\n]{13,512})\1/g;
  let qm: RegExpExecArray | null;
  while ((qm = quotedRe.exec(text)) !== null) {
    const lit = qm[2];
    if (!lit) continue;
    const litHit = testToken(lit);
    if (litHit) return litHit;
    const qMark = lit.indexOf('?');
    if (qMark >= 0 && qMark < lit.length - 14) {
      for (const pair of lit.slice(qMark + 1).split('&')) {
        const pEq = pair.indexOf('=');
        if (pEq > 0) {
          const pHit = testToken(pair.slice(pEq + 1));
          if (pHit) return pHit;
        }
      }
    }
  }
  const tokenRe = /(?<![A-Za-z0-9._+/=-])[A-Za-z0-9._+/=-]{13,512}(?![A-Za-z0-9._+/=-])/g;
  let m: RegExpExecArray | null;
  while ((m = tokenRe.exec(text)) !== null) {
    const hit = testTokenWithSubparts(m[0]);
    if (hit) return hit;
  }
  return null;
}

function findSensitiveHydrationKeys(
  payload: string,
  extraSensitiveColumns: readonly string[] = []
): string[] {
  const normalizedTargets = new Set<string>(DEFAULT_SENSITIVE_HYDRATION_KEYS);
  for (const col of extraSensitiveColumns) {
    const clean = col.trim().toLowerCase().replace(/[-_]/g, '');
    if (clean) normalizedTargets.add(clean);
  }
  const found = new Set<string>();
  for (const m of payload.matchAll(/["'\\]+([A-Za-z_][A-Za-z0-9_-]{2,40})["'\\]+\s*:\s*["'\\]+([^"'\\]{3,})["'\\]+/g)) {
    const key = m[1]!;
    const val = m[2]?.trim() ?? '';
    if (!val || val === 'null' || val === 'undefined') continue;
    const normKey = key.toLowerCase().replace(/[-_]/g, '');
    if (normalizedTargets.has(normKey)) {
      found.add(key);
    }
  }
  return [...found];
}

const AUTH_REDIRECT_LOCATION_RE =
  /cloudflareaccess\.com|\/cdn-cgi\/access\/login|\/(?:login|signin|sign-in|auth|sso|oauth)(?:\/|\?|$)|auth0\.com|okta\.com|login\.microsoftonline\.com|accounts\.google\.com/i;

const AUTH_LOGIN_HTML_RE =
  /cloudflareaccess\.com|\/cdn-cgi\/access\/login|One-time\s+PIN|<input[^>]+type\s*=\s*['"]password['"]|Sign\s+in\s+to|Log\s+in\s+to/i;

const DEFAULT_WEBHOOK_PROBE_PATHS: readonly string[] = [
  '/api/cloud/callbacks/run-complete',
  '/api/webhooks/stripe',
  '/api/webhook'
];

const WEBHOOK_PATH_DISCOVERY_RE =
  /(?:^|\/)(?:webhooks?|callbacks?|bridge|stripe-webhook|run-complete)(?:\/|$)/i;

function hasServiceRoleJwt(text: string): boolean {
  JWT_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  let checked = 0;
  while ((match = JWT_RE.exec(text)) !== null && checked < 25) {
    checked++;
    const parts = match[0].split('.');
    const payloadB64 = parts[1];
    if (!payloadB64) continue;
    try {
      const padded = payloadB64.replace(/-/g, '+').replace(/_/g, '/');
      const json = Buffer.from(padded, 'base64').toString('utf8');
      if (/"role"\s*:\s*"service_role"/i.test(json)) {
        return true;
      }
    } catch {
      // Ignore malformed base64 segments
    }
  }
  return false;
}

function redactEvidence(value: string): string {
  if (value.length <= 12) return '***';
  return `${value.slice(0, 6)}...${value.slice(-4)}`;
}

async function fetchWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  redirect: RequestRedirect = 'follow'
): Promise<Response | null> {
  try {
    const signal =
      typeof AbortSignal !== 'undefined' && typeof AbortSignal.timeout === 'function'
        ? AbortSignal.timeout(timeoutMs)
        : undefined;
    return await fetchFn(url, {
      ...init,
      redirect,
      ...(signal ? { signal } : {})
    });
  } catch {
    return null;
  }
}

interface CachedHttpProbeResponse {
  ok: boolean;
  status: number;
  headers: Record<string, string>;
  body: string;
  bodyError?: boolean;
}

async function fetchSnapshotWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  redirect: RequestRedirect = 'follow',
  maxBodyBytes = MAX_SCRIPT_BYTES,
  readBodyWhenNotOk = false
): Promise<CachedHttpProbeResponse | null> {
  const res = await fetchWithTimeout(fetchFn, url, init, timeoutMs, redirect);
  if (!res) return null;
  const headers: Record<string, string> = {};
  res.headers.forEach((v, k) => {
    headers[k.toLowerCase()] = v;
  });
  let body = '';
  let bodyError = false;
  if (res.ok || readBodyWhenNotOk) {
    try {
      const raw = await res.text();
      body = raw.length > maxBodyBytes ? raw.slice(0, maxBodyBytes) : raw;
    } catch {
      bodyError = true;
    }
  }
  return {
    ok: res.ok,
    status: res.status,
    headers,
    body,
    ...(bodyError ? { bodyError } : {})
  };
}

function isAuthRedirectSnapshot(
  res: CachedHttpProbeResponse,
  origin: string
): { hit: boolean; location: string } {
  if (res.status < 300 || res.status >= 400) {
    return { hit: false, location: '' };
  }
  const location = (res.headers['location'] ?? '').trim();
  if (!location) {
    return { hit: false, location: '' };
  }
  if (AUTH_REDIRECT_LOCATION_RE.test(location)) {
    return { hit: true, location };
  }
  try {
    const resolved = new URL(location, origin);
    if (resolved.origin !== origin && /(?:access|login|auth|sso|signin)/i.test(resolved.href)) {
      return { hit: true, location };
    }
  } catch {
    // ignore invalid redirect URL
  }
  return { hit: false, location };
}

export async function runLiveBundleAndApiProbe(
  targetUrl: string,
  networkRecords: readonly NetworkRecord[],
  opts: LiveBundleAndApiProbeOptions = {}
): Promise<LiveBundleAndApiProbeResult> {
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? PROBE_TIMEOUT_MS;
  const scanSalt = opts.scanSalt ?? crypto.randomBytes(16);
  const probeCache = opts.originProbeCache;
  const findings: AuditFinding[] = [];
  let checksEvaluated = 0;
  let truncated = false;

  let origin: string;
  try {
    origin = new URL(targetUrl).origin;
  } catch {
    return { findings, checksEvaluated: 1, truncated: true, crawlStatus: 'INCONCLUSIVE' };
  }

  // 1a. Fetch main HTML for RSC Flight / Astro / SvelteKit / Remix hydration payloads & lazy-chunk manifest discovery
  const discoveredLazyUrls: string[] = [];
  checksEvaluated++;
  const mainHtmlRes = await getOrRunOriginProbe(
    probeCache,
    `${origin}::live-bundle-route-html::${targetUrl}`,
    () => fetchSnapshotWithTimeout(fetchFn, targetUrl, { method: 'GET' }, timeoutMs, 'follow', MAX_SCRIPT_BYTES)
  );
  if (mainHtmlRes && mainHtmlRes.ok && !mainHtmlRes.bodyError) {
    const ct = (mainHtmlRes.headers['content-type'] ?? '').toLowerCase();
    if (ct.includes('text/html') || ct === '') {
      const html = mainHtmlRes.body;
      for (const relChunk of extractLazyChunkPathsFromHtml(html)) {
        try {
          const u = new URL(relChunk, origin);
          if (u.origin === origin) discoveredLazyUrls.push(u.href);
        } catch {
          // ignore malformed chunk URL
        }
      }

      // Inspect RSC Flight / hydration segments
      for (const { framework, re } of RSC_OR_HYDRATION_PATTERNS) {
        re.lastIndex = 0;
        let hm: RegExpExecArray | null;
        while ((hm = re.exec(html)) !== null) {
          const seg = hm[1] ?? hm[2] ?? '';
          if (!seg) continue;

          if (hasServiceRoleJwt(seg)) {
            findings.push({
              id: `rsc-flight-service-role-${framework}`,
              auditorId: 'live-bundle-api-probe',
              bugClass: 'rsc-flight-secret-or-pii-leak',
              severity: 'P0',
              title: `${framework} payload exposes privileged service_role JWT`,
              detail: `${framework} hydration payload serialized a Supabase service_role JWT to the browser.`,
              evidence: `JWT with role="service_role" in ${framework} hydration stream`,
              url: targetUrl,
              recommendation: 'Never pass service_role credentials into Server Component props or hydration state.'
            });
          }

          for (const pattern of BUNDLE_SECRET_PATTERNS) {
            const hit = pattern.regex.exec(seg);
            if (hit) {
              findings.push({
                id: `rsc-flight-secret-${pattern.name}-${framework}`,
                auditorId: 'live-bundle-api-probe',
                bugClass: 'rsc-flight-secret-or-pii-leak',
                severity: 'P0',
                title: `${framework} payload exposes ${pattern.name}`,
                detail: `Public ${framework} hydration payload serialized a secret matching ${pattern.name}.`,
                evidence: `${pattern.name}: ${redactEvidence(hit[0])} (${framework})`,
                url: targetUrl,
                recommendation: pattern.hint
              });
            }
          }

          const hmacHit = checkEphemeralHmacMatch(seg, opts.ephemeralHints, scanSalt);
          if (hmacHit) {
            findings.push({
              id: `rsc-flight-ephemeral-hmac-${hmacHit.findingId}`,
              auditorId: 'live-bundle-api-probe',
              bugClass: 'rsc-flight-secret-or-pii-leak',
              severity: 'P0',
              title: `LIVE-CONFIRMED secret leaked in ${framework} hydration payload (${hmacHit.redactedHint})`,
              detail: `Per-scan salted HMAC fingerprint matched static finding ${hmacHit.findingId} inside the live ${framework} hydration stream.`,
              evidence: `Matched ephemeral fingerprint for ${hmacHit.redactedHint} in ${framework}`,
              url: targetUrl,
              recommendation: 'Strip server secrets from Server Component props and rotate the exposed credential.'
            });
          }

          const sensitiveKeys = findSensitiveHydrationKeys(
            seg,
            opts.ephemeralHints?.staticSensitiveColumns
          );
          if (sensitiveKeys.length > 0) {
            const hasCred = sensitiveKeys.some((k) =>
              /password|secret|token|key/i.test(k)
            );
            findings.push({
              id: `rsc-flight-pii-cols-${framework}`,
              auditorId: 'live-bundle-api-probe',
              bugClass: 'rsc-flight-secret-or-pii-leak',
              severity: hasCred ? 'P0' : 'P1',
              title: `${framework} payload leaks sensitive column(s): ${sensitiveKeys.slice(0, 4).join(', ')}`,
              detail: `Unprojected ORM/sensitive columns (${sensitiveKeys.join(', ')}) were serialized inside the live ${framework} hydration payload.`,
              evidence: `Keys in ${framework}: [${sensitiveKeys.slice(0, 6).join(', ')}]`,
              url: targetUrl,
              recommendation: 'Project explicit public DTO fields via Prisma select/omit before passing data to Client Components.'
            });
          }
        }
      }
    }
  } else if (mainHtmlRes && mainHtmlRes.status >= 500) {
    truncated = true;
  }

  // 1b. Live built JS/MJS bundle & manifest-guided lazy-chunk secret scan (same-origin only)
  const scriptUrls: string[] = [];
  const seenScripts = new Set<string>();
  const addScriptUrl = (rawUrl: string): void => {
    let parsed: URL;
    try {
      parsed = new URL(rawUrl, origin);
    } catch {
      return;
    }
    if (parsed.origin !== origin) return;
    if (seenScripts.has(parsed.href)) return;
    if (scriptUrls.length >= MAX_SCRIPTS) {
      truncated = true;
      return;
    }
    seenScripts.add(parsed.href);
    scriptUrls.push(parsed.href);
  };

  for (const rec of networkRecords) {
    if (rec.status < 200 || rec.status >= 300) continue;
    let parsed: URL;
    try {
      parsed = new URL(rec.url);
    } catch {
      continue;
    }
    if (parsed.origin !== origin) continue;
    const isJs =
      rec.resourceType === 'script' ||
      /\.(?:js|mjs)(?:\?|$)/i.test(parsed.pathname) ||
      /javascript|ecmascript/i.test(rec.contentType);
    if (isJs) addScriptUrl(parsed.href);
  }
  for (const lazyUrl of discoveredLazyUrls) {
    addScriptUrl(lazyUrl);
  }
  const explicitManifestPaths = [
    ...(opts.manifestPaths ?? []),
    ...(opts.ephemeralHints?.manifestPaths ?? [])
  ].filter((mPath) => isShippedJsBundlePath(mPath, origin));
  for (const mPath of explicitManifestPaths) {
    addScriptUrl(mPath);
  }

  const explicitManifestSet = new Set<string>();
  for (const mPath of explicitManifestPaths) {
    try {
      const u = new URL(mPath, origin);
      if (u.origin === origin) explicitManifestSet.add(u.href);
    } catch {
      // ignore
    }
  }

  for (const scriptUrl of scriptUrls) {
    checksEvaluated++;
    const res = await getOrRunOriginProbe(
      probeCache,
      `${origin}::live-bundle-script::${scriptUrl}`,
      () => fetchSnapshotWithTimeout(fetchFn, scriptUrl, { method: 'GET' }, timeoutMs, 'follow', MAX_SCRIPT_BYTES)
    );
    if (!res || !res.ok) {
      if (explicitManifestSet.has(scriptUrl) || discoveredLazyUrls.includes(scriptUrl)) {
        truncated = true;
      }
      continue;
    }

    if (res.bodyError) {
      truncated = true;
      continue;
    }
    const body = res.body;

    if (hasServiceRoleJwt(body)) {
      findings.push({
        id: `live-bundle-service-role-${scriptUrl}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-bundle-secret-leak',
        severity: 'P0',
        findingScope: 'origin',
        title: `Live JS bundle exposes a privileged service_role JWT (${new URL(scriptUrl).pathname})`,
        detail: 'A shipped browser script contains a JWT whose decoded payload grants role="service_role", bypassing database Row-Level Security.',
        evidence: `JWT with role="service_role" found in ${new URL(scriptUrl).pathname}`,
        url: scriptUrl,
        recommendation: 'Rotate the service_role key immediately and move all privileged database operations to server-side endpoints.'
      });
    }

    const bundleHmacHit = checkEphemeralHmacMatch(body, opts.ephemeralHints, scanSalt);
    if (bundleHmacHit) {
      findings.push({
        id: `live-bundle-ephemeral-hmac-${bundleHmacHit.findingId}-${scriptUrl}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-bundle-secret-leak',
        severity: 'P0',
        findingScope: 'origin',
        title: `LIVE-CONFIRMED secret in lazy/shipped bundle (${new URL(scriptUrl).pathname}, ${bundleHmacHit.redactedHint})`,
        detail: `Per-scan salted HMAC fingerprint matched static secret finding ${bundleHmacHit.findingId} inside ${new URL(scriptUrl).pathname}.`,
        evidence: `Matched ephemeral fingerprint for ${bundleHmacHit.redactedHint}`,
        url: scriptUrl,
        recommendation: 'Remove secret references from client-bundled modules and rotate the credential.'
      });
    }

    for (const pattern of BUNDLE_SECRET_PATTERNS) {
      const hit = pattern.regex.exec(body);
      if (hit) {
        findings.push({
          id: `live-bundle-secret-${pattern.name}-${scriptUrl}`,
          auditorId: 'live-bundle-api-probe',
          bugClass: 'live-bundle-secret-leak',
          severity: 'P0',
          findingScope: 'origin',
          title: `Live JS bundle exposes ${pattern.name} (${new URL(scriptUrl).pathname})`,
          detail: `A public same-origin JavaScript asset served to every visitor contains what matches a ${pattern.name}.`,
          evidence: `${pattern.name}: ${redactEvidence(hit[0])}`,
          url: scriptUrl,
          recommendation: pattern.hint
        });
      }
    }
  }

  // 2. Live CORS origin-reflection probe (target root + up to 3 observed same-origin API URLs)
  if (!opts.passiveOnly) {
  const corsTargets: string[] = [targetUrl];
  const seenCors = new Set<string>([targetUrl]);
  for (const rec of networkRecords) {
    if (corsTargets.length >= MAX_CORS_TARGETS) break;
    let parsed: URL;
    try {
      parsed = new URL(rec.url);
    } catch {
      continue;
    }
    if (parsed.origin !== origin) continue;
    if (/^\/api(?:\/|$)/i.test(parsed.pathname) && !seenCors.has(parsed.href)) {
      seenCors.add(parsed.href);
      corsTargets.push(parsed.href);
    }
  }

  for (const probeUrl of corsTargets) {
    checksEvaluated++;
    const res = await getOrRunOriginProbe(
      probeCache,
      `${origin}::live-bundle-cors::${probeUrl}`,
      () =>
        fetchSnapshotWithTimeout(
          fetchFn,
          probeUrl,
          { method: 'GET', headers: { Origin: UNTRUSTED_ORIGIN } },
          timeoutMs,
          'follow',
          0
        )
    );
    if (!res) continue;

    const acao = (res.headers['access-control-allow-origin'] ?? '').trim().toLowerCase();
    const acac = (res.headers['access-control-allow-credentials'] ?? '').trim().toLowerCase();
    const vary = (res.headers['vary'] ?? '').trim().toLowerCase();
    const contentType = (res.headers['content-type'] ?? '').toLowerCase();
    const parsedProbeUrl = (() => {
      try {
        return new URL(probeUrl);
      } catch {
        return null;
      }
    })();
    const isLoopbackHost =
      parsedProbeUrl !== null &&
      /^(?:(?:.+\.)?localhost|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[::1\]|::1)$/i.test(
        parsedProbeUrl.hostname
      );
    const probePathname = parsedProbeUrl?.pathname ?? '/';

    if (
      acao === UNTRUSTED_ORIGIN.toLowerCase() &&
      (acac === 'true' || contentType.includes('application/json') || isLoopbackHost)
    ) {
      findings.push({
        id: `live-cors-reflection-${probeUrl}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-cors-origin-reflection',
        severity: 'P0',
        findingScope: 'origin',
        title: `Live endpoint reflects untrusted CORS Origin (${probePathname})`,
        detail:
          acac === 'true'
            ? 'The server reflects an arbitrary untrusted Origin with Access-Control-Allow-Credentials: true, allowing any malicious site to read authenticated responses.'
            : isLoopbackHost
              ? 'A loopback/local server reflects an arbitrary untrusted Origin header, allowing any website open in the browser to read local responses.'
              : 'An API/JSON response dynamically reflects an arbitrary untrusted Origin header in Access-Control-Allow-Origin.',
        evidence: `Origin: ${UNTRUSTED_ORIGIN} -> ACAO: ${acao}${acac ? `, ACAC: ${acac}` : ''}`,
        url: probeUrl,
        recommendation: 'Restrict Access-Control-Allow-Origin to an explicit allowlist of trusted origins and never reflect arbitrary request Origin headers.'
      });
    } else if (acao === '*' && (isLoopbackHost || acac === 'true')) {
      findings.push({
        id: `live-cors-wildcard-${probeUrl}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-cors-origin-reflection',
        severity: acac === 'true' ? 'P0' : 'P1',
        findingScope: 'origin',
        title: isLoopbackHost
          ? `Loopback endpoint allows wildcard CORS Access-Control-Allow-Origin: * (${probePathname})`
          : `CORS wildcard combined with Access-Control-Allow-Credentials: true (${probePathname})`,
        detail: isLoopbackHost
          ? 'Returning Access-Control-Allow-Origin: * from a loopback server (localhost / 127.0.0.1) permits any hostile website in the user\'s browser to read local responses cross-origin.'
          : 'Returning Access-Control-Allow-Origin: * alongside Access-Control-Allow-Credentials: true is a broken and unsafe credentialed CORS configuration.',
        evidence: `Origin: ${UNTRUSTED_ORIGIN} -> ACAO: *${acac ? `, ACAC: ${acac}` : ''}`,
        url: probeUrl,
        recommendation: isLoopbackHost
          ? 'Reject untrusted Origin headers (HTTP 403) and never emit Access-Control-Allow-Origin: * on local/loopback servers.'
          : 'Replace Access-Control-Allow-Origin: * with an explicit trusted origin allowlist whenever credentials are enabled.'
      });
    } else if (acao && acao !== '*' && !/\borigin\b/i.test(vary)) {
      findings.push({
        id: `live-cors-missing-vary-origin-${probeUrl}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-cors-origin-reflection',
        severity: 'P2',
        findingScope: 'origin',
        title: `CORS response missing Vary: Origin header (${probePathname})`,
        detail:
          'Endpoint returned a specific Access-Control-Allow-Origin header without Vary: Origin, exposing shared caches/CDNs to cross-origin CORS header poisoning.',
        evidence: `ACAO: ${acao}; Vary: ${vary || '(missing)'}`,
        url: probeUrl,
        recommendation: 'Include Vary: Origin whenever Access-Control-Allow-Origin is conditioned on request Origin.'
      });
    }
  }

  // 3. Exposed API docs / GraphQL IDE / admin diagnostics probe (SPA-fallback guarded; origin-wide cached)
  for (const probe of API_DOCS_PROBES) {
    checksEvaluated++;
    const probeUrl = `${origin}${probe.path}`;
    const res = await getOrRunOriginProbe(
      probeCache,
      `${origin}::live-bundle-api-doc::${probe.path}`,
      () => fetchSnapshotWithTimeout(fetchFn, probeUrl, { method: 'GET' }, timeoutMs, 'follow', 64_000)
    );
    if (!res || res.status !== 200 || res.bodyError) continue;

    if (probe.signature.test(res.body)) {
      findings.push({
        id: `live-exposed-doc-${probe.path}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-exposed-api-docs-or-admin',
        severity: 'P1',
        findingScope: 'origin',
        title: `Unauthenticated ${probe.label} exposed at ${probe.path}`,
        detail: `The live production host returned HTTP 200 with a verified ${probe.label} signature at ${probe.path}, mapping internal routes or runtime internals publicly.`,
        evidence: `HTTP 200 ${probe.path} matched ${probe.label} signature`,
        url: probeUrl,
        recommendation: `Disable or protect ${probe.path} behind authentication / internal network ACLs in production.`
      });
    }
  }

  // 4. Live PWA manifest auth-redirect / HTML-trap probe (redirect: 'manual')
  const manifestProbeTargets = new Map<string, boolean>(); // url -> observedInNetwork
  for (const rec of networkRecords) {
    let parsed: URL;
    try {
      parsed = new URL(rec.url);
    } catch {
      continue;
    }
    if (parsed.origin !== origin) continue;
    if (/(?:^|\/)(?:manifest|site)\.webmanifest$|(?:^|\/)manifest\.json$/i.test(parsed.pathname)) {
      manifestProbeTargets.set(`${parsed.origin}${parsed.pathname}`, true);
    }
  }
  const defaultManifestUrl = `${origin}/manifest.webmanifest`;
  if (!manifestProbeTargets.has(defaultManifestUrl)) {
    manifestProbeTargets.set(defaultManifestUrl, false);
  }

  for (const [manifestUrl, observedInNetwork] of manifestProbeTargets.entries()) {
    checksEvaluated++;
    const res = await getOrRunOriginProbe(
      probeCache,
      `${origin}::live-bundle-manifest::${manifestUrl}`,
      () =>
        fetchSnapshotWithTimeout(
          fetchFn,
          manifestUrl,
          { method: 'GET', headers: { Accept: 'application/manifest+json, application/json' } },
          timeoutMs,
          'manual',
          64_000
        )
    );
    if (!res) continue;

    const redirectCheck = isAuthRedirectSnapshot(res, origin);
    if (redirectCheck.hit) {
      findings.push({
        id: `live-pwa-manifest-auth-redirect-${new URL(manifestUrl).pathname}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-pwa-manifest-auth-redirect',
        severity: 'P1',
        findingScope: 'origin',
        title: `PWA manifest intercepted by auth/login redirect (${new URL(manifestUrl).pathname})`,
        detail:
          'Fetching the Web App Manifest returned an HTTP 3xx redirect to an authentication/Zero-Trust login host instead of HTTP 200 valid JSON, breaking mobile PWA installation.',
        evidence: `GET ${new URL(manifestUrl).pathname} -> HTTP ${res.status} Location: ${redirectCheck.location}`,
        url: manifestUrl,
        recommendation:
          'Add crossorigin="use-credentials" to <link rel="manifest">, fetch /manifest.webmanifest with credentials: "same-origin" in sw.js, or exempt /manifest.webmanifest from SSO redirects.'
      });
      continue;
    }

    if (res.status === 200 && !res.bodyError) {
      const contentType = (res.headers['content-type'] ?? '').toLowerCase();
      const body = res.body;
      let validJson = false;
      try {
        const parsed = JSON.parse(body);
        validJson = Boolean(parsed && typeof parsed === 'object' && !Array.isArray(parsed));
      } catch {
        validJson = false;
      }

      const claimsJson =
        contentType.includes('application/manifest+json') || contentType.includes('application/json');
      const isHtml = contentType.includes('text/html') || /^\s*<(?:!doctype|html)\b/i.test(body);
      const looksLikeLoginHtml = isHtml && AUTH_LOGIN_HTML_RE.test(body.slice(0, 32_000));

      if (!validJson && (observedInNetwork || looksLikeLoginHtml || claimsJson)) {
        findings.push({
          id: `live-pwa-manifest-invalid-html-${new URL(manifestUrl).pathname}`,
          auditorId: 'live-bundle-api-probe',
          bugClass: 'live-pwa-manifest-auth-redirect',
          severity: 'P1',
          findingScope: 'origin',
          title: `PWA manifest returned ${isHtml ? 'HTML' : 'invalid JSON'} instead of Web App Manifest JSON (${new URL(manifestUrl).pathname})`,
          detail:
            'The Web App Manifest endpoint returned non-JSON or login HTML with HTTP 200 instead of a valid manifest JSON object, preventing mobile home-screen installation.',
          evidence: `GET ${new URL(manifestUrl).pathname} -> HTTP 200 Content-Type: ${contentType || 'unknown'}`,
          url: manifestUrl,
          recommendation:
            'Ensure /manifest.webmanifest serves HTTP 200 application/manifest+json with valid JSON and is not rewritten to a login page or SPA HTML fallback.'
        });
      }
    }
  }

  // 5. Zero-Trust / SSO 302 redirect swallowing machine webhooks & callbacks (redirect: 'manual')
  const explicitWebhookUrls = new Set<string>();
  const guessedWebhookUrls = new Set<string>();

  if (opts.webhookPaths) {
    for (const p of opts.webhookPaths) {
      const cleanPath = p.startsWith('/') ? p : `/${p}`;
      explicitWebhookUrls.add(`${origin}${cleanPath}`);
    }
  } else {
    for (const p of DEFAULT_WEBHOOK_PROBE_PATHS) {
      const cleanPath = p.startsWith('/') ? p : `/${p}`;
      guessedWebhookUrls.add(`${origin}${cleanPath}`);
    }
  }

  for (const rec of networkRecords) {
    let parsed: URL;
    try {
      parsed = new URL(rec.url);
    } catch {
      continue;
    }
    if (parsed.origin !== origin) continue;
    if (WEBHOOK_PATH_DISCOVERY_RE.test(parsed.pathname)) {
      const full = `${parsed.origin}${parsed.pathname}`;
      explicitWebhookUrls.add(full);
      guessedWebhookUrls.delete(full);
    }
  }

  const probeWebhookTarget = async (
    webhookUrl: string
  ): Promise<
    | { kind: 'redirect'; status: number; location: string }
    | { kind: 'login-html'; status: number }
    | { kind: 'machine-response'; status: number }
    | { kind: 'other' }
  > => {
    checksEvaluated++;
    const res = await getOrRunOriginProbe(
      probeCache,
      `${origin}::live-bundle-webhook::${webhookUrl}`,
      () =>
        fetchSnapshotWithTimeout(
          fetchFn,
          webhookUrl,
          {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
            body: '{}'
          },
          timeoutMs,
          'manual',
          32_000
        )
    );
    if (!res) return { kind: 'other' };

    const redirectCheck = isAuthRedirectSnapshot(res, origin);
    if (redirectCheck.hit) {
      return { kind: 'redirect', status: res.status, location: redirectCheck.location };
    }

    if (res.status === 200) {
      const contentType = (res.headers['content-type'] ?? '').toLowerCase();
      if (contentType.includes('text/html') && !res.bodyError) {
        if (AUTH_LOGIN_HTML_RE.test(res.body.slice(0, 32_000))) {
          return { kind: 'login-html', status: res.status };
        }
      }
      return { kind: 'other' };
    }

    if (res.status === 400 || res.status === 401 || res.status === 403 || res.status === 405) {
      return { kind: 'machine-response', status: res.status };
    }

    return { kind: 'other' };
  };

  const pushWebhookFinding = (
    webhookUrl: string,
    outcome: { kind: 'redirect'; status: number; location: string } | { kind: 'login-html'; status: number }
  ): void => {
    const pathname = new URL(webhookUrl).pathname;
    if (outcome.kind === 'redirect') {
      findings.push({
        id: `live-webhook-auth-redirect-trap-${pathname}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-webhook-auth-redirect-trap',
        severity: 'P0',
        findingScope: 'origin',
        title: `Machine webhook/callback endpoint swallowed by Zero-Trust/SSO redirect (${pathname})`,
        detail:
          'An unauthenticated POST probe to a machine callback/webhook endpoint returned an HTTP 3xx redirect to an SSO/Access login host instead of a 400/401/403/405 JSON rejection. Automated HMAC callbacks (GitHub Actions, Stripe, bridges) cannot complete interactive login flows and will silently fail.',
        evidence: `POST ${pathname} -> HTTP ${outcome.status} Location: ${outcome.location}`,
        url: webhookUrl,
        recommendation:
          'Add a Zero-Trust / Cloudflare Access Bypass policy for machine callback/webhook/bridge paths and enforce cryptographic HMAC-SHA256 or bearer-token verification inside the handler.'
      });
    } else {
      findings.push({
        id: `live-webhook-auth-login-html-${pathname}`,
        auditorId: 'live-bundle-api-probe',
        bugClass: 'live-webhook-auth-redirect-trap',
        severity: 'P0',
        findingScope: 'origin',
        title: `Machine webhook/callback endpoint returned interactive SSO login HTML (${pathname})`,
        detail:
          'An unauthenticated POST probe to a machine callback/webhook endpoint returned an interactive login HTML page instead of a 400/401/403/405 JSON error.',
        evidence: `POST ${pathname} -> HTTP 200 text/html (login gate detected)`,
        url: webhookUrl,
        recommendation:
          'Configure an SSO / Cloudflare Access Bypass rule on webhook/callback routes and validate HMAC signatures or bearer tokens directly in the API handler.'
      });
    }
  };

  // Explicit or network-discovered webhook routes are always authoritative
  for (const webhookUrl of explicitWebhookUrls) {
    const outcome = await probeWebhookTarget(webhookUrl);
    if (outcome.kind === 'redirect' || outcome.kind === 'login-html') {
      pushWebhookFinding(webhookUrl, outcome);
    }
  }

  // Guessed default webhook routes: verify against a nonexistent canary path so a domain-wide
  // Cloudflare Access / SSO catch-all does not false-positive on nonexistent guessed paths.
  if (guessedWebhookUrls.size > 0) {
    const guessedTraps: Array<{
      url: string;
      outcome: { kind: 'redirect'; status: number; location: string } | { kind: 'login-html'; status: number };
    }> = [];
    for (const webhookUrl of guessedWebhookUrls) {
      const outcome = await probeWebhookTarget(webhookUrl);
      if (outcome.kind === 'redirect' || outcome.kind === 'login-html') {
        guessedTraps.push({ url: webhookUrl, outcome });
      }
    }

    if (guessedTraps.length > 0) {
      const canaryOutcome = await probeWebhookTarget(`${origin}/api/__prodweld_nonexistent_probe__`);
      const hasCatchAllAuthGate =
        canaryOutcome.kind === 'redirect' || canaryOutcome.kind === 'login-html';
      if (!hasCatchAllAuthGate) {
        for (const trap of guessedTraps) {
          pushWebhookFinding(trap.url, trap.outcome);
        }
      }
    }
  }
  }

  return {
    findings,
    checksEvaluated: Math.max(checksEvaluated, 1),
    truncated,
    crawlStatus: truncated ? 'INCONCLUSIVE' : 'COMPLETE'
  };
}

export const auditor: ProdWeldUrlAuditor = {
  id: 'live-bundle-api-probe',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldXRay — Live Bundle, CORS Reflection & API Exposure Probe',
  description: 'Inspects shipped same-origin JS bundles and RSC Flight/hydration payloads for exposed secrets/PII, probes live CORS origin reflection, detects unauthenticated Swagger/OpenAPI/GraphQL/diagnostic endpoints, and verifies PWA manifests and webhook/callback routes are not swallowed by SSO login redirects.',
  bugClasses: [
    'live-bundle-secret-leak',
    'live-cors-origin-reflection',
    'live-exposed-api-docs-or-admin',
    'live-pwa-manifest-auth-redirect',
    'live-webhook-auth-redirect-trap',
    'rsc-flight-secret-or-pii-leak'
  ],
  async run(ctx) {
    const extCtx = ctx as UrlAuditContext & {
      ephemeralHints?: EphemeralScanHints;
      scanSalt?: Buffer;
      manifestPaths?: readonly string[];
    };
    let origin = ctx.url;
    try {
      origin = new URL(ctx.url).origin;
    } catch {
      // handled safely inside runLiveBundleAndApiProbe
    }
    const rawManifestPaths = [
      ...(extCtx.manifestPaths ?? []),
      ...(extCtx.ephemeralHints?.manifestPaths ?? [])
    ];
    const filteredManifestPaths = rawManifestPaths.filter((p) =>
      isShippedJsBundlePath(p, origin)
    );
    const { findings, checksEvaluated } = await runLiveBundleAndApiProbe(
      ctx.url,
      ctx.telemetry.networkRecords,
      {
        ...(extCtx.ephemeralHints ? { ephemeralHints: extCtx.ephemeralHints } : {}),
        ...(extCtx.scanSalt ? { scanSalt: extCtx.scanSalt } : {}),
        ...(filteredManifestPaths.length > 0 ? { manifestPaths: filteredManifestPaths } : {}),
        ...(ctx.originProbeCache ? { originProbeCache: ctx.originProbeCache } : {}),
        ...(ctx.passiveOnly ? { passiveOnly: true } : {})
      }
    );
    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const skippedBugClasses = ctx.passiveOnly
      ? [
          'live-cors-origin-reflection',
          'live-exposed-api-docs-or-admin',
          'live-pwa-manifest-auth-redirect',
          'live-webhook-auth-redirect-trap'
        ]
      : undefined;
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      ...(skippedBugClasses ? { skippedBugClasses } : {}),
      findings
    };
  }
};
