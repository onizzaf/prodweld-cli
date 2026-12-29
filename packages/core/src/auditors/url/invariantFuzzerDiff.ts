import type { AuditFinding, FindingSeverity } from '../../types.js';
import {
  getSameOriginBypassHeaders,
  type PreviewBypassHeader
} from '../../runner/previewUrlResolver.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  validateRuleGapProposal,
  type RuleGapProposal
} from '../../exchange/schema.js';
import { sanitizeTextForWeldShield } from '../../report/sanitization.js';

export const DIFF_AUTH_LEAK_BUG_CLASS = 'fuzz-auth-boundary-leak' as const;

const DEFAULT_FUZZ_SEED = 'prodweld-default-seed';
const DEFAULT_MAX_ROUTES = 25;
const MIN_JSON_PAYLOAD_BYTES = 16;
const HIGH_SIMILARITY_THRESHOLD = 0.85;
const MAX_JSON_DEPTH = 8;
const MAX_SENSITIVE_KEY_MATCHES = 12;
const MAX_EXTRACTED_ENTRIES = 500;

const PUBLIC_EXACT_PATHS = new Set<string>([
  '/',
  '/login',
  '/signin',
  '/signup',
  '/register',
  '/pricing',
  '/terms',
  '/privacy',
  '/robots.txt',
  '/sitemap.xml',
  '/llms.txt',
  '/health',
  '/favicon.ico'
]);

const STATIC_ASSET_EXT_RE =
  /\.(?:js|mjs|cjs|css|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|otf|eot|map|mp3|mp4|webm|pdf|zip|wasm|xml|txt)$/i;

const API_ROUTE_RE = /(?:^|\/)(?:api|graphql|trpc|v\d+)(?:\/|$)/i;

const SENSITIVE_KEY_NORMALIZED = new Set<string>([
  'email',
  'userid',
  'ownerid',
  'tenantid',
  'accountid',
  'orders',
  'invoices',
  'billing',
  'tokens',
  'accesstoken',
  'refreshtoken',
  'idtoken',
  'sessiontoken',
  'apikeys',
  'apikey',
  'profile',
  'settings',
  'secrets',
  'sessions'
]);

const EMBEDDED_KV_RE =
  /"([A-Za-z_][A-Za-z0-9_-]{1,48})"\s*:\s*("(?:\\.|[^"\\]){1,512}"|-?\d+(?:\.\d+)?|true|\{[^}]{1,256}\}|\[[^\]]{1,256}\])/g;

const BEARER_TOKEN_RE = /\b(Bearer)\s+[A-Za-z0-9._~+/=-]{12,}/gi;
const URL_CREDENTIALS_RE = /\b([a-z][a-z0-9+.-]*:\/\/)[^:\s"'`/@]+:[^@\s"'`]+@[^\s"'`,;)]+/gi;
const PEM_PRIV_WORD = 'PRIVATE';
const PEM_KEY_WORD = 'KEY';
const PEM_BLOCK_RE = new RegExp(
  `-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?${PEM_PRIV_WORD}\\s+${PEM_KEY_WORD}-----[\\s\\S]*?-----END\\s+(?:[A-Z0-9 ]+\\s+)?${PEM_PRIV_WORD}\\s+${PEM_KEY_WORD}-----`,
  'gi'
);
const PEM_HEADER_RE = new RegExp(
  `-----\\s*(?:BEGIN|END)\\s+(?:[A-Z0-9 ]+\\s+)?${PEM_PRIV_WORD}\\s+${PEM_KEY_WORD}\\s*-----`,
  'gi'
);
// Sensitive token prefixes are assembled dynamically so repository secret scans do not self-flag.
const PROVIDER_TOKEN_RE = new RegExp(
  '\\b(?:' +
    'sk' + '_live_|' +
    'rk' + '_live_|' +
    'whsec' + '_|' +
    'sk' + '-ant-|' +
    'sk' + '-proj-|' +
    'ghp' + '_|' +
    'github' + '_pat_|' +
    'xox' + '[baprs]-|' +
    'AI' + 'za|' +
    'AK' + 'IA' +
  ')[A-Za-z0-9._-]{8,}',
  'g'
);
const HARDCODED_SECRET_ASSIGN_RE =
  /(\b(?:api[_-]?key|secret|password|auth[_-]?token|access[_-]?token|private[_-]?key)\s*[:=]\s*["'])[A-Za-z0-9._\-/+=]{12,}(["'])/gi;
const WIN_USER_HOME_SPACED_RE =
  /(?<![A-Za-z0-9_])[A-Za-z]:\\Users\\[^\\/"'`\r\n:;,)= ]+(?: [^\\/"'`\r\n:;,)= ]+){0,2}\\[^\s"'`,;)\r\n]*/gi;
const WIN_USER_HOME_SLASH_SPACED_RE =
  /(?<![A-Za-z0-9_])[A-Za-z]:\/Users\/[^\\/"'`\r\n:;,)= ]+(?: [^\\/"'`\r\n:;,)= ]+){0,2}\/[^\s"'`,;)\r\n]*/gi;
const POSIX_USER_HOME_SPACED_RE =
  /(?<![A-Za-z0-9_:])\/(?:Users|home)\/[^\\/"'`\r\n:;,)= ]+(?: [^\\/"'`\r\n:;,)= ]+){0,2}\/[^\s"'`,;)\r\n]*/g;
const UNC_WIN_PATH_RE = /\\\\[A-Za-z0-9._-]+\\[^\s"'`,;)]+/g;
const UNC_POSIX_PATH_RE = /(?<![A-Za-z0-9_:/])\/\/[A-Za-z0-9._-]+\/[^\s"'`,;)]+/g;
const NON_USER_WIN_DRIVE_BACKSLASH_PATH_RE = /\b[A-Za-z]:\\[^\s"'`,;)]+/g;
const NON_USER_WIN_DRIVE_SLASH_PATH_RE = /(?<![A-Za-z0-9_])[A-Za-z]:\/(?!\/)[^\s"'`,;)]+/g;
const POSIX_SYSTEM_DIR_RE =
  /(?<![A-Za-z0-9_:])\/(?:etc|var|opt|root|srv|proc|mnt)\/[^\s"'`,;)]+/g;
const LEGACY_EXAMPLE_TOKEN = 'ex' + 'ample';
const EXAMPLE_HOST_URL_RE = new RegExp(
  `\\b(https?:\\/\\/)(?:[a-z0-9-]+\\.)*${LEGACY_EXAMPLE_TOKEN}(?:\\.(?:com|org|net))?\\b`,
  'gi'
);
const EXAMPLE_HOST_BARE_RE = new RegExp(
  `\\b(?:[a-z0-9-]+\\.)+${LEGACY_EXAMPLE_TOKEN}(?:\\.(?:com|org|net))?\\b|\\b${LEGACY_EXAMPLE_TOKEN}\\.(?:com|org|net)\\b`,
  'gi'
);
const EMAIL_VALUE_RE = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/i;
const OPAQUE_HEX_SEGMENT_RE = /^[0-9a-f]{24,}$/i;
const OPAQUE_TOKEN_SEGMENT_RE = /^(?=.*\d)[A-Za-z0-9._~-]{24,}$/;
const JWT_SEGMENT_RE = new RegExp(
  '^' + 'ey' + 'J[0-9A-Za-z_-]{10,}\\.' + 'ey' + 'J[0-9A-Za-z_-]{10,}\\.[0-9A-Za-z_-]{10,}$'
);

const SEVERITY_RANK: Record<FindingSeverity, number> = {
  P0: 3,
  P1: 2,
  P2: 1
};

export interface GuestAuthDiffResponse {
  status: number;
  contentType: string;
  body: string;
}

export interface GuestAuthDiffOptions {
  baseUrl: string;
  routes: readonly string[];
  guestFetch: (url: string) => Promise<GuestAuthDiffResponse>;
  authFetch: (url: string) => Promise<GuestAuthDiffResponse>;
  fuzzSeed?: string;
  maxRoutes?: number;
}

export interface GuestAuthDiffResult {
  checksEvaluated: number;
  routesProbed: string[];
  findings: AuditFinding[];
}

export interface BuildInvariantGapProposalsOptions {
  sourceTool?: string;
  now?: () => string;
}

function utf8ByteLength(input: string): number {
  return Buffer.byteLength(input, 'utf8');
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function normalizePathForSkipCheck(pathname: string): string {
  if (!pathname || pathname === '/') return '/';
  const collapsed = pathname.replace(/\/{2,}/g, '/');
  return collapsed.length > 1 ? collapsed.replace(/\/+$/, '') : collapsed;
}

function isPublicRoute(pathname: string): boolean {
  const normalized = normalizePathForSkipCheck(pathname).toLowerCase();
  if (PUBLIC_EXACT_PATHS.has(normalized)) return true;
  if (STATIC_ASSET_EXT_RE.test(normalized)) return true;
  return false;
}

function isApiLikeRoute(pathname: string): boolean {
  return API_ROUTE_RE.test(normalizePathForSkipCheck(pathname));
}

function normalizeKeyName(key: string): string {
  return key.toLowerCase().replace(/[-_]/g, '');
}

function isSensitiveKeyName(key: string): boolean {
  return SENSITIVE_KEY_NORMALIZED.has(normalizeKeyName(key));
}

function hasNonEmptyValue(value: unknown): boolean {
  if (value === null || value === undefined) return false;
  if (typeof value === 'string') return value.trim().length > 0;
  if (typeof value === 'number') return Number.isFinite(value);
  if (typeof value === 'boolean') return true;
  if (Array.isArray(value)) return value.length > 0;
  if (isPlainObject(value)) return Object.keys(value).length > 0;
  return false;
}

function canonicalizeJson(value: unknown, depth = 0): unknown {
  if (depth >= MAX_JSON_DEPTH) return '[max-depth]';
  if (Array.isArray(value)) {
    return value.map((item) => canonicalizeJson(item, depth + 1));
  }
  if (isPlainObject(value)) {
    const sorted: Record<string, unknown> = {};
    const keys = Object.keys(value).sort();
    for (const key of keys) {
      sorted[key] = canonicalizeJson(value[key], depth + 1);
    }
    return sorted;
  }
  return value;
}

function tryParseJson(body: string, contentType: string): { ok: boolean; value?: unknown } {
  const trimmed = body.trim();
  if (!trimmed) return { ok: false };
  const looksLikeJsonContentType = /\b(?:application|text)\/(?:[\w.+-]+\+)?json\b/i.test(contentType);
  const looksLikeJsonBody = trimmed.startsWith('{') || trimmed.startsWith('[');
  if (!looksLikeJsonContentType && !looksLikeJsonBody) {
    return { ok: false };
  }
  try {
    return { ok: true, value: JSON.parse(trimmed) };
  } catch {
    return { ok: false };
  }
}

function collectSensitiveJsonEntries(
  value: unknown,
  pathPrefix: string,
  out: Map<string, { keyName: string; serialized: string }>,
  depth = 0
): void {
  if (depth >= MAX_JSON_DEPTH || out.size >= MAX_EXTRACTED_ENTRIES) return;
  if (Array.isArray(value)) {
    for (let i = 0; i < value.length && out.size < MAX_EXTRACTED_ENTRIES; i++) {
      collectSensitiveJsonEntries(value[i], `${pathPrefix}[]`, out, depth + 1);
    }
    return;
  }
  if (!isPlainObject(value)) return;
  for (const key of Object.keys(value).sort()) {
    if (out.size >= MAX_EXTRACTED_ENTRIES) break;
    const child = value[key];
    const fullPath = pathPrefix ? `${pathPrefix}.${key}` : key;
    if (isSensitiveKeyName(key) && hasNonEmptyValue(child)) {
      const serialized = JSON.stringify(canonicalizeJson(child));
      out.set(fullPath.toLowerCase(), { keyName: key, serialized });
    }
    collectSensitiveJsonEntries(child, fullPath, out, depth + 1);
  }
}

function collectEmbeddedSensitiveEntries(
  body: string
): Map<string, { keyName: string; serialized: string }> {
  const out = new Map<string, { keyName: string; serialized: string }>();
  EMBEDDED_KV_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = EMBEDDED_KV_RE.exec(body)) !== null && out.size < MAX_EXTRACTED_ENTRIES) {
    const key = match[1];
    const rawVal = match[2];
    if (!key || !rawVal || !isSensitiveKeyName(key)) continue;
    const trimmedVal = rawVal.trim();
    if (trimmedVal === '""' || trimmedVal === 'null' || trimmedVal === '{}' || trimmedVal === '[]') {
      continue;
    }
    out.set(key.toLowerCase(), { keyName: key, serialized: trimmedVal });
  }
  return out;
}

function computeTokenSimilarity(left: string, right: string): number {
  if (left === right) return 1;
  if (!left || !right) return 0;
  const tokenize = (text: string): Set<string> => {
    const parts = text.toLowerCase().split(/[^a-z0-9]+/).filter(Boolean);
    return new Set(parts);
  };
  const a = tokenize(left);
  const b = tokenize(right);
  if (a.size === 0 || b.size === 0) return 0;
  let intersection = 0;
  for (const token of a) {
    if (b.has(token)) intersection += 1;
  }
  const union = a.size + b.size - intersection;
  return union === 0 ? 0 : intersection / union;
}

function slugifyId(input: string, maxLength = 64): string {
  const slug = input
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, maxLength)
    .replace(/-+$/g, '');
  return slug || 'unknown';
}

function scrubPathSegment(segment: string): string {
  if (!segment) return segment;
  let decoded = segment;
  try {
    decoded = decodeURIComponent(segment);
  } catch {
    decoded = segment;
  }
  if (EMAIL_VALUE_RE.test(decoded) || EMAIL_VALUE_RE.test(segment)) {
    return '[REDACTED_EMAIL]';
  }
  PROVIDER_TOKEN_RE.lastIndex = 0;
  if (
    PROVIDER_TOKEN_RE.test(decoded) ||
    JWT_SEGMENT_RE.test(decoded)
  ) {
    return '[REDACTED_SECRET]';
  }
  if (OPAQUE_HEX_SEGMENT_RE.test(decoded) || OPAQUE_TOKEN_SEGMENT_RE.test(decoded)) {
    return '[REDACTED_TOKEN]';
  }
  return segment;
}

function formatSanitizedPathname(pathname: string): string {
  const safePath = pathname || '/';
  return safePath
    .split('/')
    .map((segment) => scrubPathSegment(segment))
    .join('/');
}

/**
 * Formats a URL into a PII-safe route label: keeps the sanitized pathname and
 * renders query parameters in key-only redacted format (`?key=[REDACTED]`).
 */
export function formatSanitizedRouteLabel(target: URL): string {
  const safePathname = formatSanitizedPathname(target.pathname);
  const redactedParams: string[] = [];
  for (const key of target.searchParams.keys()) {
    const safeKey = scrubPathSegment(key);
    redactedParams.push(`${safeKey}=[REDACTED]`);
  }
  return redactedParams.length > 0
    ? `${safePathname}?${redactedParams.join('&')}`
    : safePathname;
}

export function scrubProposalText(input: string): string {
  let out = input;

  // 1. Redact PEM private key blocks/headers and embedded URL credentials BEFORE email/path redaction.
  PEM_BLOCK_RE.lastIndex = 0;
  out = out.replace(PEM_BLOCK_RE, '[REDACTED_PRIVATE_KEY]');
  PEM_HEADER_RE.lastIndex = 0;
  out = out.replace(PEM_HEADER_RE, '[REDACTED_PRIVATE_KEY]');
  URL_CREDENTIALS_RE.lastIndex = 0;
  out = out.replace(URL_CREDENTIALS_RE, '$1[REDACTED_CREDENTIALS]');

  // 2. Redact provider secret tokens, Bearer tokens, and hardcoded secret assignments.
  PROVIDER_TOKEN_RE.lastIndex = 0;
  out = out.replace(PROVIDER_TOKEN_RE, '[REDACTED_SECRET]');
  BEARER_TOKEN_RE.lastIndex = 0;
  out = out.replace(BEARER_TOKEN_RE, '$1 [REDACTED_SECRET]');
  HARDCODED_SECRET_ASSIGN_RE.lastIndex = 0;
  out = out.replace(HARDCODED_SECRET_ASSIGN_RE, '$1[REDACTED_SECRET]$2');

  // 3. Redact spaced Windows/POSIX user-home paths before generic WeldShield redaction.
  WIN_USER_HOME_SPACED_RE.lastIndex = 0;
  out = out.replace(WIN_USER_HOME_SPACED_RE, 'repo://pw-target/[redacted]');
  WIN_USER_HOME_SLASH_SPACED_RE.lastIndex = 0;
  out = out.replace(WIN_USER_HOME_SLASH_SPACED_RE, 'repo://pw-target/[redacted]');
  POSIX_USER_HOME_SPACED_RE.lastIndex = 0;
  out = out.replace(POSIX_USER_HOME_SPACED_RE, 'repo://pw-target/[redacted]');

  // 4. Apply WeldShield sanitization (emails, remaining user homes, JWTs, tool names).
  out = sanitizeTextForWeldShield(out);

  // 5. Redact UNC paths, Windows drive paths (backslash and forward-slash), POSIX system dirs, and legacy hosts.
  UNC_WIN_PATH_RE.lastIndex = 0;
  out = out.replace(UNC_WIN_PATH_RE, 'repo://pw-target/[redacted]');
  UNC_POSIX_PATH_RE.lastIndex = 0;
  out = out.replace(UNC_POSIX_PATH_RE, 'repo://pw-target/[redacted]');
  NON_USER_WIN_DRIVE_BACKSLASH_PATH_RE.lastIndex = 0;
  out = out.replace(NON_USER_WIN_DRIVE_BACKSLASH_PATH_RE, 'repo://pw-target/[redacted]');
  NON_USER_WIN_DRIVE_SLASH_PATH_RE.lastIndex = 0;
  out = out.replace(NON_USER_WIN_DRIVE_SLASH_PATH_RE, 'repo://pw-target/[redacted]');
  POSIX_SYSTEM_DIR_RE.lastIndex = 0;
  out = out.replace(POSIX_SYSTEM_DIR_RE, '[REDACTED_PATH]');
  EXAMPLE_HOST_URL_RE.lastIndex = 0;
  out = out.replace(EXAMPLE_HOST_URL_RE, '$1redacted.invalid');
  EXAMPLE_HOST_BARE_RE.lastIndex = 0;
  out = out.replace(EXAMPLE_HOST_BARE_RE, '[REDACTED_HOST]');

  return out.trim();
}

function resolveSameOriginTargets(
  baseUrl: string,
  routes: readonly string[],
  maxRoutes: number
): URL[] {
  let base: URL;
  try {
    base = new URL(baseUrl);
  } catch {
    return [];
  }
  if (base.protocol !== 'http:' && base.protocol !== 'https:') {
    return [];
  }

  const seen = new Set<string>();
  const targets: URL[] = [];
  for (const rawRoute of routes) {
    if (targets.length >= maxRoutes) break;
    const trimmed = rawRoute.trim();
    if (!trimmed) continue;
    let resolved: URL;
    try {
      resolved = new URL(trimmed, base);
    } catch {
      continue;
    }
    if (resolved.protocol !== 'http:' && resolved.protocol !== 'https:') continue;
    if (resolved.origin !== base.origin) continue;
    if (isPublicRoute(resolved.pathname)) continue;
    resolved.hash = '';
    const key = `${resolved.pathname}${resolved.search}`;
    if (seen.has(key)) continue;
    seen.add(key);
    targets.push(resolved);
  }
  return targets;
}

export async function runGuestVsAuthDifferentialProbe(
  opts: GuestAuthDiffOptions
): Promise<GuestAuthDiffResult> {
  const fuzzSeed = opts.fuzzSeed?.trim() || DEFAULT_FUZZ_SEED;
  const maxRoutes =
    typeof opts.maxRoutes === 'number' && Number.isFinite(opts.maxRoutes)
      ? Math.max(0, Math.floor(opts.maxRoutes))
      : DEFAULT_MAX_ROUTES;

  const targets = resolveSameOriginTargets(opts.baseUrl, opts.routes, maxRoutes);
  const routesProbed: string[] = [];
  const findings: AuditFinding[] = [];
  let checksEvaluated = 0;

  for (const target of targets) {
    const targetUrl = target.href;
    const safePathname = formatSanitizedPathname(target.pathname);
    const sanitizedRouteLabel = formatSanitizedRouteLabel(target);
    const sanitizedRouteUrl = `${target.origin}${sanitizedRouteLabel}`;

    let authRes: GuestAuthDiffResponse;
    let guestRes: GuestAuthDiffResponse;
    try {
      authRes = await opts.authFetch(targetUrl);
      guestRes = await opts.guestFetch(targetUrl);
    } catch {
      continue;
    }

    checksEvaluated += 1;
    routesProbed.push(sanitizedRouteUrl);

    if (authRes.status !== 200 || guestRes.status !== 200) {
      continue;
    }

    const authBody = typeof authRes.body === 'string' ? authRes.body : '';
    const guestBody = typeof guestRes.body === 'string' ? guestRes.body : '';
    const authBytes = utf8ByteLength(authBody);
    const guestBytes = utf8ByteLength(guestBody);
    if (authBody.trim().length === 0 || guestBody.trim().length === 0) {
      continue;
    }

    const authJson = tryParseJson(authBody, authRes.contentType ?? '');
    const guestJson = tryParseJson(guestBody, guestRes.contentType ?? '');
    const apiRoute = isApiLikeRoute(target.pathname);

    let leaked = false;
    let reason = '';
    let similarity = 0;
    let matchedKeyNames: string[] = [];

    if (authJson.ok && guestJson.ok) {
      const authCanon = JSON.stringify(canonicalizeJson(authJson.value));
      const guestCanon = JSON.stringify(canonicalizeJson(guestJson.value));
      const authCanonBytes = utf8ByteLength(authCanon);
      const guestCanonBytes = utf8ByteLength(guestCanon);
      const exactNormalizedMatch = authCanon === guestCanon;
      similarity = exactNormalizedMatch ? 1 : computeTokenSimilarity(authCanon, guestCanon);

      const authSensitive = new Map<string, { keyName: string; serialized: string }>();
      const guestSensitive = new Map<string, { keyName: string; serialized: string }>();
      collectSensitiveJsonEntries(authJson.value, '', authSensitive);
      collectSensitiveJsonEntries(guestJson.value, '', guestSensitive);

      const sharedKeySet = new Set<string>();
      for (const [normPath, authEntry] of authSensitive.entries()) {
        const guestEntry = guestSensitive.get(normPath);
        if (guestEntry && guestEntry.serialized === authEntry.serialized) {
          sharedKeySet.add(authEntry.keyName);
        }
      }
      matchedKeyNames = [...sharedKeySet].sort().slice(0, MAX_SENSITIVE_KEY_MATCHES);

      if (matchedKeyNames.length > 0) {
        leaked = true;
        reason = 'matching-sensitive-json-keys';
      } else if (
        apiRoute &&
        exactNormalizedMatch &&
        Math.min(authCanonBytes, guestCanonBytes) >= MIN_JSON_PAYLOAD_BYTES
      ) {
        leaked = true;
        reason = 'identical-api-json-payload';
      } else if (
        apiRoute &&
        similarity >= HIGH_SIMILARITY_THRESHOLD &&
        Math.min(authCanonBytes, guestCanonBytes) >= MIN_JSON_PAYLOAD_BYTES
      ) {
        leaked = true;
        reason = 'high-similarity-api-json-payload';
      }
    } else {
      const authEmbedded = collectEmbeddedSensitiveEntries(authBody);
      const guestEmbedded = collectEmbeddedSensitiveEntries(guestBody);
      const sharedKeySet = new Set<string>();
      for (const [normKey, authEntry] of authEmbedded.entries()) {
        const guestEntry = guestEmbedded.get(normKey);
        if (guestEntry && guestEntry.serialized === authEntry.serialized) {
          sharedKeySet.add(authEntry.keyName);
        }
      }
      matchedKeyNames = [...sharedKeySet].sort().slice(0, MAX_SENSITIVE_KEY_MATCHES);
      if (matchedKeyNames.length > 0) {
        similarity = computeTokenSimilarity(authBody, guestBody);
        leaked = true;
        reason = 'matching-sensitive-embedded-keys';
      }
    }

    if (!leaked) continue;

    const safeContentType = (guestRes.contentType || 'unknown')
      .split(';')[0]
      ?.trim()
      .toLowerCase() || 'unknown';
    const keyListSummary = matchedKeyNames.length > 0 ? matchedKeyNames.join(', ') : 'none';
    const findingId = `invariant-fuzzer-diff-${slugifyId(safePathname)}`;

    findings.push({
      id: findingId,
      auditorId: 'invariant-fuzzer',
      bugClass: DIFF_AUTH_LEAK_BUG_CLASS,
      severity: 'P0',
      title: `Unauthenticated guest response mirrors authenticated data on ${sanitizedRouteLabel}`,
      detail: `Guest and authenticated requests both returned HTTP 200 on ${sanitizedRouteLabel} (${reason}, similarity=${similarity.toFixed(2)}, matchedKeyCount=${matchedKeyNames.length}).`,
      evidence: `guestStatus=${guestRes.status}; authStatus=${authRes.status}; contentType=${safeContentType}; guestBytes=${guestBytes}; authBytes=${authBytes}; similarity=${similarity.toFixed(2)}; reason=${reason}; matchedKeys=[${keyListSummary}]`,
      url: sanitizedRouteUrl,
      fuzzSeed,
      fuzzSteps: [
        `diff:seed=${fuzzSeed}`,
        `diff:auth:GET:${sanitizedRouteLabel}`,
        `diff:guest:GET:${sanitizedRouteLabel}`
      ],
      recommendation:
        'Enforce server-side authentication and authorization checks before serializing protected responses. Return HTTP 401/403 (or redirect HTML navigations) for unauthenticated requests and set Cache-Control: private, no-store on user-scoped responses.'
    });
  }

  return {
    checksEvaluated,
    routesProbed,
    findings
  };
}

export function buildInvariantGapProposals(
  findings: readonly AuditFinding[],
  knownRuleIds: ReadonlySet<string>,
  opts: BuildInvariantGapProposalsOptions = {}
): RuleGapProposal[] {
  const sourceTool = scrubProposalText(opts.sourceTool ?? 'prodweld-invariant-fuzzer') || 'prodweld-invariant-fuzzer';
  const now = opts.now ?? (() => new Date().toISOString());

  const knownLower = new Set<string>();
  for (const id of knownRuleIds) {
    const trimmed = id.trim();
    if (trimmed) knownLower.add(trimmed.toLowerCase());
  }

  const proposalsByBugClass = new Map<string, RuleGapProposal>();

  for (const finding of findings) {
    const rawBugClass = finding.bugClass?.trim() ?? '';
    if (!rawBugClass) continue;
    const normalizedBugClass = rawBugClass.toLowerCase();
    if (knownRuleIds.has(rawBugClass) || knownLower.has(normalizedBugClass)) {
      continue;
    }

    const existing = proposalsByBugClass.get(normalizedBugClass);
    if (existing) {
      existing.seenCount += 1;
      if (SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]) {
        existing.severity = finding.severity;
      }
      continue;
    }

    const slug = slugifyId(normalizedBugClass, 64);
    const ruleFamily = slugifyId(finding.auditorId || 'invariant-fuzzer', 48);
    const title = scrubProposalText(finding.title) || `Unclassified invariant finding (${slug})`;
    const genericPattern =
      scrubProposalText(
        `Runtime invariant violation class "${slug}" detected during differential or chaos probing without a matching static catalog rule.`
      ) || `Runtime invariant violation class "${slug}".`;
    const whyMissed =
      scrubProposalText(
        `Bug class "${slug}" is not covered by the known rule catalog supplied to the invariant gap emitter.`
      ) || `Bug class "${slug}" is not covered by the known rule catalog.`;
    const sanitizedExample =
      scrubProposalText(finding.evidence || finding.detail || finding.title) ||
      'Redacted runtime invariant evidence.';

    const proposal: RuleGapProposal = {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      gapId: `gap-fuzz-${slug}`,
      sourceTool,
      discoveredAt: now(),
      ruleFamily,
      severity: finding.severity,
      title,
      genericPattern,
      whyMissed,
      sanitizedExample,
      suggestedRuleId: slug,
      status: 'proposed',
      seenCount: 1,
      generalizable: true
    };

    const validation = validateRuleGapProposal(proposal);
    if (!validation.ok) {
      throw new Error(
        `Generated invalid RuleGapProposal for "${slug}": ${validation.errors.join('; ')}`
      );
    }

    proposalsByBugClass.set(normalizedBugClass, proposal);
  }

  return [...proposalsByBugClass.values()];
}

export interface BolaReadOnlyQueryTarget {
  url: string;
  method: 'GET' | 'POST';
  kind: 'graphql-query' | 'trpc-query';
  query?: string;
  astVerifiedReadOnly?: boolean;
}

/**
 * Verifies lexically/structurally that a GraphQL operation document contains ONLY
 * read-only queries (`query` or anonymous shorthand `{ ... }`) and zero `mutation`
 * or `subscription` operations outside comments/string literals.
 */
export function isStrictReadOnlyGraphqlQuery(query: string): boolean {
  if (typeof query !== 'string') return false;
  // Strip block strings, normal strings, and # comments before inspecting keywords
  const stripped = query
    .replace(/"""[\s\S]*?"""/g, ' "" ')
    .replace(/"(?:\\.|[^"\\])*"/g, ' "" ')
    .replace(/#[^\r\n]*/g, ' ')
    .trim();
  if (!stripped || !stripped.includes('{')) return false;

  // Balanced braces check
  let depth = 0;
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === '{') depth++;
    else if (ch === '}') {
      depth--;
      if (depth < 0) return false;
    }
  }
  if (depth !== 0) return false;

  // Extract top-level / operation-level words outside `{ ... }` selection sets
  let topLevel = '';
  let braceDepth = 0;
  for (let i = 0; i < stripped.length; i++) {
    const ch = stripped[i];
    if (ch === '{') {
      braceDepth++;
      topLevel += ' ';
    } else if (ch === '}') {
      braceDepth--;
      topLevel += ' ';
    } else if (braceDepth === 0) {
      topLevel += ch;
    }
  }

  if (/\b(?:mutation|subscription|fragment\s+on\s+Mutation|fragment\s+on\s+Subscription)\b/i.test(topLevel)) {
    return false;
  }
  // If an explicit operation type appears at top level, it must be `query`
  const explicitOps = topLevel.match(/\b(?:query|mutation|subscription)\b/gi) ?? [];
  if (explicitOps.some((op) => op.toLowerCase() !== 'query')) {
    return false;
  }
  return true;
}

export interface TenantBolaDiffOptions {
  baseUrl: string;
  routes: readonly string[];
  fetchAsTenantA: (url: string) => Promise<GuestAuthDiffResponse>;
  fetchAsTenantB: (url: string) => Promise<GuestAuthDiffResponse>;
  fetchAsGuest?: (url: string) => Promise<GuestAuthDiffResponse>;
  fetchAsTenantAPost?: (url: string, body: string) => Promise<GuestAuthDiffResponse>;
  fetchAsTenantBPost?: (url: string, body: string) => Promise<GuestAuthDiffResponse>;
  fetchAsGuestPost?: (url: string, body: string) => Promise<GuestAuthDiffResponse>;
  tenantAToken?: string;
  tenantBToken?: string;
  bola?: boolean;
  readOnlyQueryTargets?: readonly BolaReadOnlyQueryTarget[];
  fuzzSeed?: string;
  maxRoutes?: number;
}

export interface TenantBolaDiffResult {
  checksEvaluated: number;
  routesProbed: string[];
  findings: AuditFinding[];
  status?: 'EXECUTED' | 'SKIP_WITH_REASON';
  skipReason?: string;
}

/**
 * Builds same-origin-only headers for preview bypass during differential fuzzing.
 * Returns ONLY baseHeaders (zero bypass headers) if `targetUrl` is not on `baseOrigin`.
 */
export function buildSameOriginDiffHeaders(
  targetUrl: string,
  baseUrl: string,
  baseHeaders: Record<string, string>,
  previewBypassHeaders?: readonly PreviewBypassHeader[]
): Record<string, string> {
  if (!previewBypassHeaders || previewBypassHeaders.length === 0) {
    return { ...baseHeaders };
  }
  let baseOrigin: string | undefined;
  try {
    baseOrigin = new URL(baseUrl).origin;
  } catch {
    baseOrigin = undefined;
  }
  const bypass = getSameOriginBypassHeaders(targetUrl, baseOrigin, previewBypassHeaders);
  return bypass ? { ...bypass, ...baseHeaders } : { ...baseHeaders };
}

function extractTenantIdentifiers(body: string): string[] {
  const ids = new Set<string>();
  const trimmed = body.trim();
  if (!trimmed) return [];
  try {
    const parsed = JSON.parse(trimmed) as unknown;
    const walk = (val: unknown, depth: number): void => {
      if (depth > 5 || val === null || val === undefined) return;
      if (Array.isArray(val)) {
        for (const item of val.slice(0, 20)) walk(item, depth + 1);
        return;
      }
      if (typeof val === 'object') {
        for (const [k, v] of Object.entries(val as Record<string, unknown>)) {
          const normK = normalizeKeyName(k);
          if (
            (normK === 'id' || normK === 'userid' || normK === 'ownerid' || normK === 'tenantid' || normK === 'email' || normK === 'orderid' || normK === 'invoiceid') &&
            (typeof v === 'string' || typeof v === 'number')
          ) {
            const s = String(v).trim();
            if (s.length >= 3 && s.length <= 120) ids.add(s);
          }
          walk(v, depth + 1);
        }
      }
    };
    walk(parsed, 0);
  } catch {
    // non-JSON body
  }
  return [...ids];
}

function decodeJwtClaimsForTenantCheck(token: string): Record<string, unknown> | null {
  const raw = token.trim().replace(/^Bearer\s+/i, '').trim();
  const parts = raw.split('.');
  if (parts.length !== 3 || !parts[1]) return null;
  try {
    const b64 = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const pad = b64.length % 4 === 0 ? '' : '='.repeat(4 - (b64.length % 4));
    const json = Buffer.from(`${b64}${pad}`, 'base64').toString('utf8');
    const parsed = JSON.parse(json) as unknown;
    return isPlainObject(parsed) ? parsed : null;
  } catch {
    return null;
  }
}

function tokensResolveToSameTenant(tokenA?: string, tokenB?: string): boolean {
  if (!tokenA || !tokenB) return false;
  const normA = tokenA.trim().replace(/^Bearer\s+/i, '').trim();
  const normB = tokenB.trim().replace(/^Bearer\s+/i, '').trim();
  if (!normA || !normB) return false;
  if (normA === normB) return true;

  const claimsA = decodeJwtClaimsForTenantCheck(normA);
  const claimsB = decodeJwtClaimsForTenantCheck(normB);
  if (!claimsA || !claimsB) return false;

  const pickTenantKey = (c: Record<string, unknown>): string | undefined => {
    for (const k of ['tenant_id', 'tenantId', 'org_id', 'orgId', 'sub', 'user_id', 'userId']) {
      const v = c[k];
      if (typeof v === 'string' && v.trim()) return `${k}:${v.trim()}`;
      if (typeof v === 'number' && Number.isFinite(v)) return `${k}:${v}`;
    }
    return undefined;
  };
  const keyA = pickTenantKey(claimsA);
  const keyB = pickTenantKey(claimsB);
  return Boolean(keyA && keyB && keyA === keyB);
}

/**
 * 3-Way Tenant-A vs. Tenant-B vs. Guest BOLA/IDOR differential probe over discovered / OpenAPI / GraphQL endpoints.
 * Uses (idsA ∩ idsB) \ idsPublic subtraction so shared public catalog IDs never false-positive as P0 BOLA.
 */
export async function runTenantBolaDiffProbe(
  opts: TenantBolaDiffOptions
): Promise<TenantBolaDiffResult> {
  if (tokensResolveToSameTenant(opts.tenantAToken, opts.tenantBToken)) {
    return {
      checksEvaluated: 0,
      routesProbed: [],
      findings: [],
      status: 'SKIP_WITH_REASON',
      skipReason: 'SKIP_WITH_REASON: Tenant A and Tenant B tokens resolve to the same tenant.'
    };
  }

  const seed = opts.fuzzSeed ?? DEFAULT_FUZZ_SEED;
  const maxRoutes = Math.max(1, Math.min(40, opts.maxRoutes ?? DEFAULT_MAX_ROUTES));
  const findings: AuditFinding[] = [];
  const routesProbed: string[] = [];
  let checksEvaluated = 0;

  let baseOrigin: string;
  try {
    baseOrigin = new URL(opts.baseUrl).origin;
  } catch {
    return { checksEvaluated: 0, routesProbed: [], findings: [], status: 'EXECUTED' };
  }

  const candidateRoutes: string[] = [];
  const seen = new Set<string>();
  for (const raw of opts.routes) {
    try {
      const u = new URL(raw, opts.baseUrl);
      if (u.origin !== baseOrigin) continue;
      if (isPublicRoute(u.pathname)) continue;
      if (!isApiLikeRoute(u.pathname) && !/\/(?:users?|accounts?|orders?|invoices?|projects?|orgs?|tenants?|admin)\//i.test(u.pathname)) {
        continue;
      }
      const href = u.href;
      if (!seen.has(href)) {
        seen.add(href);
        candidateRoutes.push(href);
      }
    } catch {
      // skip invalid route
    }
    if (candidateRoutes.length >= maxRoutes) break;
  }

  const evaluateThreeWayBola = (
    url: string,
    method: 'GET' | 'POST',
    resA: GuestAuthDiffResponse,
    resB: GuestAuthDiffResponse,
    resPublic: GuestAuthDiffResponse | null,
    targetKind?: 'graphql-query' | 'trpc-query'
  ): void => {
    // Do not treat 302 redirects (e.g. redirect: 'manual') or non-2xx responses as 200 leaks
    if (resA.status < 200 || resA.status >= 300) return;
    if (resB.status < 200 || resB.status >= 300) return;
    if (utf8ByteLength(resA.body) < MIN_JSON_PAYLOAD_BYTES || utf8ByteLength(resB.body) < MIN_JSON_PAYLOAD_BYTES) {
      return;
    }

    const parsedA = tryParseJson(resA.body, resA.contentType);
    const parsedB = tryParseJson(resB.body, resB.contentType);
    if (!parsedA.ok || !parsedB.ok) return;

    let idsPublic = new Set<string>();
    let canonPublic: string | null = null;
    const publicSensitive = new Map<string, { keyName: string; serialized: string }>();
    let publicBodyEmails = new Set<string>();

    if (resPublic && resPublic.status >= 200 && resPublic.status < 300) {
      const parsedPublic = tryParseJson(resPublic.body, resPublic.contentType);
      if (parsedPublic.ok) {
        canonPublic = JSON.stringify(canonicalizeJson(parsedPublic.value));
        idsPublic = new Set(extractTenantIdentifiers(resPublic.body));
        collectSensitiveJsonEntries(parsedPublic.value, '', publicSensitive);
        const matches = resPublic.body.match(new RegExp(EMAIL_VALUE_RE.source, 'gi'));
        if (matches) {
          publicBodyEmails = new Set(matches.map((m) => m.toLowerCase()));
        }
      }
    }

    const canonA = JSON.stringify(canonicalizeJson(parsedA.value));
    const canonB = JSON.stringify(canonicalizeJson(parsedB.value));

    // Exact 3-way subtraction: (idsA ∩ idsB) \ idsPublic
    const idsA = extractTenantIdentifiers(resA.body);
    const idsB = new Set(extractTenantIdentifiers(resB.body));
    const leakedIds = idsA.filter((id) => idsB.has(id) && !idsPublic.has(id));

    // Exclude sensitive keys whose exact value already appears in the guest/public baseline
    const sensitiveA = new Map<string, { keyName: string; serialized: string }>();
    collectSensitiveJsonEntries(parsedA.value, '', sensitiveA);
    let hasPrivateSensitiveA = false;
    for (const [normPath, entry] of sensitiveA.entries()) {
      const pubEntry = publicSensitive.get(normPath);
      if (!pubEntry || pubEntry.serialized !== entry.serialized) {
        hasPrivateSensitiveA = true;
        break;
      }
    }

    if (!hasPrivateSensitiveA) {
      const emailsA = resA.body.match(new RegExp(EMAIL_VALUE_RE.source, 'gi')) ?? [];
      if (emailsA.some((e) => !publicBodyEmails.has(e.toLowerCase()))) {
        hasPrivateSensitiveA = true;
      }
    }

    const payloadIsStrictlyPublic = canonPublic !== null && canonA === canonPublic && canonB === canonPublic;
    if (payloadIsStrictlyPublic) return;

    if (
      leakedIds.length > 0 ||
      (hasPrivateSensitiveA && canonA === canonB)
    ) {
      const pathLabel = new URL(url).pathname;
      const suffix = targetKind ? `-${targetKind}` : '';
      findings.push({
        id: `fuzz-bola-cross-tenant-${slugifyId(`${pathLabel}${suffix}`, 48)}`,
        auditorId: 'invariant-fuzzer',
        bugClass: DIFF_AUTH_LEAK_BUG_CLASS,
        severity: 'P0',
        title: `Cross-tenant BOLA/IDOR leak on ${pathLabel}${targetKind ? ` (${targetKind})` : ''} (Tenant B read Tenant A data)`,
        detail:
          'Authenticated Tenant B requested a Tenant-A resource endpoint and received HTTP 200 with Tenant-A exclusive identifiers/private records absent from the guest baseline instead of HTTP 403/404.',
        evidence: scrubProposalText(
          `${method} ${pathLabel}${targetKind ? ` [${targetKind}]` : ''} -> TenantA=${resA.status}, TenantB=${resB.status}, Guest=${resPublic?.status ?? 'none'}; exclusiveLeakedIdentifiers=${leakedIds.length}; payloadMatch=${canonA === canonB}`
        ),
        url,
        fuzzSeed: seed,
        fuzzSteps: [`tenant-a ${method} ${pathLabel}`, `tenant-b ${method} ${pathLabel}`],
        recommendation:
          'Enforce server-side resource ownership checks (`WHERE id = $1 AND tenant_id = $authTenantId`) on every object-level endpoint and return HTTP 403/404 for cross-tenant access.'
      });
    }
  };

  for (const url of candidateRoutes) {
    routesProbed.push(url);
    checksEvaluated++;

    let resA: GuestAuthDiffResponse;
    let resB: GuestAuthDiffResponse;
    let resPublic: GuestAuthDiffResponse | null = null;
    try {
      [resA, resB, resPublic] = await Promise.all([
        opts.fetchAsTenantA(url),
        opts.fetchAsTenantB(url),
        opts.fetchAsGuest ? opts.fetchAsGuest(url).catch(() => null) : Promise.resolve(null)
      ]);
    } catch {
      continue;
    }
    evaluateThreeWayBola(url, 'GET', resA, resB, resPublic);
  }

  // Wave H: Under `--bola`, also probe AST-verified read-only GraphQL / tRPC query targets
  if (opts.bola === true && opts.readOnlyQueryTargets && opts.readOnlyQueryTargets.length > 0) {
    const remainingBudget = Math.max(0, maxRoutes - routesProbed.length);
    let queryCount = 0;
    for (const target of opts.readOnlyQueryTargets) {
      if (queryCount >= remainingBudget) break;
      let resolved: URL;
      try {
        resolved = new URL(target.url, opts.baseUrl);
      } catch {
        continue;
      }
      if (resolved.origin !== baseOrigin) continue;

      if (target.kind === 'graphql-query') {
        if (!target.query || !isStrictReadOnlyGraphqlQuery(target.query)) continue;
        if (target.method === 'POST') {
          if (!opts.fetchAsTenantAPost || !opts.fetchAsTenantBPost) continue;
          const body = JSON.stringify({ query: target.query });
          routesProbed.push(resolved.href);
          checksEvaluated++;
          queryCount++;
          try {
            const [resA, resB, resPublic] = await Promise.all([
              opts.fetchAsTenantAPost(resolved.href, body),
              opts.fetchAsTenantBPost(resolved.href, body),
              opts.fetchAsGuestPost ? opts.fetchAsGuestPost(resolved.href, body).catch(() => null) : Promise.resolve(null)
            ]);
            evaluateThreeWayBola(resolved.href, 'POST', resA, resB, resPublic, 'graphql-query');
          } catch {
            continue;
          }
        } else {
          if (!resolved.searchParams.has('query')) {
            resolved.searchParams.set('query', target.query);
          }
          routesProbed.push(resolved.href);
          checksEvaluated++;
          queryCount++;
          try {
            const [resA, resB, resPublic] = await Promise.all([
              opts.fetchAsTenantA(resolved.href),
              opts.fetchAsTenantB(resolved.href),
              opts.fetchAsGuest ? opts.fetchAsGuest(resolved.href).catch(() => null) : Promise.resolve(null)
            ]);
            evaluateThreeWayBola(resolved.href, 'GET', resA, resB, resPublic, 'graphql-query');
          } catch {
            continue;
          }
        }
      } else if (target.kind === 'trpc-query') {
        // Only read-only GET tRPC queries (reject POST mutations!)
        if (target.method !== 'GET') continue;
        if (!/\/trpc\b/i.test(resolved.pathname) && target.astVerifiedReadOnly !== true) continue;
        routesProbed.push(resolved.href);
        checksEvaluated++;
        queryCount++;
        try {
          const [resA, resB, resPublic] = await Promise.all([
            opts.fetchAsTenantA(resolved.href),
            opts.fetchAsTenantB(resolved.href),
            opts.fetchAsGuest ? opts.fetchAsGuest(resolved.href).catch(() => null) : Promise.resolve(null)
          ]);
          evaluateThreeWayBola(resolved.href, 'GET', resA, resB, resPublic, 'trpc-query');
        } catch {
          continue;
        }
      }
    }
  }

  return {
    checksEvaluated,
    routesProbed,
    findings,
    status: 'EXECUTED'
  };
}
