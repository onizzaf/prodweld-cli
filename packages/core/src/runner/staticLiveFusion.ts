import type {
  AppContextGraph,
  AppContextRouteV2,
  AuditFinding,
  CompoundChainLiveProof,
  CompoundExploitChain,
  CompoundExploitChainV4
} from '../types.js';
import {
  getSameOriginBypassHeaders,
  type PreviewBypassHeader
} from './previewUrlResolver.js';
import { fileKeysMatch, normalizeFileKey } from './posixPathUtils.js';

export type SafeProbeMethod = 'GET' | 'HEAD' | 'OPTIONS';

export type AllowedProbeKind =
  | 'dotfile-or-sourcemap'
  | 'unguarded-route'
  | 'cors-wildcard'
  | 'open-redirect'
  | 'bola-two-token-diff'
  | 'bundle-or-rsc-hydration'
  | 'runtime-mitigation-csp-reflection';

const ALLOWED_PROBE_KINDS = new Set<AllowedProbeKind>([
  'dotfile-or-sourcemap',
  'unguarded-route',
  'cors-wildcard',
  'open-redirect',
  'bola-two-token-diff',
  'bundle-or-rsc-hydration',
  'runtime-mitigation-csp-reflection'
]);

export interface LiveProbeCandidate {
  kind: AllowedProbeKind;
  method: SafeProbeMethod;
  url: string;
  headers?: Record<string, string>;
  routeKey?: string;
  sharedAssets?: string[];
  relatedFindingIds: string[];
  relatedBugClasses: string[];
  /** Informational hints only — never used for chain escalation/matching. */
  chainHints: string[];
}

export interface LiveProbeObservation {
  candidate: LiveProbeCandidate;
  probeUrl: string;
  statusCode?: number;
  verified: boolean;
  botGateHit?: boolean;
  inconclusive?: boolean;
  mitigatedByEdge: boolean;
  summary: string;
}

const ALLOWED_METHODS = new Set<SafeProbeMethod>(['GET', 'HEAD', 'OPTIONS']);
const MAX_PROBES_CAP = 10;
const DEFAULT_MAX_PROBES = 8;
const DEFAULT_TIMEOUT_MS = 3500;
const PROBE_ORIGIN = 'https://probe.invalid';
const REDIRECT_PROBE_TARGET = 'https://example.invalid/';
const BOT_GATE_BODY_RE =
  /cf-turnstile|challenges\.cloudflare\.com\/turnstile|cf-challenge|__cf_chl_|just a moment\.\.\.|attention required!\s*\|\s*cloudflare|ddos-guard|perimeterx|px-captcha/i;

function safeJoinSameOrigin(baseOrigin: string, rawPath: string): string | null {
  try {
    const u = new URL(rawPath, baseOrigin);
    if (u.origin !== baseOrigin) return null;
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.toString();
  } catch {
    return null;
  }
}

export function sanitizeRoutePath(raw: string): string {
  const clean = raw
    // Next.js / SvelteKit / Astro catch-all & dynamic params: :[[...slug]], :[...slug], :...slug, [[...slug]], [...slug], [id], [item-id], [id=int]
    .replace(/:\[\[\.\.\.[A-Za-z_][A-Za-z0-9_-]*\]\]/g, 'test-slug')
    .replace(/:\[\.\.\.[A-Za-z_][A-Za-z0-9_-]*\]/g, 'test-slug')
    .replace(/:\.\.\.[A-Za-z_][A-Za-z0-9_-]*/g, 'test-slug')
    .replace(/\[\[\.\.\.[A-Za-z_][A-Za-z0-9_-]*\]\]/g, 'test-slug')
    .replace(/\[\.\.\.[A-Za-z_][A-Za-z0-9_-]*\]/g, 'test-slug')
    .replace(/\[[A-Za-z_][A-Za-z0-9_-]*(?:=[^\]]+)?\]/g, 'test-id')
    // FastAPI / OpenAPI / Spring / Go brace params: {id}, {item-id}, {id:int}, {path:path}
    .replace(/\{[A-Za-z_][A-Za-z0-9_-]*(?::[^}]+)?\}/g, 'test-id')
    // Flask / Werkzeug angle-bracket params: <id>, <int:id>, <uuid:user_id>, <path:subpath>
    .replace(/<(?:[A-Za-z_][A-Za-z0-9_-]*:)?[A-Za-z_][A-Za-z0-9_-]*>/g, 'test-id')
    // Express / Hono / Fastify colon params (including optional ?, repeating +/*, and inline regex constraints)
    .replace(/:([A-Za-z_][A-Za-z0-9_-]*)(?:\([^)]*\))?[?*+]?/g, 'test-id')
    .replace(/\/{2,}/g, '/')
    .trim();
  return clean.startsWith('/') ? clean : `/${clean}`;
}

function resolveRouteForFinding(
  finding: AuditFinding,
  appContext: AppContextGraph | undefined,
  fallbackPath: string
): { targetPath: string; routeKey?: string } {
  if (finding.url) {
    try {
      const p = new URL(finding.url).pathname;
      return { targetPath: p || fallbackPath };
    } catch {
      return { targetPath: fallbackPath };
    }
  }
  if (finding.filePath && appContext && appContext.routes.length > 0) {
    const normFinding = normalizeFileKey(finding.filePath);
    if (normFinding) {
      const matched = appContext.routes.find((r) => {
        const normRoute = normalizeFileKey(r.filePath);
        return Boolean(normRoute && (normRoute === normFinding || fileKeysMatch(normRoute, normFinding)));
      });
      if (matched) {
        const cleanPath = sanitizeRoutePath(matched.path);
        const normRouteFile = matched.filePath.replace(/\\/g, '/');
        const v2RouteKey = (matched as Partial<AppContextRouteV2>).routeKey;
        return {
          targetPath: cleanPath,
          routeKey: v2RouteKey ?? `${normRouteFile}::${matched.method.toUpperCase()}::${matched.path}`
        };
      }
    }
  }
  return { targetPath: fallbackPath };
}

function isBotGateChallenge(status: number, headers: Headers, bodySnippet: string): boolean {
  if (status === 429) return true;
  const cfMitigated = (headers.get('cf-mitigated') ?? '').toLowerCase();
  if (cfMitigated.includes('challenge')) return true;
  if ((status === 403 || status === 503) && BOT_GATE_BODY_RE.test(bodySnippet)) {
    return true;
  }
  return false;
}

export interface ExtractLiveProbeOptions {
  /**
   * When explicitly `false` (e.g. unauthenticated `runAudit` runs without 2-token BOLA credentials),
   * omits `bola-two-token-diff` candidates completely so they never waste probe budget or HTTP calls.
   * When `true` or omitted, `bola-two-token-diff` is queued strictly AFTER all actionable probes
   * (`dotfile-or-sourcemap`, `cors-wildcard`, `open-redirect`, `bundle-or-rsc-hydration`, `unguarded-route`).
   */
  hasBolaTokens?: boolean;
}

/**
 * Extracts bounded, strictly same-origin, read-only live verification probe
 * candidates from static AppContextGraph routes and static Arc* findings.
 */
export function extractLiveProbeCandidates(
  appContext: AppContextGraph | undefined,
  staticFindings: readonly AuditFinding[],
  baseUrl: string,
  maxProbes = DEFAULT_MAX_PROBES,
  opts?: ExtractLiveProbeOptions
): LiveProbeCandidate[] {
  let baseOrigin: string;
  try {
    const parsed = new URL(baseUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return [];
    baseOrigin = parsed.origin;
  } catch {
    return [];
  }

  const limit = Math.max(1, Math.min(MAX_PROBES_CAP, Math.floor(maxProbes)));
  const candidates: LiveProbeCandidate[] = [];
  const deferredBolaCandidates: LiveProbeCandidate[] = [];
  const seenKey = new Set<string>();

  const push = (c: LiveProbeCandidate) => {
    if (candidates.length >= limit) return;
    if (!ALLOWED_METHODS.has(c.method)) return;
    if (!ALLOWED_PROBE_KINDS.has(c.kind)) return;
    const key = `${c.method}::${c.url}::${c.kind}`;
    if (seenKey.has(key)) return;
    seenKey.add(key);
    candidates.push(c);
  };

  // 1. Exposed dotfiles / source maps / CORS / open-redirect flagged statically
  for (const f of staticFindings) {
    const bc = f.bugClass.toLowerCase();
    if (/dotfile|env-secret|source-map/.test(bc)) {
      const targetPath = bc.includes('source-map')
        ? '/assets/index.js.map'
        : bc.includes('git')
          ? '/.git/config'
          : '/.env';
      const url = safeJoinSameOrigin(baseOrigin, targetPath);
      if (url) {
        push({
          kind: 'dotfile-or-sourcemap',
          method: 'GET',
          url,
          sharedAssets: [`path:${targetPath}`],
          relatedFindingIds: [f.id],
          relatedBugClasses: [f.bugClass],
          chainHints: ['edge-perimeter-breach-fusion', 'database-exfiltration-fusion']
        });
      }
    }
    if (/cors/.test(bc)) {
      const resolved = resolveRouteForFinding(f, appContext, '/api');
      const targetPath = resolved.targetPath || '/';
      const url = safeJoinSameOrigin(baseOrigin, targetPath);
      if (url) {
        push({
          kind: 'cors-wildcard',
          method: 'OPTIONS',
          url,
          ...(resolved.routeKey ? { routeKey: resolved.routeKey } : {}),
          headers: {
            Origin: PROBE_ORIGIN,
            'Access-Control-Request-Method': 'GET'
          },
          sharedAssets: [`route:${targetPath}`],
          relatedFindingIds: [f.id],
          relatedBugClasses: [f.bugClass],
          chainHints: ['edge-perimeter-breach-fusion', 'billing-fraud-fusion', 'session-takeover-fusion']
        });
      }
    }
    if (/open-redirect|redirect/.test(bc)) {
      const resolved = resolveRouteForFinding(f, appContext, '/');
      const basePath = resolved.targetPath || '/';
      const paramMatch = /(?:\?|&)([A-Za-z_][A-Za-z0-9_]*)=/.exec(`${f.url ?? ''} ${f.evidence}`);
      const paramName = paramMatch?.[1] ?? 'next';
      const probePath = `${basePath}?${encodeURIComponent(paramName)}=${encodeURIComponent(REDIRECT_PROBE_TARGET)}`;
      const url = safeJoinSameOrigin(baseOrigin, probePath);
      if (url) {
        push({
          kind: 'open-redirect',
          method: 'GET',
          url,
          ...(resolved.routeKey ? { routeKey: resolved.routeKey } : {}),
          sharedAssets: [`route:${basePath}`],
          relatedFindingIds: [f.id],
          relatedBugClasses: [f.bugClass],
          chainHints: ['session-takeover-fusion', 'edge-perimeter-breach-fusion']
        });
      }
    }
    if (/rsc-closure-capture-leak|silent-pii-credential-overfetch|client-bundle|next-public-secret|env-secret-in-client/.test(bc)) {
      const resolved = resolveRouteForFinding(f, appContext, '/');
      const targetPath = resolved.targetPath || '/';
      const url = safeJoinSameOrigin(baseOrigin, targetPath);
      if (url) {
        const normFile = f.filePath ? f.filePath.replace(/\\/g, '/') : '';
        push({
          kind: 'bundle-or-rsc-hydration',
          method: 'GET',
          url,
          ...(resolved.routeKey ? { routeKey: resolved.routeKey } : {}),
          sharedAssets: [
            ...(normFile ? [`file:${normFile}`] : []),
            `route:${targetPath}`
          ],
          relatedFindingIds: [f.id],
          relatedBugClasses: [f.bugClass],
          chainHints: []
        });
      }
    }
    if (opts?.hasBolaTokens !== false && /schema-tenant-scope-omitted|idor|bola|tenant/.test(bc)) {
      const resolved = resolveRouteForFinding(f, appContext, '/api');
      const targetPath = resolved.targetPath || '/api';
      const url = safeJoinSameOrigin(baseOrigin, targetPath);
      if (url) {
        const normFile = f.filePath ? f.filePath.replace(/\\/g, '/') : '';
        deferredBolaCandidates.push({
          kind: 'bola-two-token-diff',
          method: 'GET',
          url,
          ...(resolved.routeKey ? { routeKey: resolved.routeKey } : {}),
          sharedAssets: [
            ...(normFile ? [`file:${normFile}`] : []),
            `route:${targetPath}`
          ],
          relatedFindingIds: [f.id],
          relatedBugClasses: [f.bugClass],
          chainHints: []
        });
      }
    }
  }

  // 2. Unguarded sibling or sensitive API/admin routes from ArcContext
  if (appContext) {
    const routePool = [
      ...appContext.unguardedSiblingRoutes,
      ...appContext.routes.filter((r) => !r.hasAuthGuard && r.isAdminOrSensitive)
    ];
    for (const r of routePool) {
      if (candidates.length >= limit) break;
      const cleanPath = sanitizeRoutePath(r.path);
      const url = safeJoinSameOrigin(baseOrigin, cleanPath);
      if (!url) continue;
      const normRouteFile = r.filePath.replace(/\\/g, '/');
      const related = staticFindings
        .filter((f) => f.filePath?.replace(/\\/g, '/') === normRouteFile)
        .map((f) => f.id);
      const relatedClasses = staticFindings
        .filter((f) => f.filePath?.replace(/\\/g, '/') === normRouteFile)
        .map((f) => f.bugClass);
      const v2RouteKey = (r as Partial<AppContextRouteV2>).routeKey;
      const routeKey = v2RouteKey ?? `${normRouteFile}::${r.method.toUpperCase()}::${r.path}`;
      push({
        kind: 'unguarded-route',
        method: 'GET',
        url,
        routeKey,
        sharedAssets: [`route:${cleanPath}`, `file:${normRouteFile}`],
        relatedFindingIds: related,
        relatedBugClasses: relatedClasses,
        chainHints: ['database-exfiltration-fusion', 'billing-fraud-fusion', 'hotspot-convergence-fusion']
      });
    }
  }

  // 3. Deferred BOLA candidates (queued only when authenticated tokens exist, strictly after real probes)
  for (const bolaCand of deferredBolaCandidates) {
    if (candidates.length >= limit) break;
    push(bolaCand);
  }

  return candidates;
}

export interface RunStaticLiveProbesOptions {
  baseUrl: string;
  fetcher?: typeof fetch;
  maxProbes?: number;
  timeoutMs?: number;
  /** Allowlisted preview bypass headers — strictly attached ONLY when parsed.origin === baseOrigin. */
  sameOriginBypassHeaders?: readonly PreviewBypassHeader[];
}

/**
 * Executes strictly read-only (GET/HEAD/OPTIONS), same-origin, bounded live
 * verification probes against a target URL or ephemeral staticDir preview.
 */
export async function runStaticLiveProbes(
  candidates: readonly LiveProbeCandidate[],
  opts: RunStaticLiveProbesOptions
): Promise<LiveProbeObservation[]> {
  let baseOrigin: string;
  try {
    baseOrigin = new URL(opts.baseUrl).origin;
  } catch {
    return [];
  }

  const fetchImpl = opts.fetcher ?? globalThis.fetch;
  if (typeof fetchImpl !== 'function') return [];

  const limit = Math.max(1, Math.min(MAX_PROBES_CAP, Math.floor(opts.maxProbes ?? DEFAULT_MAX_PROBES)));
  const timeoutMs = Math.max(250, Math.min(10000, Math.floor(opts.timeoutMs ?? DEFAULT_TIMEOUT_MS)));
  const observations: LiveProbeObservation[] = [];

  for (const candidate of candidates.slice(0, limit)) {
    if (!ALLOWED_METHODS.has(candidate.method)) {
      throw new Error(`Refused non-read-only live probe method "${candidate.method}".`);
    }
    if (!ALLOWED_PROBE_KINDS.has(candidate.kind)) {
      throw new Error(`Refused unsupported live probe kind "${String(candidate.kind)}".`);
    }
    let parsed: URL;
    try {
      parsed = new URL(candidate.url);
    } catch {
      continue;
    }
    if (parsed.origin !== baseOrigin) {
      throw new Error(`Refused cross-origin live probe target "${candidate.url}".`);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeoutMs);
    const sameOriginBypass = opts.sameOriginBypassHeaders
      ? getSameOriginBypassHeaders(parsed.toString(), baseOrigin, opts.sameOriginBypassHeaders)
      : null;
    const mergedHeaders =
      sameOriginBypass || candidate.headers
        ? { ...(sameOriginBypass ?? {}), ...(candidate.headers ?? {}) }
        : undefined;
    try {
      const res = await fetchImpl(parsed.toString(), {
        method: candidate.method,
        redirect: 'manual',
        headers: mergedHeaders,
        signal: controller.signal
      });
      const status = res.status;
      const contentType = (res.headers.get('content-type') ?? '').toLowerCase();

      let verified = false;
      let botGateHit = false;
      let inconclusive = false;
      let mitigatedByEdge = false;
      let summary = `HTTP ${status} returned from ${parsed.pathname}.`;

      let bodyText = '';
      if (candidate.method !== 'HEAD') {
        bodyText = await res.text().catch(() => '');
      }

      if (isBotGateChallenge(status, res.headers, bodyText.slice(0, 2048))) {
        botGateHit = true;
        summary = `UNKNOWN_BOT_GATE: WAF/Turnstile/rate-limit challenge (HTTP ${status}) on ${parsed.pathname}; probe halted without overwriting static confidence.`;
        observations.push({
          candidate,
          probeUrl: parsed.toString(),
          statusCode: status,
          verified: false,
          botGateHit: true,
          mitigatedByEdge: false,
          summary
        });
        // Stop further probing immediately on bot-gate challenge
        break;
      }

      if (candidate.kind === 'dotfile-or-sourcemap') {
        if (status === 200 && !contentType.includes('text/html')) {
          if (
            bodyText.length > 0 &&
            (/(?:^|\n)\s*[A-Z0-9_]{2,}=/.test(bodyText) ||
              bodyText.includes('"mappings"') ||
              bodyText.includes('[core]'))
          ) {
            verified = true;
            summary = `LIVE-CONFIRMED: sensitive artifact served publicly (HTTP 200, ${contentType || 'unknown'}).`;
          } else {
            inconclusive = true;
            summary = `INCONCLUSIVE: HTTP 200 returned without recognizable secret/sourcemap structure on ${parsed.pathname}.`;
          }
        } else if (status === 401 || status === 403 || status === 404) {
          mitigatedByEdge = true;
          summary = `Blocked at edge (HTTP ${status}) — static artifact exposure not reachable live.`;
        } else {
          inconclusive = true;
          summary = `INCONCLUSIVE: HTTP ${status} on ${parsed.pathname}.`;
        }
      } else if (candidate.kind === 'unguarded-route') {
        if (status === 200 && contentType.includes('application/json')) {
          verified = true;
          summary = `LIVE-CONFIRMED: unguarded endpoint responded HTTP 200 JSON without authentication.`;
        } else if (status === 401 || status === 403) {
          mitigatedByEdge = true;
          summary = `Protected at runtime (HTTP ${status}) — endpoint rejected unauthenticated probe.`;
        } else {
          inconclusive = true;
          summary = `INCONCLUSIVE: HTTP ${status} (${contentType || 'unknown'}) on ${parsed.pathname}.`;
        }
      } else if (candidate.kind === 'cors-wildcard') {
        const allowOrigin = res.headers.get('access-control-allow-origin') ?? '';
        const allowCreds = (res.headers.get('access-control-allow-credentials') ?? '').toLowerCase();
        if (allowOrigin === PROBE_ORIGIN || (allowOrigin === '*' && allowCreds === 'true')) {
          verified = true;
          summary = `LIVE-CONFIRMED: CORS allows untrusted origin "${allowOrigin}"${allowCreds === 'true' ? ' with credentials' : ''}.`;
        } else if (status === 401 || status === 403 || (!allowOrigin && status < 500)) {
          mitigatedByEdge = true;
          summary = `CORS reflection not reproduced live (HTTP ${status}).`;
        } else {
          inconclusive = true;
          summary = `INCONCLUSIVE: CORS probe received HTTP ${status}.`;
        }
      } else if (candidate.kind === 'open-redirect') {
        const location = res.headers.get('location') ?? '';
        if (status >= 300 && status < 400 && location.startsWith(REDIRECT_PROBE_TARGET)) {
          verified = true;
          summary = `LIVE-CONFIRMED: open redirect issued HTTP ${status} Location to external probe origin.`;
        } else if (status === 400 || status === 401 || status === 403) {
          mitigatedByEdge = true;
          summary = `Redirect blocked by server validation (HTTP ${status}).`;
        } else {
          inconclusive = true;
          summary = `INCONCLUSIVE: redirect probe received HTTP ${status}.`;
        }
      } else if (candidate.kind === 'runtime-mitigation-csp-reflection') {
        const csp = res.headers.get('content-security-policy') ?? '';
        if (csp.includes("'strict-dynamic'") && !csp.includes("'unsafe-eval'")) {
          mitigatedByEdge = true;
          summary = `Edge CSP Level 3 active on ${parsed.pathname}.`;
        } else {
          inconclusive = true;
          summary = `INCONCLUSIVE: runtime mitigation probe on ${parsed.pathname} (HTTP ${status}).`;
        }
      } else if (candidate.kind === 'bundle-or-rsc-hydration') {
        const isTruncated =
          (res.headers.get('x-prodweld-crawl-truncated') ?? '').toLowerCase() === 'true' ||
          status >= 500;
        const hasHydrationOrBundleMarker =
          bodyText.includes('self.__next_f') ||
          bodyText.includes('astro-island') ||
          bodyText.includes('__sveltekit') ||
          bodyText.includes('__remixContext') ||
          contentType.includes('javascript') ||
          contentType.includes('text/x-component');
        const hasLeakSignature =
          /(?:sk_live_[A-Za-z0-9]{12,}|AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC )?PRIVATE KEY-----|eyJhbGciOi[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}|"(?:passwordHash|ssn|secretKey|serviceRoleKey)"\s*:)/i.test(
            bodyText
          );
        if (status === 200 && hasLeakSignature) {
          verified = true;
          summary = `LIVE-CONFIRMED: secret/PII or RSC closure payload exposed in live bundle/hydration response on ${parsed.pathname}.`;
        } else if (isTruncated || !bodyText.trim()) {
          inconclusive = true;
          summary = `INCONCLUSIVE: partial, truncated, or empty hydration/bundle response on ${parsed.pathname} — refusing to fabricate BUILD-STRIPPED.`;
        } else if (
          status === 401 ||
          status === 403 ||
          status === 404 ||
          (status === 200 && hasHydrationOrBundleMarker && !hasLeakSignature)
        ) {
          mitigatedByEdge = true;
          summary = `BUILD-STRIPPED: static secret/PII capture not present or inaccessible in live bundle/RSC Flight output on ${parsed.pathname} (HTTP ${status}).`;
        } else {
          inconclusive = true;
          summary = `INCONCLUSIVE: hydration/bundle probe on ${parsed.pathname} returned HTTP ${status}.`;
        }
      } else if (candidate.kind === 'bola-two-token-diff') {
        // Unauthenticated single-request probes cannot confirm or rule out cross-tenant BOLA;
        // 401/403/404 merely reflects missing credentials rather than tenant ownership enforcement.
        // Definitive live BOLA confirmation requires authenticated 2-token differential testing (--bola).
        inconclusive = true;
        summary = `INCONCLUSIVE: unauthenticated probe on ${parsed.pathname} returned HTTP ${status}; authenticated 2-token BOLA differential (--bola) is required to confirm or rule out cross-tenant access.`;
      } else {
        inconclusive = true;
        summary = `INCONCLUSIVE: ${candidate.kind} probe returned HTTP ${status}.`;
      }

      observations.push({
        candidate,
        probeUrl: parsed.toString(),
        statusCode: status,
        verified,
        ...(botGateHit ? { botGateHit } : {}),
        ...(inconclusive ? { inconclusive } : {}),
        mitigatedByEdge,
        summary
      });
    } catch (err) {
      observations.push({
        candidate,
        probeUrl: parsed.toString(),
        verified: false,
        inconclusive: true,
        mitigatedByEdge: false,
        summary: `INCONCLUSIVE: Probe did not complete (${err instanceof Error ? err.message : String(err)})`
      });
    } finally {
      clearTimeout(timer);
    }
  }

  return observations;
}

function observationMatchesChain(
  obs: LiveProbeObservation,
  chain: CompoundExploitChain,
  chainFindingSet: ReadonlySet<string>,
  chainAssetSet: ReadonlySet<string>
): boolean {
  // 1. Direct finding overlap: relatedFindingIds ∩ chain.findingIds ≠ ∅
  if (obs.candidate.relatedFindingIds.some((id) => chainFindingSet.has(id))) {
    return true;
  }

  // 2. Explicit shared asset overlap: sharedAssets ∩ chain.sharedAssets ≠ ∅
  if (
    obs.candidate.sharedAssets &&
    obs.candidate.sharedAssets.length > 0 &&
    chainAssetSet.size > 0 &&
    obs.candidate.sharedAssets.some((asset) => chainAssetSet.has(asset))
  ) {
    return true;
  }

  // 3. routeKey matches an attackPath stage
  if (obs.candidate.routeKey && chain.attackPath?.stages) {
    const rk = obs.candidate.routeKey;
    const parts = rk.split('::');
    const rkFile = parts[0] ?? '';
    const rkPath = parts[2] ?? '';
    for (const stage of chain.attackPath.stages) {
      const target = stage.target?.trim() ?? '';
      const label = stage.label.trim();
      if (target === rk || label === rk) return true;
      if (rkPath && (target === rkPath || label === rkPath)) return true;
      if (rkFile && rkPath && target === `${rkFile}:${rkPath}`) return true;
    }
  }

  return false;
}

/**
 * Converts confirmed URL auditor findings (e.g. lazy-chunk / RSC Flight leak,
 * partial crawl INCONCLUSIVE, or 3-way BOLA differential leak) into strict
 * LiveProbeObservation entries without relying on broad chainHints.
 */
export function buildObservationsFromUrlFindings(
  urlFindings: readonly AuditFinding[]
): LiveProbeObservation[] {
  const out: LiveProbeObservation[] = [];
  for (const f of urlFindings) {
    const bc = f.bugClass.toLowerCase();
    const isHydrationOrBundle =
      bc === 'rsc-flight-secret-or-pii-leak' || bc === 'live-bundle-secret-leak';
    const isBola = bc === 'fuzz-auth-boundary-leak';
    if (!isHydrationOrBundle && !isBola) continue;

    let pathname = '/';
    if (f.url) {
      try {
        pathname = new URL(f.url).pathname || '/';
      } catch {
        pathname = f.url.startsWith('/') ? f.url : '/';
      }
    }
    const normFile = f.filePath ? f.filePath.replace(/\\/g, '/') : '';
    const sharedAssets = [
      `route:${pathname}`,
      ...(normFile ? [`file:${normFile}`] : [])
    ];
    const findingMeta = f as AuditFinding & { crawlStatus?: string; truncated?: boolean };
    const isInconclusive =
      findingMeta.crawlStatus === 'INCONCLUSIVE' ||
      findingMeta.truncated === true ||
      /\bINCONCLUSIVE\b/i.test(`${f.title} ${f.evidence}`);

    const candidate: LiveProbeCandidate = {
      kind: isBola ? 'bola-two-token-diff' : 'bundle-or-rsc-hydration',
      method: 'GET',
      url: f.url ?? `https://target.invalid${pathname}`,
      sharedAssets,
      relatedFindingIds: [f.id],
      relatedBugClasses: [f.bugClass],
      chainHints: []
    };

    if (isInconclusive) {
      out.push({
        candidate,
        probeUrl: candidate.url,
        verified: false,
        inconclusive: true,
        mitigatedByEdge: false,
        summary: `INCONCLUSIVE: ${f.title}`
      });
    } else {
      out.push({
        candidate,
        probeUrl: candidate.url,
        statusCode: 200,
        verified: true,
        mitigatedByEdge: false,
        summary: `LIVE-CONFIRMED: ${f.title}`
      });
    }
  }
  return out;
}

/**
 * Attaches empirical live verification outcomes onto strictly matching WeldChain entries.
 * Precedence: LIVE-CONFIRMED > UNKNOWN_BOT_GATE (never overwrites!) > INCONCLUSIVE > EDGE-MITIGATED.
 */
export function attachLiveProofToChains(
  chains: CompoundExploitChain[],
  observations: readonly LiveProbeObservation[],
  urlFindings?: readonly AuditFinding[]
): CompoundExploitChain[] {
  const allObservations =
    urlFindings && urlFindings.length > 0
      ? [...observations, ...buildObservationsFromUrlFindings(urlFindings)]
      : observations;
  if (chains.length === 0 || allObservations.length === 0) return chains;

  for (const chain of chains as CompoundExploitChainV4[]) {
    const chainFindingSet = new Set(chain.findingIds);
    const chainAssetSet = new Set(chain.sharedAssets ?? []);
    const matching = allObservations.filter((obs) =>
      observationMatchesChain(obs, chain, chainFindingSet, chainAssetSet)
    );
    if (matching.length === 0) continue;

    // Enforce precedence: LIVE-CONFIRMED > UNKNOWN_BOT_GATE > INCONCLUSIVE > EDGE-MITIGATED
    const best =
      matching.find((m) => m.verified) ??
      matching.find((m) => m.botGateHit) ??
      matching.find((m) => m.inconclusive) ??
      matching.find((m) => m.mitigatedByEdge);
    if (!best) continue;

    if (best.verified) {
      const liveProof: CompoundChainLiveProof = {
        verified: true,
        ...(best.statusCode !== undefined ? { statusCode: best.statusCode } : {}),
        probeUrl: best.probeUrl,
        summary: best.summary
      };
      chain.liveProof = liveProof;
      chain.confidence = 'PROVEN';
      chain.verificationBasis = 'LIVE_VERIFIED';
      chain.confidenceScore = Math.max(chain.confidenceScore ?? 0, 98);
      chain.confidenceRationale = `PROVEN (${chain.confidenceScore}/100): empirically verified live via read-only probe (${best.statusCode ?? 'HTTP'} at ${best.probeUrl}).`;
      if (chain.attackPath) {
        const entry = chain.attackPath.stages.find((st) => st.role === 'entry');
        if (entry) entry.status = 'verified';
      }
      if (!chain.appImpactSummary.includes('LIVE-CONFIRMED')) {
        chain.appImpactSummary = `${chain.appImpactSummary} LIVE-CONFIRMED: ${best.summary}`;
      }
    } else if (best.botGateHit) {
      // UNKNOWN_BOT_GATE never overwrites static confidence or verificationBasis!
      chain.liveProof = {
        verified: false,
        ...(best.statusCode !== undefined ? { statusCode: best.statusCode } : {}),
        probeUrl: best.probeUrl,
        summary: best.summary
      };
    } else if (best.inconclusive) {
      // INCONCLUSIVE never overwrites static confidence or verificationBasis!
      chain.liveProof = {
        verified: false,
        ...(best.statusCode !== undefined ? { statusCode: best.statusCode } : {}),
        probeUrl: best.probeUrl,
        summary: best.summary
      };
    } else if (best.mitigatedByEdge) {
      const liveProof: CompoundChainLiveProof = {
        verified: false,
        ...(best.statusCode !== undefined ? { statusCode: best.statusCode } : {}),
        probeUrl: best.probeUrl,
        summary: best.summary,
        mitigatedByEdge: true
      };
      chain.liveProof = liveProof;
      chain.confidence = 'HYPOTHESIS';
      chain.verificationBasis = 'EDGE_MITIGATED';
      chain.confidenceScore = Math.min(chain.confidenceScore ?? 55, 48);
      chain.confidenceRationale = `HYPOTHESIS (${chain.confidenceScore}/100): blocked/mitigated at edge (${best.statusCode ?? 'HTTP'}) during live probe.`;
      if (chain.attackPath) {
        const guard = chain.attackPath.stages.find((st) => st.role === 'guard');
        if (guard) guard.status = 'mitigated';
      }
      if (!chain.appImpactSummary.includes('Edge-mitigated') && !chain.appImpactSummary.includes('BUILD-STRIPPED')) {
        const prefix = best.summary.startsWith('BUILD-STRIPPED') ? 'BUILD-STRIPPED' : 'Edge-mitigated';
        chain.appImpactSummary = `${chain.appImpactSummary} ${prefix}: ${best.summary}`;
      }
    }
  }

  return chains;
}
