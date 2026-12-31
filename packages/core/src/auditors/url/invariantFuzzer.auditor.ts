import fs from 'node:fs';
import { parseUrlSafe } from '../../analysis/urlParseSafe.js';
import {
  buildSameOriginDiffHeaders,
  DIFF_AUTH_LEAK_BUG_CLASS,
  runGuestVsAuthDifferentialProbe,
  runTenantBolaDiffProbe,
  type BolaReadOnlyQueryTarget,
  type GuestAuthDiffResponse
} from './invariantFuzzerDiff.js';
import type {
  AuditFinding,
  AuditorRunOutput,
  PlaywrightCdpSessionLike,
  ProdWeldUrlAuditor,
  UrlAuditContext
} from '../../types.js';

const DEFAULT_SEED = 'prodweld-default-seed';
const DEFAULT_MAX_STEPS = 17;
const DEFAULT_MAX_DURATION_MS = 12_000;

export const XSS_POLYGLOT_MATRIX: readonly string[] = [
  '<iframe srcdoc="<script>window.__pwXss=1</script>"></iframe>',
  '<svg><desc><![CDATA[</desc><script>window.__pwXss=1</script>]]></svg>',
  '<math><mtext></mtext><mglyph><style></style></mglyph></math>',
  '%253Cscript%253Ewindow.__pwXss%253D1%253C%252Fscript%253E',
  '&#x3c;svg/onload=window.__pwXss=1&#x3e;'
];
const DEFAULT_MAX_HEAP_GROWTH_MB = 32;
const DEFAULT_MAX_DOM_NODE_GROWTH = 400;
const DEFAULT_MAX_LISTENER_GROWTH = 100;

const OPEN_REDIRECT_HOST = 'untrusted-redirect-target.invalid';
const OPEN_REDIRECT_URL = `https://${OPEN_REDIRECT_HOST}`;

const DESTRUCTIVE_CONTROL_RE =
  /\b(?:delete|remove|destroy|drop|purge|reset|revoke|cancel|logout|log\s*out|sign\s*out|submit|send|save|create|update|run|execute|trigger|pay|buy|purchase|charge|checkout|subscribe|unsubscribe|publish|deploy|transfer|withdraw|archive|confirm|approve|reject|ban|block|billing)\b/i;

const ERROR_BOUNDARY_TEXT_RE =
  /(?:something went wrong|unexpected application error|unhandled runtime error|error boundary|chunkloaderror|loading chunk \d+ failed|hydration failed|cannot read propert(?:y|ies) of (?:undefined|null)|react error #\d+)/i;

const IGNORED_URL_PROTOCOLS = new Set(['data:', 'blob:', 'about:', 'javascript:', 'chrome-extension:', 'filesystem:']);

export type ChaosStepKind =
  | 'query-unicode-malformed'
  | 'hash-malformed'
  | 'query-boundary-empty'
  | 'query-long-diacritic'
  | 'query-proto-pollution'
  | 'query-open-redirect'
  | 'stale-query-hash-combo'
  | 'query-fragment-xss-probe'
  | 'double-click-safe-control'
  | 'polyglot-xss-matrix'
  | 'rapid-burst-10x-control'
  | 'round-trip-a-b-a'
  | 'history-churn'
  | 'transient-503-same-origin'
  | 'brief-offline-drop'
  | 'cpu-throttle-4x';

export interface ChaosStep {
  id: string;
  kind: ChaosStepKind;
  label: string;
  relativeUrl?: string;
  controlIndex?: number;
}

export interface InvariantFuzzOptions {
  seed?: string;
  maxSteps?: number;
  maxDurationMs?: number;
  maxHeapGrowthMb?: number;
  maxDomNodeGrowth?: number;
  maxListenerGrowth?: number;
  guestFetch?: (url: string) => Promise<GuestAuthDiffResponse>;
  authFetch?: (url: string) => Promise<GuestAuthDiffResponse>;
}

interface ResourceSample {
  heapBytes: number;
  domNodes: number;
  listenerCount?: number;
}

interface SafeControlCandidate {
  selector: string;
  label: string;
}

interface InvariantProbeSnapshot {
  protoPolluted: boolean;
  errorBoundaryDetected: boolean;
  errorBoundarySnippet: string;
  cspViolations: string[];
}

const BASE_CHAOS_CATALOG: readonly ChaosStep[] = [
  {
    id: 'query-unicode-malformed',
    kind: 'query-unicode-malformed',
    label: 'query-unicode-malformed',
    relativeUrl: '?q=%E0%A4%A&lang=es%C3%A9&n=99999999999999999999&__fuzz=1'
  },
  {
    id: 'hash-malformed',
    kind: 'hash-malformed',
    label: 'hash-malformed',
    relativeUrl: '#/view?k=v&%ZZ'
  },
  {
    id: 'query-boundary-empty',
    kind: 'query-boundary-empty',
    label: 'query-boundary-empty',
    relativeUrl: '?q=&page=-1&limit=0&sort=__invalid__&__fuzz=2'
  },
  {
    id: 'query-long-diacritic',
    kind: 'query-long-diacritic',
    label: 'query-long-diacritic',
    relativeUrl: '?q=caf%C3%A9%20na%C3%AFve%20%E4%B8%AD%E6%96%87&dir=rtl&__fuzz=3'
  },
  {
    id: 'query-proto-pollution',
    kind: 'query-proto-pollution',
    label: 'query-proto-pollution',
    relativeUrl: '?__proto__[polluted]=1&constructor[prototype][polluted]=1'
  },
  {
    id: 'query-open-redirect',
    kind: 'query-open-redirect',
    label: 'query-open-redirect',
    relativeUrl: `?redirect=${OPEN_REDIRECT_URL}&next=${OPEN_REDIRECT_URL}`
  },
  {
    id: 'stale-query-hash-combo',
    kind: 'stale-query-hash-combo',
    label: 'stale-query-hash-combo',
    relativeUrl: '/?stale=1&lang=es#/route'
  },
  {
    id: 'query-fragment-xss-probe',
    kind: 'query-fragment-xss-probe',
    label: 'query-fragment-xss-probe',
    relativeUrl: '?search=%3Cimg%20src%3Dx%3E&tab=..%2F..%2Fetc&__fuzz=4'
  },
  {
    id: 'polyglot-xss-matrix',
    kind: 'polyglot-xss-matrix',
    label: 'polyglot-xss-matrix'
  },
  {
    id: 'rapid-burst-10x-control',
    kind: 'rapid-burst-10x-control',
    label: 'rapid-burst-10x-control',
    controlIndex: 0
  },
  {
    id: 'round-trip-a-b-a',
    kind: 'round-trip-a-b-a',
    label: 'round-trip-a-b-a',
    controlIndex: 0
  },
  {
    id: 'double-click-safe-control-0',
    kind: 'double-click-safe-control',
    label: 'double-click-safe-control-0',
    controlIndex: 0
  },
  {
    id: 'double-click-safe-control-1',
    kind: 'double-click-safe-control',
    label: 'double-click-safe-control-1',
    controlIndex: 1
  },
  {
    id: 'history-churn',
    kind: 'history-churn',
    label: 'history-churn'
  },
  {
    id: 'transient-503-same-origin',
    kind: 'transient-503-same-origin',
    label: 'transient-503-same-origin'
  },
  {
    id: 'brief-offline-drop',
    kind: 'brief-offline-drop',
    label: 'brief-offline-drop'
  },
  {
    id: 'cpu-throttle-4x',
    kind: 'cpu-throttle-4x',
    label: 'cpu-throttle-4x'
  }
];

/**
 * FNV-1a 32-bit hash to map arbitrary string seeds deterministically into uint32 space.
 */
export function hashSeedToUint32(seed: string): number {
  let h = 0x811c9dc5;
  for (let i = 0; i < seed.length; i++) {
    h ^= seed.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return h >>> 0;
}

/**
 * Mulberry32 deterministic PRNG returning floats in [0, 1).
 */
export function mulberry32(seedInt: number): () => number {
  let a = seedInt >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/**
 * Builds a deterministic, seed-shuffled chaos execution plan capped by maxSteps.
 */
export function buildSeededChaosPlan(seed: string, maxSteps = DEFAULT_MAX_STEPS): ChaosStep[] {
  const normalizedSeed = seed.trim() || DEFAULT_SEED;
  const limit = Math.max(0, Math.floor(maxSteps));
  if (limit === 0) return [];

  const rng = mulberry32(hashSeedToUint32(normalizedSeed));
  const pool: ChaosStep[] = BASE_CHAOS_CATALOG.map((step) => ({ ...step }));

  for (let i = pool.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    const tmp = pool[i]!;
    pool[i] = pool[j]!;
    pool[j] = tmp;
  }

  return pool.slice(0, limit);
}

function normalizeAllowedOrigins(rawList: readonly string[] | undefined): Set<string> {
  const origins = new Set<string>();
  if (!rawList) return origins;
  for (const entry of rawList) {
    const trimmed = entry.trim();
    if (!trimmed) continue;
    const direct = parseUrlSafe(trimmed);
    if (direct && (direct.protocol === 'http:' || direct.protocol === 'https:')) {
      origins.add(direct.origin);
      continue;
    }
    const httpsParsed = parseUrlSafe(`https://${trimmed}`);
    if (httpsParsed) origins.add(httpsParsed.origin);
    const httpParsed = parseUrlSafe(`http://${trimmed}`);
    if (httpParsed) origins.add(httpParsed.origin);
  }
  return origins;
}

function buildSameOriginTarget(baseUrl: string, baseOrigin: string, relativeUrl: string): string | null {
  const parsed = parseUrlSafe(relativeUrl, baseUrl);
  if (!parsed) return null;
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return null;
  if (parsed.origin !== baseOrigin) return null;
  return parsed.toString();
}

function formatReplayEvidence(seed: string, steps: readonly string[], detail: string): string {
  const stepList = steps.map((s, idx) => `${idx + 1}:${s}`).join(', ');
  return `${detail} | seed=${seed} | steps=[${stepList}]`;
}

function isExpectedSyntheticNetworkNoise(message: string, during503: boolean, duringOffline: boolean): boolean {
  if (during503 && /status of 503|503\s*\(?service unavailable\)?/i.test(message)) {
    return true;
  }
  if (duringOffline && /ERR_INTERNET_DISCONNECTED|Failed to fetch|NetworkError|offline/i.test(message)) {
    return true;
  }
  return false;
}

const INSTALL_CSP_HOOK_SCRIPT = `(() => {
  try {
    if (!Array.isArray(window.__pwFuzzCspViolations)) {
      window.__pwFuzzCspViolations = [];
    }
    if (!window.__pwFuzzCspListenerInstalled) {
      window.__pwFuzzCspListenerInstalled = true;
      window.addEventListener('securitypolicyviolation', (ev) => {
        try {
          const directive = ev.effectiveDirective || ev.violatedDirective || 'unknown-directive';
          const blocked = ev.blockedURI || 'inline';
          window.__pwFuzzCspViolations.push(directive + ' blocked ' + blocked);
        } catch {}
      });
    }
  } catch {}
})()`;

const INSPECT_INVARIANTS_SCRIPT = `(() => {
  let protoPolluted = false;
  try {
    protoPolluted = ({}).polluted === '1' || Object.prototype.polluted === '1';
  } catch {}

  let errorBoundaryDetected = false;
  let errorBoundarySnippet = '';
  try {
    const boundaryEl = document.querySelector('[data-error-boundary], .error-boundary, #__next_error__, #nextjs__container_errors_label');
    const bodyText = document.body && document.body.innerText ? document.body.innerText.replace(/\\s+/g, ' ').trim() : '';
    const re = new RegExp(${JSON.stringify(ERROR_BOUNDARY_TEXT_RE.source)}, 'i');
    const m = re.exec(bodyText);
    if (boundaryEl) {
      errorBoundaryDetected = true;
      errorBoundarySnippet = (boundaryEl.textContent || bodyText || 'error boundary element').replace(/\\s+/g, ' ').trim().slice(0, 140);
    } else if (m) {
      errorBoundaryDetected = true;
      errorBoundarySnippet = bodyText.slice(Math.max(0, m.index - 20), m.index + 120);
    }
  } catch {}

  let cspViolations = [];
  try {
    if (Array.isArray(window.__pwFuzzCspViolations)) {
      cspViolations = window.__pwFuzzCspViolations.splice(0, window.__pwFuzzCspViolations.length);
    }
  } catch {}

  return { protoPolluted, errorBoundaryDetected, errorBoundarySnippet, cspViolations };
})()`;

export const DISCOVER_FUZZ_CONTROLS_SCRIPT = `(() => {
  const out = [];
  const candidates = document.querySelectorAll('button, [role="button"], [role="tab"], [aria-expanded]');
  let idx = 0;
  for (const el of candidates) {
    if (out.length >= 6) break;
    if (el.hasAttribute('data-prodweld-ignore')) continue;
    const tag = el.tagName.toLowerCase();
    if (tag === 'a') {
      const href = (el.getAttribute('href') || '').trim();
      if (
        /^https?:\\/\\//i.test(href) ||
        /^\\/\\//.test(href) ||
        /^mailto:/i.test(href) ||
        /^tel:/i.test(href) ||
        /^javascript:/i.test(href) ||
        /(?:logout|log-out|signout|sign-out|delete|remove|cancel|destroy|reset|revoke|unsubscribe|checkout|billing|pay)/i.test(href)
      ) continue;
    }
    if (tag === 'button') {
      const btnType = (el.getAttribute('type') || '').toLowerCase();
      if (btnType === 'submit' || btnType === 'reset') continue;
      if (!btnType && el.closest('form')) continue;
      if (el.disabled) continue;
    }
    if (el.getAttribute('aria-disabled') === 'true') continue;
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || st.opacity === '0') continue;
    const r = el.getBoundingClientRect();
    if (r.width < 4 || r.height < 4) continue;
    const label = (
      el.getAttribute('aria-label') ||
      el.textContent ||
      el.getAttribute('title') ||
      el.id ||
      tag
    ).replace(/\\s+/g, ' ').trim().slice(0, 60);
    const marker = 'pw-fuzz-ctrl-' + idx;
    el.setAttribute('data-pw-fuzz-id', marker);
    out.push({ selector: '[data-pw-fuzz-id="' + marker + '"]', label });
    idx++;
  }
  return out;
})()`;

const SAMPLE_DOM_RESOURCES_SCRIPT = `(() => {
  let heapBytes = 0;
  try {
    const mem = performance && performance.memory ? performance.memory.usedJSHeapSize : 0;
    heapBytes = typeof mem === 'number' && Number.isFinite(mem) ? mem : 0;
  } catch {}
  let domNodes = 0;
  try {
    domNodes = document.querySelectorAll('*').length;
  } catch {}
  let listenerCount = undefined;
  try {
    if (typeof window.getEventListeners === 'function') {
      const map = window.getEventListeners(window);
      let total = 0;
      if (map && typeof map === 'object') {
        for (const key of Object.keys(map)) {
          const arr = map[key];
          if (Array.isArray(arr)) total += arr.length;
        }
      }
      listenerCount = total;
    }
  } catch {}
  return { heapBytes, domNodes, listenerCount };
})()`;

async function sampleResources(
  ctx: UrlAuditContext,
  cdp?: PlaywrightCdpSessionLike
): Promise<ResourceSample> {
  let cdpHeapBytes = 0;
  let cdpDomNodes = 0;
  let cdpListenerCount: number | undefined;

  if (cdp) {
    await cdp.send('HeapProfiler.collectGarbage').catch(() => {});
    try {
      const metricsRes = (await cdp.send('Performance.getMetrics')) as {
        metrics?: Array<{ name: string; value: number }>;
      };
      const heapMetric = metricsRes?.metrics?.find((m) => m.name === 'JSHeapUsedSize');
      if (heapMetric && Number.isFinite(heapMetric.value)) {
        cdpHeapBytes = heapMetric.value;
      }
      const nodesMetric = metricsRes?.metrics?.find((m) => m.name === 'Nodes');
      if (nodesMetric && Number.isFinite(nodesMetric.value)) {
        cdpDomNodes = nodesMetric.value;
      }
    } catch {
      // Fallback to DOM evaluation below.
    }

    try {
      const evalRes = (await cdp.send('Runtime.evaluate', { expression: 'window' })) as {
        result?: { objectId?: string };
      };
      const objectId = evalRes?.result?.objectId;
      if (objectId) {
        const listenersRes = (await cdp.send('DOMDebugger.getEventListeners', { objectId })) as {
          listeners?: unknown[];
        };
        if (Array.isArray(listenersRes?.listeners)) {
          cdpListenerCount = listenersRes.listeners.length;
        }
      }
    } catch {
      // Optional CDP domain; ignore when unavailable.
    }
  }

  let domSample: ResourceSample = { heapBytes: 0, domNodes: 0 };
  try {
    const raw = await ctx.page.evaluate<ResourceSample | null>(SAMPLE_DOM_RESOURCES_SCRIPT);
    if (raw && typeof raw === 'object') {
      domSample = {
        heapBytes: typeof raw.heapBytes === 'number' && Number.isFinite(raw.heapBytes) ? raw.heapBytes : 0,
        domNodes: typeof raw.domNodes === 'number' && Number.isFinite(raw.domNodes) ? raw.domNodes : 0,
        ...(typeof raw.listenerCount === 'number' && Number.isFinite(raw.listenerCount)
          ? { listenerCount: raw.listenerCount }
          : {})
      };
    }
  } catch {
    // Keep zeroed fallback if page context is unavailable.
  }

  const listenerCount = cdpListenerCount ?? domSample.listenerCount;
  return {
    heapBytes: cdpHeapBytes > 0 ? cdpHeapBytes : domSample.heapBytes,
    domNodes: Math.max(cdpDomNodes, domSample.domNodes),
    ...(listenerCount !== undefined ? { listenerCount } : {})
  };
}

async function performDiffFetch(url: string, cookieHeader?: string): Promise<GuestAuthDiffResponse> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 5_000);
  try {
    const res = await fetch(url, {
      method: 'GET',
      redirect: 'manual',
      signal: controller.signal,
      headers: cookieHeader ? { Cookie: cookieHeader } : {}
    });
    const contentType = res.headers.get('content-type') ?? '';
    const body = res.status === 200 ? (await res.text()).slice(0, 64_000) : '';
    return { status: res.status, contentType, body };
  } finally {
    clearTimeout(timer);
  }
}

export function buildCookieHeaderFromStorageState(
  storageStatePath: string,
  targetUrl: string,
  nowSec = Date.now() / 1000
): string | undefined {
  try {
    if (!fs.existsSync(storageStatePath)) return undefined;
    const raw = JSON.parse(fs.readFileSync(storageStatePath, 'utf8')) as {
      cookies?: Array<{
        name?: string;
        value?: string;
        domain?: string;
        path?: string;
        secure?: boolean;
        expires?: number;
      }>;
    };
    if (!Array.isArray(raw.cookies) || raw.cookies.length === 0) return undefined;
    const parsedTarget = new URL(targetUrl);
    const targetHost = parsedTarget.hostname.toLowerCase();
    const targetProtocol = parsedTarget.protocol;
    const targetPathname = parsedTarget.pathname || '/';
    const pairs: string[] = [];
    for (const c of raw.cookies) {
      if (!c || typeof c.name !== 'string' || typeof c.value !== 'string') continue;
      if (c.name.trim().length === 0) continue;

      const rawDomain = typeof c.domain === 'string' ? c.domain.trim() : '';
      if (!rawDomain) continue;
      const dom = rawDomain.replace(/^\.+/, '').toLowerCase();
      if (!dom) continue;
      if (targetHost !== dom && !targetHost.endsWith(`.${dom}`)) continue;

      if (c.secure === true && targetProtocol !== 'https:') continue;

      if (
        typeof c.expires === 'number' &&
        Number.isFinite(c.expires) &&
        c.expires > 0 &&
        c.expires <= nowSec
      ) {
        continue;
      }

      if (typeof c.path === 'string' && c.path.length > 0) {
        const cookiePath = c.path;
        const matchesPath =
          targetPathname === cookiePath ||
          (cookiePath.endsWith('/')
            ? targetPathname.startsWith(cookiePath)
            : targetPathname.startsWith(`${cookiePath}/`));
        if (!matchesPath) continue;
      }

      pairs.push(`${c.name}=${c.value}`);
    }
    return pairs.length > 0 ? pairs.join('; ') : undefined;
  } catch {
    return undefined;
  }
}

function normalizeRouteForComparison(raw: string, base?: string): string | null {
  const parsed = parseUrlSafe(raw, base);
  if (!parsed || (parsed.protocol !== 'http:' && parsed.protocol !== 'https:')) return null;
  const pathname =
    parsed.pathname.length > 1 ? parsed.pathname.replace(/\/+$/, '') : parsed.pathname || '/';
  return `${parsed.origin.toLowerCase()}${pathname}${parsed.search}`;
}

function shouldRunAllRoutesDiffProbe(
  currentUrl: string,
  allRoutes: readonly string[] | undefined
): boolean {
  if (!allRoutes || allRoutes.length <= 1) return true;
  const primaryRaw = allRoutes[0]?.trim();
  if (!primaryRaw) return true;
  const currentNorm = normalizeRouteForComparison(currentUrl);
  const primaryNorm = normalizeRouteForComparison(primaryRaw, currentUrl);
  if (!currentNorm || !primaryNorm) return true;
  return currentNorm === primaryNorm;
}

function isOpenRedirected(currentUrl: string): boolean {
  const parsed = parseUrlSafe(currentUrl);
  if (!parsed) return false;
  return parsed.hostname.toLowerCase() === OPEN_REDIRECT_HOST;
}

export async function runInvariantFuzzSuite(
  ctx: UrlAuditContext,
  opts?: InvariantFuzzOptions
): Promise<AuditorRunOutput> {
  const seed = opts?.seed?.trim() || ctx.fuzzSeed?.trim() || DEFAULT_SEED;
  const maxSteps = Math.max(1, Math.floor(opts?.maxSteps ?? DEFAULT_MAX_STEPS));
  const maxDurationMs = Math.max(500, Math.floor(opts?.maxDurationMs ?? DEFAULT_MAX_DURATION_MS));
  const maxHeapGrowthMb = Math.max(1, opts?.maxHeapGrowthMb ?? DEFAULT_MAX_HEAP_GROWTH_MB);
  const maxDomNodeGrowth = Math.max(1, opts?.maxDomNodeGrowth ?? DEFAULT_MAX_DOM_NODE_GROWTH);
  const maxListenerGrowth = Math.max(1, opts?.maxListenerGrowth ?? DEFAULT_MAX_LISTENER_GROWTH);

  const baseUrlParsed = parseUrlSafe(ctx.url);
  if (!baseUrlParsed || (baseUrlParsed.protocol !== 'http:' && baseUrlParsed.protocol !== 'https:')) {
    return {
      status: 'SKIP_WITH_REASON',
      checksEvaluated: 0,
      skipReason: `Invariant fuzzer requires an http/https target URL (got "${ctx.url}").`,
      findings: []
    };
  }

  const baseUrl = baseUrlParsed.toString();
  const baseOrigin = baseUrlParsed.origin;
  const allowedOrigins = normalizeAllowedOrigins(ctx.capabilities?.allowedExternalOrigins);

  const plan = buildSeededChaosPlan(seed, maxSteps);
  const executedSteps: string[] = [];
  const findings: AuditFinding[] = [];
  const seenFindingKeys = new Set<string>();
  const startedAt = Date.now();

  let during503 = false;
  let duringOffline = false;
  let checksEvaluated = 0;

  const pushUniqueFinding = (
    dedupeKey: string,
    finding: Omit<AuditFinding, 'id' | 'auditorId' | 'fuzzSeed' | 'fuzzSteps' | 'evidence'> & { evidenceDetail: string },
    stepsSnapshot: readonly string[] = executedSteps
  ): void => {
    if (seenFindingKeys.has(dedupeKey)) return;
    seenFindingKeys.add(dedupeKey);
    const stepsCopy = [...stepsSnapshot];
    findings.push({
      id: `fuzz-${findings.length}-${finding.bugClass}`,
      auditorId: 'invariant-fuzzer',
      bugClass: finding.bugClass,
      severity: finding.severity,
      title: finding.title,
      detail: finding.detail,
      evidence: formatReplayEvidence(seed, stepsCopy, finding.evidenceDetail),
      url: finding.url ?? ctx.url,
      recommendation: finding.recommendation,
      fuzzSeed: seed,
      fuzzSteps: stepsCopy
    });
  };

  const inspectAndDrainInvariants = async (contextLabel: string): Promise<void> => {
    checksEvaluated++;
    let snapshot: InvariantProbeSnapshot | null = null;
    try {
      snapshot = await ctx.page.evaluate<InvariantProbeSnapshot | null>(INSPECT_INVARIANTS_SCRIPT);
    } catch {
      return;
    }
    if (!snapshot || typeof snapshot !== 'object') return;

    if (snapshot.protoPolluted) {
      pushUniqueFinding('proto-pollution', {
        bugClass: 'fuzz-uncaught-runtime-crash',
        severity: 'P0',
        title: 'Query parameters polluted Object.prototype during fuzzing',
        detail:
          'Parsing untrusted query parameters mutated Object.prototype.polluted to "1", exposing the application to prototype pollution and privilege bypasses.',
        evidenceDetail: `Object.prototype.polluted === "1" after ${contextLabel}`,
        recommendation:
          'Use Object.create(null) or Map for dynamic query/key dictionaries and reject __proto__, constructor, and prototype keys.'
      });
    }

    if (snapshot.errorBoundaryDetected) {
      pushUniqueFinding(`error-boundary::${snapshot.errorBoundarySnippet.slice(0, 60)}`, {
        bugClass: 'fuzz-uncaught-runtime-crash',
        severity: 'P0',
        title: 'Error boundary or fatal runtime fallback rendered during chaos fuzzing',
        detail: 'A seeded chaos step pushed the UI into an error boundary or fatal runtime crash state.',
        evidenceDetail: `errorBoundary="${snapshot.errorBoundarySnippet.slice(0, 140)}" during ${contextLabel}`,
        recommendation:
          'Validate and sanitize query/hash/route parameters and guard async rendering against malformed inputs and transient network failures.'
      });
    }

    if (Array.isArray(snapshot.cspViolations)) {
      for (const violation of snapshot.cspViolations) {
        const clean = String(violation).trim();
        if (!clean) continue;
        pushUniqueFinding(`csp::${clean}`, {
          bugClass: 'fuzz-csp-violation',
          severity: 'P1',
          title: `Content Security Policy violation during fuzzing: ${clean.slice(0, 80)}`,
          detail: 'A securitypolicyviolation event fired while executing seeded chaos probes.',
          evidenceDetail: `securitypolicyviolation: ${clean.slice(0, 180)}`,
          recommendation:
            'Eliminate blocked inline scripts/styles or unauthorized origins, or align the CSP policy with intended first-party assets.'
        });
      }
    }
  };

  const onPageError = (err: unknown) => {
    const msg = err instanceof Error ? err.message : String(err);
    pushUniqueFinding(`pageerror::${msg.slice(0, 100)}`, {
      bugClass: 'fuzz-uncaught-runtime-crash',
      severity: 'P0',
      title: `Uncaught runtime exception during chaos fuzzing: ${msg.slice(0, 80)}`,
      detail: 'An unhandled pageerror exception escaped application error handling while executing seeded fuzz probes.',
      evidenceDetail: `pageerror: ${msg.slice(0, 200)}`,
      recommendation:
        'Wrap route/query decoding, event handlers, and async fetches with strict input validation and safe error boundaries.'
    });
  };

  const onConsole = (msg: { type?: () => string; text?: () => string } | null | undefined) => {
    if (!msg) return;
    const type = typeof msg.type === 'function' ? msg.type() : '';
    if (type !== 'error') return;
    const text = typeof msg.text === 'function' ? msg.text() : String(msg);
    if (isExpectedSyntheticNetworkNoise(text, during503, duringOffline)) return;
    pushUniqueFinding(`console-error::${text.slice(0, 100)}`, {
      bugClass: 'fuzz-uncaught-runtime-crash',
      severity: 'P1',
      title: `Console error emitted during chaos fuzzing: ${text.slice(0, 80)}`,
      detail: 'The application logged an unexpected console.error while executing seeded fuzz probes.',
      evidenceDetail: `console.error: ${text.slice(0, 200)}`,
      recommendation: 'Handle malformed inputs, cancelled requests, and transient errors cleanly without emitting runtime errors.'
    });
  };

  const onRequest = (req: { url?: () => string } | null | undefined) => {
    if (!req || typeof req.url !== 'function') return;
    const reqUrl = req.url();
    const parsed = parseUrlSafe(reqUrl);
    if (!parsed) return;
    if (IGNORED_URL_PROTOCOLS.has(parsed.protocol)) return;
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return;
    if (parsed.origin === baseOrigin) return;
    if (allowedOrigins.has(parsed.origin)) return;

    pushUniqueFinding(`third-party::${parsed.origin}`, {
      bugClass: 'fuzz-unexpected-third-party-request',
      severity: 'P1',
      title: `Unexpected third-party request to ${parsed.origin} during fuzzing`,
      detail:
        'Executing seeded chaos probes triggered an outbound HTTP/HTTPS request to an origin outside the target origin and allowedExternalOrigins list.',
      evidenceDetail: `outbound request origin=${parsed.origin} url=${reqUrl.slice(0, 160)}`,
      recommendation:
        'Remove unauthorized external requests or explicitly declare approved external origins in capabilities.allowedExternalOrigins.'
    });
  };

  ctx.page.on?.('pageerror', onPageError);
  ctx.page.on?.('console', onConsole);
  ctx.page.on?.('request', onRequest);

  let cdp: PlaywrightCdpSessionLike | undefined;

  try {
    cdp = await ctx.page.context?.()?.newCDPSession?.(ctx.page);
    if (cdp) {
      await cdp.send('Performance.enable').catch(() => {});
    }

    await ctx.page.evaluate(INSTALL_CSP_HOOK_SCRIPT).catch(() => {});
    const baseline = await sampleResources(ctx, cdp);

    for (const step of plan) {
      if (Date.now() - startedAt >= maxDurationMs) {
        break;
      }

      executedSteps.push(step.label);

      if (step.relativeUrl) {
        const targetUrl = buildSameOriginTarget(baseUrl, baseOrigin, step.relativeUrl);
        if (!targetUrl) continue;

        // Drain any CSP violations captured before full document navigation wipes window state.
        await inspectAndDrainInvariants(`pre-${step.label}`);
        await ctx.page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
        await ctx.page.waitForTimeout(40).catch(() => {});
        await ctx.page.evaluate(INSTALL_CSP_HOOK_SCRIPT).catch(() => {});

        const currentUrl = ctx.page.url();
        if (isOpenRedirected(currentUrl)) {
          pushUniqueFinding('open-redirect', {
            bugClass: 'fuzz-uncaught-runtime-crash',
            severity: 'P1',
            title: `Open redirect followed untrusted host ${OPEN_REDIRECT_HOST}`,
            detail:
              'Passing an untrusted external redirect/next query parameter caused the page to navigate to a synthetic untrusted host.',
            evidenceDetail: `redirected to ${currentUrl.slice(0, 160)}`,
            recommendation:
              'Validate redirect/next parameters against a strict same-origin relative path allowlist before navigating.'
          });
          await ctx.page.goto(baseUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
          await ctx.page.evaluate(INSTALL_CSP_HOOK_SCRIPT).catch(() => {});
        }

        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'double-click-safe-control') {
        checksEvaluated++;
        if (!ctx.page.click) continue;
        let candidates: SafeControlCandidate[] = [];
        try {
          const raw = await ctx.page.evaluate<SafeControlCandidate[] | null>(DISCOVER_FUZZ_CONTROLS_SCRIPT);
          if (Array.isArray(raw)) {
            candidates = raw.filter((c) => c && typeof c.selector === 'string' && !DESTRUCTIVE_CONTROL_RE.test(c.label ?? ''));
          }
        } catch {
          candidates = [];
        }
        const target = candidates[step.controlIndex ?? 0];
        if (!target) continue;
        try {
          await ctx.page.click(target.selector, { timeout: 2000 });
          await ctx.page.waitForTimeout(20).catch(() => {});
          await ctx.page.click(target.selector, { timeout: 2000 });
          await ctx.page.waitForTimeout(40).catch(() => {});
        } catch {
          // Control may detach or become disabled after the first click.
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'polyglot-xss-matrix') {
        checksEvaluated++;
        for (const payload of XSS_POLYGLOT_MATRIX) {
          const target = buildSameOriginTarget(
            baseUrl,
            baseOrigin,
            `?q=${encodeURIComponent(payload)}&__pwpoly=1`
          );
          if (!target) continue;
          await ctx.page.goto(target, { waitUntil: 'domcontentloaded', timeout: 6000 }).catch(() => {});
          await ctx.page.waitForTimeout(20).catch(() => {});
          const xssFired = await ctx.page
            .evaluate<boolean>('Boolean(window.__pwXss)')
            .catch(() => false);
          if (xssFired) {
            pushUniqueFinding('polyglot-xss-exec', {
              bugClass: 'fuzz-uncaught-runtime-crash',
              severity: 'P0',
              title: 'Polyglot XSS payload executed via URL parameter',
              detail: 'An HTML/SVG/MathML or double-encoded polyglot payload executed script in the page context.',
              evidenceDetail: `window.__pwXss === true for payload ${payload.slice(0, 80)}`,
              recommendation: 'Contextually escape all reflected query/route inputs and enforce a strict script-src CSP without unsafe-inline.'
            });
          }
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'rapid-burst-10x-control') {
        checksEvaluated++;
        if (!ctx.page.click) continue;
        let candidates: SafeControlCandidate[] = [];
        try {
          const raw = await ctx.page.evaluate<SafeControlCandidate[]>(DISCOVER_FUZZ_CONTROLS_SCRIPT);
          if (Array.isArray(raw)) {
            candidates = raw.filter((c) => c && typeof c.selector === 'string' && !DESTRUCTIVE_CONTROL_RE.test(c.label ?? ''));
          }
        } catch {
          candidates = [];
        }
        const target = candidates[step.controlIndex ?? 0];
        if (!target) continue;
        const nodesBefore = await ctx.page.evaluate<number>('document.querySelectorAll("*").length').catch(() => 0);
        for (let burst = 0; burst < 10; burst++) {
          await ctx.page.click(target.selector, { timeout: 1000 }).catch(() => {});
          await ctx.page.waitForTimeout(15).catch(() => {});
        }
        const nodesAfter = await ctx.page.evaluate<number>('document.querySelectorAll("*").length').catch(() => 0);
        if (nodesBefore > 0 && nodesAfter - nodesBefore > 150) {
          pushUniqueFinding('rapid-burst-dom-explosion', {
            bugClass: 'fuzz-resource-leak-growth',
            severity: 'P1',
            title: `Rapid 10× burst click caused DOM explosion (+${nodesAfter - nodesBefore} nodes)`,
            detail: 'Repeated rapid interaction with a single control spawned excessive duplicate DOM nodes instead of behaving idempotently.',
            evidenceDetail: `nodesBefore=${nodesBefore}, nodesAfter=${nodesAfter}, control=${target.label}`,
            recommendation: 'Debounce or guard interactive handlers against duplicate concurrent executions and reuse existing modal/toast nodes.'
          });
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'round-trip-a-b-a') {
        checksEvaluated++;
        if (!ctx.page.click) continue;
        let candidates: SafeControlCandidate[] = [];
        try {
          const raw = await ctx.page.evaluate<SafeControlCandidate[]>(DISCOVER_FUZZ_CONTROLS_SCRIPT);
          if (Array.isArray(raw)) {
            candidates = raw.filter((c) => c && typeof c.selector === 'string' && !DESTRUCTIVE_CONTROL_RE.test(c.label ?? ''));
          }
        } catch {
          candidates = [];
        }
        const target = candidates[step.controlIndex ?? 0];
        if (!target) continue;
        const rawStateA = await ctx.page
          .evaluate<{ scrollY: number; textLen: number }>(
            '({ scrollY: Math.round(window.scrollY || 0), textLen: (document.body?.innerText || "").trim().length })'
          )
          .catch(() => undefined);
        const stateA =
          rawStateA && typeof rawStateA.textLen === 'number' ? rawStateA : { scrollY: 0, textLen: 0 };
        await ctx.page.click(target.selector, { timeout: 1500 }).catch(() => {});
        await ctx.page.waitForTimeout(30).catch(() => {});
        if (ctx.page.keyboard) {
          await ctx.page.keyboard.press('Escape').catch(() => {});
        }
        await ctx.page.click(target.selector, { timeout: 1500 }).catch(() => {});
        await ctx.page.waitForTimeout(30).catch(() => {});
        const rawStateAAfter = await ctx.page
          .evaluate<{ scrollY: number; textLen: number }>(
            '({ scrollY: Math.round(window.scrollY || 0), textLen: (document.body?.innerText || "").trim().length })'
          )
          .catch(() => undefined);
        const stateAAfter =
          rawStateAAfter && typeof rawStateAAfter.textLen === 'number'
            ? rawStateAAfter
            : { scrollY: 0, textLen: 0 };
        if (stateA.textLen > 40 && stateAAfter.textLen === 0) {
          pushUniqueFinding('round-trip-dom-wipe', {
            bugClass: 'fuzz-uncaught-runtime-crash',
            severity: 'P0',
            title: 'A -> B -> A round-trip interaction emptied visible DOM',
            detail: 'Opening and dismissing a tab/modal/control left the document body empty instead of restoring baseline UI state.',
            evidenceDetail: `textLenA=${stateA.textLen}, textLenAfter=${stateAAfter.textLen}, scrollY=${stateA.scrollY}->${stateAAfter.scrollY}`,
            recommendation: 'Ensure modal/tab close handlers restore prior view state and scroll position cleanly.'
          });
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'history-churn') {
        checksEvaluated++;
        if (!ctx.page.goBack && !ctx.page.goForward) continue;
        await ctx.page
          .evaluate(
            `(() => {
              try {
                window.history.pushState({ pwFuzz: 1 }, '', '#pw-fuzz-history-1');
                window.history.pushState({ pwFuzz: 2 }, '', '#pw-fuzz-history-2');
              } catch {}
            })()`
          )
          .catch(() => {});
        if (ctx.page.goBack) {
          await ctx.page.goBack({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
          await ctx.page.waitForTimeout(25).catch(() => {});
        }
        if (ctx.page.goForward) {
          await ctx.page.goForward({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
          await ctx.page.waitForTimeout(25).catch(() => {});
        }
        if (ctx.page.goBack) {
          await ctx.page.goBack({ waitUntil: 'domcontentloaded', timeout: 5000 }).catch(() => {});
          await ctx.page.waitForTimeout(25).catch(() => {});
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'transient-503-same-origin') {
        checksEvaluated++;
        if (!ctx.page.route) continue;
        const routePredicate = (url: URL): boolean => {
          return url.origin === baseOrigin;
        };
        during503 = true;
        try {
          await ctx.page.route(routePredicate, async (route) => {
            const reqType = route.request().resourceType?.() ?? '';
            if (reqType === 'fetch' || reqType === 'xhr') {
              await route.fulfill({
                status: 503,
                contentType: 'application/json',
                body: JSON.stringify({ error: 'Simulated transient 503' })
              });
              return;
            }
            await route.continue();
          });
          await ctx.page.goto(baseUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
          await ctx.page.waitForTimeout(60).catch(() => {});
          await ctx.page.evaluate(INSTALL_CSP_HOOK_SCRIPT).catch(() => {});
        } finally {
          during503 = false;
          await ctx.page.unroute?.(routePredicate).catch(() => {});
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'brief-offline-drop') {
        checksEvaluated++;
        const pageContext = ctx.page.context?.();
        if (!pageContext?.setOffline) continue;
        duringOffline = true;
        try {
          await pageContext.setOffline(true);
          await ctx.page.waitForTimeout(60).catch(() => {});
          await ctx.page
            .evaluate(
              `(() => {
                try { window.dispatchEvent(new Event('offline')); } catch {}
              })()`
            )
            .catch(() => {});
          await ctx.page.waitForTimeout(40).catch(() => {});
        } finally {
          duringOffline = false;
          await pageContext.setOffline(false).catch(() => {});
          await ctx.page
            .evaluate(
              `(() => {
                try { window.dispatchEvent(new Event('online')); } catch {}
              })()`
            )
            .catch(() => {});
        }
        await inspectAndDrainInvariants(step.label);
        continue;
      }

      if (step.kind === 'cpu-throttle-4x') {
        checksEvaluated++;
        if (!cdp) continue;
        try {
          await cdp.send('Emulation.setCPUThrottlingRate', { rate: 4 }).catch(() => {});
          await ctx.page.goto(baseUrl, { waitUntil: 'domcontentloaded', timeout: 10000 }).catch(() => {});
          await ctx.page.waitForTimeout(50).catch(() => {});
          await ctx.page.evaluate(INSTALL_CSP_HOOK_SCRIPT).catch(() => {});
        } finally {
          await cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 }).catch(() => {});
        }
        await inspectAndDrainInvariants(step.label);
      }
    }

    // Final invariant sweep and resource-leak delta comparison.
    await inspectAndDrainInvariants('final-sweep');

    checksEvaluated++;
    const after = await sampleResources(ctx, cdp);
    const heapDeltaMb =
      baseline.heapBytes > 0 && after.heapBytes > 0
        ? (after.heapBytes - baseline.heapBytes) / (1024 * 1024)
        : 0;
    const domDelta = after.domNodes - baseline.domNodes;
    const listenerDelta =
      baseline.listenerCount !== undefined && after.listenerCount !== undefined
        ? after.listenerCount - baseline.listenerCount
        : undefined;

    const heapExceeded = heapDeltaMb > maxHeapGrowthMb;
    const domExceeded = domDelta > maxDomNodeGrowth;
    const listenerExceeded = listenerDelta !== undefined && listenerDelta > maxListenerGrowth;

    if (heapExceeded || domExceeded || listenerExceeded) {
      const extreme =
        heapDeltaMb > maxHeapGrowthMb * 3 ||
        domDelta > maxDomNodeGrowth * 3 ||
        (listenerDelta !== undefined && listenerDelta > maxListenerGrowth * 3);

      const parts: string[] = [];
      if (heapExceeded) parts.push(`heapDelta=${heapDeltaMb.toFixed(2)}MB (limit ${maxHeapGrowthMb}MB)`);
      if (domExceeded) parts.push(`domDelta=${domDelta} nodes (limit ${maxDomNodeGrowth})`);
      if (listenerExceeded) parts.push(`listenerDelta=${listenerDelta} (limit ${maxListenerGrowth})`);

      pushUniqueFinding('resource-leak-growth', {
        bugClass: 'fuzz-resource-leak-growth',
        severity: extreme ? 'P1' : 'P2',
        title: `Resource growth exceeded budget during chaos fuzzing (${parts.join(', ')})`,
        detail:
          'Repeated seeded chaos probes retained excessive JS heap memory, DOM nodes, or event listeners without cleanup.',
        evidenceDetail: parts.join('; '),
        recommendation:
          'Clean up event listeners, timers, observers, caches, and detached DOM nodes on route change and component unmount.'
      });
    }
  } finally {
    ctx.page.off?.('pageerror', onPageError);
    ctx.page.off?.('console', onConsole);
    ctx.page.off?.('request', onRequest);

    if (duringOffline) {
      await ctx.page.context?.()?.setOffline?.(false).catch(() => {});
    }
    if (cdp) {
      await cdp.send('Emulation.setCPUThrottlingRate', { rate: 1 }).catch(() => {});
      await cdp.detach?.().catch(() => {});
    }

    // Best-effort restore of original URL so subsequent auditors start cleanly.
    if (ctx.page.url() !== baseUrl) {
      await ctx.page.goto(baseUrl, { waitUntil: 'domcontentloaded', timeout: 8000 }).catch(() => {});
    }
  }

  // Optional Guest-vs-Auth differential probe when storageStatePath or test fetchers are provided.
  // Run once per audit sweep (when executing on allRoutes[0], or when allRoutes has <= 1 entry).
  const candidateRoutes = ctx.allRoutes && ctx.allRoutes.length > 0 ? ctx.allRoutes : [ctx.url];
  const shouldRunDiffProbe = shouldRunAllRoutesDiffProbe(baseUrl, ctx.allRoutes);
  const hasInjectedFetchers = Boolean(opts?.guestFetch && opts?.authFetch);
  const hasMatchingStorageCookie =
    !hasInjectedFetchers &&
    Boolean(ctx.storageStatePath) &&
    candidateRoutes.some((rawRoute) => {
      const resolved = parseUrlSafe(rawRoute, baseUrl);
      if (!resolved) return false;
      return Boolean(buildCookieHeaderFromStorageState(ctx.storageStatePath!, resolved.href));
    });

  if (shouldRunDiffProbe && (hasInjectedFetchers || hasMatchingStorageCookie)) {
    const guestFetch = opts?.guestFetch ?? ((u: string) => performDiffFetch(u));
    const authFetch =
      opts?.authFetch ??
      ((u: string) =>
        performDiffFetch(u, buildCookieHeaderFromStorageState(ctx.storageStatePath!, u)));
    const diffRes = await runGuestVsAuthDifferentialProbe({
      baseUrl,
      routes: candidateRoutes,
      guestFetch,
      authFetch,
      fuzzSeed: seed
    });
    checksEvaluated += diffRes.checksEvaluated;
    findings.push(...diffRes.findings);
  }

  // Optional 2-Token Tenant-A vs Tenant-B BOLA/IDOR differential probe over discovered / OpenAPI / GraphQL routes
  if (shouldRunDiffProbe && ctx.tenantAToken && ctx.tenantBToken) {
    const appRoutes = (ctx.appContext?.routes ?? []).map((r) => r.path);
    const bolaRoutes = [...new Set([...candidateRoutes, ...appRoutes, '/api/graphql', '/graphql'])];
    const readOnlyQueryTargets: BolaReadOnlyQueryTarget[] = [];
    if (ctx.bola === true) {
      const seenQueryKeys = new Set<string>();
      for (const route of ctx.appContext?.routes ?? []) {
        if (route.method === 'GET' && /\/trpc\b/i.test(route.path)) {
          const key = `trpc:${route.path}`;
          if (!seenQueryKeys.has(key)) {
            seenQueryKeys.add(key);
            readOnlyQueryTargets.push({
              url: route.path,
              method: 'GET',
              kind: 'trpc-query',
              astVerifiedReadOnly: true
            });
          }
        } else if (/graphql/i.test(route.path)) {
          const key = `gql:${route.path}`;
          if (!seenQueryKeys.has(key)) {
            seenQueryKeys.add(key);
            readOnlyQueryTargets.push({
              url: route.path,
              method: 'POST',
              kind: 'graphql-query',
              query: 'query ProdWeldReadOnlyProbe { __typename }',
              astVerifiedReadOnly: true
            });
          }
        }
      }
      for (const gqlPath of ['/api/graphql', '/graphql']) {
        if (!seenQueryKeys.has(`gql:${gqlPath}`)) {
          seenQueryKeys.add(`gql:${gqlPath}`);
          readOnlyQueryTargets.push({
            url: gqlPath,
            method: 'POST',
            kind: 'graphql-query',
            query: 'query ProdWeldReadOnlyProbe { __typename }',
            astVerifiedReadOnly: true
          });
        }
      }
    }

    const fetchWithAuthToken = async (
      targetUrl: string,
      token?: string,
      postBody?: string
    ): Promise<GuestAuthDiffResponse> => {
      const baseHeaders: Record<string, string> = { Accept: 'application/json' };
      if (token) {
        baseHeaders.Authorization = /^(?:Bearer|Basic)\s+/i.test(token) ? token : `Bearer ${token}`;
      }
      if (postBody !== undefined) {
        baseHeaders['Content-Type'] = 'application/json';
      }
      const headers = buildSameOriginDiffHeaders(
        targetUrl,
        baseUrl,
        baseHeaders,
        ctx.previewBypassHeaders
      );
      const res = await fetch(targetUrl, {
        method: postBody !== undefined ? 'POST' : 'GET',
        ...(postBody !== undefined ? { body: postBody } : {}),
        redirect: 'manual',
        headers,
        signal: AbortSignal.timeout(5_000)
      });
      return {
        status: res.status,
        contentType: res.headers.get('content-type') ?? '',
        body: await res.text()
      };
    };
    const bolaRes = await runTenantBolaDiffProbe({
      baseUrl,
      routes: bolaRoutes,
      fetchAsTenantA: (u) => fetchWithAuthToken(u, ctx.tenantAToken!),
      fetchAsTenantB: (u) => fetchWithAuthToken(u, ctx.tenantBToken!),
      fetchAsGuest: (u) => fetchWithAuthToken(u),
      ...(ctx.bola === true
        ? {
            bola: true,
            readOnlyQueryTargets,
            fetchAsTenantAPost: (u: string, body: string) => fetchWithAuthToken(u, ctx.tenantAToken!, body),
            fetchAsTenantBPost: (u: string, body: string) => fetchWithAuthToken(u, ctx.tenantBToken!, body),
            fetchAsGuestPost: (u: string, body: string) => fetchWithAuthToken(u, undefined, body)
          }
        : {}),
      tenantAToken: ctx.tenantAToken,
      tenantBToken: ctx.tenantBToken,
      fuzzSeed: seed
    });
    checksEvaluated += bolaRes.checksEvaluated;
    findings.push(...bolaRes.findings);
  }

  const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
  return {
    status: hasFail ? 'FAIL' : 'PASS',
    checksEvaluated,
    findings
  };
}

export const auditor: ProdWeldUrlAuditor = {
  id: 'invariant-fuzzer',
  scope: 'url',
  tier: 'release',
  displayName: 'WeldChaos — Seeded Invariant Fuzzer & Chaos Resilience Auditor',
  description:
    'Runs deterministic, seed-reproducible same-origin chaos probes (malformed queries/hashes, prototype pollution & open-redirect tests, rapid double-clicks, history churn, transient 503/offline faults, and 4x CPU throttling) while enforcing universal crash, third-party request, CSP, and resource-leak invariants.',
  bugClasses: [
    'fuzz-uncaught-runtime-crash',
    'fuzz-unexpected-third-party-request',
    'fuzz-csp-violation',
    'fuzz-resource-leak-growth',
    DIFF_AUTH_LEAK_BUG_CLASS
  ],
  async run(ctx) {
    if (ctx.passiveOnly === true) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'Passive-only mode disables seeded invariant fuzzing and active chaos probes.',
        skippedBugClasses: [
          'fuzz-uncaught-runtime-crash',
          'fuzz-unexpected-third-party-request',
          'fuzz-csp-violation',
          'fuzz-resource-leak-growth',
          DIFF_AUTH_LEAK_BUG_CLASS
        ],
        findings: []
      };
    }
    if (ctx.fuzz !== true) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'Opt-in --fuzz invariant fuzzer not enabled (pass --fuzz to run seeded chaos probes).',
        findings: []
      };
    }
    return runInvariantFuzzSuite(ctx);
  }
};
