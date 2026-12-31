/**
 * Shared, strictly zero-node:* Content-Security-Policy & Reporting API analyzer.
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (explicit P7 allowlist).
 */

export const META_IGNORED_CSP_DIRECTIVES = [
  'frame-ancestors',
  'sandbox',
  'report-uri',
  'report-to'
] as const;

export type MetaIgnoredCspDirective = (typeof META_IGNORED_CSP_DIRECTIVES)[number];

const META_IGNORED_SET: ReadonlySet<string> = new Set(META_IGNORED_CSP_DIRECTIVES);

export interface MetaCspTag {
  mode: 'enforce' | 'report-only';
  content: string;
  line: number;
  rawTag: string;
}

export interface MetaCspIssue {
  mode: 'enforce' | 'report-only';
  line: number;
  ignoredDirectives: MetaIgnoredCspDirective[];
  isReportOnly: boolean;
  severity: 'P1' | 'P2';
  hasHttpFallback: boolean;
  detail: string;
  recommendation: string;
}

export interface MetaCspAnalysisResult {
  tags: MetaCspTag[];
  issues: MetaCspIssue[];
  /** Passive informational telemetry only — never a finding or score penalty. */
  hasTrustedTypes: boolean;
}

export interface CspDriftAnalysisResult {
  divergentDrifts: string[];
  redundantDuplicate: boolean;
  hasTrustedTypes: boolean;
}

export type ReportToGroupClassification =
  | 'cloudflare-managed-nel'
  | 'nel-required'
  | 'deprecated-user-report-to';

export interface ReportToGroupAnalysis {
  group: string;
  endpoints: string[];
  classification: ReportToGroupClassification;
  reason: string;
}

export interface ReportToAnalysisResult {
  groups: ReportToGroupAnalysis[];
  deprecatedGroups: ReportToGroupAnalysis[];
  hasCloudflareNel: boolean;
  hasNelRequired: boolean;
  shouldFlag: boolean;
}

function getHeaderCI(headers: Record<string, string> | undefined, name: string): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function findLineNumber(text: string, index: number): number {
  let line = 1;
  const limit = Math.min(index, text.length);
  for (let i = 0; i < limit; i++) {
    if (text.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Replaces HTML comment characters (`<!-- ... -->`) with spaces while preserving
 * all `\r` and `\n` characters so downstream line numbers remain exact for
 * `--base-ref` PR-diff annotations and inline suppressions.
 */
export function stripHtmlCommentsPreserveLines(html: string): string {
  return html.replace(/<!--[\s\S]*?(?:-->|$)/g, (comment) =>
    comment.replace(/[^\r\n]/g, ' ')
  );
}

export function parseHtmlAttr(attrs: string, attrName: string): string | undefined {
  const escaped = attrName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  const re = new RegExp(`(?:^|[\\s/])${escaped}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'=<>\\x60]+))`, 'i');
  const m = re.exec(attrs);
  if (!m) return undefined;
  return (m[1] ?? m[2] ?? m[3] ?? '').trim();
}

/**
 * Extracts all `<meta http-equiv="Content-Security-Policy">` and
 * `<meta http-equiv="Content-Security-Policy-Report-Only">` tags outside HTML comments.
 */
export function extractMetaCspTags(html: string): MetaCspTag[] {
  const stripped = stripHtmlCommentsPreserveLines(html);
  const tags: MetaCspTag[] = [];

  for (const m of stripped.matchAll(/<meta\b([^>]*)>/gi)) {
    const attrs = m[1] ?? '';
    const httpEquiv = parseHtmlAttr(attrs, 'http-equiv');
    if (!httpEquiv) continue;
    const lowerEquiv = httpEquiv.toLowerCase();
    if (
      lowerEquiv !== 'content-security-policy' &&
      lowerEquiv !== 'content-security-policy-report-only'
    ) {
      continue;
    }
    const content = parseHtmlAttr(attrs, 'content') ?? '';
    if (!content) continue;
    tags.push({
      mode: lowerEquiv === 'content-security-policy-report-only' ? 'report-only' : 'enforce',
      content,
      line: findLineNumber(stripped, m.index ?? 0),
      rawTag: m[0]
    });
  }

  return tags;
}

/**
 * Splits comma-separated multi-policy HTTP Content-Security-Policy headers (W3C CSP3 §2.2).
 */
export function splitHttpCspPolicies(headerValue: string): string[] {
  return headerValue
    .split(',')
    .map((p) => p.trim())
    .filter(Boolean);
}

/**
 * Parses CSP directives per W3C CSP3 §2.2.1 (first occurrence of each directive wins).
 */
export function parseCspDirectives(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawDirective of policy.split(';')) {
    const trimmed = rawDirective.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/).filter(Boolean);
    const name = parts[0]?.toLowerCase();
    if (!name || directives.has(name)) continue;
    directives.set(
      name,
      parts.slice(1).map((t) => t.toLowerCase())
    );
  }
  return directives;
}

/**
 * Case-preserving variant of `parseCspDirectives` (lowercases directive names only,
 * preserving exact base64 case sensitivity for `'nonce-...'` and `'sha256/384/512-...'` tokens).
 */
export function parseCspDirectivesRaw(policy: string): Map<string, string[]> {
  const directives = new Map<string, string[]>();
  for (const rawDirective of policy.split(';')) {
    const trimmed = rawDirective.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/).filter(Boolean);
    const name = parts[0]?.toLowerCase();
    if (!name || directives.has(name)) continue;
    directives.set(name, parts.slice(1));
  }
  return directives;
}

function hasHttpFrameAncestorsOrXfo(httpHeaders?: Record<string, string>): boolean {
  const xfo = getHeaderCI(httpHeaders, 'x-frame-options');
  if (xfo && xfo.trim().length > 0) return true;
  const httpCsp = getHeaderCI(httpHeaders, 'content-security-policy');
  if (!httpCsp) return false;
  return splitHttpCspPolicies(httpCsp).some((p) => parseCspDirectives(p).has('frame-ancestors'));
}

function hasHttpSandbox(httpHeaders?: Record<string, string>): boolean {
  const httpCsp = getHeaderCI(httpHeaders, 'content-security-policy');
  if (!httpCsp) return false;
  return splitHttpCspPolicies(httpCsp).some((p) => parseCspDirectives(p).has('sandbox'));
}

function hasAnyHttpCsp(httpHeaders?: Record<string, string>): boolean {
  const enforce = getHeaderCI(httpHeaders, 'content-security-policy');
  const ro = getHeaderCI(httpHeaders, 'content-security-policy-report-only');
  return Boolean((enforce && enforce.trim()) || (ro && ro.trim()));
}

/**
 * Analyzes `<meta>` CSP tags against W3C CSP3 §3.3 ignored directives & Report-Only rules.
 */
export function analyzeMetaCsp(
  tags: readonly MetaCspTag[],
  httpHeaders?: Record<string, string>,
  opts: { mode?: 'repo' | 'live' } = {}
): MetaCspAnalysisResult {
  const issues: MetaCspIssue[] = [];
  let hasTrustedTypes = false;
  const evalMode = opts.mode ?? 'live';

  const httpHasFrameGuard = hasHttpFrameAncestorsOrXfo(httpHeaders);
  const httpHasSandbox = hasHttpSandbox(httpHeaders);
  const httpHasCsp = hasAnyHttpCsp(httpHeaders);

  if (httpHeaders) {
    const httpCsp = getHeaderCI(httpHeaders, 'content-security-policy');
    if (httpCsp) {
      for (const p of splitHttpCspPolicies(httpCsp)) {
        if (parseCspDirectives(p).has('require-trusted-types-for')) {
          hasTrustedTypes = true;
        }
      }
    }
  }

  for (const tag of tags) {
    const dirs = parseCspDirectives(tag.content);
    if (dirs.has('require-trusted-types-for')) {
      hasTrustedTypes = true;
    }

    const ignoredDirectives: MetaIgnoredCspDirective[] = [];
    for (const d of META_IGNORED_CSP_DIRECTIVES) {
      if (dirs.has(d)) ignoredDirectives.push(d);
    }

    if (tag.mode === 'report-only') {
      const severity: 'P1' | 'P2' =
        evalMode === 'repo' && httpHasCsp ? 'P2' : 'P1';
      issues.push({
        mode: 'report-only',
        line: tag.line,
        ignoredDirectives,
        isReportOnly: true,
        severity,
        hasHttpFallback: httpHasCsp,
        detail:
          'Browsers completely ignore <meta http-equiv="Content-Security-Policy-Report-Only"> per W3C CSP Level 3 §3.3; no policy enforcement or violation reporting occurs.',
        recommendation:
          'Serve Content-Security-Policy-Report-Only (or enforcing Content-Security-Policy) as an HTTP response header via _headers, next.config, or your edge proxy, and remove the <meta> Report-Only tag.'
      });
      continue;
    }

    if (ignoredDirectives.length === 0) continue;

    const hasFrameAncestors = ignoredDirectives.includes('frame-ancestors');
    const hasSandbox = ignoredDirectives.includes('sandbox');

    const unmitigatedFrameAncestors = hasFrameAncestors && !httpHasFrameGuard;
    const unmitigatedSandbox = hasSandbox && !httpHasSandbox;

    const hasHttpFallback =
      (hasFrameAncestors ? httpHasFrameGuard : true) &&
      (hasSandbox ? httpHasSandbox : true) &&
      (hasFrameAncestors || hasSandbox);

    const severity: 'P1' | 'P2' =
      unmitigatedFrameAncestors || unmitigatedSandbox ? 'P1' : 'P2';

    const dirList = ignoredDirectives.map((d) => `"${d}"`).join(', ');
    const detail = unmitigatedFrameAncestors
      ? `W3C CSP Level 3 §3.3 requires browsers to ignore ${dirList} inside <meta http-equiv="Content-Security-Policy">. No HTTP frame-ancestors or X-Frame-Options header was found to protect against clickjacking.`
      : `W3C CSP Level 3 §3.3 requires browsers to ignore ${dirList} inside <meta http-equiv="Content-Security-Policy">.`;

    const recommendation = hasFrameAncestors
      ? 'Move frame-ancestors (and any sandbox/reporting directives) into an HTTP Content-Security-Policy response header (e.g., public/_headers, next.config.*, vercel.json, or Cloudflare Worker) and remove ignored directives from the <meta> tag.'
      : 'Move sandbox and reporting directives (Reporting-Endpoints + report-to) into HTTP response headers and remove ignored directives from the <meta> CSP tag.';

    issues.push({
      mode: 'enforce',
      line: tag.line,
      ignoredDirectives,
      isReportOnly: false,
      severity,
      hasHttpFallback,
      detail,
      recommendation
    });
  }

  return { tags: [...tags], issues, hasTrustedTypes };
}

/**
 * Multi-policy HTTP-vs-<meta> CSP drift analysis (W3C CSP3 §2.2).
 * Excludes <meta>-ignored directives (owned exclusively by meta-csp-ignored-directive).
 */
export function analyzeHeaderVsMetaCspDrift(
  httpCsp: string,
  metaPolicies: readonly string[]
): CspDriftAnalysisResult {
  const httpPolicies = splitHttpCspPolicies(httpCsp).map(parseCspDirectives);
  const divergentDrifts: string[] = [];
  let redundantDuplicate = false;
  let hasTrustedTypes = false;

  for (const hp of httpPolicies) {
    if (hp.has('require-trusted-types-for')) hasTrustedTypes = true;
  }

  if (httpPolicies.length === 0 || metaPolicies.length === 0) {
    return { divergentDrifts, redundantDuplicate, hasTrustedTypes };
  }

  // Build union map of directives across HTTP policies for comparison
  for (const metaRaw of metaPolicies) {
    const metaDirs = parseCspDirectives(metaRaw);
    if (metaDirs.has('require-trusted-types-for')) hasTrustedTypes = true;

    const activeMetaEntries = [...metaDirs.entries()].filter(([d]) => !META_IGNORED_SET.has(d));
    if (activeMetaEntries.length === 0) continue;

    let anyDriftForThisMeta = false;

    for (const [directive, metaTokens] of activeMetaEntries) {
      const metaSet = new Set(metaTokens);
      const matchingHttpPolicies = httpPolicies.filter((hp) => hp.has(directive));

      if (matchingHttpPolicies.length === 0) {
        anyDriftForThisMeta = true;
        divergentDrifts.push(`meta CSP declares "${directive}" absent from HTTP CSP header`);
        continue;
      }

      const exactMatchExists = matchingHttpPolicies.some((hp) => {
        const httpSet = new Set(hp.get(directive) ?? []);
        if (httpSet.size !== metaSet.size) return false;
        for (const t of metaSet) {
          if (!httpSet.has(t)) return false;
        }
        return true;
      });

      if (!exactMatchExists) {
        anyDriftForThisMeta = true;
        divergentDrifts.push(`directive "${directive}" diverges between HTTP CSP and <meta> CSP`);
      }
    }

    if (!anyDriftForThisMeta) {
      redundantDuplicate = true;
    }
  }

  return { divergentDrifts, redundantDuplicate, hasTrustedTypes };
}

function extractBalancedJsonObjects(raw: string): string[] {
  const objects: string[] = [];
  let depth = 0;
  let inString = false;
  let escaped = false;
  let start = -1;

  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i]!;
    if (inString) {
      if (escaped) {
        escaped = false;
      } else if (ch === '\\') {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === '{') {
      if (depth === 0) start = i;
      depth++;
    } else if (ch === '}') {
      depth--;
      if (depth === 0 && start >= 0) {
        objects.push(raw.slice(start, i + 1));
        start = -1;
      }
    }
  }

  return objects;
}

function parseReportToObjects(raw: string): Array<Record<string, unknown>> {
  const trimmed = raw.trim();
  if (!trimmed) return [];
  try {
    const parsed = JSON.parse(`[${trimmed}]`) as unknown;
    if (Array.isArray(parsed)) {
      return parsed.filter(
        (item): item is Record<string, unknown> =>
          Boolean(item) && typeof item === 'object' && !Array.isArray(item)
      );
    }
  } catch {
    // Fallback to balanced-brace object extraction
  }

  const out: Array<Record<string, unknown>> = [];
  for (const chunk of extractBalancedJsonObjects(trimmed)) {
    try {
      const parsed = JSON.parse(chunk) as unknown;
      if (parsed && typeof parsed === 'object' && !Array.isArray(parsed)) {
        out.push(parsed as Record<string, unknown>);
      }
    } catch {
      // Ignore individual unparseable chunks
    }
  }
  return out;
}

function extractNelReportToGroup(nelRaw?: string): string | undefined {
  if (!nelRaw || !nelRaw.trim()) return undefined;
  try {
    const parsed = JSON.parse(nelRaw.trim()) as { report_to?: unknown };
    if (typeof parsed.report_to === 'string' && parsed.report_to.trim()) {
      return parsed.report_to.trim().toLowerCase();
    }
  } catch {
    const m = /"report_to"\s*:\s*"([^"]+)"/i.exec(nelRaw);
    if (m?.[1]) return m[1].trim().toLowerCase();
  }
  return undefined;
}

function isCloudflareNelEndpoint(urlStr: string): boolean {
  const unescaped = urlStr.replace(/\\\//g, '/').trim();
  try {
    const host = new URL(unescaped).hostname.toLowerCase();
    return /(?:^|\.)nel\.cloudflare\.com$/i.test(host);
  } catch {
    return /https?:\/\/(?:[a-z0-9-]+\.)?nel\.cloudflare\.com(?:\/|$)/i.test(unescaped);
  }
}

/**
 * Per-group W3C Reporting API v1 `Report-To` analyzer with mandatory zero-FP exemptions
 * for Cloudflare-managed `cf-nel` / `*.nel.cloudflare.com` and W3C NEL-bound groups.
 */
export function analyzeReportToHeader(
  reportToRaw: string | undefined,
  nelRaw?: string,
  allHeaders?: Record<string, string>
): ReportToAnalysisResult {
  if (!reportToRaw || !reportToRaw.trim()) {
    return {
      groups: [],
      deprecatedGroups: [],
      hasCloudflareNel: false,
      hasNelRequired: false,
      shouldFlag: false
    };
  }

  const effectiveNel = nelRaw ?? getHeaderCI(allHeaders, 'nel');
  const nelGroup = extractNelReportToGroup(effectiveNel);
  const parsedObjs = parseReportToObjects(reportToRaw);

  const groups: ReportToGroupAnalysis[] = [];

  if (parsedObjs.length === 0) {
    // Unparseable Report-To value: still exempt Cloudflare cf-nel / nel.cloudflare.com literals
    const unescaped = reportToRaw.replace(/\\\//g, '/');
    const looksCloudflare =
      /["']group["']\s*:\s*["']cf-nel["']/i.test(unescaped) ||
      /(?:^|[\s"'/])(?:[a-z0-9-]+\.)?nel\.cloudflare\.com\b/i.test(unescaped);
    if (looksCloudflare) {
      groups.push({
        group: 'cf-nel',
        endpoints: [],
        classification: 'cloudflare-managed-nel',
        reason: 'Cloudflare-managed Network Error Logging (cf-nel) header.'
      });
    } else if (nelGroup && new RegExp(`["']${nelGroup.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}["']`, 'i').test(unescaped)) {
      groups.push({
        group: nelGroup,
        endpoints: [],
        classification: 'nel-required',
        reason: `Bound to W3C Network Error Logging (NEL report_to="${nelGroup}").`
      });
    } else {
      groups.push({
        group: 'default',
        endpoints: [],
        classification: 'deprecated-user-report-to',
        reason: 'Deprecated Reporting API v1 Report-To header not bound to W3C NEL.'
      });
    }
  } else {
    for (const obj of parsedObjs) {
      const group =
        typeof obj.group === 'string' && obj.group.trim() ? obj.group.trim() : 'default';
      const lowerGroup = group.toLowerCase();
      const rawEndpoints = Array.isArray(obj.endpoints) ? obj.endpoints : [];
      const endpoints: string[] = [];
      for (const ep of rawEndpoints) {
        if (ep && typeof ep === 'object' && typeof (ep as { url?: unknown }).url === 'string') {
          endpoints.push(((ep as { url: string }).url).replace(/\\\//g, '/').trim());
        }
      }

      if (
        lowerGroup === 'cf-nel' ||
        (endpoints.length > 0 && endpoints.every(isCloudflareNelEndpoint))
      ) {
        groups.push({
          group,
          endpoints,
          classification: 'cloudflare-managed-nel',
          reason: 'Cloudflare-managed Network Error Logging (cf-nel) header.'
        });
        continue;
      }

      if (nelGroup && lowerGroup === nelGroup) {
        groups.push({
          group,
          endpoints,
          classification: 'nel-required',
          reason: `Required by W3C Network Error Logging (NEL report_to="${nelGroup}").`
        });
        continue;
      }

      groups.push({
        group,
        endpoints,
        classification: 'deprecated-user-report-to',
        reason: `Deprecated Reporting API v1 Report-To group "${group}" (migrate to Reporting-Endpoints).`
      });
    }
  }

  const deprecatedGroups = groups.filter((g) => g.classification === 'deprecated-user-report-to');
  const hasCloudflareNel = groups.some((g) => g.classification === 'cloudflare-managed-nel');
  const hasNelRequired = groups.some((g) => g.classification === 'nel-required');

  return {
    groups,
    deprecatedGroups,
    hasCloudflareNel,
    hasNelRequired,
    shouldFlag: deprecatedGroups.length > 0
  };
}

/**
 * Deterministic helper for Tier-1 codemod: converts a single-group non-NEL `Report-To`
 * header into W3C Reporting API v2 `Reporting-Endpoints: <group>="<url>"`.
 * Returns null if the header is Cloudflare/NEL-bound, multi-group, or lacks a valid https:// URL.
 */
export function convertSingleReportToToReportingEndpoints(
  reportToRaw: string,
  nelRaw?: string
): string | null {
  const analysis = analyzeReportToHeader(reportToRaw, nelRaw);
  if (!analysis.shouldFlag) return null;
  if (analysis.groups.length !== 1) return null;
  const g = analysis.deprecatedGroups[0];
  if (!g || g.endpoints.length === 0) return null;
  const endpointUrl = g.endpoints[0]!;
  if (!/^https:\/\/[^\s"']+$/i.test(endpointUrl)) return null;
  const safeGroup = g.group.replace(/[^A-Za-z0-9_-]/g, '');
  if (!safeGroup) return null;
  return `${safeGroup}="${endpointUrl}"`;
}
