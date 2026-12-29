import type { AuditFinding, AuditReport, FindingSeverity } from '../types.js';

export type VirtualPatchStrategy =
  | 'csp-cors-tightening'
  | 'input-boundary-sanitizer'
  | 'ssrf-egress-guard'
  | 'dependency-override-pin'
  | 'rate-limit-and-circuit-breaker'
  | 'auth-boundary-guard';

export interface VirtualPatchPlanItem {
  id: string;
  findingId: string;
  bugClass: string;
  severity: FindingSeverity;
  strategy: VirtualPatchStrategy;
  title: string;
  rationale: string;
  activelyExploited: boolean;
  fixAvailable?: boolean;
  fixedIn?: string;
  compensatingControl: string;
  reproTestStub: string;
  retireWhen: string;
}

export interface VirtualPatchPlanSummary {
  totalEligible: number;
  unpatchedCveCount: number;
  activelyExploitedCount: number;
  invariantFailureCount: number;
  items: VirtualPatchPlanItem[];
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const UNAVAILABLE_LOOKUP_IDS = new Set([
  'deps-cve-osv-unavailable',
  'deps-cve-audit-unavailable',
  'deps-cve-kev-unavailable'
]);

const SSRF_PATTERN = /\b(?:ssrf|request\s+forgery|server-side\s+request|private(?:\s+ip|\s+cidr|\s+network)?|fetch)\b/i;
const UNPATCHED_TEXT_PATTERN = /\b(?:no\s+fix\s+available|unpatched)\b/i;
const UNPATCHED_EVIDENCE_PATTERN = /\bfixAvailable=false\b/i;
const PATCHED_EVIDENCE_PATTERN = /\bfixAvailable=true\b/i;
const ACTIVELY_EXPLOITED_EVIDENCE_PATTERN = /\bactivelyExploited=true\b/i;
const REDIRECT_OR_PROTO_PATTERN = /\b(?:redirect|open-redirect|__proto__|prototype\s+pollution|constructor)\b/i;
const CSP_CORS_PATTERN = /\b(?:csp|cors|origin|egress|third-party)\b/i;
const AUTH_PATTERN = /\b(?:auth|session|token|cookie|tenant|idor|unauthorized)\b/i;
const RESOURCE_PATTERN = /\b(?:rate[- ]limit|dos|denial\s+of\s+service|heap|memory|leak|dom\s+node)\b/i;

function sanitizeId(raw: string): string {
  return raw.toLowerCase().replace(/[^a-z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'item';
}

function isActivelyExploited(finding: AuditFinding): boolean {
  return finding.activelyExploited === true || ACTIVELY_EXPLOITED_EVIDENCE_PATTERN.test(finding.evidence);
}

function isFuzzFinding(finding: AuditFinding): boolean {
  return finding.bugClass.startsWith('fuzz-');
}

function resolveFixAvailable(finding: AuditFinding): boolean | undefined {
  if (finding.fixAvailable === true) return true;
  if (finding.fixAvailable === false) return false;
  const hasTrue = PATCHED_EVIDENCE_PATTERN.test(finding.evidence);
  const hasFalse = UNPATCHED_EVIDENCE_PATTERN.test(finding.evidence);
  if (hasFalse) return false;
  if (hasTrue) return true;
  return undefined;
}

function isUnpatchedCve(finding: AuditFinding): boolean {
  if (finding.bugClass !== 'known-dependency-cve') return false;
  if (UNAVAILABLE_LOOKUP_IDS.has(finding.id)) return false;
  const resolved = resolveFixAvailable(finding);
  if (resolved === false) return true;
  if (resolved === true) return false;
  const combined = `${finding.title} ${finding.detail} ${finding.evidence}`;
  return UNPATCHED_TEXT_PATTERN.test(combined);
}

function isEligibleFinding(finding: AuditFinding): boolean {
  if (UNAVAILABLE_LOOKUP_IDS.has(finding.id)) return false;
  if (isFuzzFinding(finding)) return true;
  if (isUnpatchedCve(finding)) return true;
  if (isActivelyExploited(finding) && resolveFixAvailable(finding) !== true) return true;
  return false;
}

function extractPackageName(finding: AuditFinding): string {
  const evidenceMatch = /(?:^|,\s*)package=([^,\s]+)/i.exec(finding.evidence);
  if (evidenceMatch?.[1]) return evidenceMatch[1].trim();
  const titleMatch = /"([^"@\s]+)(?:@[^"\s]+)?"/.exec(finding.title);
  if (titleMatch?.[1]) return titleMatch[1].trim();
  return 'affected-dependency';
}

function extractPackageVersion(finding: AuditFinding): string | undefined {
  const evidenceMatch = /(?:^|,\s*)version=([^,\s]+)/i.exec(finding.evidence);
  if (evidenceMatch?.[1]) return evidenceMatch[1].trim();
  const titleMatch = /"[^"@\s]+@([^"\s]+)"/.exec(finding.title);
  if (titleMatch?.[1]) return titleMatch[1].trim();
  return undefined;
}

function extractAdvisoryId(finding: AuditFinding): string {
  const evidenceMatch = /(?:^|,\s*)advisory=([^,\s]+)/i.exec(finding.evidence);
  if (evidenceMatch?.[1] && !/^https?:\/\//i.test(evidenceMatch[1])) {
    return evidenceMatch[1].trim();
  }
  const cveOrGhsa = /(CVE-\d{4}-\d+|GHSA-[a-z0-9-]+)/i.exec(
    `${finding.title} ${finding.detail} ${finding.evidence}`
  );
  if (cveOrGhsa?.[1]) return cveOrGhsa[1];
  return finding.id;
}

function selectStrategy(finding: AuditFinding): VirtualPatchStrategy {
  const combined = `${finding.title} ${finding.detail} ${finding.evidence}`;

  if (finding.bugClass === 'fuzz-csp-violation' || finding.bugClass === 'fuzz-unexpected-third-party-request') {
    return 'csp-cors-tightening';
  }
  if (finding.bugClass === 'fuzz-auth-boundary-leak') {
    return 'auth-boundary-guard';
  }
  if (finding.bugClass === 'fuzz-resource-leak-growth') {
    return 'rate-limit-and-circuit-breaker';
  }
  if (finding.bugClass === 'fuzz-uncaught-runtime-crash' || isFuzzFinding(finding)) {
    return 'input-boundary-sanitizer';
  }
  if (finding.bugClass === 'known-dependency-cve') {
    if (SSRF_PATTERN.test(combined)) {
      return 'ssrf-egress-guard';
    }
    return 'dependency-override-pin';
  }

  if (SSRF_PATTERN.test(combined)) return 'ssrf-egress-guard';
  if (REDIRECT_OR_PROTO_PATTERN.test(combined)) return 'input-boundary-sanitizer';
  if (CSP_CORS_PATTERN.test(combined)) return 'csp-cors-tightening';
  if (AUTH_PATTERN.test(combined)) return 'auth-boundary-guard';
  if (RESOURCE_PATTERN.test(combined)) return 'rate-limit-and-circuit-breaker';
  return 'input-boundary-sanitizer';
}

function buildRationale(
  finding: AuditFinding,
  strategy: VirtualPatchStrategy,
  activelyExploited: boolean
): string {
  const urgency = activelyExploited
    ? 'Flagged as actively exploited (KEV) with no verified fix applied; escalated to P0 immediate mitigation. '
    : '';

  if (isFuzzFinding(finding)) {
    const seedNote = finding.fuzzSeed ? ` (seed=${finding.fuzzSeed})` : '';
    return `${urgency}Invariant fuzzer finding "${finding.bugClass}"${seedNote} requires a runtime compensating control (${strategy}) until the root-cause fix passes deterministic replay.`;
  }

  const pkgName = extractPackageName(finding);
  const advisoryId = extractAdvisoryId(finding);
  if (finding.bugClass === 'known-dependency-cve') {
    return `${urgency}Advisory ${advisoryId} affects "${pkgName}" with no upstream patched release available yet; apply "${strategy}" to contain exploitability until upstream ships a fix.`;
  }

  return `${urgency}Finding "${finding.bugClass}" requires temporary "${strategy}" defense-in-depth until a permanent patch is verified.`;
}

function buildCompensatingControl(finding: AuditFinding, strategy: VirtualPatchStrategy): string {
  const pkgName = extractPackageName(finding);
  const pkgVersion = extractPackageVersion(finding);
  const advisoryId = extractAdvisoryId(finding);
  const pinTarget = finding.fixedIn ?? pkgVersion ?? '0.0.0-pinned';

  switch (strategy) {
    case 'csp-cors-tightening':
      return [
        '// HTTP response header tightening (add at edge/reverse-proxy or framework middleware)',
        "const ALLOWED_ORIGINS = new Set(['https://app.internal.invalid']);",
        'export function applyCspAndCorsHeaders(headers: Headers, requestOrigin: string | null): void {',
        '  headers.set(',
        "    'Content-Security-Policy',",
        "    \"default-src 'self'; script-src 'self'; connect-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; object-src 'none'\"",
        '  );',
        "  headers.set('Referrer-Policy', 'no-referrer');",
        '  if (requestOrigin && ALLOWED_ORIGINS.has(requestOrigin)) {',
        "    headers.set('Access-Control-Allow-Origin', requestOrigin);",
        "    headers.set('Vary', 'Origin');",
        '  } else {',
        "    headers.delete('Access-Control-Allow-Origin');",
        '  }',
        '}'
      ].join('\n');

    case 'input-boundary-sanitizer':
      return [
        '// Strip prototype-pollution keys and enforce same-origin/allowlisted redirects',
        "const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);",
        "const ALLOWED_REDIRECT_HOSTS = new Set(['app.internal.invalid']);",
        '',
        'export function sanitizePlainObject<T extends Record<string, unknown>>(input: T): Record<string, unknown> {',
        '  const clean: Record<string, unknown> = Object.create(null);',
        '  for (const [key, value] of Object.entries(input)) {',
        '    if (FORBIDDEN_KEYS.has(key)) continue;',
        '    clean[key] = value;',
        '  }',
        '  return clean;',
        '}',
        '',
        'export function safeRedirectUrl(rawTarget: string, fallback = "/"): string {',
        "  if (rawTarget.startsWith('/') && !rawTarget.startsWith('//')) return rawTarget;",
        '  try {',
        '    const parsed = new URL(rawTarget);',
        "    if (parsed.protocol === 'https:' && ALLOWED_REDIRECT_HOSTS.has(parsed.hostname)) {",
        '      return parsed.toString();',
        '    }',
        '  } catch {',
        '    return fallback;',
        '  }',
        '  return fallback;',
        '}'
      ].join('\n');

    case 'ssrf-egress-guard':
      return [
        `// SSRF private-CIDR egress guard for ${advisoryId} (${pkgName})`,
        '// Also pin dependency in package.json overrides until upstream patches:',
        `//   "overrides": { ${JSON.stringify(pkgName)}: ${JSON.stringify(pinTarget)} }`,
        'const BLOCKED_IPV4_CIDRS = [',
        "  /^10\\./,",
        "  /^127\\./,",
        "  /^169\\.254\\./,",
        "  /^172\\.(1[6-9]|2\\d|3[0-1])\\./,",
        "  /^192\\.168\\./,",
        "  /^0\\./",
        '];',
        'const BLOCKED_HOSTS = new Set([',
        "  'localhost',",
        "  '::1',",
        "  '[::1]',",
        "  'metadata.google.internal'",
        ']);',
        '',
        'export function assertSafeEgressUrl(rawUrl: string, allowHosts: ReadonlySet<string>): URL {',
        '  const parsed = new URL(rawUrl);',
        "  if (parsed.protocol !== 'https:') {",
        "    throw new Error('Blocked non-HTTPS outbound request');",
        '  }',
        '  const host = parsed.hostname.toLowerCase();',
        '  if (BLOCKED_HOSTS.has(host) || BLOCKED_IPV4_CIDRS.some((re) => re.test(host))) {',
        "    throw new Error('Blocked private/loopback/link-local egress target');",
        '  }',
        '  if (host.startsWith(\'fc\') || host.startsWith(\'fd\') || host.startsWith(\'fe80\')) {',
        "    throw new Error('Blocked private IPv6 egress target');",
        '  }',
        '  if (!allowHosts.has(host)) {',
        "    throw new Error('Blocked outbound host outside allowlist');",
        '  }',
        '  return parsed;',
        '}'
      ].join('\n');

    case 'dependency-override-pin':
      return [
        `// Virtual pin for ${advisoryId} (${pkgName}) while upstream fix is unavailable`,
        '// Place in root package.json to freeze transitive drift and gate upgrades in review:',
        '{',
        '  "overrides": {',
        `    ${JSON.stringify(pkgName)}: ${JSON.stringify(pinTarget)}`,
        '  }',
        '}'
      ].join('\n');

    case 'rate-limit-and-circuit-breaker':
      return [
        '// Bounded concurrency, per-key rate limit, and cleanup circuit breaker',
        'const WINDOW_MS = 10_000;',
        'const MAX_REQUESTS_PER_WINDOW = 30;',
        'const MAX_IN_FLIGHT = 8;',
        'const buckets = new Map<string, { count: number; resetAt: number }>();',
        'let inFlight = 0;',
        '',
        'export async function runWithCircuitBreaker<T>(clientKey: string, task: (signal: AbortSignal) => Promise<T>): Promise<T> {',
        '  const now = Date.now();',
        '  const bucket = buckets.get(clientKey);',
        '  if (!bucket || now >= bucket.resetAt) {',
        '    buckets.set(clientKey, { count: 1, resetAt: now + WINDOW_MS });',
        '  } else if (bucket.count >= MAX_REQUESTS_PER_WINDOW) {',
        "    throw new Error('Rate limit exceeded');",
        '  } else {',
        '    bucket.count += 1;',
        '  }',
        '  if (inFlight >= MAX_IN_FLIGHT) {',
        "    throw new Error('Circuit breaker open: concurrency cap reached');",
        '  }',
        '  const controller = new AbortController();',
        '  const timer = setTimeout(() => controller.abort(), 5_000);',
        '  inFlight += 1;',
        '  try {',
        '    return await task(controller.signal);',
        '  } finally {',
        '    clearTimeout(timer);',
        '    inFlight -= 1;',
        '  }',
        '}'
      ].join('\n');

    case 'auth-boundary-guard':
      return [
        '// Fail-closed auth/session boundary guard and anti-cache headers',
        'export function enforceAuthBoundary(session: { userId?: string; tenantId?: string } | null, requiredTenantId: string, headers: Headers): { ok: boolean; status: number } {',
        "  headers.set('Cache-Control', 'no-store, private');",
        "  headers.set('Vary', 'Cookie, Authorization');",
        '  if (!session?.userId) {',
        '    return { ok: false, status: 401 };',
        '  }',
        '  if (session.tenantId !== requiredTenantId) {',
        '    return { ok: false, status: 403 };',
        '  }',
        '  return { ok: true, status: 200 };',
        '}'
      ].join('\n');
  }
}

function buildReproTestStub(finding: AuditFinding, strategy: VirtualPatchStrategy): string {
  if (isFuzzFinding(finding)) {
    const seed = finding.fuzzSeed ?? 'unset-seed';
    const steps = finding.fuzzSteps ?? [];
    return [
      "import { describe, expect, it } from 'vitest';",
      '',
      `describe(${JSON.stringify(`virtual-patch replay: ${finding.bugClass}`)}, () => {`,
      `  it(${JSON.stringify(`replays seed=${seed} without violating invariant`)}, async () => {`,
      `    const seed = ${JSON.stringify(seed)};`,
      `    const steps: string[] = ${JSON.stringify(steps, null, 2).split('\n').join('\n    ')};`,
      `    // Run target route/handler with deterministic seed and steps for ${finding.id}`,
      '    expect(seed.length).toBeGreaterThan(0);',
      '    expect(steps.length).toBeGreaterThanOrEqual(0);',
      "    throw new Error('Replace with live replay assertion; must fail before root-cause fix and pass after.');",
      '  });',
      '});'
    ].join('\n');
  }

  const pkgName = extractPackageName(finding);
  const pkgVersion = extractPackageVersion(finding);
  const advisoryId = extractAdvisoryId(finding);

  if (strategy === 'ssrf-egress-guard') {
    return [
      "import { describe, expect, it } from 'vitest';",
      '',
      `describe(${JSON.stringify(`virtual-patch SSRF guard: ${advisoryId}`)}, () => {`,
      `  it(${JSON.stringify(`blocks private-CIDR and untrusted egress for ${pkgName}`)}, () => {`,
      `    const advisory = ${JSON.stringify(advisoryId)};`,
      `    const blockedTargets = ['http://169.254.169.254/latest/meta-data/', 'https://127.0.0.1/', 'https://untrusted-redirect-target.invalid/'];`,
      '    expect(advisory).toBeTruthy();',
      '    expect(blockedTargets.length).toBe(3);',
      "    throw new Error('Wire assertSafeEgressUrl() and assert every blocked target throws.');",
      '  });',
      '});'
    ].join('\n');
  }

  if (strategy === 'input-boundary-sanitizer') {
    return [
      "import { describe, expect, it } from 'vitest';",
      '',
      `describe(${JSON.stringify(`virtual-patch input boundary: ${advisoryId}`)}, () => {`,
      '  it("strips __proto__ keys and rejects untrusted redirects", () => {',
      "    const untrustedRedirect = 'https://untrusted-redirect-target.invalid/phish';",
      '    const payload = JSON.parse(\'{"__proto__":{"polluted":true},"ok":1}\') as Record<string, unknown>;',
      '    expect(untrustedRedirect).toContain(".invalid");',
      '    expect(Object.prototype.hasOwnProperty.call(payload, "__proto__")).toBe(true);',
      "    throw new Error('Wire sanitizePlainObject() and safeRedirectUrl() and verify invariants.');",
      '  });',
      '});'
    ].join('\n');
  }

  return [
    "import { describe, expect, it } from 'vitest';",
    '',
    `describe(${JSON.stringify(`virtual-patch dependency guard: ${advisoryId}`)}, () => {`,
    `  it(${JSON.stringify(`tracks unpatched advisory ${advisoryId} in ${pkgName}${pkgVersion ? `@${pkgVersion}` : ''}`)}, () => {`,
    `    const pkg = ${JSON.stringify(pkgName)};`,
    `    const installedVersion = ${JSON.stringify(pkgVersion ?? 'unknown')};`,
    `    const advisory = ${JSON.stringify(advisoryId)};`,
    '    expect({ pkg, installedVersion, advisory }).toBeTruthy();',
    "    throw new Error('Replace with assertion verifying compensating control or patched upstream release.');",
    '  });',
    '});'
  ].join('\n');
}

function buildRetireCondition(finding: AuditFinding): string {
  if (isFuzzFinding(finding)) {
    if (finding.fuzzSeed) {
      return `root-cause fix merges and invariant replay seed=${finding.fuzzSeed} passes cleanly`;
    }
    return 'root-cause fix merges and invariant replay passes cleanly';
  }
  if (finding.fixedIn) {
    return `upstream publishes a patched release (>= ${finding.fixedIn}) and OSV reports fixAvailable=true`;
  }
  return 'upstream publishes a patched release and OSV reports fixAvailable=true';
}

function controlFenceLang(strategy: VirtualPatchStrategy): string {
  return strategy === 'dependency-override-pin' ? 'jsonc' : 'ts';
}

export function buildVirtualPatchPlan(report: AuditReport): VirtualPatchPlanSummary {
  const items: VirtualPatchPlanItem[] = [];
  let unpatchedCveCount = 0;
  let activelyExploitedCount = 0;
  let invariantFailureCount = 0;

  for (const finding of report.findings) {
    if (!isEligibleFinding(finding)) continue;

    const exploited = isActivelyExploited(finding);
    const fuzz = isFuzzFinding(finding);
    const unpatched = isUnpatchedCve(finding);
    const strategy = selectStrategy(finding);
    const severity: FindingSeverity = exploited ? 'P0' : finding.severity;

    if (unpatched) unpatchedCveCount += 1;
    if (exploited) activelyExploitedCount += 1;
    if (fuzz) invariantFailureCount += 1;

    items.push({
      id: `vp-${sanitizeId(finding.id)}`,
      findingId: finding.id,
      bugClass: finding.bugClass,
      severity,
      strategy,
      title: finding.title,
      rationale: buildRationale(finding, strategy, exploited),
      activelyExploited: exploited,
      ...(finding.fixAvailable !== undefined ? { fixAvailable: finding.fixAvailable } : {}),
      ...(finding.fixedIn !== undefined ? { fixedIn: finding.fixedIn } : {}),
      compensatingControl: buildCompensatingControl(finding, strategy),
      reproTestStub: buildReproTestStub(finding, strategy),
      retireWhen: buildRetireCondition(finding)
    });
  }

  items.sort((a, b) => {
    if (a.activelyExploited !== b.activelyExploited) {
      return a.activelyExploited ? -1 : 1;
    }
    const sevDiff = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
    if (sevDiff !== 0) return sevDiff;
    return a.id.localeCompare(b.id);
  });

  return {
    totalEligible: items.length,
    unpatchedCveCount,
    activelyExploitedCount,
    invariantFailureCount,
    items
  };
}

export function renderVirtualPatchMarkdownSection(summary: VirtualPatchPlanSummary): string {
  if (summary.items.length === 0) {
    return '';
  }

  const lines: string[] = [
    '## Virtual Patches & Compensating Controls',
    '',
    `- **Eligible Findings:** ${summary.totalEligible} | **Unpatched CVEs:** ${summary.unpatchedCveCount} | **Actively Exploited (KEV):** ${summary.activelyExploitedCount} | **Fuzz Failures:** ${summary.invariantFailureCount}`,
    ''
  ];

  summary.items.forEach((item, idx) => {
    const kevBadge = item.activelyExploited ? ' [KEV / ACTIVELY EXPLOITED]' : '';
    const lang = controlFenceLang(item.strategy);
    lines.push(
      `### ${idx + 1}. [${item.severity}] ${item.title}${kevBadge}`,
      `- **Patch ID:** \`${item.id}\` | **Finding ID:** \`${item.findingId}\` | **Bug Class:** \`${item.bugClass}\` | **Strategy:** \`${item.strategy}\``,
      ...(item.fixAvailable !== undefined
        ? [`- **Fix Available:** \`${String(item.fixAvailable)}\`${item.fixedIn ? ` | **Fixed In:** \`${item.fixedIn}\`` : ''}`]
        : []),
      `- **Rationale:** ${item.rationale}`,
      '',
      '**Compensating Control:**',
      `\`\`\`${lang}`,
      item.compensatingControl,
      '```',
      '',
      '**Minimal Failing Repro Test Stub:**',
      '```ts',
      item.reproTestStub,
      '```',
      '',
      `- **Auto-Retire Condition:** ${item.retireWhen}`,
      ''
    );
  });

  return lines.join('\n');
}
