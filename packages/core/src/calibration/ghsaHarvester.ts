import { execFile } from 'node:child_process';
import { buildRuleCatalog } from '../exchange/catalog.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type ExchangeSeverity,
  type RuleGapProposal
} from '../exchange/schema.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';

export interface GhsaAdvisorySummary {
  ghsaId: string;
  cveId?: string;
  ecosystem: 'npm' | 'pip' | string;
  severity: string;
  summary: string;
  cweIds: string[];
  publishedAt?: string;
}

export interface GhsaCweCluster {
  cweId: string;
  count: number;
  covered: boolean;
  matchedRuleIds: string[];
  sampleAdvisoryIds: string[];
  sampleSummary: string;
  sinkFramework?: string;
}

export interface GhsaHarvestOptions {
  online?: boolean;
  maxPerEcosystem?: number;
  fixtures?: readonly GhsaAdvisorySummary[];
  fetcher?: (url: string) => Promise<GhsaAdvisorySummary[] | null>;
}

export interface GhsaHarvestResult {
  mode: 'offline-fixtures' | 'online-ghsa' | 'offline-skipped';
  advisoriesAnalyzed: number;
  skippedOutOfScopeCount: number;
  clusters: GhsaCweCluster[];
  gapProposals: RuleGapProposal[];
  warnings: string[];
}

export const CWE_RULE_TOKENS: Readonly<Record<string, readonly string[]>> = {
  'CWE-20': [
    'trpc-missing-input-validation-or-idor',
    'mass-assignment-orm-write',
    'api-input-validation',
    'electron-unvalidated-ipc-or-shell',
    'mcp-tool-unvalidated-sink'
  ],
  'CWE-22': ['path-prefix-traversal', 'zip-slip', 'traversal'],
  'CWE-59': ['path-prefix-traversal', 'path-traversal-fs-sink', 'zip-slip-archive-extraction', 'path-traversal'],
  'CWE-73': ['path-prefix-traversal', 'path-traversal-fs-sink', 'unsafe-file-upload-handling', 'path-traversal'],
  'CWE-78': ['unsafe-media-command-interpolation', 'command-injection', 'exec'],
  'CWE-79': ['xss', 'dangerously', 'content-script-unsafe-dom', 'innerhtml'],
  'CWE-88': ['command-injection-shell-exec', 'unsafe-media-command-interpolation', 'command-injection'],
  'CWE-89': ['sql-raw-query-interpolation', 'sql'],
  'CWE-94': ['xss-sink', 'eval', 'code-injection'],
  'CWE-95': ['js-template-sandbox-escape', 'vm2-sandbox-escape-usage', 'dynamic-function-code-sink', 'python-code-injection-sink', 'code-injection', 'xss-sink'],
  'CWE-116': ['xss-sink', 'csv-formula-injection', 'mv3-content-script-unsafe-dom', 'unsafe-template-compiler-sink'],
  'CWE-200': ['secret', 'env', 'leak', 'token'],
  'CWE-287': ['jwt', 'oauth', 'auth'],
  'CWE-290': [
    'spoofable-ip-header-trust',
    'host-header-dns-rebinding',
    'dns-rebinding-unguarded-local-server',
    'local-server-missing-host-or-token-guard',
    'oauth-wildcard-redirect-uri'
  ],
  'CWE-295': ['tls-verification-disabled', 'expiring-tls-cert', 'mixed-content-asset'],
  'CWE-306': ['missing-auth', 'unauthenticated'],
  'CWE-311': ['tls-verification-disabled', 'db-backup-and-connection-safety-gap', 'missing-hsts', 'mixed-content-asset'],
  'CWE-312': [
    'client-token-localstorage',
    'committed-env',
    'pii-in-url-query-string',
    'log-secret-leakage',
    'db-backup-and-connection-safety-gap'
  ],
  'CWE-327': ['weak-password-hashing', 'crypto'],
  'CWE-345': [
    'unverified-stripe-webhook',
    'webhook-replay-timestamp-unguarded',
    'webhook-parsed-json-before-verify',
    'missing-or-invalid-sri',
    'webhook-verification'
  ],
  'CWE-346': [
    'host-header-dns-rebinding',
    'untrusted-host-header-url',
    'postmessage-missing-origin-check',
    'websocket-missing-origin-check',
    'live-cors-origin-reflection',
    'cors-wildcard'
  ],
  'CWE-347': [
    'jwt-unverified-decode',
    'jwt-missing-expiration-or-alg-pinning',
    'unverified-stripe-webhook',
    'non-constant-time-secret-compare'
  ],
  'CWE-352': ['csrf', 'origin'],
  'CWE-367': ['path-prefix-traversal', 'path-traversal-fs-sink', 'webhook-missing-idempotency'],
  'CWE-384': ['session-fixation'],
  'CWE-400': ['unbounded-response-stream-and-callback-ordering', 'rate-limit', 'unbounded', 'depth-or-complexity', 'redos'],
  'CWE-407': ['redos-catastrophic-regex', 'graphql-missing-depth-or-complexity-limit', 'redos'],
  'CWE-434': ['unsafe-file-upload'],
  'CWE-436': ['spoofable-ip-header-trust', 'host-header-dns-rebinding', 'untrusted-host-header-url'],
  'CWE-494': ['missing-or-invalid-sri', 'github-actions-unpinned-sha', 'unpinned-git-or-url-dependency', 'mcp-tool-rug-pull-unpinned'],
  'CWE-502': [
    'js-template-sandbox-escape',
    'dynamic-function-code-sink',
    'python-code-injection-sink',
    'prototype-pollution-unsafe-merge',
    'xml-xxe-external-entity',
    'deserialization',
    'pickle',
    'yaml'
  ],
  'CWE-522': [
    'client-token-localstorage',
    'session-cookie-unsafe-options',
    'insecure-cookie-flags',
    'tls-verification-disabled',
    'weak-password-hashing'
  ],
  'CWE-532': ['log-secret-leakage', 'pii-in-url-query-string', 'guest-dom-secret-or-pii-leak', 'secret-exposure'],
  'CWE-598': ['pii-in-url-query-string'],
  'CWE-601': ['open-redirect'],
  'CWE-611': ['xml-xxe', 'xxe'],
  'CWE-639': [
    'idor-missing-owner-scope',
    'stripe-billing-portal-or-cancel-idor',
    'trpc-missing-input-validation-or-idor',
    'authorization-idor'
  ],
  'CWE-674': [
    'graphql-missing-depth-or-complexity-limit',
    'graphql-introspection-or-depth-unbounded',
    'redos-catastrophic-regex'
  ],
  'CWE-770': [
    'missing-api-rate-limit',
    'llm-unbounded-token-cost',
    'websocket-missing-payload-limit',
    'unbounded-media-process-spawn'
  ],
  'CWE-789': ['websocket-missing-payload-limit', 'unsafe-file-upload-handling', 'unbounded-media-process-spawn'],
  'CWE-798': ['hardcoded-secret', 'secrets'],
  'CWE-829': [
    'missing-or-invalid-sri',
    'unexpected-third-party-request',
    'unpinned-git-or-url-dependency',
    'github-actions-unpinned-sha',
    'mcp-unpinned-remote-endpoint'
  ],
  'CWE-862': [
    'missing-auth',
    'unprotected-trpc-or-cron-endpoint',
    'graphql-resolver-missing-auth-guard',
    'nextjs-unprotected-server-action',
    'api-auth-guard'
  ],
  'CWE-863': [
    'idor-missing-owner-scope',
    'missing-rls',
    'open-firestore-rules',
    'llm-rag-missing-tenant-filter',
    'authorization-idor'
  ],
  'CWE-913': ['js-template-sandbox-escape', 'vm2-sandbox-escape-usage', 'prototype-pollution-unsafe-merge', 'mass-assignment-orm-write'],
  'CWE-918': ['ssrf'],
  'CWE-942': ['cors', 'externally-connectable', 'postmessage'],
  'CWE-943': ['sql-raw-query-interpolation', 'trpc-missing-input-validation-or-idor', 'mass-assignment-orm-write'],
  'CWE-1236': ['csv-formula-injection'],
  'CWE-1286': ['host-header-dns-rebinding', 'dns-rebinding-unguarded-local-server', 'local-server-missing-host-or-token-guard', 'local-server-non-loopback-bind'],
  'CWE-1321': ['prototype-pollution'],
  'CWE-1333': ['redos'],
  'CWE-1336': ['js-template-sandbox-escape', 'unsafe-template-compiler-sink', 'xss-sink', 'code-injection']
};

function mapSeverity(raw: string): ExchangeSeverity {
  const s = raw.toLowerCase();
  if (s === 'critical' || s === 'high') return 'P0';
  if (s === 'medium' || s === 'moderate') return 'P1';
  return 'P2';
}

function normalizeGhApiAdvisories(raw: unknown[], ecosystem: string): GhsaAdvisorySummary[] {
  const out: GhsaAdvisorySummary[] = [];
  for (const item of raw) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as Record<string, unknown>;
    const ghsaId = typeof obj.ghsa_id === 'string' ? obj.ghsa_id : undefined;
    if (!ghsaId) continue;
    const cwesRaw = Array.isArray(obj.cwes) ? obj.cwes : [];
    const cweIds = cwesRaw
      .map((c) => (c && typeof c === 'object' ? (c as { cwe_id?: unknown }).cwe_id : undefined))
      .filter((id): id is string => typeof id === 'string' && /^CWE-\d+$/i.test(id))
      .map((id) => id.toUpperCase());
    out.push({
      ghsaId,
      cveId: typeof obj.cve_id === 'string' ? obj.cve_id : undefined,
      ecosystem,
      severity: typeof obj.severity === 'string' ? obj.severity : 'medium',
      summary: typeof obj.summary === 'string' ? obj.summary : ghsaId,
      cweIds,
      publishedAt: typeof obj.published_at === 'string' ? obj.published_at : undefined
    });
  }
  return out;
}

function fetchViaGhCli(endpoint: string): Promise<unknown[] | null> {
  return new Promise((resolve) => {
    execFile(
      'gh',
      ['api', endpoint],
      { shell: false, timeout: 10_000, maxBuffer: 2 * 1024 * 1024, windowsHide: true },
      (err, stdout) => {
        if (err || !stdout) {
          resolve(null);
          return;
        }
        try {
          const parsed = JSON.parse(stdout) as unknown;
          resolve(Array.isArray(parsed) ? parsed : null);
        } catch {
          resolve(null);
        }
      }
    );
  });
}

async function fetchPublicAdvisories(ecosystem: 'npm' | 'pip', limit: number): Promise<GhsaAdvisorySummary[] | null> {
  const endpoint = `/advisories?ecosystem=${ecosystem}&per_page=${Math.min(50, Math.max(5, limit))}&type=reviewed`;
  const ghRes = await fetchViaGhCli(endpoint);
  if (ghRes) {
    return normalizeGhApiAdvisories(ghRes, ecosystem);
  }
  try {
    const res = await fetch(`https://api.github.com${endpoint}`, {
      headers: {
        Accept: 'application/vnd.github+json',
        'User-Agent': 'ProdWeld-Corpus-Harvester/1.0'
      },
      signal: AbortSignal.timeout(10_000)
    });
    if (!res.ok) return null;
    const data = (await res.json()) as unknown;
    return Array.isArray(data) ? normalizeGhApiAdvisories(data, ecosystem) : null;
  } catch {
    return null;
  }
}

const FRAMEWORK_SINK_EXTRACTORS: ReadonlyArray<{
  key: string;
  re: RegExp;
  ruleIds: readonly string[];
}> = [
  { key: 'nextjs::middleware-auth', re: /\bnext\.?js\b.*\b(?:middleware|server\s+action|ssrf|header)\b/i, ruleIds: ['nextjs-unprotected-server-action', 'nextjs-unsafe-config'] },
  { key: 'hono::middleware-cors', re: /\bhono\b.*\b(?:cors|csrf|jwt|redirect|header)\b/i, ruleIds: ['modern-framework-security-gap', 'cors-wildcard'] },
  { key: 'prisma::raw-query', re: /\bprisma\b.*\b(?:queryraw|sql|injection|transaction)\b/i, ruleIds: ['sql-raw-query-interpolation', 'non-atomic-balance-race'] },
  { key: 'drizzle::raw-query', re: /\bdrizzle\b.*\b(?:sql\.raw|injection|where|delete)\b/i, ruleIds: ['sql-raw-query-interpolation', 'modern-framework-security-gap'] },
  { key: 'github-actions::workflow', re: /\bgithub\s+actions?\b.*\b(?:injection|unpinned|permissions|workflow)\b/i, ruleIds: ['github-actions-script-injection', 'github-actions-unpinned-sha'] },
  { key: 'graphql::resolver-depth', re: /\bgraphql\b.*\b(?:introspection|depth|batch|complexity|resolver)\b/i, ruleIds: ['graphql-introspection-enabled-prod', 'graphql-missing-depth-or-complexity-limit'] },
  { key: 'svelte-astro::raw-html', re: /\b(?:svelte|astro)\b.*\b(?:@html|set:html|xss|injection)\b/i, ruleIds: ['modern-framework-security-gap', 'xss-sink'] },
  { key: 'bullmq::worker-dos', re: /\bbullmq\b.*\b(?:concurrency|backoff|redis|memory|queue)\b/i, ruleIds: ['modern-framework-security-gap'] },
  { key: 'mcp::tool-sink', re: /\bmcp\b.*\b(?:tool|command|prompt|injection|ssrf)\b/i, ruleIds: ['mcp-tool-unvalidated-sink', 'llm-unsafe-tool-execution'] }
];

export function inferGhsaSinkFramework(summary: string, ecosystem: string): string | undefined {
  for (const ext of FRAMEWORK_SINK_EXTRACTORS) {
    if (ext.re.test(summary)) return ext.key;
  }
  const lower = summary.toLowerCase();
  if (lower.includes('prototype pollution')) return `${ecosystem}::prototype-merge`;
  if (lower.includes('path traversal') || lower.includes('directory traversal')) return `${ecosystem}::fs-path-sink`;
  if (lower.includes('ssrf') || lower.includes('server-side request forgery')) return `${ecosystem}::outbound-fetch`;
  if (lower.includes('open redirect')) return `${ecosystem}::http-redirect`;
  if (lower.includes('regular expression') || lower.includes('redos')) return `${ecosystem}::regex-backtrack`;
  return undefined;
}

const NATIVE_MEMORY_SAFETY_CWES = new Set<string>([
  'CWE-119',
  'CWE-120',
  'CWE-121',
  'CWE-122',
  'CWE-125',
  'CWE-190',
  'CWE-401',
  'CWE-415',
  'CWE-416',
  'CWE-476',
  'CWE-787'
]);

const OUT_OF_LANE_NON_WEB_GHSA_RE =
  /\b(?:c[- ]extension|native\s+(?:extension|addon|binding|library|binary|module)|(?:c[- ]extension|native|heap)\s+memory\s+leak|memory\s+leak\s+in\s+(?:c[- ]extension|native)|use[- ]after[- ]free|double[- ]free|null\s+pointer\s+dereference|heap\s+(?:buffer\s+)?overflow|stack\s+(?:buffer\s+)?overflow|buffer\s+(?:overflow|over-?read)|out[- ]of[- ]bounds\s+(?:read|write|memory|access)|segmentation\s+fault|sigsegv|hardware\s+exception|cpu\s+exception|pillow|ujson|p2p|peer[- ]to[- ]peer|libp2p|gossipsub|abstractintegratedmodule|blockchain\s+(?:node|consensus|peer)|validator\s+node|mempool|smart\s+contract|firmware|kernel\s+driver|cuda|gpu\s+driver)\b/i;

export function isOutOfLaneNonWebGhsaAdvisory(adv: GhsaAdvisorySummary): boolean {
  if (OUT_OF_LANE_NON_WEB_GHSA_RE.test(adv.summary)) {
    return true;
  }
  if (
    adv.cweIds.length > 0 &&
    adv.cweIds.every((cwe) => NATIVE_MEMORY_SAFETY_CWES.has(cwe.trim().toUpperCase()))
  ) {
    return true;
  }
  return false;
}

export async function harvestGhsaAdvisories(
  options: GhsaHarvestOptions = {}
): Promise<GhsaHarvestResult> {
  const warnings: string[] = [];
  const limit = options.maxPerEcosystem ?? 30;
  let rawAdvisories: GhsaAdvisorySummary[] = [];
  let mode: GhsaHarvestResult['mode'] = 'offline-skipped';

  if (options.fixtures) {
    mode = 'offline-fixtures';
    rawAdvisories = [...options.fixtures];
  } else if (options.online) {
    mode = 'online-ghsa';
    for (const eco of ['npm', 'pip'] as const) {
      const list = options.fetcher
        ? await options.fetcher(`https://api.github.com/advisories?ecosystem=${eco}&per_page=${limit}`)
        : await fetchPublicAdvisories(eco, limit);
      if (list) {
        rawAdvisories.push(...list);
      } else {
        warnings.push(`Could not fetch public GHSA advisories for ecosystem "${eco}" (offline or rate-limited).`);
      }
    }
  }

  let skippedOutOfScopeCount = 0;
  const advisories: GhsaAdvisorySummary[] = [];
  for (const adv of rawAdvisories) {
    if (isOutOfLaneNonWebGhsaAdvisory(adv)) {
      skippedOutOfScopeCount += 1;
      continue;
    }
    advisories.push(adv);
  }

  const catalog = await buildRuleCatalog();
  const catalogIds = catalog.map((e) => `${e.ruleId} ${e.ruleFamily}`.toLowerCase());

  const byCwe = new Map<string, GhsaAdvisorySummary[]>();
  for (const adv of advisories) {
    const ids = adv.cweIds.length > 0 ? adv.cweIds : ['CWE-UNCLASSIFIED'];
    for (const cwe of ids) {
      const bucket = byCwe.get(cwe) ?? [];
      bucket.push(adv);
      byCwe.set(cwe, bucket);
    }
  }

  const clusters: GhsaCweCluster[] = [];
  const gapProposals: RuleGapProposal[] = [];
  const now = new Date().toISOString();

  for (const [cweId, items] of [...byCwe.entries()].sort((a, b) => b[1].length - a[1].length)) {
    const tokens = CWE_RULE_TOKENS[cweId] ?? [];
    const matchedRuleIds: string[] = [];
    const catalogRuleIdSet = new Set(catalog.map((e) => e.ruleId.toLowerCase()));
    const sampleSummary = sanitizeTextForWeldShield(items[0]?.summary ?? cweId).slice(0, 180);
    const sinkFramework = inferGhsaSinkFramework(
      items.map((i) => i.summary).join(' '),
      items[0]?.ecosystem ?? 'npm'
    );

    // Prefer concrete sink/framework rule-ID matching first, then exact CWE rule tokens
    if (sinkFramework) {
      const fwMatch = FRAMEWORK_SINK_EXTRACTORS.find((e) => e.key === sinkFramework);
      if (fwMatch) {
        for (const rid of fwMatch.ruleIds) {
          if (catalogRuleIdSet.has(rid.toLowerCase()) && !matchedRuleIds.includes(rid)) {
            matchedRuleIds.push(rid);
          }
        }
      }
    }
    for (let i = 0; i < catalog.length; i++) {
      const text = catalogIds[i]!;
      if (tokens.some((tok) => text.includes(tok.toLowerCase())) && !matchedRuleIds.includes(catalog[i]!.ruleId)) {
        matchedRuleIds.push(catalog[i]!.ruleId);
      }
    }
    const covered = matchedRuleIds.length > 0;
    clusters.push({
      cweId,
      count: items.length,
      covered,
      matchedRuleIds: matchedRuleIds.slice(0, 5),
      sampleAdvisoryIds: items.slice(0, 5).map((i) => i.cveId ?? i.ghsaId),
      sampleSummary,
      ...(sinkFramework ? { sinkFramework } : {})
    });

    if (!covered && cweId !== 'CWE-UNCLASSIFIED') {
      const highestSev = items.reduce<ExchangeSeverity>(
        (best, item) => {
          const cur = mapSeverity(item.severity);
          if (cur === 'P0' || best === 'P0') return 'P0';
          if (cur === 'P1' || best === 'P1') return 'P1';
          return 'P2';
        },
        'P2'
      );
      const slug = cweId.toLowerCase();
      gapProposals.push({
        schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
        gapId: `ghsa-gap-${slug}`,
        sourceTool: 'weld-corpus-ghsa',
        discoveredAt: now,
        title: `Uncovered GHSA CWE cluster: ${cweId}`,
        ruleFamily: `ghsa-${slug}`,
        severity: highestSev,
        genericPattern: `Observed ${items.length} public advisory item(s) mapped to ${cweId}: ${sampleSummary}`.slice(0, 300),
        whyMissed: `No live rule catalog entry matched ${cweId} root-cause tokens.`,
        sanitizedExample: items.slice(0, 3).map((i) => i.cveId ?? i.ghsaId).join(', '),
        suggestedRuleId: `ghsa-${slug}-check`,
        generalizable: true,
        status: 'proposed',
        seenCount: items.length
      });
    }
  }

  return {
    mode,
    advisoriesAnalyzed: advisories.length,
    skippedOutOfScopeCount,
    clusters,
    gapProposals,
    warnings
  };
}
