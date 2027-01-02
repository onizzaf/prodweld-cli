/**
 * Deterministic Discovery Signal Classifier — pure, zero-Node-dependency module.
 * Safe to import from Node CLI, Vite browser bundles, and Cloudflare Pages Functions.
 */
import { BUG_CLASS_FAMILY_MAP } from '../exchange/bugClassFamilyMap.js';
import { classifyGapLane } from '../exchange/gapLaneRouter.js';
import type { ExchangeGapStatus, ExchangeSeverity } from '../exchange/schema.js';
import {
  AUDITOR_PROPRIETARY_REGISTRY,
  mapAuditorIdToProprietaryName
} from '../report/sanitization.js';
import { FORGE_MEGA_AUDITOR_MAP } from '../runner/compoundChainCorrelator.js';

export type DiscoveryBucket =
  | 'NEW_AUDITOR_CANDIDATE'
  | 'EXISTING_AUDITOR_UPGRADE'
  | 'ALREADY_COVERED_ALIAS'
  | 'OUT_OF_SCOPE_NOISE';

export type DiscoverySourceKind =
  | 'ghsa-cluster'
  | 'oss-commit-pattern'
  | 'weldlab-recall-gap'
  | 'weldrelay-gap-proposal';

export interface DiscoveryCandidateInput {
  id: string;
  sourceKind: DiscoverySourceKind;
  sourceId: string;
  title: string;
  summary: string;
  ruleFamily?: string;
  severity: ExchangeSeverity;
  count: number;
  cweId?: string;
  suggestedRuleId?: string;
  coveredByRuleIds?: readonly string[];
  coveredByAuditorIds?: readonly string[];
  evidenceBadges?: readonly string[];
  status?: ExchangeGapStatus;
  discoveredAt?: string;
  ecosystem?: string;
  whyMissed?: string;
  generalizable?: boolean;
}

export interface DiscoveryClassifierContext {
  catalogRuleIds?: ReadonlyArray<{ ruleId: string; ruleFamily: string; auditorId?: string }>;
  aliasTokens?: ReadonlySet<string>;
  cweRuleTokens?: Readonly<Record<string, readonly string[]>>;
}

export interface ClassifiedDiscoveryItem {
  id: string;
  sourceKind: DiscoverySourceKind;
  sourceId: string;
  title: string;
  bucket: DiscoveryBucket;
  signalScore: number;
  severity: ExchangeSeverity;
  count: number;
  cweId?: string;
  ruleFamily: string;
  reason: string;
  coveringAuditorIds?: string[];
  coveringProprietaryNames?: string[];
  targetAuditorId?: string;
  targetProprietaryName?: string;
  suggestedAuditorId?: string;
  suggestedProprietaryName?: string;
  suggestedScope?: 'repo' | 'url';
  suggestedTier?: 'fast' | 'push' | 'release';
  suggestedBugClasses?: string[];
  strengthensForgeChains?: string[];
  evidenceBadges: string[];
  sanitizedSummary: string;
  status?: ExchangeGapStatus;
  discoveredAt: string;
}

export interface DiscoveryFeedSummary {
  total: number;
  newAuditorCandidates: number;
  existingAuditorUpgrades: number;
  alreadyCoveredAliases: number;
  outOfScopeNoise: number;
  avgSignalScore: number;
  actionableAvgSignalScore?: number;
}

export interface DiscoveryFeed {
  schemaVersion: '1.0.0';
  generatedAt: string;
  summary: DiscoveryFeedSummary;
  items: ClassifiedDiscoveryItem[];
}

const DEFAULT_CWE_TOKENS: Readonly<Record<string, readonly string[]>> = {
  'CWE-20': ['api-input-validation', 'mass-assignment', 'mcp-tool-unvalidated-sink'],
  'CWE-22': ['path-prefix-traversal', 'zip-slip', 'traversal'],
  'CWE-59': ['path-prefix-traversal', 'path-traversal', 'symlink-webroot-escape'],
  'CWE-73': ['path-prefix-traversal', 'path-traversal', 'symlink-webroot-escape'],
  'CWE-78': ['command-injection', 'unsafe-media-command-interpolation'],
  'CWE-79': ['xss', 'content-script-unsafe-dom'],
  'CWE-88': ['command-injection', 'unsafe-media-command-interpolation'],
  'CWE-89': ['sql-raw-query-interpolation', 'sql'],
  'CWE-94': ['xss-sink', 'code-injection'],
  'CWE-95': ['js-template-sandbox-escape', 'vm2-sandbox-escape-usage', 'dynamic-function-code-sink', 'python-code-injection-sink', 'code-injection'],
  'CWE-116': ['xss-sink', 'csv-formula-injection', 'mv3-content-script-unsafe-dom', 'unsafe-template-compiler-sink'],
  'CWE-200': ['secret', 'env', 'leak', 'token'],
  'CWE-287': ['jwt', 'oauth', 'auth'],
  'CWE-290': ['host-header-dns-rebinding', 'dns-rebinding-unguarded-local-server', 'local-server-missing-host-or-token-guard', 'spoofable-ip-header-trust'],
  'CWE-295': ['tls-verification-disabled', 'expiring-tls-cert', 'mixed-content-asset'],
  'CWE-306': ['missing-auth', 'unauthenticated'],
  'CWE-311': ['tls-verification-disabled', 'db-backup-and-connection-safety-gap', 'missing-hsts'],
  'CWE-312': ['client-token-localstorage', 'committed-env', 'log-secret-leakage'],
  'CWE-327': ['weak-password-hashing', 'crypto'],
  'CWE-345': ['unverified-stripe-webhook', 'webhook-verification'],
  'CWE-346': ['host-header-dns-rebinding', 'untrusted-host-header-url', 'postmessage-missing-origin-check', 'cors-wildcard'],
  'CWE-347': ['jwt-unverified-decode', 'unverified-stripe-webhook', 'non-constant-time-secret-compare'],
  'CWE-352': ['csrf', 'origin'],
  'CWE-362': ['lockless-state-file-race', 'non-atomic-balance-race'],
  'CWE-367': ['path-prefix-traversal', 'symlink-webroot-escape', 'webhook-missing-idempotency'],
  'CWE-384': ['session-fixation'],
  'CWE-400': ['rate-limit', 'unbounded', 'redos', 'unbounded-response-stream-and-callback-ordering'],
  'CWE-436': ['spoofable-ip-header-trust', 'host-header-dns-rebinding', 'untrusted-host-header-url'],
  'CWE-407': ['redos-catastrophic-regex', 'redos'],
  'CWE-434': ['unsafe-file-upload'],
  'CWE-494': ['missing-or-invalid-sri', 'github-actions-unpinned-sha', 'unpinned-git-or-url-dependency', 'mcp-tool-rug-pull-unpinned'],
  'CWE-502': ['js-template-sandbox-escape', 'dynamic-function-code-sink', 'python-code-injection-sink', 'prototype-pollution-unsafe-merge', 'xml-xxe-external-entity', 'deserialization', 'pickle', 'yaml'],
  'CWE-522': ['session-cookie-unsafe-options', 'insecure-cookie-flags', 'weak-password-hashing'],
  'CWE-532': ['log-secret-leakage', 'pii-in-url-query-string', 'secret-exposure'],
  'CWE-598': ['pii-in-url-query-string'],
  'CWE-601': ['open-redirect'],
  'CWE-611': ['xml-xxe', 'xxe'],
  'CWE-639': ['idor-missing-owner-scope', 'authorization-idor'],
  'CWE-674': ['graphql-missing-depth-or-complexity-limit', 'redos-catastrophic-regex'],
  'CWE-770': ['missing-api-rate-limit', 'llm-unbounded-token-cost', 'websocket-missing-payload-limit'],
  'CWE-789': ['websocket-missing-payload-limit', 'unsafe-file-upload-handling'],
  'CWE-798': ['hardcoded-secret', 'secrets'],
  'CWE-829': ['missing-or-invalid-sri', 'unexpected-third-party-request', 'unpinned-git-or-url-dependency', 'github-actions-unpinned-sha', 'mcp-unpinned-remote-endpoint'],
  'CWE-862': ['missing-auth', 'api-auth-guard', 'nextjs-unprotected-server-action'],
  'CWE-863': ['idor-missing-owner-scope', 'missing-rls', 'authorization-idor'],
  'CWE-913': ['js-template-sandbox-escape', 'vm2-sandbox-escape-usage', 'prototype-pollution-unsafe-merge'],
  'CWE-918': ['ssrf'],
  'CWE-942': ['cors', 'postmessage', 'externally-connectable'],
  'CWE-943': ['sql-raw-query-interpolation', 'trpc-missing-input-validation-or-idor', 'mass-assignment-orm-write'],
  'CWE-1236': ['csv-formula-injection'],
  'CWE-1286': ['host-header-dns-rebinding', 'dns-rebinding-unguarded-local-server', 'local-server-missing-host-or-token-guard'],
  'CWE-1321': ['prototype-pollution'],
  'CWE-1333': ['redos'],
  'CWE-1336': ['js-template-sandbox-escape', 'unsafe-template-compiler-sink', 'xss-sink', 'code-injection']
};

const OUT_OF_SCOPE_APPLIANCE_RE =
  /\b(?:cisco|fortinet|fortios|fortigate|fortimanager|fortianalyzer|palo\s*alto|pan-os|ivanti|pulse[- ]secure|sonicwall|sma\s*\d{3,4}|citrix|netscaler|juniper|mikrotik|f5\s+big-ip|big-ip|check\s+point\s+(?:security|vpn|firewall|gateway|quantum|gaia)|watchguard|barracuda|sophos|zyxel|d-link|tp-?link|netgear|ubiquiti|qnap|synology|hikvision|dahua|vmware|esxi|vcenter|mitel|micollab|papercut|print\s+management|ssl\s+vpn|(?:vpn|network|security|hardware)\s+appliance|solarwinds|moveit|screenconnect|connectwise|wordpress|drupal|joomla|magento|sharepoint|microsoft\s+exchange|zimbra|confluence|jira|coldfusion|weblogic|sap\s+netweaver|oracle\s+e-business|(?<!\.)php)\b/i;

const OUT_OF_SCOPE_NATIVE_CODEC_RE =
  /\b(?:pillow|ujson|imagemagick|libpng|libtiff|libjpeg|libwebp|freetype|ffmpeg\s+codec)\b/i;

const OUT_OF_SCOPE_NATIVE_RE =
  /\b(?:btrfs|ext4|xfs|linux\s+kernel|netfilter|ioctl|use[- ]after[- ]free|double[- ]free|heap[- ]buffer[- ]overflow|stack[- ]buffer[- ]overflow|out[- ]of[- ]bounds\s+(?:read|write)|null\s+pointer\s+dereference|firmware|bios|uefi|kernel\s+driver|hardware\s+trap|integer\s+(?:overflow|underflow)\s+in\s+c|gpu\s+driver|memory\s+corruption)\b/i;

const WEB_AI_RELEVANCE_HIGH_RE =
  /\b(?:javascript|typescript|node\.?js|next\.?js|react|vite|express|fastify|hono|cloudflare|worker|graphql|trpc|oauth|jwt|webhook|stripe|mcp|llm|rag|prompt|template|sandbox|vm2|dns\s+rebind|host\s+header|ssrf|idor|csrf|cors|websocket|postmessage|python|fastapi|django|flask|api|http|browser|cookie|session|secret|token)\b/i;

const WEB_AI_RELEVANCE_MOD_RE =
  /\b(?:sql|database|upload|archive|zip|xml|csv|regex|redos|symlink|toctou|log|logging|cache|backup|migration|docker|k8s|kubernetes|terraform|iam|npm|pip|pypi|dependency|header|csp|hsts|wcag|a11y|seo|manifest|pwa)\b/i;

const EXISTING_AUDITOR_DOMAIN_RULES: ReadonlyArray<{
  pattern: RegExp;
  auditorId: string;
  rationale: string;
  forgeChains: readonly string[];
}> = [
  {
    pattern: /\b(?:template\s+(?:injection|escape|compiler)|ssti|sandbox\s+escape|vm2|new\s+function|cwe-95|cwe-1336)\b/i,
    auditorId: 'injection-and-upload',
    rationale: 'Extends ArcCrucible JS sandbox escape, dynamic code evaluation, and server-side template compiler checks.',
    forgeChains: ['ForgeFoundry', 'ForgeOverlord']
  },
  {
    pattern: /\b(?:dns\s+rebind|host[- ]header|x-forwarded-host|cwe-290|cwe-346|cwe-1286)\b/i,
    auditorId: 'api-abuse-cors',
    rationale: 'Extends ArcThrottle Host header poisoning and DNS-rebinding allowlist validation.',
    forgeChains: ['ForgeBreach', 'ForgeSpindle']
  },
  {
    pattern: /\b(?:symlink|toctou|cwe-59|cwe-367|cwe-73|ssrf|sql|mass[- ]assignment|open[- ]redirect|upload)\b/i,
    auditorId: 'injection-and-upload',
    rationale: 'Extends ArcCrucible injection, filesystem boundary, and untrusted input sink analysis.',
    forgeChains: ['ForgeMasterkey', 'ForgeBreach']
  },
  {
    pattern: /\b(?:log\s+secret|secret\s+leak|cwe-532|credential|api\s*key|token\s+leak|private\s+key|env\s+leak|cwe-312|cwe-798)\b/i,
    auditorId: 'secrets',
    rationale: 'Extends ArcVault secret exposure, credential storage, and log redaction checks.',
    forgeChains: ['ForgeSiphon', 'ForgeMasterkey']
  },
  {
    pattern: /\b(?:loopback|electron|tauri|local\s+bridge|ipc)\b/i,
    auditorId: 'desktop-companion-security',
    rationale: 'Extends ArcDesktop loopback bridge and desktop IPC hardening.',
    forgeChains: ['ForgeSpindle', 'ForgeBreach']
  },
  {
    pattern: /\b(?:graphql|trpc|introspection|resolver|depth\s+limit|complexity\s+limit|cwe-674)\b/i,
    auditorId: 'api-framework-security',
    rationale: 'Extends ArcConduit GraphQL/tRPC query depth, batching, and resolver authorization guards.',
    forgeChains: ['ForgeMasterkey', 'ForgeFoundry']
  },
  {
    pattern: /\b(?:oauth|pkce|session\s+fixation|jwt|cookie|cwe-384|cwe-522)\b/i,
    auditorId: 'auth-crypto',
    rationale: 'Extends ArcCipher session lifecycle, token pinning, and OAuth callback safety.',
    forgeChains: ['ForgeMasterkey', 'ForgeSiphon']
  },
  {
    pattern: /\b(?:mcp|llm|rag|prompt\s+(?:injection|poison)|agent\s+tool|token\s+cost)\b/i,
    auditorId: 'llm-agent-security',
    rationale: 'Extends ArcGovernor AI agent tool safety, tenant RAG filters, and MCP transport checks.',
    forgeChains: ['ForgeOverlord', 'ForgeSiphon']
  },
  {
    pattern: /\b(?:zip[- ]slip|prototype\s+pollution|xxe|redos|catastrophic\s+regex|deserialization|pickle|yaml|cwe-502|cwe-407|cwe-1321|cwe-1333|cwe-611)\b/i,
    auditorId: 'injection-and-upload',
    rationale: 'Extends ArcCrucible archive, parser, deserialization, and algorithmic regex protections.',
    forgeChains: ['ForgeFoundry', 'ForgeTemper']
  },
  {
    pattern: /\b(?:permissions[- ]policy|csp|hsts|security\s+header|deprecated\s+header|sri|third[- ]party|core\s+web\s+vitals)\b/i,
    auditorId: 'security-perf',
    rationale: 'Extends WeldEdge live HTTP security header, CSP, and platform deprecation checks.',
    forgeChains: ['ForgeHorizon', 'ForgeAssay']
  },
  {
    pattern: /\b(?:webhook|stripe|checkout|refund|idempotency|chargeback|payment\s+replay|cwe-345)\b/i,
    auditorId: 'stripe-auth',
    rationale: 'Extends ArcToll billing webhook signature, replay, and idempotency enforcement.',
    forgeChains: ['ForgeAssay', 'ForgeMasterkey']
  },
  {
    pattern: /\b(?:websocket|ws\s+origin|payload\s+limit|cwe-770|cwe-789)\b/i,
    auditorId: 'websocket-security',
    rationale: 'Extends ArcSocket origin checks, auth handshakes, and frame payload limits.',
    forgeChains: ['ForgeBreach', 'ForgeSpindle']
  },
  {
    pattern: /\b(?:iac|terraform|k8s|kubernetes|iam|bucket|ingress|docker|(?:docker|k8s|kubernetes|oci)\s+container)\b/i,
    auditorId: 'infra-config',
    rationale: 'Extends ArcChassis cloud perimeter, least-privilege IAM, and container rules.',
    forgeChains: ['ForgeFoundry', 'ForgeHorizon']
  },
  {
    pattern: /\b(?:crlf|line[- ]ending|hash[- ]drift|ci[- ]gate|flaky|false[- ]green)\b/i,
    auditorId: 'false-green',
    rationale: 'Extends ArcPlumb CI gate determinism and anti-false-green test integrity checks.',
    forgeChains: ['ForgeTemper']
  }
];

const BUG_CLASS_TO_AUDITOR_HINT: Readonly<Record<string, string>> = {
  'idor-missing-owner-scope': 'api-abuse-cors',
  'cors-wildcard': 'api-abuse-cors',
  'missing-api-rate-limit': 'api-abuse-cors',
  'browser-llm-api-call': 'api-abuse-cors',
  'command-injection-shell-exec': 'api-framework-security',
  'path-traversal-fs-sink': 'api-framework-security',
  'unprotected-trpc-or-cron-endpoint': 'api-framework-security',
  'jwt-unverified-decode': 'auth-crypto',
  'weak-password-hashing': 'auth-crypto',
  'client-token-localstorage': 'auth-crypto',
  'non-constant-time-secret-compare': 'auth-crypto',
  'unverified-stripe-webhook': 'stripe-auth',
  'tls-verification-disabled': 'stripe-auth',
  'webhook-replay-timestamp-unguarded': 'stripe-auth',
  'webhook-missing-idempotency': 'stripe-auth',
  'webhook-parsed-json-before-verify': 'stripe-auth',
  'stripe-billing-portal-or-cancel-idor': 'stripe-auth',
  'missing-rls': 'supabase-firebase-rules',
  'open-firestore-rules': 'supabase-firebase-rules',
  'nextjs-unprotected-server-action': 'supabase-firebase-rules',
  'sql-raw-query-interpolation': 'injection-and-upload',
  'ssrf-unvalidated-fetch': 'injection-and-upload',
  'open-redirect-unvalidated': 'injection-and-upload',
  'mass-assignment-orm-write': 'injection-and-upload',
  'unsafe-file-upload-handling': 'injection-and-upload',
  'path-prefix-traversal': 'injection-and-upload',
  'symlink-webroot-escape': 'injection-and-upload',
  'url-userinfo-credential-or-bypass': 'injection-and-upload',
  'js-template-sandbox-escape': 'injection-and-upload',
  'vm2-sandbox-escape-usage': 'injection-and-upload',
  'dynamic-function-code-sink': 'injection-and-upload',
  'unsafe-template-compiler-sink': 'injection-and-upload',
  'untrusted-host-header-url': 'api-abuse-cors',
  'dns-rebinding-unguarded-local-server': 'api-abuse-cors',
  'spoofable-ip-header-trust': 'api-abuse-cors',
  'unbounded-response-stream-and-callback-ordering': 'edge-cache-and-resilience',
  'promise-all-batch-wipeout': 'edge-cache-and-resilience',
  'fake-verified-test-stub': 'false-green',
  'lockless-state-file-race': 'vibe-code-structural',
  'secret-exposure': 'secrets',
  'committed-env': 'secrets',
  'log-secret-leakage': 'secrets',
  'client-bundle-secret-leak': 'secrets',
  'git-history-secret': 'secrets',
  'local-server-missing-host-or-token-guard': 'desktop-companion-security',
  'local-server-non-loopback-bind': 'desktop-companion-security',
  'host-header-dns-rebinding': 'desktop-companion-security',
  'electron-unvalidated-ipc-or-shell': 'desktop-companion-security',
  'postmessage-missing-origin-check': 'hygiene',
  'websocket-missing-origin-check': 'websocket-security',
  'websocket-missing-payload-limit': 'websocket-security',
  'zip-slip-archive-extraction': 'injection-and-upload',
  'prototype-pollution-unsafe-merge': 'injection-and-upload',
  'xml-xxe-external-entity': 'injection-and-upload',
  'redos-catastrophic-regex': 'injection-and-upload',
  'graphql-missing-depth-or-complexity-limit': 'api-framework-security',
  'graphql-resolver-missing-auth-guard': 'api-framework-security',
  'trpc-missing-input-validation-or-idor': 'api-framework-security',
  'graphql-introspection-or-depth-unbounded': 'api-framework-security',
  'oauth-wildcard-redirect-uri': 'auth-crypto',
  'session-cookie-unsafe-options': 'auth-crypto',
  'session-fixation-missing-regenerate': 'auth-crypto',
  'jwt-missing-expiration-or-alg-pinning': 'auth-crypto',
  'llm-unbounded-token-cost': 'llm-agent-security',
  'llm-rag-missing-tenant-filter': 'llm-agent-security',
  'mcp-tool-unvalidated-sink': 'llm-agent-security',
  'python-code-injection-sink': 'python-backend',
  'unsafe-media-command-interpolation': 'media-export-pipeline',
  'unbounded-media-process-spawn': 'media-export-pipeline',
  'db-backup-and-connection-safety-gap': 'db-migration-safety',
  'pii-in-url-query-string': 'privacy-consent',
  'guest-dom-secret-or-pii-leak': 'interaction-resilience',
  'csv-formula-injection': 'edge-cache-and-resilience',
  'live-cors-origin-reflection': 'live-bundle-api-probe',
  'missing-or-invalid-sri': 'security-perf',
  'missing-hsts': 'security-perf',
  'insecure-cookie-flags': 'security-perf',
  'xss-sink': 'hygiene',
  'mv3-content-script-unsafe-dom': 'browser-extension-security',
  'mv3-wildcard-externally-connectable': 'browser-extension-security',
  'mixed-content-asset': 'domain-email-auth'
};

export function getDiscoveryClassifierReferencedAuditorIds(): string[] {
  return [
    ...new Set([
      ...EXISTING_AUDITOR_DOMAIN_RULES.map((r) => r.auditorId),
      ...Object.values(BUG_CLASS_TO_AUDITOR_HINT)
    ])
  ].sort();
}

const BASIC_SECRET_SCRUB_RE =
  /\b(?:sk_live_|rk_live_|whsec_|sk-ant-|sk-proj-|ghp_|github_pat_|AIza|AKIA)[A-Za-z0-9._-]{8,}/g;
const BASIC_EMAIL_RE = /(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
const BASIC_WIN_HOME_RE = /[A-Za-z]:\\Users\\[^\\/\s"'`)]+/gi;
const BASIC_POSIX_HOME_RE = /\/(?:Users|home)\/[^/\s"'`)]+/g;

function cleanPublicSummary(text: string): string {
  return text
    .replace(BASIC_SECRET_SCRUB_RE, '[REDACTED_SECRET]')
    .replace(BASIC_WIN_HOME_RE, 'repo://target')
    .replace(BASIC_POSIX_HOME_RE, 'repo://target')
    .replace(BASIC_EMAIL_RE, '[REDACTED_EMAIL]')
    .replace(/\s+/g, ' ')
    .trim()
    .slice(0, 280);
}

function toKebabSlug(value: string): string {
  const slug = value
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 40);
  return slug || 'emerging-blindspot';
}

function toPascal(slug: string): string {
  return slug
    .split('-')
    .filter(Boolean)
    .map((part) => part.charAt(0).toUpperCase() + part.slice(1))
    .join('')
    .slice(0, 22);
}

function severityPoints(severity: ExchangeSeverity): number {
  if (severity === 'P0') return 40;
  if (severity === 'P1') return 28;
  return 16;
}

function countPoints(count: number): number {
  const safe = Math.max(1, count);
  return Math.min(25, Math.round(Math.log2(safe + 1) * 9));
}

function computeRelevancePoints(haystack: string, isNoise: boolean): number {
  if (isNoise) return -30;
  if (WEB_AI_RELEVANCE_HIGH_RE.test(haystack)) return 20;
  if (WEB_AI_RELEVANCE_MOD_RE.test(haystack)) return 10;
  return 4;
}

function inferForgeChainsForText(haystack: string): string[] {
  const hits = new Set<string>();
  const allMegaNames = Object.values(FORGE_MEGA_AUDITOR_MAP).map((m) => m.megaAuditorName);
  if (/\b(?:auth|oauth|jwt|session|idor|rls|permission|tenant)\b/i.test(haystack)) hits.add('ForgeMasterkey');
  if (/\b(?:secret|token|credential|log|pii|leak|storage)\b/i.test(haystack)) hits.add('ForgeSiphon');
  if (/\b(?:stripe|billing|webhook|checkout|payment|refund)\b/i.test(haystack)) hits.add('ForgeAssay');
  if (/\b(?:ssrf|cors|host|dns\s+rebind|websocket|origin|csrf|redirect)\b/i.test(haystack)) hits.add('ForgeBreach');
  if (/\b(?:llm|mcp|model\s+context\s+protocol|rag\b|prompt\s+(?:injection|hijack|poison|leak)|ai\s+agent|agent\s+tool|agentic)\b/i.test(haystack)) hits.add('ForgeOverlord');
  if (/\b(?:docker|k8s|iam|iac|upload|archive|zip|parse|sandbox|template)\b/i.test(haystack)) hits.add('ForgeFoundry');
  if (/\b(?:electron|tauri|desktop|local\s+server|ipc|loopback)\b/i.test(haystack)) hits.add('ForgeSpindle');
  if (/\b(?:ci|test|false[- ]green|crlf|supply[- ]chain|lockfile|cve)\b/i.test(haystack)) hits.add('ForgeTemper');
  if (/\b(?:seo|robots|llms|header|csp|hsts|pwa|manifest)\b/i.test(haystack)) hits.add('ForgeHorizon');
  return [...hits].filter((name) => allMegaNames.includes(name));
}

function resolveCoveringAuditors(
  ruleIds: readonly string[],
  explicitAuditorIds: readonly string[] | undefined,
  ctx: DiscoveryClassifierContext
): string[] {
  const set = new Set<string>();
  for (const aid of explicitAuditorIds ?? []) {
    if (aid && Object.hasOwn(AUDITOR_PROPRIETARY_REGISTRY, aid)) {
      set.add(aid);
    }
  }
  const catalogByRule = new Map<string, string>();
  for (const entry of ctx.catalogRuleIds ?? []) {
    if (entry.auditorId) catalogByRule.set(entry.ruleId.toLowerCase(), entry.auditorId);
  }
  for (const ruleId of ruleIds) {
    const low = ruleId.toLowerCase();
    const mappedHint = BUG_CLASS_TO_AUDITOR_HINT[low] ?? catalogByRule.get(low);
    if (mappedHint) set.add(mappedHint);
  }
  return [...set].sort();
}

function escapeTokenRegex(token: string): string {
  return token.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function hasAnchoredTokenMatch(haystack: string, token: string): boolean {
  const low = token.toLowerCase().trim();
  if (!low) return false;
  if (low.length <= 5 && /^[a-z0-9-]+$/.test(low)) {
    return new RegExp(`(?:^|[^a-z0-9])${escapeTokenRegex(low)}(?:$|[^a-z0-9])`, 'i').test(haystack);
  }
  return haystack.includes(low);
}

function matchRulesByTokens(
  tokens: readonly string[],
  ctx: DiscoveryClassifierContext
): string[] {
  const matched = new Set<string>();
  const catalogEntries =
    ctx.catalogRuleIds && ctx.catalogRuleIds.length > 0
      ? ctx.catalogRuleIds
      : Object.entries(BUG_CLASS_FAMILY_MAP).map(([ruleId, ruleFamily]) => ({ ruleId, ruleFamily }));

  for (const token of tokens) {
    const low = token.toLowerCase();
    for (const entry of catalogEntries) {
      const hay = `${entry.ruleId} ${entry.ruleFamily}`.toLowerCase();
      if (hasAnchoredTokenMatch(hay, low)) {
        matched.add(entry.ruleId);
      }
    }
  }
  return [...matched].slice(0, 6);
}

function clampScore(value: number): number {
  return Math.max(0, Math.min(100, Math.round(value)));
}

export function classifyDiscoveryCandidate(
  input: DiscoveryCandidateInput,
  ctx: DiscoveryClassifierContext = {}
): ClassifiedDiscoveryItem {
  const discoveredAt = input.discoveredAt ?? new Date().toISOString();
  const cweUpper = input.cweId?.trim().toUpperCase();
  const ruleFamily = toKebabSlug(input.ruleFamily ?? input.suggestedRuleId ?? cweUpper ?? input.title);
  const haystack = `${input.title} ${input.summary} ${cweUpper ?? ''} ${ruleFamily} ${input.suggestedRuleId ?? ''} ${input.ecosystem ?? ''}`;
  const sanitizedSummary = cleanPublicSummary(input.summary || input.title);

  const evidenceBadges: string[] = [...(input.evidenceBadges ?? [])];
  if (cweUpper && !evidenceBadges.includes(cweUpper)) evidenceBadges.unshift(cweUpper);
  if (input.sourceKind === 'ghsa-cluster' && !evidenceBadges.includes('GHSA')) evidenceBadges.push('GHSA');
  if (input.sourceKind === 'oss-commit-pattern' && !evidenceBadges.includes('OSS')) evidenceBadges.push('OSS');
  if (input.sourceKind === 'weldlab-recall-gap' && !evidenceBadges.includes('WeldLab')) evidenceBadges.push('WeldLab');
  if (input.sourceKind === 'weldrelay-gap-proposal' && !evidenceBadges.includes('WeldRelay')) evidenceBadges.push('WeldRelay');

  // 0. Honor explicit operator out-of-scope dismissal
  if (input.status === 'wont-fix') {
    return {
      id: input.id,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      title: cleanPublicSummary(input.title),
      bucket: 'OUT_OF_SCOPE_NOISE',
      signalScore: 0,
      severity: input.severity,
      count: Math.max(1, input.count),
      ...(cweUpper ? { cweId: cweUpper } : {}),
      ruleFamily,
      reason: 'Dismissed as out of scope by operator triage.',
      evidenceBadges: evidenceBadges.slice(0, 6),
      sanitizedSummary,
      status: 'wont-fix',
      discoveredAt
    };
  }

  // 1a. Unconditionally filter enterprise appliances, legacy CMS, and PHP/out-of-lane server advisories
  // even when CVE text mentions generic web/API keywords (e.g., "REST API", "JSON:API", "web"),
  // while never demoting already-implemented rules.
  if (input.status !== 'implemented' && OUT_OF_SCOPE_APPLIANCE_RE.test(haystack)) {
    return {
      id: input.id,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      title: cleanPublicSummary(input.title),
      bucket: 'OUT_OF_SCOPE_NOISE',
      signalScore: clampScore(Math.min(15, severityPoints(input.severity) * 0.25 + countPoints(input.count) * 0.2)),
      severity: input.severity,
      count: Math.max(1, input.count),
      ...(cweUpper ? { cweId: cweUpper } : {}),
      ruleFamily,
      reason: 'Enterprise appliance, legacy CMS, or out-of-lane server advisory outside modern JS/TS/Python web and AI-app scope.',
      evidenceBadges: evidenceBadges.slice(0, 6),
      sanitizedSummary,
      ...(input.status ? { status: input.status } : {}),
      discoveredAt
    };
  }

  // 1b. Filter native C/kernel/hardware and C-extension codec noise
  const hasWebAiRelevance = WEB_AI_RELEVANCE_HIGH_RE.test(haystack);
  const isNativeNoise =
    input.status !== 'implemented' &&
    (OUT_OF_SCOPE_NATIVE_CODEC_RE.test(haystack) ||
      (OUT_OF_SCOPE_NATIVE_RE.test(haystack) && !hasWebAiRelevance));
  if (isNativeNoise) {
    return {
      id: input.id,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      title: cleanPublicSummary(input.title),
      bucket: 'OUT_OF_SCOPE_NOISE',
      signalScore: clampScore(Math.min(15, severityPoints(input.severity) * 0.25 + countPoints(input.count) * 0.2)),
      severity: input.severity,
      count: Math.max(1, input.count),
      ...(cweUpper ? { cweId: cweUpper } : {}),
      ruleFamily,
      reason: 'Native C/kernel/OS/hardware advisory outside web, API, desktop-JS, and AI-app scope.',
      evidenceBadges: evidenceBadges.slice(0, 6),
      sanitizedSummary,
      ...(input.status ? { status: input.status } : {}),
      discoveredAt
    };
  }

  // 2. Collapse already-covered CWEs, catalog hits, aliases, or implemented gaps
  const cweTokenMap = ctx.cweRuleTokens ?? DEFAULT_CWE_TOKENS;
  const cweTokens = cweUpper ? cweTokenMap[cweUpper] ?? [] : [];
  const matchedFromCwe = cweTokens.length > 0 ? matchRulesByTokens(cweTokens, ctx) : [];
  const directRuleHits = [...(input.coveredByRuleIds ?? [])];
  if (input.suggestedRuleId && Object.hasOwn(BUG_CLASS_FAMILY_MAP, input.suggestedRuleId)) {
    directRuleHits.push(input.suggestedRuleId);
  }
  const familyRuleHits = Object.entries(BUG_CLASS_FAMILY_MAP)
    .filter(([, fam]) => fam === ruleFamily)
    .map(([ruleId]) => ruleId);
  const aliasMatched =
    Boolean(ctx.aliasTokens?.has(ruleFamily.toLowerCase())) ||
    Boolean(input.suggestedRuleId && ctx.aliasTokens?.has(input.suggestedRuleId.toLowerCase()));

  const allMatchedRules = [...new Set([...directRuleHits, ...matchedFromCwe, ...familyRuleHits])];
  const isCovered =
    input.status === 'implemented' ||
    aliasMatched ||
    allMatchedRules.length > 0 ||
    (input.coveredByAuditorIds?.length ?? 0) > 0;

  if (isCovered) {
    const coveringAuditorIds = resolveCoveringAuditors(
      allMatchedRules,
      input.coveredByAuditorIds,
      ctx
    );
    const effectiveAuditorIds = coveringAuditorIds.length > 0 ? coveringAuditorIds : ['hygiene'];
    const coveringProprietaryNames = effectiveAuditorIds.map((id) => mapAuditorIdToProprietaryName(id));
    const forgeChains = inferForgeChainsForText(haystack);
    const reason =
      input.status === 'implemented'
        ? `Already implemented and enforced by ${coveringProprietaryNames.join(', ')}.`
        : cweUpper && matchedFromCwe.length > 0
          ? `${cweUpper} is already covered by ${coveringProprietaryNames.join(', ')} (${matchedFromCwe.slice(0, 3).join(', ')}).`
          : `Matches existing rule family "${ruleFamily}" covered by ${coveringProprietaryNames.join(', ')}.`;

    return {
      id: input.id,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      title: cleanPublicSummary(input.title),
      bucket: 'ALREADY_COVERED_ALIAS',
      signalScore: clampScore(
        Math.min(45, severityPoints(input.severity) * 0.4 + countPoints(input.count) * 0.6 + (forgeChains.length > 0 ? 6 : 0))
      ),
      severity: input.severity,
      count: Math.max(1, input.count),
      ...(cweUpper ? { cweId: cweUpper } : {}),
      ruleFamily,
      reason,
      coveringAuditorIds: effectiveAuditorIds,
      coveringProprietaryNames,
      ...(forgeChains.length > 0 ? { strengthensForgeChains: forgeChains } : {}),
      evidenceBadges: evidenceBadges.slice(0, 6),
      sanitizedSummary,
      ...(input.status ? { status: input.status } : {}),
      discoveredAt
    };
  }

  // 3. Delegate lane & target routing to gapLaneRouter.ts (single source of truth)
  const lane = classifyGapLane(
    {
      schemaVersion: 'audit-exchange/v1',
      gapId: input.sourceId || input.id,
      sourceTool: input.sourceKind,
      discoveredAt,
      severity: input.severity,
      ruleFamily,
      suggestedRuleId: input.suggestedRuleId ?? ruleFamily,
      title: input.title,
      genericPattern: input.summary,
      whyMissed: input.whyMissed ?? '',
      sanitizedExample: '',
      generalizable: input.generalizable ?? true,
      status: input.status ?? 'proposed',
      seenCount: Math.max(1, input.count)
    },
    (ctx.catalogRuleIds ?? []).map((entry) => ({
      ruleId: entry.ruleId,
      ruleFamily: entry.ruleFamily,
      tier: 'push',
      description:
        entry.auditorId && Object.hasOwn(AUDITOR_PROPRIETARY_REGISTRY, entry.auditorId)
          ? `${AUDITOR_PROPRIETARY_REGISTRY[entry.auditorId]!.name} — ${entry.ruleFamily}`
          : entry.ruleFamily,
      aliases: []
    }))
  );

  const forgeChains = inferForgeChainsForText(haystack);
  const fusionBonus = forgeChains.length >= 2 ? 15 : forgeChains.length === 1 ? 10 : 0;
  const score = clampScore(
    severityPoints(input.severity) +
      countPoints(input.count) +
      computeRelevancePoints(haystack, false) +
      fusionBonus
  );

  if (lane.laneVerdict === 'out-of-lane-niche') {
    return {
      id: input.id,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      title: cleanPublicSummary(input.title),
      bucket: 'OUT_OF_SCOPE_NOISE',
      signalScore: clampScore(Math.min(20, score)),
      severity: input.severity,
      count: Math.max(1, input.count),
      ...(cweUpper ? { cweId: cweUpper } : {}),
      ruleFamily,
      reason: lane.rationale,
      evidenceBadges: evidenceBadges.slice(0, 6),
      sanitizedSummary,
      ...(input.status ? { status: input.status } : {}),
      discoveredAt
    };
  }

  if (lane.laneVerdict === 'in-lane-upgrade' && lane.recommendedTargetAuditorId) {
    const targetAuditorId = lane.recommendedTargetAuditorId;
    const domainUpgrade = EXISTING_AUDITOR_DOMAIN_RULES.find((rule) => rule.auditorId === targetAuditorId);
    const targetProprietaryName =
      lane.recommendedTargetProprietaryName ?? mapAuditorIdToProprietaryName(targetAuditorId);
    const mergedChains = [...new Set([...(domainUpgrade?.forgeChains ?? []), ...forgeChains])];
    const proposedBugClass = toKebabSlug(input.suggestedRuleId ?? lane.suggestedBugClass ?? ruleFamily);
    return {
      id: input.id,
      sourceKind: input.sourceKind,
      sourceId: input.sourceId,
      title: cleanPublicSummary(input.title),
      bucket: 'EXISTING_AUDITOR_UPGRADE',
      signalScore: score,
      severity: input.severity,
      count: Math.max(1, input.count),
      ...(cweUpper ? { cweId: cweUpper } : {}),
      ruleFamily,
      reason: lane.rationale,
      targetAuditorId,
      targetProprietaryName,
      suggestedScope: AUDITOR_PROPRIETARY_REGISTRY[targetAuditorId]?.scope ?? 'repo',
      suggestedTier: input.severity === 'P0' ? 'fast' : 'push',
      suggestedBugClasses: [proposedBugClass],
      strengthensForgeChains: mergedChains,
      evidenceBadges: evidenceBadges.slice(0, 6),
      sanitizedSummary,
      ...(input.status ? { status: input.status } : {}),
      discoveredAt
    };
  }

  // 4. Recommend a net-new standalone Arc* / Weld* auditor candidate
  const isUrlScope = /\b(?:live|browser|dom|viewport|wcag|css|animation|redirect\s+chain|http\s+response|header\s+probe)\b/i.test(
    haystack
  );
  const suggestedScope: 'repo' | 'url' = isUrlScope ? 'url' : 'repo';
  const suggestedTier: 'fast' | 'push' | 'release' = isUrlScope
    ? 'release'
    : input.severity === 'P0'
      ? 'fast'
      : 'push';
  const suggestedAuditorId = toKebabSlug(
    cweUpper ? `guard-${cweUpper.toLowerCase()}` : input.ruleFamily ?? input.suggestedRuleId ?? input.title
  );
  const pascalRoot = toPascal(suggestedAuditorId.replace(/^guard-/, '').replace(/^ghsa-/, ''));
  const suggestedProprietaryName = `${suggestedScope === 'url' ? 'Weld' : 'Arc'}${pascalRoot || 'Sentinel'}`;
  const proposedBugClass = toKebabSlug(input.suggestedRuleId ?? ruleFamily);

  return {
    id: input.id,
    sourceKind: input.sourceKind,
    sourceId: input.sourceId,
    title: cleanPublicSummary(input.title),
    bucket: 'NEW_AUDITOR_CANDIDATE',
    signalScore: score,
    severity: input.severity,
    count: Math.max(1, input.count),
    ...(cweUpper ? { cweId: cweUpper } : {}),
    ruleFamily,
    reason: lane.rationale,
    suggestedAuditorId,
    suggestedProprietaryName,
    suggestedScope,
    suggestedTier,
    suggestedBugClasses: [proposedBugClass],
    strengthensForgeChains: forgeChains.length > 0 ? forgeChains : ['ForgeTemper'],
    evidenceBadges: evidenceBadges.slice(0, 6),
    sanitizedSummary,
    ...(input.status ? { status: input.status } : {}),
    discoveredAt
  };
}

export function classifyDiscoveryFeed(
  inputs: readonly DiscoveryCandidateInput[],
  ctx: DiscoveryClassifierContext = {},
  generatedAt: string = new Date().toISOString()
): DiscoveryFeed {
  const bucketRank: Record<DiscoveryBucket, number> = {
    NEW_AUDITOR_CANDIDATE: 0,
    EXISTING_AUDITOR_UPGRADE: 1,
    ALREADY_COVERED_ALIAS: 2,
    OUT_OF_SCOPE_NOISE: 3
  };

  const items = inputs
    .map((input) => classifyDiscoveryCandidate(input, ctx))
    .sort(
      (a, b) =>
        bucketRank[a.bucket] - bucketRank[b.bucket] ||
        b.signalScore - a.signalScore ||
        a.id.localeCompare(b.id)
    );

  const actionableItems = items.filter(
    (i) => i.bucket === 'NEW_AUDITOR_CANDIDATE' || i.bucket === 'EXISTING_AUDITOR_UPGRADE'
  );
  const actionableAvgSignalScore =
    actionableItems.length > 0
      ? Math.round(
          actionableItems.reduce((sum, i) => sum + i.signalScore, 0) / actionableItems.length
        )
      : 0;

  const summary: DiscoveryFeedSummary = {
    total: items.length,
    newAuditorCandidates: items.filter((i) => i.bucket === 'NEW_AUDITOR_CANDIDATE').length,
    existingAuditorUpgrades: items.filter((i) => i.bucket === 'EXISTING_AUDITOR_UPGRADE').length,
    alreadyCoveredAliases: items.filter((i) => i.bucket === 'ALREADY_COVERED_ALIAS').length,
    outOfScopeNoise: items.filter((i) => i.bucket === 'OUT_OF_SCOPE_NOISE').length,
    avgSignalScore:
      items.length > 0
        ? Math.round(items.reduce((sum, i) => sum + i.signalScore, 0) / items.length)
        : 0,
    actionableAvgSignalScore
  };

  return {
    schemaVersion: '1.0.0',
    generatedAt,
    summary,
    items
  };
}

export function renderDiscoveryDigestMarkdown(feed: DiscoveryFeed): string {
  const lines: string[] = [
    '# ProdWeld Discovery & Signal Digest',
    '',
    `Generated: \`${feed.generatedAt}\` | Schema: \`${feed.schemaVersion}\``,
    '',
    `- **Total evaluated:** ${feed.summary.total}`,
    `- **New Auditor Candidates:** ${feed.summary.newAuditorCandidates}`,
    `- **Existing Auditor Upgrades:** ${feed.summary.existingAuditorUpgrades}`,
    `- **Already Covered (Collapsed Aliases):** ${feed.summary.alreadyCoveredAliases}`,
    `- **Out-of-Scope Noise Filtered:** ${feed.summary.outOfScopeNoise}`,
    `- **Average Signal Score (All):** ${feed.summary.avgSignalScore}/100${
      typeof feed.summary.actionableAvgSignalScore === 'number'
        ? ` | **Actionable-Only Average:** ${feed.summary.actionableAvgSignalScore}/100`
        : ''
    }`,
    ''
  ];

  const actionable = feed.items.filter(
    (i) => i.bucket === 'NEW_AUDITOR_CANDIDATE' || i.bucket === 'EXISTING_AUDITOR_UPGRADE'
  );
  if (actionable.length > 0) {
    lines.push('## Top Actionable Candidates', '');
    lines.push('| Signal | Bucket | Title | Target / Suggested Auditor | Evidence |');
    lines.push('| :---: | :--- | :--- | :--- | :--- |');
    for (const item of actionable.slice(0, 15)) {
      const target =
        item.bucket === 'EXISTING_AUDITOR_UPGRADE'
          ? `${item.targetProprietaryName ?? item.targetAuditorId ?? '—'} (upgrade)`
          : `${item.suggestedProprietaryName ?? item.suggestedAuditorId ?? '—'} (new)`;
      lines.push(
        `| **${item.signalScore}** | \`${item.bucket}\` | ${item.title.replace(/\|/g, '/')} | ${target} | ${item.evidenceBadges.join(', ') || '—'} |`
      );
    }
    lines.push('');
  } else {
    lines.push('_No unaddressed high-signal candidates queued — all tracked patterns are covered or filtered._', '');
  }

  return lines.join('\n');
}
