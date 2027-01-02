import { BUG_CLASS_FAMILY_MAP } from '../exchange/bugClassFamilyMap.js';
import { mapAuditorIdToProprietaryName } from '../report/sanitization.js';
import {
  isBlockingChain,
  isMaliciousAdvisoryFinding,
  resolveChainConfidence
} from '../report/scoring.js';
import { buildAndTraverseSecurityGraphV4, type SecurityGraphV4Result } from './securityGraphV4.js';
import {
  buildSymbolProofIndex,
  evaluateSymbolReachability,
  extractSymbolAdvisoriesFromFindings,
  matchSymbolProofForFinding,
  type SymbolProofLookupIndex
} from './symbolReachability.js';
import type {
  AppContextGraph,
  AppContextRoute,
  AppContextRouteV2,
  ArcContextGraphV2,
  AuditFinding,
  ChainVerificationBasis,
  CompoundAttackPath,
  CompoundAttackPathStage,
  CompoundChainConfidence,
  CompoundChainLink,
  CompoundExploitChain,
  CompoundExploitChainV4,
  FeatureImpactSummary,
  FindingSeverity,
  OsvSymbolHint,
  RuntimeMitigationProfile,
  SymbolReachabilityProof
} from '../types.js';
import {
  fileKeysMatch,
  fileStemKey,
  FORGE_V4_LIMITS,
  isAbsoluteNormalizedPath,
  isEphemeralVerificationScriptPath,
  normalizeFileKey,
  normalizePosixPath
} from './posixPathUtils.js';
import { isEffectiveXssMitigation } from './runtimeMitigationEvaluator.js';

export { isBlockingChain, resolveChainConfidence };

export type FeatureDomainId =
  | 'auth-session'
  | 'payments-billing'
  | 'data-perimeter'
  | 'edge-transport'
  | 'ai-agents'
  | 'desktop-runtime'
  | 'supply-chain-ci'
  | 'client-ux-a11y'
  | 'discovery-seo';

interface FeatureDomainMeta {
  label: string;
  downstream: readonly FeatureDomainId[];
}

export const FEATURE_DOMAIN_META: Readonly<Record<FeatureDomainId, FeatureDomainMeta>> = {
  'auth-session': {
    label: 'Auth & Session Management',
    downstream: ['data-perimeter', 'payments-billing', 'client-ux-a11y']
  },
  'payments-billing': {
    label: 'Payments & Billing',
    downstream: ['auth-session', 'data-perimeter']
  },
  'data-perimeter': {
    label: 'Database & API Data Perimeter',
    downstream: ['auth-session', 'ai-agents', 'payments-billing']
  },
  'edge-transport': {
    label: 'Edge Headers, CSP & Transport',
    downstream: ['auth-session', 'payments-billing', 'discovery-seo']
  },
  'ai-agents': {
    label: 'AI / LLM & MCP Workflows',
    downstream: ['data-perimeter', 'payments-billing', 'desktop-runtime']
  },
  'desktop-runtime': {
    label: 'Desktop Companion & Local Runtime',
    downstream: ['data-perimeter', 'auth-session']
  },
  'supply-chain-ci': {
    label: 'Dependencies, CI & Build Integrity',
    downstream: ['edge-transport', 'data-perimeter', 'auth-session']
  },
  'client-ux-a11y': {
    label: 'UI, Mobile UX, Accessibility & Privacy',
    downstream: ['auth-session', 'discovery-seo']
  },
  'discovery-seo': {
    label: 'Search, AI Discovery & Launch Manifests',
    downstream: ['edge-transport', 'client-ux-a11y']
  }
};

const SEVERITY_RANK: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const EDGE_FAMILY_MAP: Readonly<Record<string, string>> = {
  'edge-csp-header': 'csp-inline-script',
  'edge-hsts-header': 'security-headers',
  'edge-dotfile-exposure': 'sensitive-endpoint-exposure',
  'edge-robots-ai-crawlers': 'seo-metadata',
  'edge-llms-txt-readiness': 'seo-metadata',
  'edge-structured-data-og': 'seo-metadata',
  'edge-security-txt-contact': 'security-disclosure'
};

function fnv1aHex(input: string): string {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

function normalizeTarget(finding: AuditFinding): string {
  if (finding.filePath) {
    const clean = finding.filePath.replace(/\\/g, '/').trim();
    return finding.line ? `${clean}:${finding.line}` : clean;
  }
  if (finding.url) {
    try {
      const u = new URL(finding.url);
      return u.pathname || '/';
    } catch {
      return finding.url.trim() || '/';
    }
  }
  return 'app-wide';
}

function normalizeConvergenceScope(finding: AuditFinding): string | null {
  if (finding.filePath) {
    return finding.filePath.replace(/\\/g, '/').trim().toLowerCase() || null;
  }
  if (finding.url) {
    try {
      const u = new URL(finding.url);
      const pathname = u.pathname.replace(/\/+$/, '');
      if (pathname && pathname !== '/') {
        return pathname.toLowerCase();
      }
      return null;
    } catch {
      return null;
    }
  }
  return null;
}

/**
 * Resolves a finding's semantic defect family using the shared BUG_CLASS_FAMILY_MAP
 * first, then deterministic keyword fallbacks for edge checks and future unseen bug classes.
 */
export function resolveBugFamily(finding: AuditFinding): string {
  const bc = finding.bugClass.toLowerCase();
  const detailBlob = `${finding.filePath ?? ''} ${finding.title} ${finding.detail ?? ''} ${finding.evidence ?? ''}`.toLowerCase();

  // Wave H specialized routing (DB/PII RSC leaks -> ForgeSiphon; env/secret RSC leaks -> ForgeBreach;
  // webhook stubs -> ForgeAssay webhook-verification; billing mass assignment -> mass-assignment).
  if (bc === 'schema-rls-operation-drift') return 'database-access-control';
  if (bc === 'schema-tenant-scope-omitted') return 'tenant-isolation';
  if (bc === 'bola-two-token-diff') return 'authorization-idor';
  if (bc === 'silent-pii-credential-overfetch') return 'dom-pii-leak';
  if (bc === 'live-bundle-secret-leak') return 'secret-exposure';
  if (bc === 'mass-assignment-orm-write') return 'mass-assignment';
  if (bc === 'security-theater-stub') {
    if (/\b(?:webhook|stripe|billing|checkout|payment|svix|x-hub)\b/.test(detailBlob)) {
      return 'webhook-verification';
    }
    return 'api-auth-guard';
  }
  if (bc === 'rsc-closure-capture-leak' || bc === 'rsc-flight-secret-or-pii-leak') {
    const hasEnvSecretMarkers =
      /\b(?:process\.env|next_public_|_secret|_api_key|private_key|jwt_secret|secret[-_ ]?key|env:)\b/i.test(
        detailBlob
      );
    const hasDbPiiMarkers =
      /\b(?:table:|pii|email|phone|ssn|passwordhash|customer|profile|prisma\.|supabase|\.from\(|db\.query\.|overfetch)\b/i.test(
        detailBlob
      );
    if (hasDbPiiMarkers && !hasEnvSecretMarkers) {
      return 'dom-pii-leak';
    }
    return 'secret-exposure';
  }

  const mapped = BUG_CLASS_FAMILY_MAP[finding.bugClass] ?? BUG_CLASS_FAMILY_MAP[bc];
  if (mapped) return mapped;

  const edgeMapped = EDGE_FAMILY_MAP[bc];
  if (edgeMapped) return edgeMapped;

  const probe = `${bc} ${finding.title.toLowerCase()}`;
  if (/\b(?:xss|innerhtml|dangerously|script-injection|dom-sink)\b/.test(probe)) return 'xss-injection';
  if (/\b(?:csp|content-security-policy)\b/.test(probe)) return 'csp-inline-script';
  if (/\b(?:hsts|x-frame|x-content-type|referrer-policy|security-header)\b/.test(probe)) return 'security-headers';
  if (/\b(?:cookie|session|fixation)\b/.test(probe)) return 'session-security';
  if (/\b(?:oauth|pkce)\b/.test(probe)) return 'oauth-security';
  if (/\b(?:jwt|token-storage|localstorage)\b/.test(probe)) return 'jwt-validation';
  if (/\b(?:rls|firestore|supabase|row-level)\b/.test(probe)) return 'database-access-control';
  if (/\b(?:idor|owner-scope|tenant)\b/.test(probe)) return 'authorization-idor';
  if (/\b(?:sql|sqli|raw-query)\b/.test(probe)) return 'sql-injection';
  if (/\b(?:ssrf|internal-ip|metadata)\b/.test(probe)) return 'ssrf-protection';
  if (/\b(?:webhook|stripe|billing|checkout|payment|refund)\b/.test(probe)) return 'billing-integrity';
  if (/\b(?:secret|env|dotfile|private-key|credential|source-map|bundle-leak)\b/.test(probe)) return 'secret-exposure';
  if (/\b(?:llm|mcp|rag|prompt-inject|agent)\b/.test(probe)) return 'mcp-tool-safety';
  if (/\b(?:electron|tauri|ipc|local-server|loopback)\b/.test(probe)) return 'electron-sandbox-hardening';
  if (/\b(?:cors|origin-reflection)\b/.test(probe)) return 'cors-policy';
  if (/\b(?:a11y|wcag|contrast|aria|tap-target|caption|reduced-motion|overflow)\b/.test(probe)) return 'accessibility-wcag';
  if (/\b(?:privacy|consent|tracker|pii|gdpr)\b/.test(probe)) return 'third-party-privacy';
  if (/\b(?:robots|sitemap|llms|seo|canonical|open-graph|og-|security\.txt)\b/.test(probe)) return 'seo-metadata';
  if (/\b(?:cve|lockfile|supply-chain|install-script|unpinned)\b/.test(probe)) return 'dependency-vulnerability';
  if (/\b(?:ci-gate|false-green|skipped-test|masked-ci)\b/.test(probe)) return 'ci-gate-integrity';
  if (/\b(?:path-traversal|zip-slip|directory-traversal)\b/.test(probe)) return 'path-traversal';
  if (/\b(?:command-inject|shell-exec|spawn)\b/.test(probe)) return 'command-injection';
  return bc || 'general-defect';
}

export function inferFeatureDomain(finding: AuditFinding, family?: string): FeatureDomainId {
  const f = family ?? resolveBugFamily(finding);
  const bc = finding.bugClass.toLowerCase();

  if (
    f === 'oauth-security' ||
    f === 'oauth-redirect-validation' ||
    f === 'session-security' ||
    f === 'session-fixation-protection' ||
    f === 'jwt-validation' ||
    f === 'password-cryptography' ||
    f === 'token-storage' ||
    f === 'timing-safe-compare' ||
    f === 'auth-configuration' ||
    f === 'auth-flow-reliability'
  ) {
    return 'auth-session';
  }

  if (
    f === 'webhook-verification' ||
    f === 'billing-integrity' ||
    f === 'payment-compliance' ||
    f === 'checkout-csp-compatibility' ||
    f === 'zero-trust-callback-routing' ||
    f === 'transaction-race-condition' ||
    f === 'mutation-idempotency'
  ) {
    return 'payments-billing';
  }

  if (
    f === 'database-access-control' ||
    f === 'storage-access-control' ||
    f === 'authorization-idor' ||
    f === 'api-auth-guard' ||
    f === 'api-input-validation' ||
    f === 'graphql-hardening' ||
    f === 'graphql-schema-exposure' ||
    f === 'graphql-dos-protection' ||
    f === 'sql-injection' ||
    f === 'command-injection' ||
    f === 'code-injection' ||
    f === 'path-traversal' ||
    f === 'file-upload-security' ||
    f === 'prototype-pollution' ||
    f === 'xml-external-entity' ||
    f === 'template-injection' ||
    f === 'xss-injection' ||
    f === 'xss-dom-sink' ||
    f === 'csv-injection' ||
    f === 'mass-assignment' ||
    f === 'tenant-isolation' ||
    f === 'database-migration-safety' ||
    f === 'database-transport-security' ||
    f === 'orm-query-performance' ||
    f === 'secret-exposure' ||
    f === 'log-secret-exposure' ||
    f === 'sandbox-escape' ||
    f === 'dom-pii-leak' ||
    f === 'pii-url-exposure' ||
    f === 'third-party-privacy' ||
    f === 'server-error-hygiene' ||
    f === 'api-error-cache-control' ||
    f === 'api-response-content-validation' ||
    f === 'spa-route-policy-enforcement' ||
    f === 'url-policy-enforcement' ||
    f === 'modern-framework-security' ||
    f === 'numeric-input-locale-integrity' ||
    f === 'numeric-input-validation'
  ) {
    return 'data-perimeter';
  }

  if (
    f === 'client-llm-api-call' ||
    f === 'mcp-tool-safety' ||
    f === 'mcp-prompt-poisoning' ||
    f === 'mcp-transport-pinning' ||
    f === 'mcp-token-passthrough' ||
    f === 'generative-output-validation' ||
    (f !== 'seo-metadata' && (bc.includes('llm') || bc.includes('mcp')))
  ) {
    return 'ai-agents';
  }

  if (
    f === 'electron-sandbox-hardening' ||
    f === 'electron-ipc-validation' ||
    f === 'local-companion-exposure' ||
    f === 'local-companion-auth' ||
    f === 'document-export-integrity' ||
    f === 'resource-handle-leak' ||
    f === 'resource-exhaustion-timeout' ||
    f === 'outbound-request-timeout' ||
    f === 'rate-limiting' ||
    f === 'rate-limit-dos-resilience' ||
    f === 'redos-regex' ||
    f === 'service-worker-cache-boundary' ||
    f === 'pwa-manifest-integrity' ||
    f === 'pwa-manifest-credentials'
  ) {
    return 'desktop-runtime';
  }

  if (
    f === 'dependency-vulnerability' ||
    f === 'dependency-pinning' ||
    f === 'supply-chain-security' ||
    f === 'supply-chain-ci-hardening' ||
    f === 'ci-workflow-security' ||
    f === 'ci-script-injection' ||
    f === 'ci-portability' ||
    f === 'ci-gate-integrity' ||
    f === 'test-integrity' ||
    f === 'test-env-isolation' ||
    f === 'auditor-mutation-integrity' ||
    f === 'auditor-regex-coverage' ||
    f === 'static-security-analysis' ||
    f === 'code-hygiene' ||
    f === 'container-hardening' ||
    f === 'iac-public-exposure' ||
    f === 'iac-placeholder-config' ||
    f === 'kubernetes-pod-security' ||
    f === 'iac-least-privilege-iam' ||
    f === 'cross-os-determinism' ||
    f === 'build-env-hygiene' ||
    f === 'framework-security-config'
  ) {
    return 'supply-chain-ci';
  }

  if (
    f === 'seo-metadata' ||
    f === 'security-disclosure' ||
    f === 'routing-asset-integrity' ||
    f === 'email-authentication' ||
    f === 'live-third-party-runtime-detection'
  ) {
    return 'discovery-seo';
  }

  if (
    f === 'security-headers' ||
    f === 'csp-inline-script' ||
    f === 'csp-meta-ignored-directive' ||
    f === 'live-csp-policy-strength' ||
    f === 'edge-header-canary-coverage' ||
    f === 'live-canary-url-integrity' ||
    f === 'live-canary-antibot-classification' ||
    f === 'edge-binding-resilience' ||
    f === 'edge-cache-and-resilience' ||
    f === 'cors-policy' ||
    f === 'host-header-rebinding' ||
    f === 'sensitive-endpoint-exposure' ||
    f === 'transport-security' ||
    f === 'tls-verification' ||
    f === 'tls-certificate' ||
    f === 'cross-origin-resource-policy' ||
    f === 'edge-cache-control' ||
    f === 'permissions-policy-deprecation' ||
    f === 'web-platform-deprecation' ||
    f === 'ssrf-protection' ||
    f === 'open-redirect' ||
    f === 'reverse-tabnabbing' ||
    f === 'websocket-origin-validation' ||
    f === 'websocket-auth-guard' ||
    f === 'websocket-dos-protection' ||
    f === 'postmessage-origin-validation' ||
    f === 'cross-context-messaging' ||
    f === 'extension-least-privilege' ||
    f === 'extension-origin-boundary'
  ) {
    return 'edge-transport';
  }

  return 'client-ux-a11y';
}

interface IndexedFinding {
  finding: AuditFinding;
  family: string;
  domain: FeatureDomainId;
  proprietaryName: string;
  target: string;
  normFile: string | null;
  stemKey: string | null;
  assets?: string[];
}

interface SemanticChainRule {
  chainType: string;
  title: string;
  severity: FindingSeverity;
  bucketA: (x: IndexedFinding) => boolean;
  bucketB: (x: IndexedFinding) => boolean;
  impactSummary: (names: readonly string[], features: readonly string[]) => string;
  remediationLead: string;
}

function isAnyFamily(x: IndexedFinding, set: ReadonlySet<string>): boolean {
  return set.has(x.family);
}

const XSS_DOM_CSP_FAMILIES = new Set([
  'xss-injection',
  'xss-dom-sink',
  'postmessage-origin-validation',
  'cross-context-messaging',
  'csp-inline-script'
]);

const AUTH_SESSION_FAMILIES = new Set([
  'session-security',
  'session-fixation-protection',
  'oauth-security',
  'oauth-redirect-validation',
  'jwt-validation',
  'token-storage',
  'auth-configuration',
  'auth-flow-reliability',
  'mcp-token-passthrough'
]);

const DATA_ACCESS_FAMILIES = new Set([
  'database-access-control',
  'storage-access-control',
  'authorization-idor',
  'tenant-isolation',
  'api-auth-guard',
  'graphql-hardening',
  'graphql-schema-exposure'
]);

const DATA_LEAK_SINK_FAMILIES = new Set([
  'secret-exposure',
  'sql-injection',
  'mass-assignment',
  'dom-pii-leak',
  'pii-url-exposure'
]);

const BILLING_FAMILIES = new Set([
  'webhook-verification',
  'billing-integrity',
  'payment-compliance',
  'checkout-csp-compatibility'
]);

const BILLING_AMPLIFIER_FAMILIES = new Set([
  'authorization-idor',
  'api-auth-guard',
  'csp-inline-script',
  'cors-policy',
  'auth-configuration',
  'mass-assignment',
  'timing-safe-compare'
]);

const EXPOSURE_FAMILIES = new Set([
  'sensitive-endpoint-exposure',
  'secret-exposure'
]);

const EDGE_HEADER_FAMILIES = new Set([
  'csp-inline-script',
  'security-headers',
  'cors-policy',
  'transport-security',
  'edge-cache-control',
  'permissions-policy-deprecation'
]);

const AI_FAMILIES = new Set([
  'client-llm-api-call',
  'mcp-tool-safety',
  'mcp-prompt-poisoning',
  'mcp-transport-pinning',
  'mcp-token-passthrough',
  'tenant-isolation'
]);

const AI_AMPLIFIER_FAMILIES = new Set([
  'command-injection',
  'code-injection',
  'ssrf-protection',
  'rate-limiting',
  'secret-exposure'
]);

const SUPPLY_CHAIN_FAMILIES = new Set([
  'dependency-vulnerability',
  'dependency-pinning',
  'supply-chain-security',
  'container-hardening'
]);

const CI_HYGIENE_FAMILIES = new Set([
  'ci-gate-integrity',
  'ci-portability',
  'test-integrity',
  'secret-exposure'
]);

const DESKTOP_FAMILIES = new Set([
  'electron-sandbox-hardening',
  'electron-ipc-validation',
  'local-companion-exposure',
  'local-companion-auth'
]);

const LOCAL_SINK_FAMILIES = new Set([
  'path-traversal',
  'file-upload-security',
  'command-injection',
  'document-export-integrity',
  'csv-injection'
]);

const UX_A11Y_FAMILIES = new Set([
  'accessibility-wcag',
  'accessibility-touch-target',
  'accessibility-disabled-state',
  'accessibility-media-captions',
  'accessibility-audio-control',
  'accessibility-reduced-motion',
  'accessibility-non-text-name',
  'accessibility-keyboard-trap',
  'responsive-layout',
  'svg-layout-overlap',
  'broken-ui-control'
]);

const UX_RUNTIME_PRIVACY_FAMILIES = new Set([
  'third-party-privacy',
  'console-warnings',
  'network-reliability',
  'asset-integrity',
  'runtime-performance-budget',
  'page-load-performance',
  'core-web-vitals',
  'invariant-fuzz-stability'
]);

const DISCOVERY_FAMILIES = new Set([
  'seo-metadata',
  'security-disclosure',
  'email-authentication'
]);

const DISCOVERY_EDGE_FAMILIES = new Set([
  'security-headers',
  'csp-inline-script',
  'routing-asset-integrity',
  'transport-security',
  'cross-origin-resource-policy'
]);

const SEMANTIC_CHAIN_RULES: readonly SemanticChainRule[] = [
  {
    chainType: 'session-takeover-fusion',
    title: 'Account & Session Takeover Chain',
    severity: 'P0',
    bucketA: (x) => isAnyFamily(x, XSS_DOM_CSP_FAMILIES),
    bucketB: (x) => isAnyFamily(x, AUTH_SESSION_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} combine client-side injection/CSP weaknesses with auth/session gaps — impacting ${features.join(', ')} and enabling full session hijacking.`,
    remediationLead: 'Lock down session cookie/JWT flags and OAuth state checks first, then remove XSS/origin sinks and enforce strict CSP.'
  },
  {
    chainType: 'database-exfiltration-fusion',
    title: 'Database & Tenant Exfiltration Chain',
    severity: 'P0',
    bucketA: (x) => isAnyFamily(x, DATA_ACCESS_FAMILIES),
    bucketB: (x) => isAnyFamily(x, DATA_LEAK_SINK_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} chain weak access control with credential/query exposure — impacting ${features.join(', ')} and risking bulk cross-tenant data exfiltration.`,
    remediationLead: 'Rotate exposed credentials and enforce RLS/owner-scope authorization before hardening query parameterization.'
  },
  {
    chainType: 'billing-fraud-fusion',
    title: 'Billing Fraud & Checkout Integrity Chain',
    severity: 'P0',
    bucketA: (x) =>
      isAnyFamily(x, BILLING_FAMILIES) &&
      (x.finding.bugClass === 'unverified-stripe-webhook' ||
        x.finding.bugClass === 'client-controlled-price-amount' ||
        x.finding.bugClass === 'stripe-checkout-unverified-payment-status' ||
        x.finding.bugClass === 'stripe-billing-portal-or-cancel-idor' ||
        x.finding.bugClass === 'webhook-missing-idempotency' ||
        x.finding.bugClass === 'webhook-parsed-json-before-verify' ||
        x.finding.bugClass === 'non-atomic-balance-race' ||
        x.finding.bugClass === 'mutation-missing-idempotency' ||
        /stripe|billing|checkout|payment|webhook|invoice|subscription/i.test(
          `${x.finding.bugClass} ${x.finding.filePath ?? ''} ${x.finding.url ?? ''} ${x.finding.title}`
        )),
    bucketB: (x) => isAnyFamily(x, BILLING_AMPLIFIER_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} expose unverified payment or webhook flows alongside authorization/edge gaps — impacting ${features.join(', ')} and enabling spoofed fulfillment or revenue loss.`,
    remediationLead: 'Verify raw-body webhook signatures with replay/idempotency guards first, then tighten ownership auth and checkout CSP.'
  },
  {
    chainType: 'edge-perimeter-breach-fusion',
    title: 'Edge Perimeter Exposure Chain',
    severity: 'P0',
    bucketA: (x) => isAnyFamily(x, EXPOSURE_FAMILIES),
    bucketB: (x) => isAnyFamily(x, EDGE_HEADER_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} combine exposed artifacts/secrets with weakened HTTP edge defenses — impacting ${features.join(', ')} and amplifying public attack surface.`,
    remediationLead: 'Immediately block public access to dotfiles/source-maps/secrets and rotate leaked keys, then deploy strict CSP/HSTS/CORS headers.'
  },
  {
    chainType: 'ai-agent-takeover-fusion',
    title: 'AI Agent & MCP Compromise Chain',
    severity: 'P0',
    bucketA: (x) => isAnyFamily(x, AI_FAMILIES),
    bucketB: (x) => isAnyFamily(x, AI_AMPLIFIER_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} pair unguarded AI/MCP workflows with execution/SSRF/rate-limit gaps — impacting ${features.join(', ')} and enabling tool abuse or runaway cost.`,
    remediationLead: 'Isolate AI tool calls with allowlisted schemas and tenant filters, revoke client-side keys, and add strict rate/token caps.'
  },
  {
    chainType: 'supply-chain-ci-poisoning-fusion',
    title: 'Supply-Chain & CI Gate Compromise Chain',
    severity: 'P0',
    bucketA: (x) => isAnyFamily(x, SUPPLY_CHAIN_FAMILIES),
    bucketB: (x) => isAnyFamily(x, CI_HYGIENE_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} combine dependency/container risks with weakened CI verification or secret boundaries — impacting ${features.join(', ')}.`,
    remediationLead: 'Patch/pin vulnerable dependencies and enforce failing CI gates before rotating exposed build secrets.'
  },
  {
    chainType: 'desktop-local-exfiltration-fusion',
    title: 'Desktop Companion Local File Exfiltration Chain',
    severity: 'P0',
    bucketA: (x) =>
      isAnyFamily(x, DESKTOP_FAMILIES) &&
      !(x.finding.filePath && isEphemeralVerificationScriptPath(x.finding.filePath)),
    bucketB: (x) =>
      isAnyFamily(x, LOCAL_SINK_FAMILIES) &&
      !(x.finding.filePath && isEphemeralVerificationScriptPath(x.finding.filePath)),
    impactSummary: (names, features) =>
      `${names.join(' + ')} link local desktop/companion exposure with unsafe file/command sinks — impacting ${features.join(', ')}.`,
    remediationLead: 'Bind companion APIs strictly to loopback with token/Host guards, then enforce path-separator traversal and command allowlists.'
  },
  {
    chainType: 'ux-trust-degradation-fusion',
    title: 'User Trust, Accessibility & Runtime Friction Chain',
    severity: 'P1',
    bucketA: (x) => isAnyFamily(x, UX_A11Y_FAMILIES),
    bucketB: (x) => isAnyFamily(x, UX_RUNTIME_PRIVACY_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} compound usability/accessibility defects with runtime or privacy friction — impacting ${features.join(', ')}.`,
    remediationLead: 'Resolve runtime/privacy blockers first, then remediate WCAG contrast, focus, and mobile reflow defects.'
  },
  {
    chainType: 'discovery-launch-blindspot-fusion',
    title: 'Launch Discovery & Edge Trust Blind-Spot Chain',
    severity: 'P1',
    bucketA: (x) => isAnyFamily(x, DISCOVERY_FAMILIES),
    bucketB: (x) => isAnyFamily(x, DISCOVERY_EDGE_FAMILIES),
    impactSummary: (names, features) =>
      `${names.join(' + ')} weaken search/AI discovery alongside edge header or routing gaps — impacting ${features.join(', ')} and suppressing organic & assistant visibility.`,
    remediationLead: 'Ship missing edge security/HSTS/CSP headers alongside robots/llms.txt/OG metadata parity and verified public routes.'
  }
];

export interface MegaAuditorIdentity {
  megaAuditorName: string;
  megaAuditorCode: string;
}

export const FORGE_MEGA_AUDITOR_MAP: Readonly<Record<string, MegaAuditorIdentity>> = {
  'session-takeover-fusion': {
    megaAuditorName: 'ForgeMasterkey',
    megaAuditorCode: 'PW-FORGE-MASTERKEY'
  },
  'database-exfiltration-fusion': {
    megaAuditorName: 'ForgeSiphon',
    megaAuditorCode: 'PW-FORGE-SIPHON'
  },
  'billing-fraud-fusion': {
    megaAuditorName: 'ForgeAssay',
    megaAuditorCode: 'PW-FORGE-ASSAY'
  },
  'edge-perimeter-breach-fusion': {
    megaAuditorName: 'ForgeBreach',
    megaAuditorCode: 'PW-FORGE-BREACH'
  },
  'ai-agent-takeover-fusion': {
    megaAuditorName: 'ForgeOverlord',
    megaAuditorCode: 'PW-FORGE-OVERLORD'
  },
  'supply-chain-ci-poisoning-fusion': {
    megaAuditorName: 'ForgeFoundry',
    megaAuditorCode: 'PW-FORGE-FOUNDRY'
  },
  'desktop-local-exfiltration-fusion': {
    megaAuditorName: 'ForgeSpindle',
    megaAuditorCode: 'PW-FORGE-SPINDLE'
  },
  'ux-trust-degradation-fusion': {
    megaAuditorName: 'ForgeTemper',
    megaAuditorCode: 'PW-FORGE-TEMPER'
  },
  'discovery-launch-blindspot-fusion': {
    megaAuditorName: 'ForgeHorizon',
    megaAuditorCode: 'PW-FORGE-HORIZON'
  },
  'reachable-cve-fusion': {
    megaAuditorName: 'ForgeSupply',
    megaAuditorCode: 'PW-FORGE-SUPPLY'
  }
};

export interface MegaAuditorDescription {
  title: string;
  description: string;
}

export const FORGE_MEGA_AUDITOR_DESCRIPTIONS: Readonly<Record<string, MegaAuditorDescription>> = {
  'session-takeover-fusion': {
    title: 'Session Takeover Chain',
    description: 'Correlates XSS, cookie, OAuth, and token-storage exposures into account takeover paths.'
  },
  'database-exfiltration-fusion': {
    title: 'Database & Secret Exfiltration',
    description: 'Correlates leaked secrets with open database/storage rules or missing tenant isolation.'
  },
  'billing-fraud-fusion': {
    title: 'Billing & Webhook Tampering',
    description: 'Correlates unverified webhooks, client-controlled prices, and replay/IDOR billing gaps.'
  },
  'edge-perimeter-breach-fusion': {
    title: 'Edge Perimeter Breach',
    description: 'Correlates SSRF, wildcard CORS, host-header, and origin bypasses across edge APIs.'
  },
  'ai-agent-takeover-fusion': {
    title: 'AI Agent Takeover Chain',
    description: 'Correlates MCP/LLM tool sinks, prompt poisoning, and command/injection paths.'
  },
  'supply-chain-ci-poisoning-fusion': {
    title: 'Supply-Chain & CI Poisoning',
    description: 'Correlates unpinned/CVEs, container/IaC exposure, and false-green CI gaps.'
  },
  'desktop-local-exfiltration-fusion': {
    title: 'Desktop Local Bridge Hijack',
    description: 'Correlates Electron/Tauri sandbox gaps with loopback HTTP/WS auth or host-header flaws.'
  },
  'ux-trust-degradation-fusion': {
    title: 'UX & Trust Degradation',
    description: 'Correlates broken controls, accessibility barriers, privacy leaks, and mobile regressions.'
  },
  'discovery-launch-blindspot-fusion': {
    title: 'Launch & Discovery Blind Spot',
    description: 'Correlates missing headers/CSP, exposed dotfiles/maps, and launch/AI-readiness gaps.'
  },
  'reachable-cve-fusion': {
    title: 'Reachable CVE & Malware Chain',
    description: 'Correlates lockfile OSV/KEV vulnerabilities or malicious packages with reachable imports and exposed routes.'
  }
};

function stripBrandPrefix(name: string): string {
  const cleaned = name.replace(/^(?:Arc|Weld|Forge)/i, '').replace(/[^A-Za-z0-9]/g, '');
  if (!cleaned) return '';
  return cleaned.charAt(0).toUpperCase() + cleaned.slice(1);
}

/**
 * Resolves the metallurgical Forge* Mega-Auditor identity for a compound exploit chain.
 * Bespoke semantic chains map to FORGE_MEGA_AUDITOR_MAP; hotspot convergence and any
 * unseen future auditor combinations synthesize a deterministic Forge<RootA><RootB> name.
 */
export function resolveMegaAuditorIdentity(
  chainType: string,
  proprietaryNames: readonly string[]
): MegaAuditorIdentity {
  const bespoke = Object.hasOwn(FORGE_MEGA_AUDITOR_MAP, chainType)
    ? FORGE_MEGA_AUDITOR_MAP[chainType]
    : undefined;
  if (bespoke) return bespoke;

  const roots: string[] = [];
  const seen = new Set<string>();
  for (const name of proprietaryNames) {
    const root = stripBrandPrefix(name);
    if (!root) continue;
    const key = root.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    roots.push(root);
    if (roots.length === 2) break;
  }

  if (roots.length === 2) {
    const combined = `${roots[0]}${roots[1]}`;
    return {
      megaAuditorName: `Forge${combined}`,
      megaAuditorCode: `PW-FORGE-${combined.toUpperCase()}`
    };
  }
  if (roots.length === 1) {
    const combined = `${roots[0]}Nexus`;
    return {
      megaAuditorName: `Forge${combined}`,
      megaAuditorCode: `PW-FORGE-${combined.toUpperCase()}`
    };
  }
  return {
    megaAuditorName: 'ForgeNexus',
    megaAuditorCode: 'PW-FORGE-NEXUS'
  };
}

export interface CorrelateChainsOptions {
  liveUrl?: string;
  /** @deprecated Legacy boolean; ignored for CSP3 XSS mitigation unless `runtimeMitigation` is provided. */
  liveEdgeHeadersClean?: boolean;
  runtimeMitigation?: RuntimeMitigationProfile;
  appContext?: AppContextGraph | ArcContextGraphV2;
  strictCve?: boolean;
  symbolHints?: readonly OsvSymbolHint[];
  taintChains?: readonly CompoundExploitChainV4[];
  contractDriftChains?: readonly CompoundExploitChainV4[];
  agenticChains?: readonly CompoundExploitChainV4[];
  enableSecurityGraphV4?: boolean;
}

function isRouteGuardEffective(r: AppContextRoute): boolean {
  if ('authGuardValid' in r && typeof (r as Partial<AppContextRouteV2>).authGuardValid === 'boolean') {
    return Boolean((r as AppContextRouteV2).authGuardValid);
  }
  return r.hasAuthGuard;
}

function isXssExecutionLink(x: IndexedFinding): boolean {
  return x.family === 'xss-injection' || x.family === 'xss-dom-sink';
}

function isNonXssBlockerChain(
  chainType: string,
  items: readonly IndexedFinding[]
): boolean {
  if (chainType !== 'session-takeover-fusion') return true;
  const hasXss = items.some(isXssExecutionLink);
  if (!hasXss) return true;
  return items.some(
    (s) =>
      Boolean(s.finding.isMaliciousPackage) ||
      Boolean(s.finding.activelyExploited) ||
      s.family === 'sql-injection' ||
      s.family === 'ssrf-protection' ||
      s.family === 'authorization-idor' ||
      s.family === 'database-access-control' ||
      s.family === 'mass-assignment' ||
      s.family === 'secret-exposure'
  );
}

const LIVE_EDGE_WEAKNESS_BUG_CLASSES = new Set([
  'weak-csp-policy',
  'missing-hsts',
  'insecure-cookie-flags',
  'edge-csp-header',
  'edge-hsts-header',
  'cors-wildcard',
  'live-cors-origin-reflection',
  'missing-security-headers'
]);

const STATIC_CLIENT_SESSION_FAMILIES = new Set([
  'xss-injection',
  'xss-dom-sink',
  'session-security',
  'session-fixation-protection',
  'token-storage',
  'jwt-validation'
]);

const GUARD_STAGE_FAMILIES = new Set([
  'api-auth-guard',
  'authorization-idor',
  'database-access-control',
  'storage-access-control',
  'tenant-isolation',
  'oauth-security',
  'oauth-redirect-validation',
  'session-security',
  'session-fixation-protection',
  'jwt-validation',
  'webhook-verification',
  'csp-inline-script',
  'cors-policy',
  'security-headers',
  'rate-limiting'
]);

const PUBLIC_ROUTE_PATH_RE =
  /^\/(?:api\/)?(?:health|healthz|ready|readyz|status|ping|metrics|login|signin|signup|register|logout|public|static|assets|docs|openapi|robots\.txt|sitemap\.xml|llms\.txt)(?:\/|$)/i;

function dedupeStrings(items: readonly string[]): string[] {
  return [...new Set(items)];
}

function normFile(raw?: string): string | null {
  return normalizeFileKey(raw);
}

function basenameOf(normLower: string): string {
  const idx = normLower.lastIndexOf('/');
  return idx >= 0 ? normLower.slice(idx + 1) : normLower;
}

function fileMatchesRoutePath(findingFile: string | null, routeFilePath: string): boolean {
  if (!findingFile) return false;
  const routeNorm = normalizeFileKey(routeFilePath);
  if (!routeNorm) return false;
  return fileKeysMatch(findingFile, routeNorm);
}

interface CorrelateRouteIndex {
  byNorm: Map<string, AppContextRoute[]>;
  getByStem: () => Map<string, AppContextRoute[]>;
  getByBasename: () => Map<string, AppContextRoute[]>;
  absRoutes: AppContextRoute[];
  unguardedSiblingStems: Set<string>;
  unguardedSiblingByBasename: Map<string, string[]>;
  hasAbsUnguardedSibling: boolean;
}

interface CorrelatePrecomputedIndex {
  indexedById: Map<string, IndexedFinding>;
  findingsByNorm: Map<string, IndexedFinding[]>;
  findingsByStem: Map<string, IndexedFinding[]>;
  findingsByBugClass: Map<string, IndexedFinding[]>;
  routeIndex: CorrelateRouteIndex;
  authGuardFiles: Map<string, Set<string>>;
  getImportGraph: () => NormalizedImportGraph | null;
  importReachByTarget: Map<string, ImportReachabilityHit[]>;
}

function buildRouteIndex(appContext?: AppContextGraph): CorrelateRouteIndex {
  const byNorm = new Map<string, AppContextRoute[]>();
  let byStem: Map<string, AppContextRoute[]> | null = null;
  let byBasename: Map<string, AppContextRoute[]> | null = null;
  const absRoutes: AppContextRoute[] = [];
  const unguardedSiblingStems = new Set<string>();
  const unguardedSiblingByBasename = new Map<string, string[]>();
  let hasAbsUnguardedSibling = false;

  const getByStem = (): Map<string, AppContextRoute[]> => {
    if (byStem) return byStem;
    byStem = new Map<string, AppContextRoute[]>();
    for (const [norm, list] of byNorm.entries()) {
      const stem = fileStemKey(norm);
      let stemList = byStem.get(stem);
      if (!stemList) {
        stemList = [];
        byStem.set(stem, stemList);
      }
      stemList.push(...list);
    }
    return byStem;
  };

  const getByBasename = (): Map<string, AppContextRoute[]> => {
    if (byBasename) return byBasename;
    byBasename = new Map<string, AppContextRoute[]>();
    for (const [stem, list] of getByStem().entries()) {
      const base = basenameOf(stem);
      let baseList = byBasename.get(base);
      if (!baseList) {
        baseList = [];
        byBasename.set(base, baseList);
      }
      baseList.push(...list);
    }
    return byBasename;
  };

  if (!appContext) {
    return {
      byNorm,
      getByStem,
      getByBasename,
      absRoutes,
      unguardedSiblingStems,
      unguardedSiblingByBasename,
      hasAbsUnguardedSibling
    };
  }

  for (const r of appContext.routes) {
    const norm = normalizeFileKey(r.filePath);
    if (!norm) continue;
    let normList = byNorm.get(norm);
    if (!normList) {
      normList = [];
      byNorm.set(norm, normList);
    }
    normList.push(r);

    if (isAbsoluteNormalizedPath(norm)) {
      absRoutes.push(r);
    }
  }

  for (const u of appContext.unguardedSiblingRoutes) {
    const norm = normalizeFileKey(u.filePath);
    if (!norm) continue;
    const stem = fileStemKey(norm);
    unguardedSiblingStems.add(stem);
    const base = basenameOf(stem);
    let list = unguardedSiblingByBasename.get(base);
    if (!list) {
      list = [];
      unguardedSiblingByBasename.set(base, list);
    }
    list.push(norm);
    if (isAbsoluteNormalizedPath(norm)) {
      hasAbsUnguardedSibling = true;
    }
  }

  return {
    byNorm,
    getByStem,
    getByBasename,
    absRoutes,
    unguardedSiblingStems,
    unguardedSiblingByBasename,
    hasAbsUnguardedSibling
  };
}

function lookupRoutesForNormFile(
  normLower: string,
  routeIndex: CorrelateRouteIndex
): AppContextRoute[] {
  const direct = routeIndex.byNorm.get(normLower);
  if (direct && direct.length > 0) return direct;

  const stemKey = fileStemKey(normLower);
  const stem = routeIndex.getByStem().get(stemKey);
  if (stem && stem.length > 0) return stem;

  if (isAbsoluteNormalizedPath(normLower) || routeIndex.absRoutes.length > 0) {
    const candidates = routeIndex.getByBasename().get(basenameOf(stemKey));
    if (candidates && candidates.length > 0) {
      return candidates.filter((r) => fileKeysMatch(normLower, r.filePath));
    }
  }
  return [];
}

function findMatchingRoutes(
  selected: readonly IndexedFinding[],
  appContext?: AppContextGraph,
  routeIndex?: CorrelateRouteIndex
): AppContextRoute[] {
  if (!appContext || appContext.routes.length === 0) return [];
  const idx = routeIndex ?? buildRouteIndex(appContext);

  const matched: AppContextRoute[] = [];
  const seen = new Set<string>();

  for (const s of selected) {
    const f = s.normFile;
    if (!f) continue;
    const fileRoutes = lookupRoutesForNormFile(f, idx);
    if (fileRoutes.length === 0) continue;

    let chosen: AppContextRoute[] = fileRoutes;
    if (fileRoutes.length > 1 && typeof s.finding.line === 'number' && s.finding.line > 0) {
      const preceding = fileRoutes
        .filter((r) => r.line <= s.finding.line!)
        .sort((a, b) => b.line - a.line);
      if (preceding.length > 0) {
        chosen = [preceding[0]!];
      }
    }

    for (const r of chosen) {
      const key = `${r.method}::${r.path}::${r.filePath}`;
      if (seen.has(key)) continue;
      seen.add(key);
      matched.push(r);
    }
  }

  return matched;
}

function hasSharedTargetScope(selected: readonly IndexedFinding[]): boolean {
  const counts = new Map<string, number>();
  for (const item of selected) {
    const scope = normalizeConvergenceScope(item.finding);
    if (!scope) continue;
    const next = (counts.get(scope) ?? 0) + 1;
    if (next >= 2) return true;
    counts.set(scope, next);
  }
  return false;
}

const ASSET_STOPWORDS = new Set([
  'HTTP_STATUS',
  'HTTP_ERROR',
  'HTTP_METHODS',
  'SQL_INJECTION',
  'XSS_INJECTION',
  'CONTENT_SECURITY_POLICY',
  'STRICT_TRANSPORT_SECURITY',
  'CROSS_ORIGIN',
  'SAME_ORIGIN',
  'SAME_SITE',
  'NODE_ENV',
  'LOG_LEVEL',
  'RATE_LIMIT',
  'MAX_AGE',
  'CACHE_CONTROL',
  'ACCESS_CONTROL',
  'ALLOW_ORIGIN',
  'ALLOW_METHODS',
  'ALLOW_HEADERS',
  'USER_AGENT',
  'CONTENT_TYPE',
  'REFERRER_POLICY',
  'PERMISSIONS_POLICY',
  'FRAME_OPTIONS',
  'TRUE',
  'FALSE',
  'NULL',
  'UNDEFINED',
  'SELECT',
  'INSERT',
  'UPDATE',
  'DELETE',
  'CREATE',
  'ALTER',
  'DROP',
  'TABLE',
  'INDEX',
  'VALUES',
  'WHERE',
  'ORDER',
  'GROUP',
  'LIMIT',
  'OFFSET',
  'FROM',
  'INTO',
  'JOIN',
  'INNER',
  'OUTER',
  'LEFT',
  'RIGHT',
  'JSON',
  'HTML',
  'TEXT',
  'HTTP',
  'HTTPS',
  'DATA',
  'FILE',
  'PATH',
  'LINE',
  'CODE',
  'NAME',
  'TYPE',
  'ITEM',
  'LIST',
  'USER_ID',
  'OWNER_ID',
  'TENANT_ID',
  'SESSION_ID'
]);

const ENV_KEY_SUFFIX_RE = /(?:_KEY|_SECRET|_TOKEN|_PASSWORD|_PASS|_DSN|_URL|_CREDENTIAL|_CREDENTIALS|_API_KEY|_AUTH|_URI|_CERT|_SID)$/;
const ENV_PUBLIC_PREFIX_RE = /^(?:VITE_|NEXT_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|EXPO_PUBLIC_|REACT_APP_|SUPABASE_|STRIPE_|OPENAI_|ANTHROPIC_|GEMINI_|AWS_|GCP_|AZURE_|CLOUDFLARE_|FIREBASE_|DATABASE_|POSTGRES_|REDIS_|JWT_|SESSION_|OAUTH_|AUTH_|SMTP_|RESEND_|TWILIO_|SLACK_|GITHUB_)/;

const SQL_TABLE_STOPWORDS = new Set([
  'select', 'where', 'values', 'set', 'the', 'this', 'that', 'from', 'into', 'table',
  'user_input', 'req', 'body', 'params', 'query', 'data', 'json', 'http', 'https',
  'api', 'app', 'src', 'lib', 'env', 'null', 'true', 'false', 'undefined', 'string',
  'number', 'boolean', 'object', 'array', 'error', 'result', 'response', 'request'
]);

export interface ImportReachabilityHit {
  route: AppContextRoute;
  hopFiles: string[];
  hops: 1 | 2;
  targetFile: string;
}

interface NormalizedImportGraph {
  adjacency: Map<string, string[]>;
  packagesByFile: Map<string, string[]>;
  getReverseAdjacency: () => Map<string, Array<{ caller: string; callerNorm: string; edgeTarget: string }>>;
  getFilesByPackage: () => Map<string, string[]>;
}

function buildNormalizedImportGraph(appContext?: AppContextGraph): NormalizedImportGraph | null {
  const edges = appContext?.importEdges;
  const pkgMap = appContext?.packageImports;
  if ((!edges || Object.keys(edges).length === 0) && (!pkgMap || Object.keys(pkgMap).length === 0)) {
    return null;
  }

  const adjacency = new Map<string, string[]>();
  const packagesByFile = new Map<string, string[]>();
  let totalEdges = 0;

  for (const [src, targets] of Object.entries(edges ?? {})) {
    if (totalEdges >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
    const srcNorm = normalizeFileKey(src);
    if (!srcNorm) continue;
    const list: string[] = [];
    for (const tgt of targets) {
      if (totalEdges >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
      const tgtNorm = normalizeFileKey(tgt);
      if (!tgtNorm || tgtNorm === srcNorm) continue;
      list.push(tgt);
      totalEdges++;
    }
    if (list.length > 0) {
      adjacency.set(srcNorm, list);
      const srcStem = fileStemKey(srcNorm);
      if (srcStem !== srcNorm && !adjacency.has(srcStem)) {
        adjacency.set(srcStem, list);
      }
    }
  }

  for (const [src, pkgs] of Object.entries(pkgMap ?? {})) {
    const srcNorm = normalizeFileKey(src);
    if (!srcNorm) continue;
    packagesByFile.set(srcNorm, [...pkgs]);
    const srcStem = fileStemKey(srcNorm);
    if (srcStem !== srcNorm && !packagesByFile.has(srcStem)) {
      packagesByFile.set(srcStem, [...pkgs]);
    }
  }

  let cachedReverse: Map<string, Array<{ caller: string; callerNorm: string; edgeTarget: string }>> | null = null;
  const getReverseAdjacency = () => {
    if (cachedReverse) return cachedReverse;
    cachedReverse = new Map();
    let revCount = 0;
    for (const [src, targets] of Object.entries(edges ?? {})) {
      if (revCount >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
      const srcNorm = normalizeFileKey(src);
      if (!srcNorm) continue;
      for (const tgt of targets) {
        if (revCount >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
        const tgtNorm = normalizeFileKey(tgt);
        if (!tgtNorm || tgtNorm === srcNorm) continue;
        revCount++;
        const entry = { caller: src, callerNorm: srcNorm, edgeTarget: tgt };
        let list = cachedReverse.get(tgtNorm);
        if (!list) {
          list = [];
          cachedReverse.set(tgtNorm, list);
        }
        if (list.length < FORGE_V4_LIMITS.MAX_HUB_FAN_IN) {
          list.push(entry);
        }
        const tgtStem = fileStemKey(tgtNorm);
        if (tgtStem !== tgtNorm) {
          let sList = cachedReverse.get(tgtStem);
          if (!sList) {
            sList = [];
            cachedReverse.set(tgtStem, sList);
          }
          if (sList.length < FORGE_V4_LIMITS.MAX_HUB_FAN_IN) {
            sList.push(entry);
          }
        }
      }
    }
    return cachedReverse;
  };

  let cachedFilesByPkg: Map<string, string[]> | null = null;
  const getFilesByPackage = () => {
    if (cachedFilesByPkg) return cachedFilesByPkg;
    cachedFilesByPkg = new Map();
    for (const [src, pkgs] of Object.entries(pkgMap ?? {})) {
      for (const pkg of pkgs) {
        let list = cachedFilesByPkg.get(pkg);
        if (!list) {
          list = [];
          cachedFilesByPkg.set(pkg, list);
        }
        list.push(src);
      }
    }
    return cachedFilesByPkg;
  };

  return { adjacency, packagesByFile, getReverseAdjacency, getFilesByPackage };
}

function getAdjacentImports(graph: NormalizedImportGraph, filePath: string): string[] {
  const norm = normalizeFileKey(filePath);
  if (!norm) return [];
  return graph.adjacency.get(norm) ?? graph.adjacency.get(fileStemKey(norm)) ?? [];
}

function compareImportReachHits(a: ImportReachabilityHit, b: ImportReachabilityHit): number {
  if (a.hops !== b.hops) return a.hops - b.hops;
  return a.route.path.localeCompare(b.route.path) || a.targetFile.localeCompare(b.targetFile);
}

function collectImportReachHitsForTarget(
  targetNorm: string,
  routeIdx: CorrelateRouteIndex,
  reverseAdj: Map<string, Array<{ caller: string; callerNorm: string; edgeTarget: string }>>
): ImportReachabilityHit[] {
  const targetStem = fileStemKey(targetNorm);
  const directCallers = reverseAdj.get(targetNorm) ?? reverseAdj.get(targetStem);
  if (!directCallers || directCallers.length === 0) return [];

  let bestOpenPayment: ImportReachabilityHit | null = null;
  let bestOpen: ImportReachabilityHit | null = null;
  let bestPayment: ImportReachabilityHit | null = null;
  let bestAny: ImportReachabilityHit | null = null;

  const consider = (
    route: AppContextRoute,
    hopFiles: string[],
    hops: 1 | 2,
    targetFile: string
  ) => {
    const isOpen = !isRouteGuardEffective(route) && !PUBLIC_ROUTE_PATH_RE.test(route.path);
    const isPay = Boolean(route.isPaymentRoute);
    const candidate: ImportReachabilityHit = { route, hopFiles, hops, targetFile };
    if (!bestAny || compareImportReachHits(candidate, bestAny) < 0) bestAny = candidate;
    if (isPay && (!bestPayment || compareImportReachHits(candidate, bestPayment) < 0)) {
      bestPayment = candidate;
    }
    if (isOpen && (!bestOpen || compareImportReachHits(candidate, bestOpen) < 0)) {
      bestOpen = candidate;
    }
    if (isOpen && isPay && (!bestOpenPayment || compareImportReachHits(candidate, bestOpenPayment) < 0)) {
      bestOpenPayment = candidate;
    }
  };

  const targetAbs = isAbsoluteNormalizedPath(targetNorm);
  const visited = new Set<string>([targetNorm, targetStem]);
  const level1: Array<{ fileNorm: string; edgeTarget: string }> = [];
  const maxOps = FORGE_V4_LIMITS.MAX_HUB_FAN_IN * 4;
  let ops = 0;

  for (const edge of directCallers) {
    ops++;
    if (ops > maxOps) break;
    const matchingRoutes = lookupRoutesForNormFile(edge.callerNorm, routeIdx);
    for (const route of matchingRoutes) {
      const routeNorm = normalizeFileKey(route.filePath);
      if (!routeNorm) continue;
      if (routeNorm === targetNorm || ((targetAbs || isAbsoluteNormalizedPath(routeNorm)) && fileKeysMatch(targetNorm, routeNorm))) {
        continue;
      }
      consider(route, [edge.edgeTarget], 1, edge.edgeTarget);
    }
    const callerStem = fileStemKey(edge.callerNorm);
    if (!visited.has(edge.callerNorm) && !visited.has(callerStem)) {
      visited.add(edge.callerNorm);
      visited.add(callerStem);
      level1.push({ fileNorm: edge.callerNorm, edgeTarget: edge.edgeTarget });
    }
  }

  for (const l1 of level1) {
    if (ops >= maxOps) break;
    const callers2 = reverseAdj.get(l1.fileNorm) ?? reverseAdj.get(fileStemKey(l1.fileNorm));
    if (!callers2 || callers2.length === 0) continue;
    for (const edge2 of callers2) {
      ops++;
      if (ops > maxOps) break;
      const matchingRoutes = lookupRoutesForNormFile(edge2.callerNorm, routeIdx);
      for (const route of matchingRoutes) {
        const routeNorm = normalizeFileKey(route.filePath);
        if (!routeNorm) continue;
        if (routeNorm === targetNorm || ((targetAbs || isAbsoluteNormalizedPath(routeNorm)) && fileKeysMatch(targetNorm, routeNorm))) {
          continue;
        }
        consider(route, [edge2.edgeTarget, l1.edgeTarget], 2, l1.edgeTarget);
      }
    }
  }

  const out: ImportReachabilityHit[] = [];
  for (const h of [bestOpenPayment, bestOpen, bestPayment, bestAny]) {
    if (h && !out.includes(h)) out.push(h);
  }
  return out;
}

function findImportReachableRoutes(
  selected: readonly IndexedFinding[],
  appContext?: AppContextGraph,
  precomputed?: CorrelatePrecomputedIndex
): ImportReachabilityHit[] {
  if (!appContext || appContext.routes.length === 0) return [];
  const graph = precomputed ? precomputed.getImportGraph() : buildNormalizedImportGraph(appContext);
  if (!graph || graph.adjacency.size === 0) return [];

  const targetFiles = selected
    .map((s) => s.normFile)
    .filter((f): f is string => Boolean(f));
  if (targetFiles.length === 0) return [];

  const routeIdx = precomputed?.routeIndex ?? buildRouteIndex(appContext);
  const reverseAdj = graph.getReverseAdjacency();
  const cache = precomputed?.importReachByTarget;
  const hits: ImportReachabilityHit[] = [];
  const seenTargets = new Set<string>();

  for (const targetNorm of targetFiles) {
    if (seenTargets.has(targetNorm)) continue;
    seenTargets.add(targetNorm);
    let targetHits = cache?.get(targetNorm);
    if (!targetHits) {
      targetHits = collectImportReachHitsForTarget(targetNorm, routeIdx, reverseAdj);
      cache?.set(targetNorm, targetHits);
    }
    for (const h of targetHits) {
      hits.push(h);
    }
  }

  if (hits.length <= 1) return hits;

  hits.sort((a, b) => {
    const aOpen = !isRouteGuardEffective(a.route) && !PUBLIC_ROUTE_PATH_RE.test(a.route.path) ? 0 : 1;
    const bOpen = !isRouteGuardEffective(b.route) && !PUBLIC_ROUTE_PATH_RE.test(b.route.path) ? 0 : 1;
    if (aOpen !== bOpen) return aOpen - bOpen;
    const aP0 = selected.some(
      (s) => s.finding.severity === 'P0' && fileKeysMatch(s.normFile, normalizeFileKey(a.targetFile))
    )
      ? 0
      : 1;
    const bP0 = selected.some(
      (s) => s.finding.severity === 'P0' && fileKeysMatch(s.normFile, normalizeFileKey(b.targetFile))
    )
      ? 0
      : 1;
    if (aP0 !== bP0) return aP0 - bP0;
    return compareImportReachHits(a, b);
  });

  return hits;
}

/**
 * Extracts concrete shared security assets/symbols (env vars, cookies, storage keys,
 * DB table names, and vulnerable npm packages) strictly from finding evidence/title/detail
 * (never from generic recommendation boilerplate).
 */
const EMPTY_ASSETS: string[] = [];

function hasAssetTrigger(s: string | undefined): boolean {
  if (!s) return false;
  return (
    s.includes('_') ||
    s.includes('package=') ||
    s.includes('CVE') ||
    s.includes('cve') ||
    s.includes('vulnerability') ||
    s.includes('Storage') ||
    s.includes('cookie') ||
    s.includes('Cookie') ||
    s.includes('table:') ||
    s.includes('prisma.') ||
    s.includes('.from(') ||
    s.includes('db.query.') ||
    s.includes('FROM') ||
    s.includes('INTO') ||
    s.includes('UPDATE') ||
    s.includes('JOIN') ||
    s.includes('TABLE')
  );
}

export function extractFindingAssets(finding: AuditFinding): string[] {
  if (!hasAssetTrigger(finding.title) && !hasAssetTrigger(finding.detail) && !hasAssetTrigger(finding.evidence)) {
    return EMPTY_ASSETS;
  }
  const haystack =
    finding.detail && finding.evidence
      ? `${finding.title} \n ${finding.detail} \n ${finding.evidence}`
      : finding.detail
        ? `${finding.title} \n ${finding.detail}`
        : finding.evidence
          ? `${finding.title} \n ${finding.evidence}`
          : finding.title;
  if (!haystack) return EMPTY_ASSETS;
  let assets: Set<string> | null = null;
  const addAsset = (a: string) => {
    if (!assets) assets = new Set<string>();
    assets.add(a);
  };

  // 1. Vulnerable npm packages (from WeldSupply / CVE evidence)
  if (haystack.includes('package=') || /\b(?:CVE|vulnerability)\s+in\b/i.test(haystack)) {
    for (const m of haystack.matchAll(/\bpackage=([@a-zA-Z0-9._/-]+)/g)) {
      if (m[1]) addAsset(`pkg:${m[1].trim()}`);
    }
    for (const m of haystack.matchAll(/\b(?:CVE|vulnerability)\s+in\s+["'`]([@a-zA-Z0-9._/-]+)["'`]/gi)) {
      if (m[1]) addAsset(`pkg:${m[1].trim()}`);
    }
  }

  // 2. Environment variable names
  if (haystack.includes('_')) {
    if (haystack.includes('env.')) {
      for (const m of haystack.matchAll(/(?:process\.env|import\.meta\.env|env)\.([A-Z][A-Z0-9_]{3,})/g)) {
        const name = m[1];
        if (name && !ASSET_STOPWORDS.has(name)) addAsset(`env:${name}`);
      }
    }
    for (const m of haystack.matchAll(/\b([A-Z][A-Z0-9]{1,}_[A-Z0-9_]{2,})\b/g)) {
      const name = m[1];
      if (!name || name.length < 6 || ASSET_STOPWORDS.has(name)) continue;
      if (ENV_KEY_SUFFIX_RE.test(name) || ENV_PUBLIC_PREFIX_RE.test(name)) {
        addAsset(`env:${name}`);
      }
    }
  }

  // 3. Cookie / web storage keys
  if (haystack.includes('Storage')) {
    for (const m of haystack.matchAll(/(?:localStorage|sessionStorage)\.(?:getItem|setItem|removeItem)\s*\(\s*['"]([A-Za-z0-9_.:-]{3,40})['"]/g)) {
      if (m[1]) addAsset(`storage:${m[1]}`);
    }
  }
  if (haystack.includes('cookie') || haystack.includes('Cookie')) {
    for (const m of haystack.matchAll(/(?:Set-Cookie|cookie(?:\s+name)?)\s*[:=]\s*['"`]?([A-Za-z0-9_.-]{3,40})/gi)) {
      const name = m[1];
      if (name && !/^(?:HttpOnly|Secure|SameSite|Path|Domain|Max-Age|Expires|Lax|Strict|None)$/i.test(name)) {
        addAsset(`cookie:${name}`);
      }
    }
    for (const m of haystack.matchAll(/\breq\.cookies(?:\.([A-Za-z_][A-Za-z0-9_]{2,32})|\[\s*['"]([A-Za-z0-9_.-]{3,40})['"]\s*\])/g)) {
      const name = m[1] ?? m[2];
      if (name) addAsset(`cookie:${name}`);
    }
  }

  // 4. DB table names (strictly uppercase SQL clauses, Supabase .from('...'), Prisma prisma.<table>.)
  if (/\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\b/.test(haystack)) {
    for (const m of haystack.matchAll(/\b(?:FROM|INTO|UPDATE|JOIN|TABLE)\s+["'`]?([a-z][a-z0-9_]{2,32})["'`]?(?=[\s;),]|$)/g)) {
      const tbl = m[1]?.toLowerCase();
      if (tbl && !SQL_TABLE_STOPWORDS.has(tbl) && !tbl.startsWith('http')) {
        addAsset(`table:${tbl}`);
      }
    }
  }
  if (haystack.includes('.from(') || /\.from\s*\(/.test(haystack)) {
    for (const m of haystack.matchAll(/\.from\s*\(\s*['"]([a-z][a-z0-9_]{2,32})['"]\s*\)/gi)) {
      const tbl = m[1]?.toLowerCase();
      if (tbl && !SQL_TABLE_STOPWORDS.has(tbl)) addAsset(`table:${tbl}`);
    }
  }
  if (haystack.includes('prisma.')) {
    for (const m of haystack.matchAll(/\bprisma\.([a-z][a-zA-Z0-9_]{2,32})\.(?:findMany|findFirst|findUnique|create|update|delete|upsert|deleteMany|updateMany)/g)) {
      const tbl = m[1]?.toLowerCase();
      if (tbl && !SQL_TABLE_STOPWORDS.has(tbl)) addAsset(`table:${tbl}`);
    }
  }
  if (haystack.includes('table:')) {
    for (const m of haystack.matchAll(/\btable:([a-z][a-z0-9_]{1,32})\b/gi)) {
      const tbl = m[1]?.toLowerCase();
      if (tbl && !SQL_TABLE_STOPWORDS.has(tbl)) addAsset(`table:${tbl}`);
    }
  }
  if (haystack.includes('db.query.') || haystack.includes('.from(')) {
    for (const m of haystack.matchAll(/\bdb\.query\.([a-z][a-zA-Z0-9_]{1,32})\b/g)) {
      const tbl = m[1]?.toLowerCase();
      if (tbl && !SQL_TABLE_STOPWORDS.has(tbl)) addAsset(`table:${tbl}`);
    }
  }

  return assets ? [...(assets as Set<string>)].sort() : EMPTY_ASSETS;
}

function getCachedFindingAssets(item: IndexedFinding): readonly string[] {
  if (!item.assets) {
    item.assets = extractFindingAssets(item.finding);
  }
  return item.assets;
}

function computeSharedAssets(
  selected: readonly IndexedFinding[],
  extra?: readonly string[]
): string[] {
  const counts = new Map<string, Set<string>>();
  for (const item of selected) {
    for (const asset of getCachedFindingAssets(item)) {
      const holders = counts.get(asset) ?? new Set<string>();
      holders.add(item.finding.id);
      counts.set(asset, holders);
    }
  }
  // Preserve explicit primary anchor assets (e.g. Rule 11 triggering asset) at index 0
  // so diffReports() chainStableKey() never collides when two Rule 11 chains share a secondary asset.
  const primary = dedupeStrings((extra ?? []).map((a) => a.trim()).filter(Boolean));
  const primarySet = new Set(primary);
  const secondary: string[] = [];
  for (const [asset, holders] of counts.entries()) {
    if (holders.size >= 2 && !primarySet.has(asset)) secondary.push(asset);
  }
  secondary.sort();
  return [...primary, ...secondary].slice(0, 5);
}

function isCorroboratedSingleRootCause(selected: readonly IndexedFinding[]): boolean {
  const distinctAuditors = new Set(selected.map((s) => s.finding.auditorId));
  if (distinctAuditors.size < 2) return false;
  const firstFile = normalizeFileKey(selected[0]?.finding.filePath);
  if (!firstFile) return false;

  let minLine = Infinity;
  let maxLine = -Infinity;
  for (const s of selected) {
    const f = normalizeFileKey(s.finding.filePath);
    if (!f || !fileKeysMatch(f, firstFile)) return false;
    if (typeof s.finding.line !== 'number' || s.finding.line <= 0) return false;
    if (s.finding.line < minLine) minLine = s.finding.line;
    if (s.finding.line > maxLine) maxLine = s.finding.line;
  }

  return maxLine - minLine <= 3;
}

function computeChainConfidence(
  chainType: string,
  selected: readonly IndexedFinding[],
  opts: CorrelateChainsOptions | undefined,
  matchedRoutes: readonly AppContextRoute[],
  liveEdgeWeaknessPresent: boolean,
  importReachHits: readonly ImportReachabilityHit[] = [],
  sharedAssets: readonly string[] = [],
  fusionKind: 'exploit-chain' | 'corroborated-root-cause' = 'exploit-chain',
  precomputed?: CorrelatePrecomputedIndex
): {
  confidence: CompoundChainConfidence;
  confidenceScore: number;
  confidenceRationale: string;
  verificationBasis: ChainVerificationBasis;
} {
  let score = 52;
  const reasons: string[] = [];

  const sharedScope = hasSharedTargetScope(selected);
  if (sharedScope) {
    score += 22;
    reasons.push('shared file/route convergence');
  }

  const unguardedRoute = matchedRoutes.find(
    (r) => !isRouteGuardEffective(r) && !PUBLIC_ROUTE_PATH_RE.test(r.path)
  );
  const unguardedSiblingMatch = precomputed
    ? selected.some((s) => {
        if (!s.normFile) return false;
        const stem = s.stemKey ?? fileStemKey(s.normFile);
        if (precomputed.routeIndex.unguardedSiblingStems.has(stem)) return true;
        if (isAbsoluteNormalizedPath(s.normFile) || precomputed.routeIndex.hasAbsUnguardedSibling) {
          const candidates = precomputed.routeIndex.unguardedSiblingByBasename.get(basenameOf(stem));
          return Boolean(candidates?.some((u) => fileKeysMatch(s.normFile, u)));
        }
        return false;
      })
    : Boolean(
        opts?.appContext?.unguardedSiblingRoutes.some((u) =>
          selected.some((s) => fileMatchesRoutePath(s.normFile, u.filePath))
        )
      );
  const unguardedImportHit = importReachHits.find(
    (h) => !isRouteGuardEffective(h.route) && !PUBLIC_ROUTE_PATH_RE.test(h.route.path)
  );
  const primaryImportHit = unguardedImportHit ?? importReachHits[0];

  if (unguardedRoute || unguardedSiblingMatch) {
    score += 20;
    const label = unguardedRoute ? `${unguardedRoute.method} ${unguardedRoute.path}` : 'unguarded sibling route';
    reasons.push(`ArcContext confirmed unguarded route (${label})`);
  } else if (primaryImportHit) {
    score += unguardedImportHit ? 20 : 16;
    reasons.push(
      `ArcContext import reachability (${primaryImportHit.route.method} ${primaryImportHit.route.path} -> ${primaryImportHit.hopFiles.join(' -> ')})`
    );
  }

  if (sharedAssets.length > 0) {
    score += 12;
    reasons.push(`shared asset (${sharedAssets.join(', ')})`);
  }

  const distinctAuditors = new Set(selected.map((s) => s.finding.auditorId)).size;
  if (fusionKind === 'corroborated-root-cause') {
    score += 18;
    reasons.push(
      `Single root cause corroborated by ${distinctAuditors} auditors — 1 coordinated fix resolves all alerts`
    );
  }

  const dbCrownJewel =
    (chainType === 'database-exfiltration-fusion' && (opts?.appContext?.dbLayers.length ?? 0) > 0) ||
    (chainType === 'billing-fraud-fusion' && (opts?.appContext?.paymentRoutes.length ?? 0) > 0);
  if (dbCrownJewel) {
    score += 8;
    reasons.push(
      chainType === 'database-exfiltration-fusion'
        ? `DB layer active (${opts!.appContext!.dbLayers.slice(0, 2).join(', ')})`
        : 'payment route surface active'
    );
  }

  const hasP0 = selected.some((s) => s.finding.severity === 'P0');
  if (hasP0) {
    score += 14;
    reasons.push('anchored by P0 finding');
  }

  if (distinctAuditors >= 3) {
    score += 8;
    reasons.push(`${distinctAuditors}-auditor corroboration`);
  }

  const hasLiveUrlFinding = selected.some((s) => Boolean(s.finding.url));
  if (hasLiveUrlFinding) {
    score += 10;
    reasons.push('observed on live HTTP surface');
  } else if (liveEdgeWeaknessPresent) {
    score += 10;
    reasons.push('amplified by live edge weakness');
  }

  const hasMaliciousPackage = selected.some((s) => Boolean(s.finding.isMaliciousPackage));
  const csp3MitigatesXss =
    !liveEdgeWeaknessPresent &&
    !isNonXssBlockerChain(chainType, selected) &&
    isEffectiveXssMitigation(opts?.runtimeMitigation);

  if (csp3MitigatesXss) {
    score -= 22;
    reasons.push('mitigated by verified CSP Level 3 headers');
  }

  // Canonical Proof Ladder (0 static PROVEN chains; PROVEN only via LIVE_VERIFIED or SANDBOX_POC)
  const hasCallOrRouteReach = Boolean(
    unguardedRoute ||
      unguardedSiblingMatch ||
      primaryImportHit ||
      (matchedRoutes.length > 0 && sharedScope)
  );
  let rawBasis: ChainVerificationBasis;
  if (csp3MitigatesXss) {
    rawBasis = 'EDGE_MITIGATED';
  } else if (hasCallOrRouteReach) {
    rawBasis = 'SYMBOL_CALL_REACHABLE';
  } else if (hasMaliciousPackage) {
    rawBasis = 'STATIC_IMPORT_REACHABLE';
  } else if (sharedScope || sharedAssets.length > 0 || matchedRoutes.length > 0 || hasP0) {
    rawBasis = 'STATIC_PATTERN';
  } else {
    rawBasis = 'SEMANTIC_ONLY';
  }

  const resolved = resolveChainConfidence(score, rawBasis, {
    fusionKind,
    hasMaliciousPackage
  });
  const confidenceRationale =
    reasons.length > 0
      ? `${resolved.confidence} (${resolved.confidenceScore}/100, ${resolved.verificationBasis}): ${reasons.join('; ')}.`
      : `${resolved.confidence} (${resolved.confidenceScore}/100, ${resolved.verificationBasis}): cross-auditor semantic correlation.`;

  return {
    confidence: resolved.confidence,
    confidenceScore: resolved.confidenceScore,
    confidenceRationale,
    verificationBasis: resolved.verificationBasis
  };
}

const CHAIN_PRIMARY_DOMAIN: Readonly<Partial<Record<string, FeatureDomainId>>> = {
  'session-takeover-fusion': 'auth-session',
  'database-exfiltration-fusion': 'data-perimeter',
  'billing-fraud-fusion': 'payments-billing',
  'edge-perimeter-breach-fusion': 'edge-transport',
  'ai-agent-takeover-fusion': 'ai-agents',
  'supply-chain-ci-poisoning-fusion': 'supply-chain-ci',
  'desktop-local-exfiltration-fusion': 'desktop-runtime',
  'ux-trust-degradation-fusion': 'client-ux-a11y',
  'discovery-launch-blindspot-fusion': 'discovery-seo',
  'reachable-cve-fusion': 'supply-chain-ci'
};

function buildAttackPath(
  chainType: string,
  severity: FindingSeverity,
  selected: readonly IndexedFinding[],
  impactedFeatures: readonly string[],
  opts: CorrelateChainsOptions | undefined,
  matchedRoutes: readonly AppContextRoute[],
  importReachHits: readonly ImportReachabilityHit[] = []
): CompoundAttackPath {
  const isBillingChain = chainType === 'billing-fraud-fusion';
  const billingFiles = isBillingChain
    ? new Set(
        selected
          .filter((s) => s.domain === 'payments-billing' || isAnyFamily(s, BILLING_FAMILIES))
          .map((s) => normalizeFileKey(s.finding.filePath))
          .filter((f): f is string => Boolean(f))
      )
    : null;
  const isBillingCoreRoute = (r: AppContextRoute): boolean => {
    if (!billingFiles || billingFiles.size === 0) return false;
    const rn = normalizeFileKey(r.filePath);
    return Boolean(rn && [...billingFiles].some((bf) => fileKeysMatch(bf, rn)));
  };
  const isOpenRoute = (r: AppContextRoute): boolean =>
    !isRouteGuardEffective(r) && !PUBLIC_ROUTE_PATH_RE.test(r.path);

  const directUnguarded = isBillingChain
    ? matchedRoutes.find((r) => isOpenRoute(r) && isBillingCoreRoute(r) && r.isPaymentRoute) ??
      matchedRoutes.find((r) => isOpenRoute(r) && r.isPaymentRoute) ??
      matchedRoutes.find((r) => isOpenRoute(r))
    : matchedRoutes.find((r) => isOpenRoute(r));

  const importUnguarded = isBillingChain
    ? importReachHits.find((h) => isOpenRoute(h.route) && h.route.isPaymentRoute) ??
      importReachHits.find((h) => isOpenRoute(h.route))
    : importReachHits.find((h) => isOpenRoute(h.route));

  const directPreferred = isBillingChain
    ? matchedRoutes.find((r) => isBillingCoreRoute(r) && r.isPaymentRoute) ??
      matchedRoutes.find((r) => r.isPaymentRoute) ??
      matchedRoutes.find((r) => !PUBLIC_ROUTE_PATH_RE.test(r.path)) ??
      matchedRoutes[0]
    : matchedRoutes.find((r) => !PUBLIC_ROUTE_PATH_RE.test(r.path)) ?? matchedRoutes[0];

  const importPreferred = isBillingChain
    ? importReachHits.find((h) => h.route.isPaymentRoute) ?? importReachHits[0]
    : importReachHits[0];

  // Prefer an unguarded direct route; if all direct routes are guarded, prefer an
  // unguarded 1-2 hop import-reachable route so the exposed call path is surfaced.
  let primaryRoute: AppContextRoute | undefined;
  let primaryImportHit: ImportReachabilityHit | undefined;
  if (directUnguarded) {
    primaryRoute = directUnguarded;
  } else if (importUnguarded) {
    primaryImportHit = importUnguarded;
  } else if (directPreferred) {
    primaryRoute = directPreferred;
  } else {
    primaryImportHit = importPreferred;
  }
  const entryLink = selected.find((s) => Boolean(s.finding.url)) ?? selected[0]!;
  const guardLink =
    selected.find((s) => GUARD_STAGE_FAMILIES.has(s.family)) ??
    selected.find((s) => s.finding.id !== entryLink.finding.id) ??
    entryLink;
  const sinkLink =
    selected.find((s) => s.finding.severity === 'P0' && s.finding.id !== guardLink.finding.id) ??
    selected.find((s) => s.finding.id !== guardLink.finding.id) ??
    selected[selected.length - 1]!;

  const entryStage: CompoundAttackPathStage = primaryRoute
    ? {
        role: 'entry',
        label: `${primaryRoute.method} ${primaryRoute.path}`,
        detail: primaryRoute.isPaymentRoute
          ? `Payment route handler (${primaryRoute.filePath})`
          : primaryRoute.isAdminOrSensitive
            ? `Sensitive API route (${primaryRoute.filePath})`
            : `Reachable route handler (${primaryRoute.filePath})`,
        target: primaryRoute.filePath,
        status: isRouteGuardEffective(primaryRoute) ? 'weak' : 'exposed'
      }
    : primaryImportHit
      ? {
          role: 'entry',
          label: `${primaryImportHit.route.method} ${primaryImportHit.route.path} (${primaryImportHit.route.filePath})`,
          detail: `Imports ${primaryImportHit.hopFiles.join(' -> ')} (${primaryImportHit.hops}-hop static import edge)`,
          target: primaryImportHit.route.filePath,
          status: isRouteGuardEffective(primaryImportHit.route) ? 'weak' : 'exposed'
        }
      : {
          role: 'entry',
          label: entryLink.finding.url ? 'Public HTTP Surface' : entryLink.target,
          detail: `${entryLink.proprietaryName}: ${entryLink.finding.title}`,
          target: entryLink.target,
          status: entryLink.finding.url || entryLink.finding.severity === 'P0' ? 'exposed' : 'weak'
        };

  const effectiveRoute = primaryRoute ?? primaryImportHit?.route;
  const isUnguardedNonPublicRoute = Boolean(
    effectiveRoute && !isRouteGuardEffective(effectiveRoute) && !PUBLIC_ROUTE_PATH_RE.test(effectiveRoute.path)
  );
  const isWebhookRoute = Boolean(
    effectiveRoute &&
      (effectiveRoute.isPaymentRoute || /webhook/i.test(effectiveRoute.path)) &&
      /webhook/i.test(effectiveRoute.path)
  );
  const hopClause = primaryImportHit ? ` via imports ${primaryImportHit.hopFiles.join(' -> ')}` : '';

  const guardStage: CompoundAttackPathStage = isUnguardedNonPublicRoute && effectiveRoute
    ? {
        role: 'guard',
        label: isWebhookRoute ? 'Missing Webhook Guard' : 'Missing Auth Guard',
        detail: isWebhookRoute
          ? `ArcContext verified ${effectiveRoute.method} ${effectiveRoute.path} omits verified webhook signature/auth guard${hopClause}.`
          : `ArcContext verified ${effectiveRoute.method} ${effectiveRoute.path} omits established auth middleware${hopClause}.`,
        target: effectiveRoute.filePath,
        status: 'missing'
      }
    : primaryImportHit
      ? {
          role: 'guard',
          label: `imports ${primaryImportHit.hopFiles.join(' -> ')}`,
          detail: `${primaryImportHit.hops}-hop static import path from ${primaryImportHit.route.method} ${primaryImportHit.route.path} (${primaryImportHit.route.filePath})`,
          target: primaryImportHit.targetFile,
          status: 'weak'
        }
      : !isNonXssBlockerChain(chainType, selected) && isEffectiveXssMitigation(opts?.runtimeMitigation)
        ? {
            role: 'guard',
            label: 'Edge CSP/HSTS Active',
            detail: 'Verified CSP Level 3 headers partially contain browser-side XSS execution.',
            target: opts?.liveUrl,
            status: 'mitigated'
          }
        : {
            role: 'guard',
            label: `${guardLink.proprietaryName} Gap`,
            detail: `${guardLink.finding.title} (${guardLink.finding.bugClass})`,
            target: guardLink.target,
            status: guardLink.finding.severity === 'P0' ? 'missing' : 'weak'
          };

  const sinkStage: CompoundAttackPathStage = {
    role: 'sink',
    label: `${sinkLink.proprietaryName} Sink`,
    detail: `${sinkLink.finding.title} (${sinkLink.finding.bugClass})`,
    target: sinkLink.target,
    status: sinkLink.finding.severity === 'P0' ? 'exposed' : 'weak'
  };

  const crownContext =
    chainType === 'database-exfiltration-fusion' && (opts?.appContext?.dbLayers.length ?? 0) > 0
      ? ` (${opts!.appContext!.dbLayers.slice(0, 3).join(', ')})`
      : chainType === 'billing-fraud-fusion' && (opts?.appContext?.paymentRoutes.length ?? 0) > 0
        ? ` (${opts!.appContext!.paymentRoutes.length} payment route${opts!.appContext!.paymentRoutes.length === 1 ? '' : 's'})`
        : '';

  const primaryDomainId = CHAIN_PRIMARY_DOMAIN[chainType];
  const primaryDomainLabel = primaryDomainId ? FEATURE_DOMAIN_META[primaryDomainId].label : undefined;
  const impactStage: CompoundAttackPathStage = {
    role: 'impact',
    label: primaryDomainLabel ?? impactedFeatures[0] ?? 'Production Surface',
    detail: `Blast radius spans ${impactedFeatures.join(', ')}${crownContext}.`,
    status: severity === 'P0' ? 'exposed' : 'weak'
  };

  const stages = [entryStage, guardStage, sinkStage, impactStage];
  const hopSummarySegment =
    primaryImportHit && !guardStage.label.startsWith('imports ')
      ? `imports ${primaryImportHit.hopFiles.join(' -> ')}`
      : null;
  const summaryParts = hopSummarySegment
    ? [entryStage.label, hopSummarySegment, guardStage.label, sinkStage.label, impactStage.label]
    : stages.map((st) => st.label);

  return {
    stages,
    summary: summaryParts.join(' -> ')
  };
}

function buildChainFromMatches(
  id: string,
  chainType: string,
  title: string,
  severity: FindingSeverity,
  selected: readonly IndexedFinding[],
  targetScope: string,
  impactSummary: (names: readonly string[], features: readonly string[]) => string,
  remediationLead: string,
  opts?: CorrelateChainsOptions,
  liveEdgeWeaknessPresent = false,
  fusionKind: 'exploit-chain' | 'corroborated-root-cause' = 'exploit-chain',
  extraSharedAssets?: readonly string[],
  precomputed?: CorrelatePrecomputedIndex
): CompoundExploitChain {
  const sorted = [...selected].sort((a, b) => {
    const s = SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity];
    if (s !== 0) return s;
    return a.finding.id.localeCompare(b.finding.id);
  });

  const auditorIds = dedupeStrings(sorted.map((s) => s.finding.auditorId));
  const proprietaryNames = auditorIds.map((aid) => mapAuditorIdToProprietaryName(aid));
  const findingIds = dedupeStrings(sorted.map((s) => s.finding.id));
  const domainIds = dedupeStrings(sorted.map((s) => s.domain)) as FeatureDomainId[];
  const impactedFeatures = domainIds.map((d) => FEATURE_DOMAIN_META[d].label);

  const links: CompoundChainLink[] = sorted.map((s) => ({
    findingId: s.finding.id,
    auditorId: s.finding.auditorId,
    proprietaryName: s.proprietaryName,
    bugClass: s.finding.bugClass,
    severity: s.finding.severity,
    target: s.target,
    featureDomain: FEATURE_DOMAIN_META[s.domain].label
  }));

  const remediationOrder = [
    remediationLead,
    ...sorted
      .slice(0, 4)
      .map(
        (s, idx) =>
          `${idx + 1}. [${s.finding.severity}] ${s.proprietaryName} (${s.target}): ${s.finding.recommendation}`
      )
  ];

  const { megaAuditorName, megaAuditorCode } = resolveMegaAuditorIdentity(
    chainType,
    proprietaryNames
  );

  const matchedRoutes = findMatchingRoutes(sorted, opts?.appContext, precomputed?.routeIndex);
  const importReachHits = findImportReachableRoutes(sorted, opts?.appContext, precomputed);
  const sharedAssets = computeSharedAssets(sorted, extraSharedAssets);
  const hasMaliciousPackage = sorted.some((s) => Boolean(s.finding.isMaliciousPackage));
  const hasCisaKev = sorted.some((s) => Boolean(s.finding.activelyExploited));
  const { confidence, confidenceScore, confidenceRationale, verificationBasis } =
    computeChainConfidence(
      chainType,
      sorted,
      opts,
      matchedRoutes,
      liveEdgeWeaknessPresent,
      importReachHits,
      sharedAssets,
      fusionKind,
      precomputed
    );
  const attackPath = buildAttackPath(
    chainType,
    severity,
    sorted,
    impactedFeatures,
    opts,
    matchedRoutes,
    importReachHits
  );

  let appImpactSummary = impactSummary(proprietaryNames, impactedFeatures);
  if (sharedAssets.length > 0 && !appImpactSummary.includes('Shared asset')) {
    appImpactSummary = `${appImpactSummary} Shared asset coupling: ${sharedAssets.join(', ')}.`;
  }

  const cuttableNodeIds = dedupeStrings([
    ...matchedRoutes.map((r) => {
      const rV2 = r as Partial<AppContextRouteV2>;
      const rk = rV2.routeKey ?? `${normalizeFileKey(r.filePath) ?? r.filePath}::${r.method.toUpperCase()}::${r.path}`;
      return `route::${rk}`;
    }),
    ...matchedRoutes.flatMap((r) => {
      const rV2 = r as Partial<AppContextRouteV2>;
      return [
        ...(rV2.inheritedMiddlewareIds ?? []).map((id) => `mw::${id}`),
        ...(rV2.bypassedMiddlewareIds ?? []).map((id) => `mw::${id}`)
      ];
    }),
    ...sorted.map((s) => `target::${s.normFile ?? s.target}`)
  ]);

  const emitted: CompoundExploitChainV4 = {
    id,
    chainType,
    title,
    megaAuditorName,
    megaAuditorCode,
    severity,
    fusionKind,
    ...(sharedAssets.length > 0 ? { sharedAssets } : {}),
    confidence,
    confidenceScore,
    confidenceRationale,
    verificationBasis,
    ...(hasMaliciousPackage ? { hasMaliciousPackage: true } : {}),
    ...(hasCisaKev ? { hasCisaKev: true } : {}),
    ...(opts?.runtimeMitigation ? { runtimeMitigation: opts.runtimeMitigation } : {}),
    ...(cuttableNodeIds.length > 0 ? { cuttableNodeIds } : {}),
    attackPath,
    auditorIds,
    proprietaryNames,
    findingIds,
    links,
    impactedFeatures,
    appImpactSummary,
    remediationOrder,
    targetScope
  };
  return emitted;
}

function hasActionableSeverityPair(a: IndexedFinding, b: IndexedFinding): boolean {
  // Anti-Hysteria Floor: never inflate two P2-only polish/hygiene findings into a P0/P1 exploit chain.
  return a.finding.severity !== 'P2' || b.finding.severity !== 'P2';
}

function selectPairAcrossBuckets(
  aList: readonly IndexedFinding[],
  bList: readonly IndexedFinding[]
): IndexedFinding[] | null {
  if (aList.length === 0 || bList.length === 0) return null;

  const sortBySev = (list: readonly IndexedFinding[]) =>
    [...list].sort((x, y) => {
      const s = SEVERITY_RANK[x.finding.severity] - SEVERITY_RANK[y.finding.severity];
      if (s !== 0) return s;
      return x.finding.id.localeCompare(y.finding.id);
    });

  const sortedA = sortBySev(aList);
  const sortedB = sortBySev(bList);

  // 1. Prefer pairing two distinct auditors whenever available (requiring at least one P0/P1 anchor).
  for (const a of sortedA) {
    for (const b of sortedB) {
      if (a.finding.id === b.finding.id) continue;
      if (!hasActionableSeverityPair(a, b)) continue;
      if (a.finding.auditorId !== b.finding.auditorId) {
        const picked: IndexedFinding[] = [a, b];
        const usedIds = new Set([a.finding.id, b.finding.id]);
        const usedAuditors = new Set([a.finding.auditorId, b.finding.auditorId]);
        for (const extra of [...sortedA, ...sortedB]) {
          if (picked.length >= 4) break;
          if (usedIds.has(extra.finding.id)) continue;
          if (usedAuditors.has(extra.finding.auditorId)) continue;
          usedIds.add(extra.finding.id);
          usedAuditors.add(extra.finding.auditorId);
          picked.push(extra);
        }
        return picked;
      }
    }
  }

  // 2. Consolidated domain auditors: allow pairing two distinct rule families / bug classes
  // inside the same merged auditor (e.g. stripe-auth webhook + replay, auth-crypto JWT + OAuth,
  // hygiene XSS + postMessage) so scanner consolidation retains 100% compound chain recall.
  for (const a of sortedA) {
    for (const b of sortedB) {
      if (a.finding.id === b.finding.id) continue;
      if (!hasActionableSeverityPair(a, b)) continue;
      if (a.family !== b.family && a.finding.bugClass !== b.finding.bugClass) {
        const picked: IndexedFinding[] = [a, b];
        const usedIds = new Set([a.finding.id, b.finding.id]);
        const usedFamilies = new Set([a.family, b.family]);
        for (const extra of [...sortedA, ...sortedB]) {
          if (picked.length >= 4) break;
          if (usedIds.has(extra.finding.id)) continue;
          if (usedFamilies.has(extra.family)) continue;
          usedIds.add(extra.finding.id);
          usedFamilies.add(extra.family);
          picked.push(extra);
        }
        return picked;
      }
    }
  }

  // 3. Fallback for compact edge scans where distinct edge checks share one auditorId.
  for (const a of sortedA) {
    for (const b of sortedB) {
      if (a.finding.id === b.finding.id) continue;
      if (!hasActionableSeverityPair(a, b)) continue;
      if (a.finding.bugClass.startsWith('edge-') || b.finding.bugClass.startsWith('edge-')) {
        return [a, b];
      }
    }
  }

  return null;
}

function buildFeatureImpacts(
  indexed: readonly IndexedFinding[],
  chains: readonly CompoundExploitChain[],
  proofIndex?: SymbolProofLookupIndex,
  strictCve?: boolean
): FeatureImpactSummary[] {
  const byDomain = new Map<
    FeatureDomainId,
    {
      severity: FindingSeverity;
      auditorIds: Set<string>;
      findingCount: number;
      chainIds: Set<string>;
    }
  >();

  const ensureBucket = (domain: FeatureDomainId) => {
    let bucket = byDomain.get(domain);
    if (!bucket) {
      bucket = {
        severity: 'P2',
        auditorIds: new Set(),
        findingCount: 0,
        chainIds: new Set()
      };
      byDomain.set(domain, bucket);
    }
    return bucket;
  };

  for (const item of indexed) {
    const b = ensureBucket(item.domain);
    b.findingCount += 1;
    b.auditorIds.add(item.finding.auditorId);
    let effectiveSeverity: FindingSeverity = item.finding.severity;
    if (
      item.finding.bugClass === 'known-dependency-cve' &&
      !strictCve &&
      !item.finding.activelyExploited &&
      !isMaliciousAdvisoryFinding(item.finding)
    ) {
      const matchedProof =
        item.finding.symbolReachability ??
        (proofIndex ? matchSymbolProofForFinding(item.finding, proofIndex) : undefined);
      if (matchedProof?.verdict === 'UNREACHABLE_SYMBOL_PROVEN') {
        effectiveSeverity = 'P2';
      }
    }
    if (SEVERITY_RANK[effectiveSeverity] < SEVERITY_RANK[b.severity]) {
      b.severity = effectiveSeverity;
    }
  }

  for (const chain of chains) {
    for (const label of chain.impactedFeatures) {
      const entry = (Object.entries(FEATURE_DOMAIN_META) as Array<[FeatureDomainId, FeatureDomainMeta]>).find(
        ([, meta]) => meta.label === label
      );
      if (!entry) continue;
      const b = ensureBucket(entry[0]);
      b.chainIds.add(chain.id);
      for (const aid of chain.auditorIds) b.auditorIds.add(aid);
      if (SEVERITY_RANK[chain.severity] < SEVERITY_RANK[b.severity]) {
        b.severity = chain.severity;
      }
    }
  }

  return [...byDomain.entries()]
    .map(([domain, b]): FeatureImpactSummary => {
      const meta = FEATURE_DOMAIN_META[domain];
      const downstreamFeatures = meta.downstream
        .filter((d) => d !== domain)
        .map((d) => FEATURE_DOMAIN_META[d].label);
      const chainCount = b.chainIds.size;
      const auditorCount = b.auditorIds.size;
      const impactNote =
        chainCount > 0
          ? `${b.findingCount} finding(s) across ${auditorCount} auditor(s) participate in ${chainCount} compound chain(s); blast radius reaches ${downstreamFeatures.join(', ')}.`
          : `${b.findingCount} finding(s) across ${auditorCount} auditor(s) affect ${meta.label} with potential spillover to ${downstreamFeatures.join(', ')}.`;

      return {
        featureDomain: domain,
        label: meta.label,
        severity: b.severity,
        auditorIds: [...b.auditorIds].sort(),
        findingCount: b.findingCount,
        chainIds: [...b.chainIds].sort(),
        downstreamFeatures,
        impactNote
      };
    })
    .sort((a, b) => {
      const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
      if (sevDiff !== 0) return sevDiff;
      if (b.chainIds.length !== a.chainIds.length) return b.chainIds.length - a.chainIds.length;
      if (b.findingCount !== a.findingCount) return b.findingCount - a.findingCount;
      return a.featureDomain.localeCompare(b.featureDomain);
    });
}

/**
 * WeldChain (PW-CHAIN): Cross-auditor compound exploit chain & feature-impact correlator.
 * Automatically discovers multi-step compound chains and convergent target hotspots
 * across all current and future auditors with zero hardcoded auditor-ID arrays.
 */
export function correlateCompoundChains(
  findings: readonly AuditFinding[],
  opts?: CorrelateChainsOptions
): {
  compoundChains: CompoundExploitChain[];
  featureImpacts: FeatureImpactSummary[];
  securityGraph?: SecurityGraphV4Result;
  symbolProofs?: SymbolReachabilityProof[];
} {
  const hasExternalChains =
    (opts?.taintChains?.length ?? 0) > 0 ||
    (opts?.contractDriftChains?.length ?? 0) > 0 ||
    (opts?.agenticChains?.length ?? 0) > 0;
  if (findings.length === 0 && !hasExternalChains) {
    return { compoundChains: [], featureImpacts: [] };
  }

  const indexedById = new Map<string, IndexedFinding>();
  const findingsByNorm = new Map<string, IndexedFinding[]>();
  let findingsByStem: Map<string, IndexedFinding[]> | null = null;
  const findingsByBugClass = new Map<string, IndexedFinding[]>();
  const byFamily = new Map<string, IndexedFinding[]>();
  let hasDotFinding = false;
  const normStringCache = new Map<string, string | null>();
  const cachedNormFile = (raw?: string): string | null => {
    if (!raw) return null;
    const hit = normStringCache.get(raw);
    if (hit !== undefined) return hit;
    const n = normalizeFileKey(raw);
    if (n !== raw) {
      normStringCache.set(raw, n);
    }
    return n;
  };

  const indexed: IndexedFinding[] = findings.map((finding) => {
    const family = resolveBugFamily(finding);
    const nf = cachedNormFile(finding.filePath);
    const item: IndexedFinding = {
      finding,
      family,
      domain: inferFeatureDomain(finding, family),
      proprietaryName: mapAuditorIdToProprietaryName(finding.auditorId),
      target: normalizeTarget(finding),
      normFile: nf,
      stemKey: null
    };
    indexedById.set(finding.id, item);
    let famList = byFamily.get(family);
    if (!famList) {
      famList = [];
      byFamily.set(family, famList);
    }
    famList.push(item);
    if (nf) {
      if (nf.charCodeAt(0) === 46) hasDotFinding = true;
      let nList = findingsByNorm.get(nf);
      if (!nList) {
        nList = [];
        findingsByNorm.set(nf, nList);
      }
      nList.push(item);
    }
    let bcList = findingsByBugClass.get(finding.bugClass);
    if (!bcList) {
      bcList = [];
      findingsByBugClass.set(finding.bugClass, bcList);
    }
    bcList.push(item);
    return item;
  });

  const getFindingsByStem = (): Map<string, IndexedFinding[]> => {
    if (findingsByStem) return findingsByStem;
    findingsByStem = new Map<string, IndexedFinding[]>();
    for (const [nf, list] of findingsByNorm.entries()) {
      const sk = fileStemKey(nf);
      if (sk !== nf) {
        let sList = findingsByStem.get(sk);
        if (!sList) {
          sList = [];
          findingsByStem.set(sk, sList);
        }
        sList.push(...list);
      }
    }
    return findingsByStem;
  };

  let cachedRouteIndex: CorrelateRouteIndex | null = null;
  const getRouteIndex = (): CorrelateRouteIndex => {
    if (!cachedRouteIndex) {
      cachedRouteIndex = buildRouteIndex(opts?.appContext);
    }
    return cachedRouteIndex;
  };
  let cachedAuthGuardFiles: Map<string, Set<string>> | null = null;
  const getAuthGuardFiles = (): Map<string, Set<string>> => {
    if (cachedAuthGuardFiles) return cachedAuthGuardFiles;
    cachedAuthGuardFiles = new Map<string, Set<string>>();
    for (const g of opts?.appContext?.authGuards ?? []) {
      cachedAuthGuardFiles.set(g.name, new Set(g.files.map((f) => normalizePosixPath(f))));
    }
    return cachedAuthGuardFiles;
  };
  let cachedImportGraph: NormalizedImportGraph | null | undefined;
  const getImportGraph = (): NormalizedImportGraph | null => {
    if (cachedImportGraph === undefined) {
      cachedImportGraph = buildNormalizedImportGraph(opts?.appContext);
    }
    return cachedImportGraph;
  };
  const precomputed: CorrelatePrecomputedIndex = {
    indexedById,
    findingsByNorm,
    get findingsByStem() {
      return getFindingsByStem();
    },
    findingsByBugClass,
    get routeIndex() {
      return getRouteIndex();
    },
    get authGuardFiles() {
      return getAuthGuardFiles();
    },
    getImportGraph,
    importReachByTarget: new Map<string, ImportReachabilityHit[]>()
  };

  // Live edge weaknesses must come from an actual live HTTP/URL finding (never static repo-only files).
  const liveEdgeWeaknesses = indexed.filter((item) => {
    if (!item.finding.url) return false;
    const bc = item.finding.bugClass.toLowerCase();
    return LIVE_EDGE_WEAKNESS_BUG_CLASSES.has(bc) || bc.startsWith('edge-');
  });

  const chains: CompoundExploitChain[] = [];
  const semanticFindingSignatures = new Set<string>();

  for (const rule of SEMANTIC_CHAIN_RULES) {
    let anyBucketA = false;
    let anyBucketB = false;
    for (const item of indexed) {
      if (!anyBucketA && rule.bucketA(item)) anyBucketA = true;
      if (!anyBucketB && rule.bucketB(item)) anyBucketB = true;
      if (anyBucketA && anyBucketB) break;
    }
    if (!anyBucketA || !anyBucketB) continue;

    const bucketA = indexed.filter(rule.bucketA);
    const bucketB = indexed.filter(rule.bucketB);
    const selected = selectPairAcrossBuckets(bucketA, bucketB);
    if (!selected) continue;

    const sig = selected
      .map((s) => s.finding.id)
      .sort()
      .join('|');
    semanticFindingSignatures.add(sig);

    const targets = dedupeStrings(selected.map((s) => s.target));
    const targetScope = targets.length === 1 ? targets[0]! : `${targets[0]} + ${targets.length - 1} more`;
    const chainId = `chain-${rule.chainType}-${fnv1aHex(sig)}`;

    chains.push(
      buildChainFromMatches(
        chainId,
        rule.chainType,
        rule.title,
        rule.severity,
        selected,
        targetScope,
        rule.impactSummary,
        rule.remediationLead,
        opts,
        liveEdgeWeaknesses.length > 0,
        'exploit-chain',
        undefined,
        precomputed
      )
    );
  }

  // Rule 10 (future-proof automatic growth): Convergent Hotspot Fusion on shared file/route.
  const byScope = new Map<string, IndexedFinding | IndexedFinding[]>();
  for (const item of indexed) {
    const scopeKey = item.normFile ?? normalizeConvergenceScope(item.finding);
    if (!scopeKey) continue;
    const existing = byScope.get(scopeKey);
    if (!existing) {
      byScope.set(scopeKey, item);
    } else if (Array.isArray(existing)) {
      existing.push(item);
    } else {
      byScope.set(scopeKey, [existing, item]);
    }
  }

  for (const [scopeKey, entry] of byScope.entries()) {
    if (!Array.isArray(entry)) continue;
    const list = entry;
    if (list.length < 2) continue;
    const distinctAuditors = dedupeStrings(list.map((i) => i.finding.auditorId));
    if (distinctAuditors.length < 2) continue;
    const hasHigh = list.some((i) => i.finding.severity === 'P0' || i.finding.severity === 'P1');
    if (!hasHigh) continue;

    const representatives: IndexedFinding[] = [];
    const seenAud = new Set<string>();
    const sorted = [...list].sort(
      (a, b) => SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity]
    );
    for (const item of sorted) {
      if (seenAud.has(item.finding.auditorId)) continue;
      seenAud.add(item.finding.auditorId);
      representatives.push(item);
      if (representatives.length >= 4) break;
    }

    const sig = representatives
      .map((s) => s.finding.id)
      .sort()
      .join('|');
    if (semanticFindingSignatures.has(sig)) continue;
    semanticFindingSignatures.add(sig);

    const displayScope =
      representatives[0]?.finding.filePath?.replace(/\\/g, '/').trim() ||
      scopeKey;
    const hasP0 = representatives.some((r) => r.finding.severity === 'P0');
    const severity: FindingSeverity = hasP0 || distinctAuditors.length >= 3 ? 'P0' : 'P1';
    const isCorroborated = isCorroboratedSingleRootCause(representatives);
    const minLine = isCorroborated
      ? Math.min(...representatives.map((r) => r.finding.line ?? 0).filter((l) => l > 0))
      : undefined;
    const chainId = `chain-hotspot-${fnv1aHex(`${scopeKey}::${sig}`)}`;

    const NON_EXPLOIT_UI_HYGIENE_BUGS = new Set([
      'conditional-aria-live-mount',
      'lazy-chunk-missing-transient-retry',
      'js-smooth-scroll-reduced-motion',
      'unstyled-disabled-button',
      'blind-comma-strip-numeric-parser',
      'unchecked-clipboard-copy-feedback',
      'collapsed-download-error-feedback',
      'unvalidated-200-binary-download',
      'mobile-desktop-interaction-hint',
      'mobile-workspace-fold-starvation',
      'locale-toggle-header-desync'
    ]);
    const hasSecurityExploitFinding = representatives.some(
      (r) =>
        !NON_EXPLOIT_UI_HYGIENE_BUGS.has(r.finding.bugClass) &&
        r.family !== 'accessibility-wcag' &&
        r.family !== 'accessibility-touch-target' &&
        r.family !== 'accessibility-disabled-state' &&
        r.family !== 'accessibility-reduced-motion' &&
        r.family !== 'responsive-layout'
    );

    if (isCorroborated && minLine) {
      chains.push(
        buildChainFromMatches(
          chainId,
          'hotspot-convergence-fusion',
          `Corroborated Root Cause (${displayScope}:${minLine})`,
          severity,
          representatives,
          `${displayScope}:${minLine}`,
          (names, features) =>
            `Single root cause corroborated by ${distinctAuditors.length} auditors (${names.join(' + ')}) at "${displayScope}:${minLine}" — 1 coordinated fix resolves all alerts across ${features.join(', ')}.`,
          `Fix the single root cause at "${displayScope}:${minLine}" once — 1 coordinated fix resolves all ${distinctAuditors.length} auditor alerts.`,
          opts,
          liveEdgeWeaknesses.length > 0,
          'corroborated-root-cause',
          undefined,
          precomputed
        )
      );
    } else if (!hasSecurityExploitFinding) {
      chains.push(
        buildChainFromMatches(
          chainId,
          'hotspot-convergence-fusion',
          `Co-located Fix Hotspot (${displayScope})`,
          severity === 'P0' ? 'P1' : severity,
          representatives,
          displayScope,
          (names, features) =>
            `${names.join(' + ')} share "${displayScope}" — batch these UX/hygiene fixes together across ${features.join(', ')} (not a security exploit chain).`,
          `Batch these ${distinctAuditors.length} co-located UX/hygiene fixes in "${displayScope}" in a single PR.`,
          opts,
          liveEdgeWeaknesses.length > 0,
          'corroborated-root-cause',
          undefined,
          precomputed
        )
      );
    } else {
      chains.push(
        buildChainFromMatches(
          chainId,
          'hotspot-convergence-fusion',
          `Convergent Hotspot Fusion (${displayScope})`,
          severity,
          representatives,
          displayScope,
          (names, features) =>
            `${names.join(' + ')} converged on "${displayScope}" — creating stacked risk across ${features.join(', ')}.`,
          `Harden "${displayScope}" in a single coordinated PR so all ${distinctAuditors.length} overlapping defect classes are eliminated together.`,
          opts,
          liveEdgeWeaknesses.length > 0,
          'exploit-chain',
          undefined,
          precomputed
        )
      );
    }
  }

  // Rule 10b: 1-Hop Import-Coupled Hotspot Fusion (O(1) pre-indexed Map lookups, op-bounded)
  const rawImportEdges = opts?.appContext?.importEdges;
  if (rawImportEdges && findingsByNorm.size > 0 && opts?.appContext?.routes.length) {
    const seenEdgeSigs = new Set<string>();
    const lookupFindingsForPath = (pathNorm: string): IndexedFinding[] => {
      const direct = findingsByNorm.get(pathNorm);
      if (direct && direct.length > 0) return direct;
      const stem = getFindingsByStem().get(fileStemKey(pathNorm));
      if (stem && stem.length > 0) return stem;
      return [];
    };

    let edgeOps = 0;
    for (const route of opts.appContext.routes) {
      if (edgeOps >= FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
      let routeFindings = findingsByNorm.get(route.filePath);
      const routeNorm = routeFindings ? route.filePath : cachedNormFile(route.filePath);
      if (!routeNorm) continue;
      if (!routeFindings) {
        routeFindings = lookupFindingsForPath(routeNorm);
      }
      if (routeFindings.length === 0) continue;

      let adj = rawImportEdges[route.filePath];
      if (!adj) {
        const g = getImportGraph();
        adj = g ? getAdjacentImports(g, route.filePath) : [];
      }
      const routeAbs = isAbsoluteNormalizedPath(routeNorm);
      for (const helperFile of adj) {
        edgeOps++;
        if (edgeOps > FORGE_V4_LIMITS.MAX_GRAPH_EDGES) break;
        if (!hasDotFinding && helperFile.charCodeAt(0) === 46) continue;
        const helperNorm = cachedNormFile(helperFile);
        if (
          !helperNorm ||
          helperNorm === routeNorm ||
          ((routeAbs || isAbsoluteNormalizedPath(helperNorm)) && fileKeysMatch(helperNorm, routeNorm))
        ) {
          continue;
        }
        const helperFindings = lookupFindingsForPath(helperNorm);
        if (helperFindings.length === 0) continue;

        const combined = [...routeFindings, ...helperFindings];
        const distinctAuditors = dedupeStrings(combined.map((i) => i.finding.auditorId));
        if (distinctAuditors.length < 2) continue;
        if (!combined.some((i) => i.finding.severity === 'P0' || i.finding.severity === 'P1')) continue;

        const representatives: IndexedFinding[] = [];
        const sortedRoute = [...routeFindings].sort(
          (a, b) => SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity]
        );
        const sortedHelper = [...helperFindings].sort(
          (a, b) => SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity]
        );
        const seenAud = new Set<string>();
        representatives.push(sortedRoute[0]!);
        seenAud.add(sortedRoute[0]!.finding.auditorId);
        const helperRep =
          sortedHelper.find((h) => !seenAud.has(h.finding.auditorId)) ?? sortedHelper[0]!;
        if (!representatives.some((r) => r.finding.id === helperRep.finding.id)) {
          representatives.push(helperRep);
          seenAud.add(helperRep.finding.auditorId);
        }
        if (seenAud.size < 2) continue;

        for (const extra of [...sortedRoute, ...sortedHelper]) {
          if (representatives.length >= 4) break;
          if (seenAud.has(extra.finding.auditorId)) continue;
          seenAud.add(extra.finding.auditorId);
          representatives.push(extra);
        }

        const sig = representatives
          .map((s) => s.finding.id)
          .sort()
          .join('|');
        if (semanticFindingSignatures.has(sig) || seenEdgeSigs.has(sig)) continue;
        seenEdgeSigs.add(sig);
        semanticFindingSignatures.add(sig);

        const hasP0 = representatives.some((r) => r.finding.severity === 'P0');
        const severity: FindingSeverity = hasP0 || distinctAuditors.length >= 3 ? 'P0' : 'P1';
        const scopeLabel = `${route.filePath} -> ${helperFile}`;
        const chainId = `chain-import-hotspot-${fnv1aHex(`${scopeLabel}::${sig}`)}`;
        chains.push(
          buildChainFromMatches(
            chainId,
            'hotspot-convergence-fusion',
            `Import-Coupled Hotspot Fusion (${scopeLabel})`,
            severity,
            representatives,
            scopeLabel,
            (names, features) =>
              `${names.join(' + ')} couple route "${route.filePath}" to imported helper "${helperFile}" — propagating stacked risk across ${features.join(', ')}.`,
            `Harden "${route.filePath}" and its directly imported helper "${helperFile}" together so the ${route.method} ${route.path} call path closes cleanly.`,
            opts,
            liveEdgeWeaknesses.length > 0,
            'exploit-chain',
            undefined,
            precomputed
          )
        );
      }
    }
  }

  // Rule 11: Shared-Asset / Shared-Symbol Coupling (env var, cookie, storage key, DB table)
  const byAsset = new Map<string, IndexedFinding[]>();
  for (const item of indexed) {
    for (const asset of getCachedFindingAssets(item)) {
      if (asset.startsWith('pkg:')) continue;
      let list = byAsset.get(asset);
      if (!list) {
        list = [];
        byAsset.set(asset, list);
      }
      list.push(item);
    }
  }
  for (const [asset, list] of byAsset.size > 0
    ? [...byAsset.entries()].sort((a, b) => a[0].localeCompare(b[0]))
    : []) {
    if (list.length < 2) continue;
    const distinctAuditors = dedupeStrings(list.map((i) => i.finding.auditorId));
    if (distinctAuditors.length < 2) continue;
    if (!list.some((i) => i.finding.severity === 'P0' || i.finding.severity === 'P1')) continue;

    const representatives: IndexedFinding[] = [];
    const seenAud = new Set<string>();
    const sorted = [...list].sort(
      (a, b) => SEVERITY_RANK[a.finding.severity] - SEVERITY_RANK[b.finding.severity]
    );
    for (const item of sorted) {
      if (seenAud.has(item.finding.auditorId)) continue;
      seenAud.add(item.finding.auditorId);
      representatives.push(item);
      if (representatives.length >= 4) break;
    }

    const sig = representatives
      .map((s) => s.finding.id)
      .sort()
      .join('|');
    if (semanticFindingSignatures.has(sig)) continue;
    semanticFindingSignatures.add(sig);

    const targets = dedupeStrings(representatives.map((r) => r.target));
    const targetScope = targets.length === 1 ? targets[0]! : `${targets[0]} + ${targets.length - 1} more`;
    const hasP0 = representatives.some((r) => r.finding.severity === 'P0');
    const severity: FindingSeverity = hasP0 ? 'P0' : 'P1';
    const chainId = `chain-shared-asset-${fnv1aHex(`${asset}::${sig}`)}`;

    chains.push(
      buildChainFromMatches(
        chainId,
        'shared-asset-coupling-fusion',
        `Shared-Asset Coupling Chain (${asset})`,
        severity,
        representatives,
        targetScope,
        (names, features) =>
          `${names.join(' + ')} both touch shared asset "${asset}" — linking exposures across ${features.join(', ')}.`,
        `Audit and harden every reference to "${asset}" across all ${representatives.length} linked targets in one coordinated PR.`,
        opts,
        liveEdgeWeaknesses.length > 0,
        'exploit-chain',
        [asset],
        precomputed
      )
    );
  }

  // Rule 12: Reachable-CVE Fusion (ForgeSupply v2 / PW-FORGE-SUPPLY — symbol reachability + reverse BFS)
  const allCveFindings = indexed.filter(
    (item) =>
      item.finding.bugClass === 'known-dependency-cve' ||
      Boolean(item.finding.isMaliciousPackage)
  );
  const cveFindings = allCveFindings.filter(
    (item) =>
      item.finding.severity === 'P0' ||
      item.finding.severity === 'P1' ||
      Boolean(item.finding.isMaliciousPackage)
  );
  const symbolAdvisories = extractSymbolAdvisoriesFromFindings(allCveFindings.map((c) => c.finding));
  const symbolProofs: SymbolReachabilityProof[] =
    symbolAdvisories.length > 0 && opts?.appContext
      ? evaluateSymbolReachability(symbolAdvisories, opts.appContext, opts.symbolHints)
      : [];
  const symbolProofIndex = buildSymbolProofIndex(symbolProofs);

  if (cveFindings.length > 0 && opts?.appContext?.routes.length) {
    let cveImportGraph: NormalizedImportGraph | null | undefined;
    let filesByPkg: Map<string, string[]> | undefined;
    let reverseAdj: Map<string, Array<{ caller: string; callerNorm: string; edgeTarget: string }>> | undefined;
    let calledSymbolPackages: Set<string> | undefined;
    const reachHitsByPkg = new Map<string, Array<{ route: AppContextRoute; hopFiles: string[]; hops: 0 | 1 | 2 }>>();

    for (const cveItem of cveFindings) {
      const pkgAsset = getCachedFindingAssets(cveItem).find((a) => a.startsWith('pkg:'));
      if (!pkgAsset) continue;
      const pkgName = pkgAsset.slice(4);
      if (!pkgName) continue;

      if (cveImportGraph === undefined) {
        cveImportGraph = getImportGraph();
        filesByPkg = cveImportGraph?.getFilesByPackage() ?? new Map<string, string[]>();
        reverseAdj = cveImportGraph?.getReverseAdjacency() ?? new Map();
        calledSymbolPackages = new Set<string>();
        for (const se of (opts.appContext as Partial<ArcContextGraphV2>).symbolEdges ?? []) {
          if (se.targetPackage && se.isCalled) calledSymbolPackages.add(se.targetPackage);
        }
      }
      const rule12RouteIndex = getRouteIndex();

      const proof = matchSymbolProofForFinding(cveItem.finding, symbolProofIndex);
      let reachHits = reachHitsByPkg.get(pkgName);
      if (!reachHits) {
        reachHits = [];
        const importerFiles = filesByPkg!.get(pkgName) ?? [];
        const seenRoute = new Set<string>();

        for (const impFile of importerFiles) {
          const impNorm = normalizeFileKey(impFile);
          if (!impNorm) continue;
          // Hop 0: route file directly imports pkgName
          for (const route of lookupRoutesForNormFile(impNorm, rule12RouteIndex)) {
            const rKey = `${route.method}::${route.path}::${route.filePath}`;
            if (!seenRoute.has(rKey)) {
              seenRoute.add(rKey);
              reachHits.push({ route, hopFiles: [], hops: 0 });
            }
          }
          // Hop 1 & 2 reverse BFS from impFile
          const q: Array<{ fileNorm: string; path: string[]; depth: number }> = [
            { fileNorm: impNorm, path: [impFile], depth: 0 }
          ];
          const visited = new Set<string>([impNorm, fileStemKey(impNorm)]);
          let ops = 0;
          while (q.length > 0 && ops < FORGE_V4_LIMITS.MAX_HUB_FAN_IN * 4) {
            const cur = q.shift()!;
            if (cur.depth >= 2) continue;
            const callers =
              reverseAdj!.get(cur.fileNorm) ?? reverseAdj!.get(fileStemKey(cur.fileNorm)) ?? [];
            for (const edge of callers) {
              ops++;
              if (ops > FORGE_V4_LIMITS.MAX_HUB_FAN_IN * 4) break;
              const nextDepth = (cur.depth + 1) as 1 | 2;
              for (const route of lookupRoutesForNormFile(edge.callerNorm, rule12RouteIndex)) {
                const rKey = `${route.method}::${route.path}::${route.filePath}`;
                if (!seenRoute.has(rKey)) {
                  seenRoute.add(rKey);
                  reachHits.push({ route, hopFiles: cur.path, hops: nextDepth });
                }
              }
              const callerStem = fileStemKey(edge.callerNorm);
              if (nextDepth < 2 && !visited.has(edge.callerNorm) && !visited.has(callerStem)) {
                visited.add(edge.callerNorm);
                visited.add(callerStem);
                q.push({
                  fileNorm: edge.callerNorm,
                  path: [edge.caller, ...cur.path],
                  depth: nextDepth
                });
              }
            }
          }
        }

        // Fall back to symbolReachability route hits when barrel/alias resolution uncovered routes
        if (reachHits.length === 0 && proof && proof.entryRoutes.length > 0) {
          for (const rk of proof.entryRoutes) {
            const matchedRoute = opts.appContext.routes.find((r) => {
              const rV2 = r as Partial<AppContextRouteV2>;
              const methodPath = `${r.method.toUpperCase()} ${r.path}`;
              return (
                rV2.routeKey === rk ||
                methodPath === rk ||
                `${r.method} ${r.path}` === rk ||
                `${r.filePath}::${r.method.toUpperCase()}::${r.path}` === rk ||
                r.path === rk
              );
            });
            if (matchedRoute) {
              reachHits.push({
                route: matchedRoute,
                hopFiles: proof.hopFiles.slice(1),
                hops: Math.min(2, Math.max(0, proof.hopFiles.length - 1)) as 0 | 1 | 2
              });
            }
          }
        }

        reachHits.sort((a, b) => {
          const aOpen = !isRouteGuardEffective(a.route) && !PUBLIC_ROUTE_PATH_RE.test(a.route.path) ? 0 : 1;
          const bOpen = !isRouteGuardEffective(b.route) && !PUBLIC_ROUTE_PATH_RE.test(b.route.path) ? 0 : 1;
          if (aOpen !== bOpen) return aOpen - bOpen;
          if (a.hops !== b.hops) return a.hops - b.hops;
          return a.route.path.localeCompare(b.route.path);
        });
        reachHitsByPkg.set(pkgName, reachHits);
      }

      if (reachHits.length === 0) continue;

      const best = reachHits[0]!;
      const routePathFiles = [best.route.filePath, ...best.hopFiles];
      const companion = indexed.find(
        (other) =>
          other.finding.id !== cveItem.finding.id &&
          other.finding.auditorId !== cveItem.finding.auditorId &&
          routePathFiles.some((fp) => fileKeysMatch(normalizeFileKey(other.finding.filePath), normalizeFileKey(fp)))
      );
      const selected = companion ? [cveItem, companion] : [cveItem];
      const isUnguarded =
        !isRouteGuardEffective(best.route) && !PUBLIC_ROUTE_PATH_RE.test(best.route.path);
      const hasMaliciousPackage = selected.some((s) => Boolean(s.finding.isMaliciousPackage));
      const hasCisaKev = selected.some((s) => Boolean(s.finding.activelyExploited));
      // Do not inflate P1/P2 CVEs into blocking P0 chains merely because an entry route is unauthenticated;
      // reserve P0 chain severity for P0 CVEs, MAL-* malware, or CISA KEV actively exploited advisories.
      const severity: FindingSeverity =
        cveItem.finding.severity === 'P0' || hasMaliciousPackage || hasCisaKev
          ? 'P0'
          : cveItem.finding.severity;
      const hasSymbolCallEdge = Boolean(calledSymbolPackages?.has(pkgName));
      const cveBasis: ChainVerificationBasis =
        proof?.verdict === 'REACHABLE_SYMBOL_CONFIRMED'
          ? 'SYMBOL_CALL_REACHABLE'
          : proof?.verdict === 'UNREACHABLE_SYMBOL_PROVEN' && !hasMaliciousPackage
            ? 'UNREACHABLE_SYMBOL_PROVEN'
            : proof?.verdict === 'PACKAGE_ONLY_UNKNOWN_SYMBOL'
              ? 'STATIC_IMPORT_REACHABLE'
              : hasSymbolCallEdge
                ? 'SYMBOL_CALL_REACHABLE'
                : 'STATIC_IMPORT_REACHABLE';
      const rawScore =
        cveBasis === 'UNREACHABLE_SYMBOL_PROVEN'
          ? 55
          : cveItem.finding.severity === 'P0'
            ? 86
            : isUnguarded
              ? 84
              : 78;
      const resolvedCveConf = resolveChainConfidence(rawScore, cveBasis, {
        hasMaliciousPackage
      });
      const confidence = resolvedCveConf.confidence;
      const confScore = resolvedCveConf.confidenceScore;
      const hopNote =
        best.hopFiles.length > 0 ? ` via ${best.hopFiles.join(' -> ')}` : '';
      const auditorIds = dedupeStrings(selected.map((s) => s.finding.auditorId));
      const proprietaryNames = auditorIds.map((aid) => mapAuditorIdToProprietaryName(aid));
      const domainIds = dedupeStrings(selected.map((s) => s.domain)) as FeatureDomainId[];
      const impactedFeatures = domainIds.map((d) => FEATURE_DOMAIN_META[d].label);
      const targetScope = `${best.route.filePath} -> ${pkgName}`;
      const chainId = `chain-reachable-cve-${fnv1aHex(`${pkgName}::${best.route.path}::${cveItem.finding.id}`)}`;

      const entryStage: CompoundAttackPathStage = {
        role: 'entry',
        label: `${best.route.method} ${best.route.path} (${best.route.filePath})`,
        detail:
          best.hopFiles.length > 0
            ? `Live route reaches vulnerable package "${pkgName}"${hopNote} (${best.hops}-hop import edge).`
            : `Live route directly imports vulnerable package "${pkgName}".`,
        target: best.route.filePath,
        status: isUnguarded ? 'exposed' : 'weak'
      };
      const guardStage: CompoundAttackPathStage = isUnguarded
        ? {
            role: 'guard',
            label: 'Missing Auth Guard',
            detail: `ArcContext verified ${best.route.method} ${best.route.path} omits auth middleware and imports "${pkgName}"${hopNote}.`,
            target: best.route.filePath,
            status: 'missing'
          }
        : {
            role: 'guard',
            label: `imports ${pkgName}`,
            detail: `${best.route.method} ${best.route.path} imports vulnerable package "${pkgName}"${hopNote}.`,
            target: best.hopFiles[best.hopFiles.length - 1] ?? best.route.filePath,
            status: 'weak'
          };
      const sinkStage: CompoundAttackPathStage = {
        role: 'sink',
        label: `${cveItem.proprietaryName} Sink`,
        detail: `${cveItem.finding.title} (${cveItem.finding.bugClass})`,
        target: cveItem.target,
        status: severity === 'P0' ? 'exposed' : 'weak'
      };
      const impactStage: CompoundAttackPathStage = {
        role: 'impact',
        label: 'Supply Chain & Build Pipeline',
        detail: `Vulnerable dependency "${pkgName}" is reachable from ${reachHits.length} application route${reachHits.length === 1 ? '' : 's'}.`,
        status: severity === 'P0' ? 'exposed' : 'weak'
      };
      const summaryParts = isUnguarded
        ? [entryStage.label, `imports ${pkgName}`, guardStage.label, sinkStage.label, impactStage.label]
        : [entryStage.label, guardStage.label, sinkStage.label, impactStage.label];

      const cveChain: CompoundExploitChainV4 = {
        id: chainId,
        chainType: 'reachable-cve-fusion',
        title: `Reachable Vulnerable Dependency Chain (${pkgName})`,
        megaAuditorName: 'ForgeSupply',
        megaAuditorCode: 'PW-FORGE-SUPPLY',
        severity,
        fusionKind: 'exploit-chain',
        sharedAssets: [pkgAsset],
        confidence,
        confidenceScore: confScore,
        confidenceRationale: `${confidence} (${confScore}/100, ${resolvedCveConf.verificationBasis}): ArcContext proved live route ${best.route.method} ${best.route.path} imports vulnerable package "${pkgName}"${hopNote}${isUnguarded ? '; route lacks auth guard' : ''}.`,
        verificationBasis: resolvedCveConf.verificationBasis,
        ...(proof ? { symbolReachability: proof } : {}),
        ...(hasMaliciousPackage ? { hasMaliciousPackage: true } : {}),
        ...(hasCisaKev ? { hasCisaKev: true } : {}),
        ...(opts?.runtimeMitigation ? { runtimeMitigation: opts.runtimeMitigation } : {}),
        cuttableNodeIds: dedupeStrings([
          `route::${(best.route as Partial<AppContextRouteV2>).routeKey ?? `${normalizeFileKey(best.route.filePath) ?? best.route.filePath}::${best.route.method.toUpperCase()}::${best.route.path}`}`,
          ...best.hopFiles.map((hf) => `file-sym::${normalizeFileKey(hf) ?? hf}`),
          `sym::${pkgName}`
        ]),
        attackPath: {
          stages: [entryStage, guardStage, sinkStage, impactStage],
          summary: summaryParts.join(' -> ')
        },
        auditorIds,
        proprietaryNames,
        findingIds: dedupeStrings(selected.map((s) => s.finding.id)),
        links: selected.map((s) => ({
          findingId: s.finding.id,
          auditorId: s.finding.auditorId,
          proprietaryName: s.proprietaryName,
          bugClass: s.finding.bugClass,
          severity: s.finding.severity,
          target: s.target,
          featureDomain: FEATURE_DOMAIN_META[s.domain].label
        })),
        impactedFeatures,
        appImpactSummary: `ArcContext proved live route ${best.route.method} ${best.route.path} (${best.route.filePath}) imports vulnerable package "${pkgName}"${hopNote} — escalating dependency CVE exposure to an active application chain across ${reachHits.length} route${reachHits.length === 1 ? '' : 's'}. Shared asset coupling: ${pkgAsset}.`,
        remediationOrder: [
          `Upgrade or replace "${pkgName}" immediately — it is actively imported by ${best.route.method} ${best.route.path}${hopNote}.`,
          ...selected.map(
            (s, idx) =>
              `${idx + 1}. [${s.finding.severity}] ${s.proprietaryName} (${s.target}): ${s.finding.recommendation}`
          )
        ],
        targetScope
      };
      chains.push(cveChain);
    }
  }

  // Rule 13: SecurityGraphV4 Emergent Multi-Hop Chain Synthesis (Forge Fusion v4)
  let securityGraph: SecurityGraphV4Result | undefined;
  if (findings.length > 0 && opts?.appContext && opts?.enableSecurityGraphV4 !== false) {
    const graphResult = buildAndTraverseSecurityGraphV4(opts.appContext, findings, {
      symbolProofs
    });
    securityGraph = graphResult;
    const nodeById = new Map(graphResult.nodes.map((n) => [n.id, n]));
    const emittedSignatures = new Set<string>();
    const coveredFindingIds = new Set<string>();
    for (const c of chains) {
      for (const fid of c.findingIds) coveredFindingIds.add(fid);
    }

    for (const emergentPath of graphResult.emergentPaths) {
      if (emittedSignatures.has(emergentPath.structuralSignature)) continue;
      const pathNodes = emergentPath.nodeIds
        .map((id) => nodeById.get(id))
        .filter((n): n is NonNullable<typeof n> => Boolean(n));
      if (pathNodes.length < 3) continue;

      const linkedFindingIds = dedupeStrings(pathNodes.flatMap((n) => n.findingIds));
      const matchedItems = linkedFindingIds
        .map((fid) => indexedById.get(fid))
        .filter((item): item is IndexedFinding => Boolean(item));
      if (matchedItems.length === 0) continue;
      if (matchedItems.length < 2 && !emergentPath.defeatedGuardVerdict && !emergentPath.symbolProof) {
        continue;
      }

      // Skip redundant emergent path if an existing specialized chain already covers all of these findings
      const findingSig = matchedItems.map((m) => m.finding.id).sort().join('|');
      if (semanticFindingSignatures.has(findingSig)) {
        continue;
      }
      const alreadyCovered = matchedItems.every((m) => coveredFindingIds.has(m.finding.id));
      if (alreadyCovered && !emergentPath.defeatedGuardVerdict) {
        continue;
      }

      emittedSignatures.add(emergentPath.structuralSignature);

      const auditorIds = dedupeStrings(matchedItems.map((m) => m.finding.auditorId));
      const proprietaryNames = auditorIds.map((aid) => mapAuditorIdToProprietaryName(aid));
      const identity = resolveMegaAuditorIdentity('emergent-graph-chain', proprietaryNames);
      const hasP0 = matchedItems.some((m) => m.finding.severity === 'P0');
      const severity: FindingSeverity = hasP0 ? 'P0' : 'P1';
      const hasMaliciousPackage = matchedItems.some((m) => Boolean(m.finding.isMaliciousPackage));
      const hasCisaKev = matchedItems.some((m) => Boolean(m.finding.activelyExploited));

      const emergentBasis: ChainVerificationBasis =
        emergentPath.symbolProof?.verdict === 'REACHABLE_SYMBOL_CONFIRMED'
          ? 'SYMBOL_CALL_REACHABLE'
          : emergentPath.symbolProof?.verdict === 'PACKAGE_ONLY_UNKNOWN_SYMBOL'
            ? 'STATIC_IMPORT_REACHABLE'
            : matchedItems.length >= 2 || Boolean(emergentPath.defeatedGuardVerdict)
              ? 'STATIC_PATTERN'
              : 'SEMANTIC_ONLY';

      const rawScore = Math.min(
        89,
        66 +
          (emergentPath.defeatedGuardVerdict ? 10 : 0) +
          (emergentPath.symbolProof ? 8 : 0) +
          Math.min(10, (emergentPath.depth - 2) * 4)
      );
      const resolvedConf = resolveChainConfidence(rawScore, emergentBasis, {
        fusionKind: 'exploit-chain',
        hasMaliciousPackage
      });

      const entryNode = pathNodes[0]!;
      const sinkNode = pathNodes[pathNodes.length - 1]!;
      const middleNodes = pathNodes.slice(1, pathNodes.length - 1);
      const guardNode = middleNodes.find((n) => n.kind === 'Middleware' || Boolean(n.guardVerdict));
      const pivotNode = middleNodes[middleNodes.length - 1] ?? middleNodes[0] ?? sinkNode;

      const domainIds = dedupeStrings(matchedItems.map((m) => m.domain)) as FeatureDomainId[];
      const impactedFeatures = domainIds.map((d) => FEATURE_DOMAIN_META[d].label);

      const stages: CompoundAttackPathStage[] = [
        {
          role: 'entry',
          label: entryNode.label,
          detail: `Entry surface ${entryNode.label} initiates a ${emergentPath.depth}-hop SecurityGraphV4 path.`,
          target: entryNode.filePath ?? entryNode.label,
          status: 'exposed'
        },
        {
          role: 'guard',
          label: emergentPath.defeatedGuardVerdict
            ? `Defeated Guard (${emergentPath.defeatedGuardVerdict})`
            : guardNode?.label ?? pivotNode.label,
          detail: emergentPath.defeatedGuardVerdict
            ? `Guard verdict "${emergentPath.defeatedGuardVerdict}" fails to block traversal from ${entryNode.label}.`
            : `Intermediate node ${pivotNode.label} bridges entry surface to downstream sink.`,
          target: (guardNode ?? pivotNode).filePath ?? (guardNode ?? pivotNode).label,
          status: emergentPath.defeatedGuardVerdict ? 'missing' : 'weak'
        },
        {
          role: 'sink',
          label: pivotNode.label,
          detail: matchedItems.map((m) => `${m.proprietaryName}: ${m.finding.title}`).join('; '),
          target: pivotNode.filePath ?? matchedItems[0]!.target,
          status: severity === 'P0' ? 'exposed' : 'weak'
        },
        {
          role: 'impact',
          label: sinkNode.label,
          detail: `${emergentPath.depth}-hop emergent attack path (${emergentPath.structuralSignature}).`,
          status: severity === 'P0' ? 'exposed' : 'weak'
        }
      ];

      const emergentChain: CompoundExploitChainV4 = {
        id: `chain-emergent-${fnv1aHex(emergentPath.structuralSignature)}`,
        chainType: 'emergent-graph-chain',
        title: `Emergent ${emergentPath.depth}-Hop Attack Path (${entryNode.label} -> ${sinkNode.label})`,
        megaAuditorName: identity.megaAuditorName,
        megaAuditorCode: identity.megaAuditorCode,
        severity,
        fusionKind: 'exploit-chain',
        confidence: resolvedConf.confidence,
        confidenceScore: resolvedConf.confidenceScore,
        confidenceRationale: `${resolvedConf.confidence} (${resolvedConf.confidenceScore}/100, ${resolvedConf.verificationBasis}): SecurityGraphV4 synthesized ${emergentPath.depth}-hop path ${pathNodes.map((n) => n.label).join(' -> ')}.`,
        verificationBasis: resolvedConf.verificationBasis,
        graphPath: emergentPath,
        cuttableNodeIds:
          middleNodes.length > 0
            ? middleNodes.map((n) => n.id)
            : emergentPath.nodeIds.filter((id) => !id.startsWith('entry::') && !id.startsWith('sink::')),
        ...(emergentPath.symbolProof ? { symbolReachability: emergentPath.symbolProof } : {}),
        ...(hasMaliciousPackage ? { hasMaliciousPackage: true } : {}),
        ...(hasCisaKev ? { hasCisaKev: true } : {}),
        ...(opts?.runtimeMitigation ? { runtimeMitigation: opts.runtimeMitigation } : {}),
        attackPath: {
          stages,
          summary: stages.map((s) => s.label).join(' -> ')
        },
        auditorIds,
        proprietaryNames,
        findingIds: dedupeStrings(matchedItems.map((m) => m.finding.id)),
        links: matchedItems.map((m) => ({
          findingId: m.finding.id,
          auditorId: m.finding.auditorId,
          proprietaryName: m.proprietaryName,
          bugClass: m.finding.bugClass,
          severity: m.finding.severity,
          target: m.target,
          featureDomain: FEATURE_DOMAIN_META[m.domain].label
        })),
        impactedFeatures,
        appImpactSummary: `SecurityGraphV4 uncovered an emergent ${emergentPath.depth}-hop path from ${entryNode.label} to ${sinkNode.label} (${emergentPath.structuralSignature}).`,
        remediationOrder: matchedItems.map(
          (m, idx) =>
            `${idx + 1}. [${m.finding.severity}] ${m.proprietaryName} (${m.target}): ${m.finding.recommendation}`
        ),
        targetScope: `${entryNode.filePath ?? entryNode.label} -> ${sinkNode.label}`
      };

      chains.push(emergentChain);
    }
  }

  // Merge pre-correlated taint-lite / contract-drift / agentic (ForgeOverlord v2) witness chains
  // through Proof Ladder (0 static PROVEN; ForgeOverlord v2 static witness stays LIKELY / SYMBOL_CALL_REACHABLE).
  const externalWitnessChains: readonly CompoundExploitChainV4[] = [
    ...(opts?.taintChains ?? []),
    ...(opts?.contractDriftChains ?? []),
    ...(opts?.agenticChains ?? [])
  ];
  if (externalWitnessChains.length > 0) {
    const existingIds = new Set(chains.map((c) => c.id));
    for (const ext of externalWitnessChains) {
      if (existingIds.has(ext.id)) continue;
      existingIds.add(ext.id);
      const basis: ChainVerificationBasis = ext.verificationBasis ?? 'SYMBOL_CALL_REACHABLE';
      const resolved = resolveChainConfidence(ext.confidenceScore ?? 78, basis, {
        fusionKind: ext.fusionKind,
        hasMaliciousPackage: ext.hasMaliciousPackage
      });
      const derivedCuttable =
        ext.cuttableNodeIds ??
        (ext.graphPath?.nodeIds.length
          ? ext.graphPath.nodeIds.filter((id) => !id.startsWith('entry::') && !id.startsWith('sink::'))
          : dedupeStrings(
              ext.links.map((l) => `target::${normalizePosixPath(l.target).replace(/:\d+$/, '').trim()}`)
            ));
      chains.push({
        ...ext,
        confidence: resolved.confidence,
        confidenceScore: resolved.confidenceScore,
        verificationBasis: resolved.verificationBasis,
        ...(derivedCuttable.length > 0 ? { cuttableNodeIds: derivedCuttable } : {}),
        ...(opts?.runtimeMitigation && !ext.runtimeMitigation ? { runtimeMitigation: opts.runtimeMitigation } : {})
      });
    }
  }

  // Edge <-> Code Severity Calibration (WeldChain v4 — Proof-Ladder & XSS-only CSP3 Mitigation)
  const csp3Effective = isEffectiveXssMitigation(opts?.runtimeMitigation);
  if (opts?.liveUrl || liveEdgeWeaknesses.length > 0 || csp3Effective) {
    for (const chain of chains as CompoundExploitChainV4[]) {
      const chainItems = chain.links
        .map((link) => indexedById.get(link.findingId))
        .filter((item): item is IndexedFinding => Boolean(item));
      const hasStaticClientLink = chainItems.some(
        (match) => Boolean(match.finding.filePath) && STATIC_CLIENT_SESSION_FAMILIES.has(match.family)
      );
      const hasLiveEdgeLink = chainItems.some((match) => {
        if (!match.finding.url) return false;
        const bc = match.finding.bugClass.toLowerCase();
        return LIVE_EDGE_WEAKNESS_BUG_CLASSES.has(bc) || bc.startsWith('edge-');
      });

      if (hasStaticClientLink && (hasLiveEdgeLink || liveEdgeWeaknesses.length > 0)) {
        const weakEdgeNames = dedupeStrings(liveEdgeWeaknesses.map((w) => w.finding.bugClass)).slice(0, 3);
        const detailSuffix =
          weakEdgeNames.length > 0
            ? `Live WeldEdge weaknesses (${weakEdgeNames.join(', ')}) amplify static code sinks into a live-reachable ${chain.severity} chain.`
            : `Live edge exposure amplifies static code sinks into a live-reachable ${chain.severity} chain.`;
        if (!chain.appImpactSummary.includes('live-reachable')) {
          chain.appImpactSummary = `${chain.appImpactSummary} ${detailSuffix}`;
        }
        const resolved = resolveChainConfidence(
          Math.max(chain.confidenceScore ?? 65, 76),
          chain.verificationBasis ?? 'STATIC_PATTERN',
          {
            fusionKind: chain.fusionKind,
            hasMaliciousPackage: chain.hasMaliciousPackage
          }
        );
        chain.confidenceScore = resolved.confidenceScore;
        chain.confidence = resolved.confidence;
        chain.verificationBasis = resolved.verificationBasis;
      } else if (
        csp3Effective &&
        !hasLiveEdgeLink &&
        liveEdgeWeaknesses.length === 0 &&
        !isNonXssBlockerChain(chain.chainType, chainItems)
      ) {
        const resolved = resolveChainConfidence(50, 'EDGE_MITIGATED', {
          fusionKind: chain.fusionKind,
          hasMaliciousPackage: chain.hasMaliciousPackage
        });
        if (!chain.appImpactSummary.includes('Edge-mitigated')) {
          chain.appImpactSummary = `${chain.appImpactSummary} Edge-mitigated: verified live CSP Level 3 headers reduce immediate XSS exploitability on the deployed surface, though the underlying static sink still requires remediation.`;
        }
        chain.confidence = resolved.confidence;
        chain.confidenceScore = resolved.confidenceScore;
        chain.verificationBasis = resolved.verificationBasis;
        chain.runtimeMitigation = opts?.runtimeMitigation;
        chain.confidenceRationale = `${resolved.confidence} (${resolved.confidenceScore}/100, ${resolved.verificationBasis}): mitigated on the live surface by verified CSP Level 3 headers.`;
        if (opts?.liveUrl && !chain.liveProof) {
          chain.liveProof = {
            verified: false,
            probeUrl: opts.liveUrl,
            summary: 'Live CSP Level 3 headers are enforced on the deployed surface, mitigating immediate XSS execution.',
            mitigatedByEdge: true
          };
        }
      }
    }
  }

  chains.sort((a, b) => {
    const sevDiff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
    if (sevDiff !== 0) return sevDiff;
    const confDiff = (b.confidenceScore ?? 0) - (a.confidenceScore ?? 0);
    if (confDiff !== 0) return confDiff;
    if (b.auditorIds.length !== a.auditorIds.length) return b.auditorIds.length - a.auditorIds.length;
    return a.id.localeCompare(b.id);
  });

  const featureImpacts = buildFeatureImpacts(
    indexed,
    chains,
    symbolProofs.length > 0 ? symbolProofIndex : undefined,
    opts?.strictCve
  );
  return {
    compoundChains: chains,
    featureImpacts,
    ...(securityGraph ? { securityGraph } : {}),
    ...(symbolProofs.length > 0 ? { symbolProofs } : {})
  };
}
