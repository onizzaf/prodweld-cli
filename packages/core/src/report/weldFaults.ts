/**
 * Pure, zero-Node-dependency Weld Fault Archetype taxonomy (`PW-FLT-*`).
 * Automatically maps every current and future ProdWeld bugClass from
 * `BUG_CLASS_FAMILY_MAP` (plus deterministic keyword fallback) into 9
 * metallurgical Weld Fault Archetypes while preserving standard technical
 * bugClass IDs for developers and compliance mapping.
 *
 * Safe to import from Node CLI, Vite browser bundles, and Cloudflare Workers.
 */
import { BUG_CLASS_FAMILY_MAP } from '../exchange/bugClassFamilyMap.js';

export type WeldFaultKey =
  | 'porosity'
  | 'cold-lap'
  | 'arc-blow'
  | 'burn-through'
  | 'undercut'
  | 'slag-inclusion'
  | 'stress-crack'
  | 'misalignment'
  | 'scale-drift';

export interface WeldFaultMeta {
  key: WeldFaultKey;
  name: string;
  code: string;
  category: string;
  accentHex: string;
  description: string;
}

export const WELD_FAULT_ARCHETYPES: Readonly<Record<WeldFaultKey, WeldFaultMeta>> = {
  porosity: {
    key: 'porosity',
    name: 'Porosity',
    code: 'PW-FLT-POROSITY',
    category: 'Leaks & Exposures',
    accentHex: '#f43f5e',
    description: 'Trapped secrets, PII leaks, unencrypted storage, exposed dotfiles, and log/bundle disclosures.'
  },
  'cold-lap': {
    key: 'cold-lap',
    name: 'Cold Lap',
    code: 'PW-FLT-COLDLAP',
    category: 'Auth & Access Gaps',
    accentHex: '#f59e0b',
    description: 'Unfused authorization seams — missing auth, IDOR, RLS/Firestore gaps, OAuth/JWT flaws, and session bypasses.'
  },
  'arc-blow': {
    key: 'arc-blow',
    name: 'Arc Blow',
    code: 'PW-FLT-ARCBLOW',
    category: 'Injection & Execution',
    accentHex: '#ef4444',
    description: 'Uncontrolled execution deflections — SQL/command/XSS/template injection, SSRF, sandbox escapes, and AI tool sinks.'
  },
  'burn-through': {
    key: 'burn-through',
    name: 'Burn-Through',
    code: 'PW-FLT-BURN',
    category: 'Billing & Payment Integrity',
    accentHex: '#fb923c',
    description: 'Revenue-critical perforations — unverified webhooks, client-controlled prices, replay gaps, and checkout compliance.'
  },
  undercut: {
    key: 'undercut',
    name: 'Undercut',
    code: 'PW-FLT-UNDERCUT',
    category: 'Edge & Perimeter Gaps',
    accentHex: '#38bdf8',
    description: 'Weakened structural borders — CORS, CSP/HSTS headers, Host/DNS rebinding, postMessage/WebSocket origins, and IaC exposure.'
  },
  'slag-inclusion': {
    key: 'slag-inclusion',
    name: 'Slag Inclusion',
    code: 'PW-FLT-SLAG',
    category: 'Supply Chain & CI Hygiene',
    accentHex: '#a78bfa',
    description: 'Foreign contaminants in the build — vulnerable dependencies, risky install hooks, false-green tests, and container/CI drift.'
  },
  'stress-crack': {
    key: 'stress-crack',
    name: 'Stress Crack',
    code: 'PW-FLT-CRACK',
    category: 'Runtime & Resource Stability',
    accentHex: '#fb7185',
    description: 'Fractures under load — runtime crashes, ReDoS, missing rate limits/timeouts, resource leaks, and unsafe DB migrations.'
  },
  misalignment: {
    key: 'misalignment',
    name: 'Misalignment',
    code: 'PW-FLT-MISALIGN',
    category: 'UX, Mobile & Accessibility',
    accentHex: '#facc15',
    description: 'Geometric and interaction skew — WCAG 2.2 AA barriers, mobile overflow, undersized tap targets, dead controls, and traps.'
  },
  'scale-drift': {
    key: 'scale-drift',
    name: 'Scale Drift',
    code: 'PW-FLT-DRIFT',
    category: 'Discovery & Deprecations',
    accentHex: '#60a5fa',
    description: 'Surface oxidation over time — SEO/llms.txt/sitemap drift, deprecated browser APIs/headers, and manifest desync.'
  }
};

export const ALL_WELD_FAULT_KEYS: readonly WeldFaultKey[] = [
  'porosity',
  'cold-lap',
  'arc-blow',
  'burn-through',
  'undercut',
  'slag-inclusion',
  'stress-crack',
  'misalignment',
  'scale-drift'
];

const FAMILY_TO_WELD_FAULT: Readonly<Record<string, WeldFaultKey>> = {
  // 1. Porosity — Leaks & Exposures
  'secret-exposure': 'porosity',
  'log-secret-exposure': 'porosity',
  'client-llm-api-call': 'porosity',
  'dom-pii-leak': 'porosity',
  'pii-url-exposure': 'porosity',
  'sensitive-endpoint-exposure': 'porosity',
  'storage-access-control': 'porosity',
  'edge-cache-control': 'porosity',
  'service-worker-cache-boundary': 'porosity',
  'third-party-privacy': 'porosity',
  'live-third-party-runtime-detection': 'porosity',
  'build-env-hygiene': 'porosity',

  // 2. Cold Lap — Auth & Access Gaps
  'authorization-idor': 'cold-lap',
  'api-auth-guard': 'cold-lap',
  'database-access-control': 'cold-lap',
  'tenant-isolation': 'cold-lap',
  'jwt-validation': 'cold-lap',
  'password-cryptography': 'cold-lap',
  'cryptography-strength': 'cold-lap',
  'token-storage': 'cold-lap',
  'timing-safe-compare': 'cold-lap',
  'oauth-security': 'cold-lap',
  'oauth-redirect-validation': 'cold-lap',
  'session-security': 'cold-lap',
  'session-fixation-protection': 'cold-lap',
  'auth-configuration': 'cold-lap',
  'auth-flow-reliability': 'cold-lap',
  'local-companion-auth': 'cold-lap',
  'websocket-auth-guard': 'cold-lap',
  'extension-least-privilege': 'cold-lap',
  'iac-least-privilege-iam': 'cold-lap',
  'pwa-manifest-credentials': 'cold-lap',
  'mcp-token-passthrough': 'cold-lap',
  'spa-route-policy-enforcement': 'cold-lap',
  'url-policy-enforcement': 'cold-lap',

  // 3. Arc Blow — Injection & Execution
  'sql-injection': 'arc-blow',
  'command-injection': 'arc-blow',
  'code-injection': 'arc-blow',
  'xss-injection': 'arc-blow',
  'xss-dom-sink': 'arc-blow',
  'ssrf-protection': 'arc-blow',
  'path-traversal': 'arc-blow',
  'mass-assignment': 'arc-blow',
  'file-upload-security': 'arc-blow',
  'sandbox-escape': 'arc-blow',
  'template-injection': 'arc-blow',
  'prototype-pollution': 'arc-blow',
  'xml-external-entity': 'arc-blow',
  'csv-injection': 'arc-blow',
  'mcp-tool-safety': 'arc-blow',
  'mcp-prompt-poisoning': 'arc-blow',
  'generative-output-validation': 'arc-blow',
  'electron-ipc-validation': 'arc-blow',
  'api-input-validation': 'arc-blow',
  'input-normalization-bypass': 'arc-blow',
  'open-redirect': 'arc-blow',
  'ci-script-injection': 'arc-blow',
  'modern-framework-security': 'arc-blow',

  // 4. Burn-Through — Billing & Payment Integrity
  'billing-integrity': 'burn-through',
  'webhook-verification': 'burn-through',
  'payment-compliance': 'burn-through',
  'checkout-csp-compatibility': 'burn-through',
  'zero-trust-callback-routing': 'burn-through',
  'transaction-race-condition': 'burn-through',
  'mutation-idempotency': 'burn-through',

  // 5. Undercut — Edge & Perimeter Gaps
  'cors-policy': 'undercut',
  'security-headers': 'undercut',
  'csp-inline-script': 'undercut',
  'csp-meta-ignored-directive': 'undercut',
  'tls-verification': 'undercut',
  'tls-certificate': 'undercut',
  'transport-security': 'undercut',
  'email-authentication': 'undercut',
  'database-transport-security': 'undercut',
  'host-header-rebinding': 'undercut',
  'postmessage-origin-validation': 'undercut',
  'cross-context-messaging': 'undercut',
  'websocket-origin-validation': 'undercut',
  'extension-origin-boundary': 'undercut',
  'local-companion-exposure': 'undercut',
  'electron-sandbox-hardening': 'undercut',
  'iac-public-exposure': 'undercut',
  'kubernetes-pod-security': 'undercut',
  'cross-origin-resource-policy': 'undercut',
  'reverse-tabnabbing': 'undercut',
  'framework-security-config': 'undercut',
  'graphql-schema-exposure': 'undercut',
  'mcp-transport-pinning': 'undercut',
  'server-error-hygiene': 'undercut',
  'edge-header-canary-coverage': 'undercut',
  'live-canary-url-integrity': 'undercut',
  'live-csp-policy-strength': 'undercut',
  'api-error-cache-control': 'undercut',

  // 6. Slag Inclusion — Supply Chain & CI Hygiene
  'supply-chain-security': 'slag-inclusion',
  'dependency-vulnerability': 'slag-inclusion',
  'dependency-pinning': 'slag-inclusion',
  'ci-portability': 'slag-inclusion',
  'ci-gate-integrity': 'slag-inclusion',
  'test-integrity': 'slag-inclusion',
  'test-env-isolation': 'slag-inclusion',
  'auditor-mutation-integrity': 'slag-inclusion',
  'container-hardening': 'slag-inclusion',
  'iac-placeholder-config': 'slag-inclusion',
  'code-hygiene': 'slag-inclusion',
  'static-security-analysis': 'slag-inclusion',
  'cross-os-determinism': 'slag-inclusion',
  'auditor-regex-coverage': 'slag-inclusion',
  'ci-workflow-security': 'slag-inclusion',
  'supply-chain-ci-hardening': 'slag-inclusion',

  // 7. Stress Crack — Runtime & Resource Stability
  'console-warnings': 'stress-crack',
  'runtime-errors': 'stress-crack',
  'network-reliability': 'stress-crack',
  'asset-integrity': 'stress-crack',
  'asset-payload-budget': 'stress-crack',
  'page-load-performance': 'stress-crack',
  'core-web-vitals': 'stress-crack',
  'runtime-performance-budget': 'stress-crack',
  'invariant-fuzz-stability': 'stress-crack',
  'event-loop-blocking-io': 'stress-crack',
  'rate-limiting': 'stress-crack',
  'graphql-hardening': 'stress-crack',
  'graphql-dos-protection': 'stress-crack',
  'websocket-dos-protection': 'stress-crack',
  'redos-regex': 'stress-crack',
  'outbound-request-timeout': 'stress-crack',
  'resource-exhaustion-timeout': 'stress-crack',
  'resource-handle-leak': 'stress-crack',
  'edge-binding-resilience': 'stress-crack',
  'edge-cache-and-resilience': 'stress-crack',
  'database-migration-safety': 'stress-crack',
  'document-export-integrity': 'stress-crack',
  'error-handling-resilience': 'stress-crack',
  'routing-asset-integrity': 'stress-crack',
  'client-routing-integrity': 'stress-crack',
  'numeric-input-locale-integrity': 'stress-crack',
  'numeric-input-validation': 'stress-crack',
  'api-response-content-validation': 'stress-crack',
  'live-canary-antibot-classification': 'stress-crack',
  'lazy-chunk-resilience': 'stress-crack',
  'rate-limit-dos-resilience': 'stress-crack',
  'orm-query-performance': 'stress-crack',
  'react-ssr-lifecycle': 'stress-crack',
  'react-effect-lifecycle-race': 'stress-crack',
  'restricted-browser-api-resilience': 'stress-crack',
  'resilient-error-feedback': 'stress-crack',
  'web-audio-resilience': 'stress-crack',

  // 8. Misalignment — UX, Mobile & Accessibility
  'accessibility-wcag': 'misalignment',
  'accessibility-touch-target': 'misalignment',
  'accessibility-disabled-state': 'misalignment',
  'a11y-control-clarity': 'misalignment',
  'accessibility-media-captions': 'misalignment',
  'accessibility-audio-control': 'misalignment',
  'accessibility-reduced-motion': 'misalignment',
  'accessibility-non-text-name': 'misalignment',
  'accessibility-keyboard-trap': 'misalignment',
  'responsive-layout': 'misalignment',
  'svg-layout-overlap': 'misalignment',
  'scroll-behavior': 'misalignment',
  'broken-ui-control': 'misalignment',
  'broken-playback-control': 'misalignment',
  'keyboard-focus-management': 'misalignment',
  'mobile-state-visibility': 'misalignment',
  'mobile-form-usability': 'misalignment',
  'semantic-dom-preservation': 'misalignment',
  'modal-lifecycle-webkit-race': 'misalignment',
  'virtual-keypad-input-contract': 'misalignment',
  'accessibility-live-regions-print': 'misalignment',
  'accessibility-forced-colors-motion': 'misalignment',
  'mobile-touch-target-coverage': 'misalignment',

  // 9. Scale Drift — Discovery & Deprecations
  'seo-metadata': 'scale-drift',
  'security-disclosure': 'scale-drift',
  'permissions-policy-deprecation': 'scale-drift',
  'web-platform-deprecation': 'scale-drift',
  'pwa-manifest-integrity': 'scale-drift'
};

function inferWeldFaultByKeyword(token: string): WeldFaultKey {
  const s = token.toLowerCase();
  if (/(?:stripe|billing|payment|checkout|webhook|price|refund|subscription|invoice)/.test(s)) {
    return 'burn-through';
  }
  if (/(?:secret|token|key|env|pii|leak|password|credential|privacy|tracker|dotfile|sourcemap|source-map)/.test(s)) {
    return 'porosity';
  }
  if (/(?:auth|idor|rls|firestore|oauth|jwt|session|cookie|tenant|acl|rbac|iam|login|permission)/.test(s)) {
    return 'cold-lap';
  }
  if (/(?:sql|xss|ssrf|exec|command|inject|eval|vm2|sandbox|template|ssti|traversal|zip-slip|upload|xxe|prototype|csv|redirect|mcp|prompt|tool)/.test(s)) {
    return 'arc-blow';
  }
  if (/(?:cors|csp|hsts|header|tls|ssl|cert|host|rebind|origin|postmessage|websocket|iac|k8s|ingress|corp|spf|dmarc|tabnab)/.test(s)) {
    return 'undercut';
  }
  if (/(?:dep|cve|lockfile|supply|ci|test|false-green|docker|container|hygiene|semgrep|sast|crlf|placeholder|pin|suppression)/.test(s)) {
    return 'slag-inclusion';
  }
  if (/(?:wcag|a11y|contrast|alt|caption|aria|focus|keyboard|tap|touch|mobile|responsive|overflow|scroll|button|modal|occlusion|canvas|motion|dom-or-svg|dead-or-cosmetic)/.test(s)) {
    return 'misalignment';
  }
  if (/(?:seo|llms|sitemap|robots|crawler|security-txt|deprecat|legacy|manifest|og|meta)/.test(s)) {
    return 'scale-drift';
  }
  if (/(?:rate-limit|dos|redos|timeout|crash|console|exception|network|perf|vitals|memory|leak|migration|ddl|fuzz|payload|handle|spawn|route|404)/.test(s)) {
    return 'stress-crack';
  }
  return 'undercut';
}

export function isWeldFaultKey(value: string): value is WeldFaultKey {
  return Object.prototype.hasOwnProperty.call(WELD_FAULT_ARCHETYPES, value);
}

export function resolveWeldFaultForFamily(family: string): WeldFaultMeta {
  if (Object.prototype.hasOwnProperty.call(FAMILY_TO_WELD_FAULT, family)) {
    return WELD_FAULT_ARCHETYPES[FAMILY_TO_WELD_FAULT[family]!];
  }
  return WELD_FAULT_ARCHETYPES[inferWeldFaultByKeyword(family)];
}

export function resolveWeldFaultForBugClass(bugClass: string, familyHint?: string): WeldFaultMeta {
  const mappedFamily = Object.prototype.hasOwnProperty.call(BUG_CLASS_FAMILY_MAP, bugClass)
    ? BUG_CLASS_FAMILY_MAP[bugClass]
    : familyHint;
  if (mappedFamily && Object.prototype.hasOwnProperty.call(FAMILY_TO_WELD_FAULT, mappedFamily)) {
    return WELD_FAULT_ARCHETYPES[FAMILY_TO_WELD_FAULT[mappedFamily]!];
  }
  const combined = mappedFamily ? `${bugClass} ${mappedFamily}` : bugClass;
  return WELD_FAULT_ARCHETYPES[inferWeldFaultByKeyword(combined)];
}

export interface WeldFaultSummaryItem {
  fault: WeldFaultMeta;
  count: number;
  p0Count: number;
  p1Count: number;
  p2Count: number;
}

export function summarizeWeldFaults(
  findings: ReadonlyArray<{ bugClass: string; severity?: string }>
): WeldFaultSummaryItem[] {
  const map = new Map<WeldFaultKey, WeldFaultSummaryItem>();
  for (const f of findings) {
    const fault = resolveWeldFaultForBugClass(f.bugClass);
    let entry = map.get(fault.key);
    if (!entry) {
      entry = { fault, count: 0, p0Count: 0, p1Count: 0, p2Count: 0 };
      map.set(fault.key, entry);
    }
    entry.count += 1;
    if (f.severity === 'P0') entry.p0Count += 1;
    else if (f.severity === 'P1') entry.p1Count += 1;
    else if (f.severity === 'P2') entry.p2Count += 1;
  }
  return [...map.values()].sort(
    (a, b) =>
      b.p0Count - a.p0Count ||
      b.p1Count - a.p1Count ||
      b.count - a.count ||
      a.fault.code.localeCompare(b.fault.code)
  );
}
