import { AUDITOR_PROPRIETARY_REGISTRY } from '../report/sanitization.js';
import { BUG_CLASS_FAMILY_MAP } from './catalog.js';

export type TaxonomyFramework =
  | 'owasp-web-2021'
  | 'owasp-api-2023'
  | 'owasp-asvs-l2'
  | 'wcag-2.2-aa'
  | 'modern-web-ai-desktop-pwa'
  | 'launch-deploy-ops-ux';

export type TaxonomyStatus = 'covered' | 'partial' | 'uncovered';

export interface TaxonomyControlCoverage {
  framework: TaxonomyFramework;
  controlId: string;
  title: string;
  status: TaxonomyStatus;
  matchedBugClasses: string[];
  matchedAuditors: string[];
  expectedBugClasses: string[];
  note?: string;
}

export interface TaxonomyFrameworkSummary {
  framework: TaxonomyFramework;
  label: string;
  total: number;
  covered: number;
  partial: number;
  uncovered: number;
  coveragePct: number;
}

export interface TaxonomyCoverageReport {
  generatedAt: string;
  inputBugClassCount: number;
  inputAuditorCount: number;
  controls: TaxonomyControlCoverage[];
  frameworks: TaxonomyFrameworkSummary[];
  totals: {
    total: number;
    covered: number;
    partial: number;
    uncovered: number;
    coveragePct: number;
    weightedCoveragePct: number;
  };
}

interface TaxonomyControlSpec {
  framework: TaxonomyFramework;
  controlId: string;
  title: string;
  bugClasses: readonly string[];
  partialBugClasses?: readonly string[];
  auditorIds?: readonly string[];
  minCoveredCount?: number;
  note?: string;
}

const FRAMEWORK_LABELS: Readonly<Record<TaxonomyFramework, string>> = {
  'owasp-web-2021': 'OWASP Web Top 10 (2021)',
  'owasp-api-2023': 'OWASP API Top 10 (2023)',
  'owasp-asvs-l2': 'OWASP ASVS L2',
  'wcag-2.2-aa': 'WCAG 2.2 AA',
  'modern-web-ai-desktop-pwa': 'Modern Web / AI / Desktop / PWA',
  'launch-deploy-ops-ux': 'Production Launch, Edge Ops & Mobile UX'
};

const TAXONOMY_CONTROL_SPECS: readonly TaxonomyControlSpec[] = [
  // OWASP Web Top 10 (2021): A01–A10
  {
    framework: 'owasp-web-2021',
    controlId: 'A01',
    title: 'Broken Access Control',
    bugClasses: [
      'idor-missing-owner-scope',
      'missing-rls',
      'open-firestore-rules',
      'nextjs-unprotected-server-action',
      'supabase-public-storage-bucket',
      'stripe-billing-portal-or-cancel-idor',
      'trpc-missing-input-validation-or-idor',
      'fuzz-auth-boundary-leak'
    ],
    auditorIds: ['supabase-firebase-rules', 'api-abuse-cors'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A02',
    title: 'Cryptographic Failures',
    bugClasses: [
      'secret-exposure',
      'committed-env',
      'client-bundle-secret-leak',
      'git-history-secret',
      'weak-password-hashing',
      'non-constant-time-secret-compare',
      'missing-hsts',
      'expiring-tls-cert',
      'mixed-content-asset'
    ],
    auditorIds: ['secrets', 'auth-crypto'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A03',
    title: 'Injection',
    bugClasses: [
      'sql-raw-query-interpolation',
      'command-injection-shell-exec',
      'unsafe-media-command-interpolation',
      'xss-sink',
      'mv3-content-script-unsafe-dom',
      'python-code-injection-sink',
      'prototype-pollution-unsafe-merge',
      'semgrep-sast-finding'
    ],
    auditorIds: ['injection-and-upload', 'api-framework-security', 'hygiene'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A04',
    title: 'Insecure Design',
    bugClasses: [
      'client-controlled-price-amount',
      'stripe-checkout-unverified-payment-status',
      'stripe-subscription-lifecycle-gap',
      'missing-api-rate-limit',
      'llm-unbounded-token-cost',
      'llm-rag-missing-tenant-filter'
    ],
    auditorIds: ['stripe-auth', 'billing-webhook-replay'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A05',
    title: 'Security Misconfiguration',
    bugClasses: [
      'missing-security-headers',
      'weak-csp-policy',
      'cors-wildcard',
      'docker-root-or-secret-arg',
      'nextjs-unsafe-config',
      'python-cors-wildcard-or-debug',
      'exposed-env-or-git',
      'exposed-source-map',
      'deprecated-permissions-policy-directive'
    ],
    auditorIds: ['security-perf', 'infra-config'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A06',
    title: 'Vulnerable and Outdated Components',
    bugClasses: [
      'known-dependency-cve',
      'unpinned-dependency',
      'python-unpinned-deps',
      'missing-lockfile',
      'hallucinated-dependency-package',
      'deprecated-http-header-or-csp',
      'deprecated-browser-api'
    ],
    auditorIds: ['dependencies', 'supply-chain-hygiene', 'deprecated-web-features'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A07',
    title: 'Identification and Authentication Failures',
    bugClasses: [
      'jwt-unverified-decode',
      'jwt-missing-expiration-or-alg-pinning',
      'oauth-missing-state-or-pkce',
      'oauth-unverified-email-account-takeover',
      'session-cookie-unsafe-options',
      'insecure-cookie-flags',
      'insecure-auth-config',
      'client-token-localstorage'
    ],
    auditorIds: ['auth-crypto', 'oauth-session-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A08',
    title: 'Software and Data Integrity Failures',
    bugClasses: [
      'missing-or-invalid-sri',
      'unverified-stripe-webhook',
      'webhook-parsed-json-before-verify',
      'webhook-missing-idempotency',
      'webhook-replay-timestamp-unguarded',
      'risky-install-lifecycle-script',
      'unpinned-git-or-url-dependency'
    ],
    auditorIds: ['supply-chain-hygiene', 'stripe-auth'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A09',
    title: 'Security Logging and Monitoring Failures',
    bugClasses: ['security-log-redaction-gap', 'missing-audit-logging'],
    partialBugClasses: [
      'console-error',
      'uncaught-exception',
      'failed-network-request',
      'masked-ci-failure',
      'false-green-test'
    ],
    minCoveredCount: 1,
    note: 'Runtime errors and CI gate integrity are covered; structured security audit-trail logging remains partial.'
  },
  {
    framework: 'owasp-web-2021',
    controlId: 'A10',
    title: 'Server-Side Request Forgery (SSRF)',
    bugClasses: ['ssrf-unvalidated-fetch', 'open-redirect-unvalidated'],
    auditorIds: ['injection-and-upload'],
    minCoveredCount: 1
  },

  // OWASP API Top 10 (2023): API1–API10
  {
    framework: 'owasp-api-2023',
    controlId: 'API1',
    title: 'Broken Object Level Authorization',
    bugClasses: [
      'idor-missing-owner-scope',
      'stripe-billing-portal-or-cancel-idor',
      'trpc-missing-input-validation-or-idor',
      'missing-rls',
      'fuzz-auth-boundary-leak'
    ],
    auditorIds: ['api-abuse-cors', 'graphql-trpc-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API2',
    title: 'Broken Authentication',
    bugClasses: [
      'jwt-unverified-decode',
      'jwt-missing-expiration-or-alg-pinning',
      'oauth-missing-state-or-pkce',
      'oauth-unverified-email-account-takeover',
      'insecure-auth-config',
      'auth-flow-failure'
    ],
    auditorIds: ['auth-crypto', 'oauth-session-security', 'auth-flows'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API3',
    title: 'Broken Object Property Level Authorization',
    bugClasses: ['mass-assignment-orm-write', 'trpc-missing-input-validation-or-idor'],
    auditorIds: ['injection-and-upload', 'graphql-trpc-security'],
    minCoveredCount: 1
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API4',
    title: 'Unrestricted Resource Consumption',
    bugClasses: [
      'missing-api-rate-limit',
      'graphql-introspection-or-depth-unbounded',
      'graphql-batching-or-csrf-unprotected',
      'llm-unbounded-token-cost',
      'unsafe-file-upload-handling'
    ],
    auditorIds: ['api-abuse-cors', 'api-framework-security', 'llm-agent-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API5',
    title: 'Broken Function Level Authorization',
    bugClasses: [
      'unprotected-trpc-or-cron-endpoint',
      'graphql-resolver-missing-auth-guard',
      'nextjs-unprotected-server-action'
    ],
    auditorIds: ['api-framework-security', 'graphql-trpc-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API6',
    title: 'Unrestricted Access to Sensitive Business Flows',
    bugClasses: [
      'client-controlled-price-amount',
      'stripe-checkout-unverified-payment-status',
      'webhook-missing-idempotency',
      'webhook-replay-timestamp-unguarded'
    ],
    auditorIds: ['stripe-auth', 'billing-webhook-replay'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API7',
    title: 'Server Side Request Forgery',
    bugClasses: ['ssrf-unvalidated-fetch'],
    auditorIds: ['injection-and-upload'],
    minCoveredCount: 1
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API8',
    title: 'Security Misconfiguration',
    bugClasses: [
      'cors-wildcard',
      'live-cors-origin-reflection',
      'missing-security-headers',
      'weak-csp-policy',
      'python-cors-wildcard-or-debug',
      'live-exposed-api-docs-or-admin'
    ],
    auditorIds: ['live-bundle-api-probe', 'security-perf'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API9',
    title: 'Improper Inventory Management',
    bugClasses: [
      'live-exposed-api-docs-or-admin',
      'exposed-source-map',
      'robots-sitemap-mismatch',
      'sitemap-public-page-drift'
    ],
    auditorIds: ['live-bundle-api-probe', 'artifact-sync'],
    minCoveredCount: 1
  },
  {
    framework: 'owasp-api-2023',
    controlId: 'API10',
    title: 'Unsafe Consumption of APIs',
    bugClasses: [
      'unverified-stripe-webhook',
      'webhook-parsed-json-before-verify',
      'tls-verification-disabled',
      'unsafe-external-fetch-timeout'
    ],
    partialBugClasses: ['unexpected-third-party-request', 'missing-or-invalid-sri'],
    minCoveredCount: 2
  },

  // OWASP ASVS L2 core domains: V2–V10, V12–V14
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V2',
    title: 'Authentication',
    bugClasses: [
      'weak-password-hashing',
      'oauth-missing-state-or-pkce',
      'oauth-unverified-email-account-takeover',
      'insecure-auth-config',
      'auth-flow-failure'
    ],
    auditorIds: ['auth-crypto', 'oauth-session-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V3',
    title: 'Session Management',
    bugClasses: [
      'session-cookie-unsafe-options',
      'insecure-cookie-flags',
      'client-token-localstorage',
      'jwt-missing-expiration-or-alg-pinning'
    ],
    auditorIds: ['oauth-session-security', 'auth-crypto'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V4',
    title: 'Access Control',
    bugClasses: [
      'idor-missing-owner-scope',
      'missing-rls',
      'open-firestore-rules',
      'nextjs-unprotected-server-action',
      'graphql-resolver-missing-auth-guard',
      'unprotected-trpc-or-cron-endpoint'
    ],
    auditorIds: ['supabase-firebase-rules', 'graphql-trpc-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V5',
    title: 'Validation, Sanitization and Encoding',
    bugClasses: [
      'sql-raw-query-interpolation',
      'command-injection-shell-exec',
      'xss-sink',
      'mass-assignment-orm-write',
      'open-redirect-unvalidated',
      'trpc-missing-input-validation-or-idor'
    ],
    auditorIds: ['injection-and-upload', 'hygiene'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V6',
    title: 'Stored Cryptography',
    bugClasses: [
      'weak-password-hashing',
      'non-constant-time-secret-compare',
      'secret-exposure',
      'client-service-role-key'
    ],
    auditorIds: ['auth-crypto', 'secrets'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V7',
    title: 'Error Handling and Logging',
    bugClasses: ['security-log-redaction-gap', 'missing-audit-logging'],
    partialBugClasses: ['uncaught-exception', 'console-error', 'fuzz-uncaught-runtime-crash'],
    minCoveredCount: 1,
    note: 'Runtime crash and console errors are covered; structured server-side audit logging remains partial.'
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V8',
    title: 'Data Protection',
    bugClasses: [
      'guest-dom-secret-or-pii-leak',
      'client-bundle-secret-leak',
      'committed-env',
      'git-history-secret',
      'unexpected-third-party-request'
    ],
    auditorIds: ['secrets', 'interaction-resilience'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V9',
    title: 'Communications',
    bugClasses: [
      'missing-hsts',
      'expiring-tls-cert',
      'tls-verification-disabled',
      'mixed-content-asset',
      'missing-email-auth',
      'unaligned-outbound-email-auth'
    ],
    auditorIds: ['domain-email-auth', 'security-perf'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V10',
    title: 'Malicious Code',
    bugClasses: [
      'risky-install-lifecycle-script',
      'unpinned-git-or-url-dependency',
      'hallucinated-dependency-package',
      'python-code-injection-sink'
    ],
    auditorIds: ['supply-chain-hygiene'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V12',
    title: 'Files and Resources',
    bugClasses: [
      'unsafe-file-upload-handling',
      'path-traversal-fs-sink',
      'supabase-public-storage-bucket'
    ],
    auditorIds: ['injection-and-upload', 'api-framework-security'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V13',
    title: 'API and Web Service',
    bugClasses: [
      'graphql-introspection-or-depth-unbounded',
      'graphql-batching-or-csrf-unprotected',
      'cors-wildcard',
      'live-cors-origin-reflection',
      'live-exposed-api-docs-or-admin'
    ],
    auditorIds: ['graphql-trpc-security', 'api-framework-security', 'live-bundle-api-probe'],
    minCoveredCount: 2
  },
  {
    framework: 'owasp-asvs-l2',
    controlId: 'V14',
    title: 'Configuration',
    bugClasses: [
      'missing-security-headers',
      'weak-csp-policy',
      'docker-root-or-secret-arg',
      'nextjs-unsafe-config',
      'vite-config-raw-process-env',
      'missing-gitignore',
      'missing-ci-gate'
    ],
    auditorIds: ['infra-config', 'security-perf'],
    minCoveredCount: 2
  },

  // WCAG 2.2 AA key criteria
  {
    framework: 'wcag-2.2-aa',
    controlId: '1.1.1',
    title: 'Non-text Content',
    bugClasses: ['missing-alt-text', 'canvas-or-svg-missing-accessible-name'],
    auditorIds: ['a11y'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '1.3.1',
    title: 'Info and Relationships',
    bugClasses: ['missing-landmark', 'heading-hierarchy-skip'],
    auditorIds: ['a11y'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '1.4.3',
    title: 'Contrast (Minimum)',
    bugClasses: ['a11y-color-contrast'],
    auditorIds: ['a11y'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '1.4.10',
    title: 'Reflow',
    bugClasses: ['horizontal-overflow', 'dom-or-svg-geometry-collision'],
    auditorIds: ['responsive'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '2.4.1',
    title: 'Bypass Blocks',
    bugClasses: ['missing-skip-link'],
    auditorIds: ['a11y'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '2.5.8',
    title: 'Target Size (Minimum)',
    bugClasses: ['undersized-tap-target'],
    auditorIds: ['responsive'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '3.1.1',
    title: 'Language of Page',
    bugClasses: ['missing-document-lang'],
    auditorIds: ['a11y'],
    minCoveredCount: 1
  },
  {
    framework: 'wcag-2.2-aa',
    controlId: '4.1.2',
    title: 'Name, Role, Value',
    bugClasses: ['unlabeled-control', 'keyboard-or-live-region-gap', 'unstyled-disabled-button', 'a11y-axe-violation'],
    auditorIds: ['a11y', 'disabled-button-a11y'],
    minCoveredCount: 1
  },

  // Modern Web / AI / Desktop / PWA
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'pwa-sw',
    title: 'PWA & Service Worker Cache Isolation',
    bugClasses: [
      'sw-caches-sensitive-api-or-token',
      'pwa-incomplete-manifest-or-icons',
      'pwa-missing-mobile-viewport-meta',
      'sw-caches-authenticated-api'
    ],
    auditorIds: ['pwa-service-worker', 'service-worker-pwa'],
    minCoveredCount: 1,
    note: 'Checks Service Worker private/API caching boundaries, bypass guards, PWA manifest/icons, and mobile viewport meta tags.'
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'mobile-occlusion',
    title: 'Mobile Viewport & Sticky Occlusion',
    bugClasses: [
      'mobile-sticky-header-occlusion',
      'initial-load-scroll-hijack',
      'mobile-fixed-occlusion'
    ],
    partialBugClasses: ['horizontal-overflow', 'dom-or-svg-geometry-collision'],
    auditorIds: ['responsive'],
    minCoveredCount: 1,
    note: 'Checks mobile sticky/fixed header occlusion, initial-load scroll hijacking, reflow overflow, and DOM/SVG geometry collisions.'
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'electron-tauri',
    title: 'Electron & Tauri Desktop Isolation',
    bugClasses: [
      'electron-insecure-webpreferences',
      'electron-unvalidated-ipc-or-shell',
      'local-server-non-loopback-bind',
      'local-server-missing-host-or-token-guard',
      'local-server-token-or-export-leak',
      'electron-context-isolation-disabled'
    ],
    auditorIds: ['desktop-companion-security'],
    minCoveredCount: 1
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'postmessage',
    title: 'Cross-Origin postMessage Validation',
    bugClasses: [
      'postmessage-missing-origin-check',
      'postmessage-wildcard-secret-leak',
      'broadcast-channel-unvalidated-action'
    ],
    auditorIds: ['postmessage-origin'],
    minCoveredCount: 1
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'websocket',
    title: 'WebSocket & Realtime Security',
    bugClasses: [
      'websocket-missing-origin-check',
      'websocket-unauthenticated-connection',
      'websocket-missing-payload-limit'
    ],
    auditorIds: ['websocket-security'],
    minCoveredCount: 1
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'edge-cache',
    title: 'Edge Caching & Private Response Leaks',
    bugClasses: [
      'edge-cache-auth-leak',
      'outbound-fetch-missing-timeout',
      'csv-formula-injection',
      'edge-cache-private-response'
    ],
    auditorIds: ['edge-cache-and-resilience'],
    minCoveredCount: 1
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'iac-cloud',
    title: 'IaC, Cloud & CI Workflow Hardening',
    bugClasses: [
      'iac-public-ingress-or-bucket',
      'k8s-privileged-container',
      'iac-hardcoded-wildcard-iam',
      'github-actions-unpinned-sha',
      'github-actions-missing-permissions',
      'github-actions-script-injection'
    ],
    partialBugClasses: ['docker-root-or-secret-arg'],
    auditorIds: ['iac-cloud-exposure'],
    minCoveredCount: 1
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'llm-agents',
    title: 'LLM & Autonomous Agent Security',
    bugClasses: [
      'browser-llm-api-call',
      'llm-unbounded-token-cost',
      'llm-rag-missing-tenant-filter',
      'llm-unsafe-tool-execution',
      'mcp-tool-unvalidated-sink',
      'mcp-tool-prompt-poisoning-pattern',
      'mcp-unpinned-remote-endpoint'
    ],
    auditorIds: ['llm-agent-security'],
    minCoveredCount: 2
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'supply-chain',
    title: 'Supply-Chain & Dependency Provenance',
    bugClasses: [
      'risky-install-lifecycle-script',
      'unpinned-git-or-url-dependency',
      'hallucinated-dependency-package',
      'known-dependency-cve'
    ],
    auditorIds: ['supply-chain-hygiene', 'dependencies'],
    minCoveredCount: 2
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'browser-ext-media-privacy',
    title: 'Browser Extensions, Rich Media & Privacy Consent',
    bugClasses: [
      'mv3-overbroad-host-permissions',
      'mv3-wildcard-externally-connectable',
      'mv3-content-script-unsafe-dom',
      'mv3-weak-extension-csp',
      'video-missing-captions-track',
      'media-autoplay-unmuted',
      'missing-reduced-motion-guard',
      'pre-consent-tracker-firing',
      'pii-in-url-query-string',
      'uncloseable-modal-or-cookie-trap',
      'zip-slip-archive-extraction',
      'xml-xxe-external-entity',
      'redos-catastrophic-regex',
      'path-prefix-traversal',
      'oauth-wildcard-redirect-uri',
      'session-fixation-missing-regenerate',
      'graphql-introspection-enabled-prod',
      'graphql-missing-depth-or-complexity-limit'
    ],
    auditorIds: ['browser-extension-security', 'rich-media-canvas', 'privacy-consent', 'file-parsing-prototype'],
    minCoveredCount: 2
  },
  {
    framework: 'modern-web-ai-desktop-pwa',
    controlId: 'chaos-fuzz',
    title: 'Seeded Invariant & Chaos Fuzzing',
    bugClasses: [
      'fuzz-uncaught-runtime-crash',
      'fuzz-unexpected-third-party-request',
      'fuzz-csp-violation',
      'fuzz-resource-leak-growth',
      'fuzz-auth-boundary-leak'
    ],
    auditorIds: ['invariant-fuzzer'],
    minCoveredCount: 2
  },

  // Production Launch, Edge Ops & Mobile UX (OPS-01..OPS-05)
  {
    framework: 'launch-deploy-ops-ux',
    controlId: 'OPS-01',
    title: 'Edge IaC & Bindings',
    bugClasses: [
      'iac-placeholder-binding-id',
      'edge-optional-binding-no-fallback',
      'iac-public-ingress-or-bucket',
      'iac-hardcoded-wildcard-iam',
      'docker-root-or-secret-arg'
    ],
    auditorIds: ['infra-config', 'iac-cloud-exposure'],
    minCoveredCount: 2,
    note: 'Prevents placeholder wrangler/cloud binding IDs and optional R2/KV 404/503 read cliffs.'
  },
  {
    framework: 'launch-deploy-ops-ux',
    controlId: 'OPS-02',
    title: 'Zero-Trust/Auth Seam Safety',
    bugClasses: [
      'live-webhook-auth-redirect-trap',
      'webhook-zero-trust-bypass-undocumented',
      'live-pwa-manifest-auth-redirect',
      'oauth-missing-state-or-pkce',
      'session-cookie-unsafe-options'
    ],
    auditorIds: ['live-bundle-api-probe', 'billing-webhook-replay', 'oauth-session-security'],
    minCoveredCount: 2,
    note: 'Verifies Cloudflare Access / SSO 302 login redirects never swallow machine HMAC callbacks or authenticated assets.'
  },
  {
    framework: 'launch-deploy-ops-ux',
    controlId: 'OPS-03',
    title: 'Mobile PWA Install & Push',
    bugClasses: [
      'pwa-manifest-missing-credentials',
      'live-pwa-manifest-auth-redirect',
      'pwa-incomplete-manifest-or-icons',
      'sw-caches-sensitive-api-or-token',
      'pwa-missing-mobile-viewport-meta'
    ],
    auditorIds: ['pwa-service-worker', 'live-bundle-api-probe'],
    minCoveredCount: 2,
    note: 'Ensures authenticated PWA manifests send credentials and Service Workers isolate sensitive routes.'
  },
  {
    framework: 'launch-deploy-ops-ux',
    controlId: 'OPS-04',
    title: 'Mobile Input/Viewport/Canvas Geometry',
    bugClasses: [
      'mobile-url-input-blocks-bare-domain',
      'mobile-sticky-header-occlusion',
      'initial-load-scroll-hijack',
      'dom-or-svg-geometry-collision',
      'undersized-tap-target',
      'canvas-or-svg-missing-accessible-name'
    ],
    auditorIds: ['interaction-resilience', 'responsive', 'rich-media-canvas'],
    minCoveredCount: 2,
    note: 'Protects mobile bare-domain inputs, sticky header clearance, tap targets, and canvas/SVG HUD geometry.'
  },
  {
    framework: 'launch-deploy-ops-ux',
    controlId: 'OPS-05',
    title: 'Post-Deploy Live Canary & Fail-Closed Parity',
    bugClasses: [
      'live-bundle-secret-leak',
      'live-cors-origin-reflection',
      'live-exposed-api-docs-or-admin',
      'broken-nested-404-assets',
      'corp-blocks-public-embed',
      'robots-sitemap-mismatch',
      'sitemap-public-page-drift'
    ],
    auditorIds: ['live-bundle-api-probe', 'launch-exposure', 'payment-readiness', 'artifact-sync'],
    minCoveredCount: 2,
    note: 'Verifies live post-deploy headers, nested 404 assets, CORS reflection, exposed docs, and cross-artifact sync.'
  }
];

function computePct(numerator: number, denominator: number): number {
  if (denominator <= 0) return 0;
  return Math.round((numerator / denominator) * 1000) / 10;
}

export function evaluateTaxonomyCoverage(input?: {
  bugClasses?: readonly string[];
  auditorIds?: readonly string[];
}): TaxonomyCoverageReport {
  const bugClassList = input?.bugClasses ?? Object.keys(BUG_CLASS_FAMILY_MAP);
  const auditorIdList = input?.auditorIds ?? Object.keys(AUDITOR_PROPRIETARY_REGISTRY);

  const bugClassSet = new Set(bugClassList.map((b) => b.trim()).filter(Boolean));
  const auditorIdSet = new Set(auditorIdList.map((a) => a.trim()).filter(Boolean));

  const controls: TaxonomyControlCoverage[] = TAXONOMY_CONTROL_SPECS.map((spec) => {
    const matchedBugClasses = spec.bugClasses.filter((bc) => bugClassSet.has(bc));
    const matchedPartialBugClasses = (spec.partialBugClasses ?? []).filter((bc) =>
      bugClassSet.has(bc)
    );
    const matchedAuditors = (spec.auditorIds ?? []).filter((id) => auditorIdSet.has(id));
    const minCovered = spec.minCoveredCount ?? 1;

    let status: TaxonomyStatus;
    if (matchedBugClasses.length >= minCovered) {
      status = 'covered';
    } else if (
      matchedBugClasses.length > 0 ||
      matchedPartialBugClasses.length > 0 ||
      matchedAuditors.length > 0
    ) {
      status = 'partial';
    } else {
      status = 'uncovered';
    }

    const allMatchedClasses = [...new Set([...matchedBugClasses, ...matchedPartialBugClasses])].sort(
      (a, b) => a.localeCompare(b)
    );

    return {
      framework: spec.framework,
      controlId: spec.controlId,
      title: spec.title,
      status,
      matchedBugClasses: allMatchedClasses,
      matchedAuditors: [...new Set(matchedAuditors)].sort((a, b) => a.localeCompare(b)),
      expectedBugClasses: [...spec.bugClasses],
      ...(spec.note ? { note: spec.note } : {})
    };
  });

  const frameworkOrder: TaxonomyFramework[] = [
    'owasp-web-2021',
    'owasp-api-2023',
    'owasp-asvs-l2',
    'wcag-2.2-aa',
    'modern-web-ai-desktop-pwa',
    'launch-deploy-ops-ux'
  ];

  const frameworks: TaxonomyFrameworkSummary[] = frameworkOrder.map((framework) => {
    const group = controls.filter((c) => c.framework === framework);
    const covered = group.filter((c) => c.status === 'covered').length;
    const partial = group.filter((c) => c.status === 'partial').length;
    const uncovered = group.filter((c) => c.status === 'uncovered').length;
    return {
      framework,
      label: FRAMEWORK_LABELS[framework],
      total: group.length,
      covered,
      partial,
      uncovered,
      coveragePct: computePct(covered, group.length)
    };
  });

  const total = controls.length;
  const covered = controls.filter((c) => c.status === 'covered').length;
  const partial = controls.filter((c) => c.status === 'partial').length;
  const uncovered = controls.filter((c) => c.status === 'uncovered').length;

  return {
    generatedAt: new Date().toISOString(),
    inputBugClassCount: bugClassSet.size,
    inputAuditorCount: auditorIdSet.size,
    controls,
    frameworks,
    totals: {
      total,
      covered,
      partial,
      uncovered,
      coveragePct: computePct(covered, total),
      weightedCoveragePct: computePct(covered + partial * 0.5, total)
    }
  };
}

export function renderTaxonomyMarkdown(report: TaxonomyCoverageReport): string {
  const lines: string[] = [
    '# ProdWeld Taxonomy Coverage Matrix',
    '',
    `Generated: ${report.generatedAt}`,
    `Evaluated Catalog: ${report.inputAuditorCount} auditor(s) / ${report.inputBugClassCount} bug class(es)`,
    `Overall Coverage: **${report.totals.covered}/${report.totals.total} covered (${report.totals.coveragePct}%)**, ${report.totals.partial} partial, ${report.totals.uncovered} uncovered (weighted ${report.totals.weightedCoveragePct}%)`,
    '',
    '## Framework Summary',
    '',
    '| Framework | Total | Covered | Partial | Uncovered | Covered % |',
    '| :--- | ---: | ---: | ---: | ---: | ---: |'
  ];

  for (const fw of report.frameworks) {
    lines.push(
      `| ${fw.label} | ${fw.total} | ${fw.covered} | ${fw.partial} | ${fw.uncovered} | ${fw.coveragePct}% |`
    );
  }

  for (const fw of report.frameworks) {
    lines.push('', `## ${fw.label}`, '', '| Control | Title | Status | Matched Bug Classes | Auditors |', '| :--- | :--- | :--- | :--- | :--- |');
    const items = report.controls.filter((c) => c.framework === fw.framework);
    for (const item of items) {
      const bugText = item.matchedBugClasses.length > 0 ? item.matchedBugClasses.map((b) => `\`${b}\``).join(', ') : '_none_';
      const audText = item.matchedAuditors.length > 0 ? item.matchedAuditors.map((a) => `\`${a}\``).join(', ') : '_none_';
      lines.push(`| ${item.controlId} | ${item.title} | ${item.status} | ${bugText} | ${audText} |`);
    }
  }

  lines.push('');
  return lines.join('\n');
}
