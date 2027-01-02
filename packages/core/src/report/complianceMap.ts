import type { AuditReport } from '../types.js';

export type ComplianceStatus =
  | 'PASS'
  | 'GAP_DETECTED'
  | 'NOT_APPLICABLE'
  | 'MANUAL_ATTESTATION_REQUIRED'
  | 'SKIPPED';

export type PciScopeTier = 'all' | 'embedded-or-direct' | 'direct-only';

export interface ComplianceControl {
  owasp?: string;
  soc2?: string;
  gdpr?: string;
  wcag?: string;
  launch?: string;
  pci?: string;
  pciScope?: PciScopeTier;
  privacy?: string;
}

export const COMPLIANCE_MAP: Record<string, ComplianceControl> = {
  // secrets
  'secret-exposure': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 3.5 / 8.2 Credential Protection', pciScope: 'direct-only' },
  'committed-env': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 2.2 / 3.5 Secret Hygiene', pciScope: 'direct-only' },
  'client-bundle-secret-leak': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'git-history-secret': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // supabase-firebase-rules
  'missing-rls': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 7.2 Access Control', pciScope: 'direct-only' },
  'open-firestore-rules': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'client-service-role-key': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // stripe-auth
  'unverified-stripe-webhook': { owasp: 'A08:2021 Integrity Failures', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 6.2 Payment Webhook Integrity', pciScope: 'all' },
  'insecure-auth-config': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'tls-verification-disabled': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 4.2 Strong Cryptography in Transit', pciScope: 'all' },

  // api-abuse-cors
  'cors-wildcard': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'browser-llm-api-call': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access' },
  'missing-api-rate-limit': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection' },
  'idor-missing-owner-scope': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // false-green
  'false-green-test': { soc2: 'CC8.1 Change Management' },
  'skipped-test-suite': { soc2: 'CC8.1 Change Management' },
  'masked-ci-failure': { soc2: 'CC8.1 Change Management' },
  'vacuous-source-substring-test': { soc2: 'CC8.1 Change Management' },

  // hygiene
  'xss-sink': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.2.4 XSS Prevention', pciScope: 'direct-only' },
  'unsafe-external-link': { owasp: 'A05:2021 Security Misconfiguration' },
  'ai-scaffold-leftover': { soc2: 'CC8.1 Change Management' },
  'missing-gitignore': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC8.1 Change Management' },

  // dependencies
  'missing-lockfile': { owasp: 'A06:2021 Vulnerable Components', soc2: 'CC8.1 Change Management' },
  'unpinned-dependency': { owasp: 'A06:2021 Vulnerable Components', soc2: 'CC8.1 Change Management' },
  'missing-ci-gate': { soc2: 'CC8.1 Change Management' },
  'known-dependency-cve': { owasp: 'A06:2021 Vulnerable Components', soc2: 'CC7.1 System Monitoring' },

  // runtime-errors
  'console-error': { soc2: 'CC7.1 System Monitoring' },
  'uncaught-exception': { soc2: 'CC7.1 System Monitoring' },
  'failed-network-request': { soc2: 'CC7.1 System Monitoring' },
  'broken-image': { soc2: 'CC7.1 System Monitoring' },

  // responsive
  'horizontal-overflow': { wcag: 'WCAG 2.1 AA 1.4.10 Reflow' },
  'undersized-tap-target': { wcag: 'WCAG 2.2 AA 2.5.8 Target Size (44px mobile floor)' },
  'dom-or-svg-geometry-collision': { wcag: 'WCAG 2.1 AA 1.4.10 Reflow & Visual Presentation' },
  'mobile-sticky-header-occlusion': { wcag: 'WCAG 2.1 AA 1.4.10 Reflow & Viewport Usability' },
  'initial-load-scroll-hijack': { wcag: 'WCAG 2.2 AA 2.4.3 Focus Order & Predictable Load' },
  'mobile-stateful-control-label-hidden': { wcag: 'WCAG 2.2 AA 3.3.2 Labels or Instructions & 4.1.2 Name, Role, Value' },
  'mobile-keyboard-occludes-primary-cta': { wcag: 'WCAG 2.2 AA 2.4.11 Focus Not Obscured', launch: 'Launch / Mobile Checkout Usability' },

  // a11y
  'missing-document-lang': { wcag: 'WCAG 2.1 AA 3.1.1 Language of Page' },
  'missing-landmark': { wcag: 'WCAG 2.1 AA 1.3.1 Info & Relationships' },
  'missing-alt-text': { wcag: 'WCAG 2.1 AA 1.1.1 Non-text Content' },
  'unlabeled-control': { wcag: 'WCAG 2.1 AA 4.1.2 Name, Role, Value' },
  'heading-hierarchy-skip': { wcag: 'WCAG 2.1 AA 1.3.1 Info & Relationships' },
  'missing-skip-link': { wcag: 'WCAG 2.2 AA 2.4.1 Bypass Blocks' },
  'a11y-color-contrast': { wcag: 'WCAG 2.1 AA 1.4.3 Contrast (Minimum)' },
  'a11y-axe-violation': { wcag: 'WCAG 2.2 AA Automated Rule Compliance' },

  // security-perf
  'missing-security-headers': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'weak-csp-policy': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 / 11.6.1 Payment Page Script Integrity', pciScope: 'embedded-or-direct' },
  'missing-hsts': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', pci: 'PCI Req 4.2.1 Strong Transport Encryption', pciScope: 'all' },
  'insecure-cookie-flags': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', privacy: 'ePrivacy / Cookie Security Flags' },
  'missing-seo-meta': { launch: 'Launch / SEO / Discoverability' },
  'oversized-asset': { soc2: 'CC7.1 System Monitoring' },
  'slow-page-load': { soc2: 'CC7.1 System Monitoring' },
  'poor-core-web-vitals': { launch: 'Launch / Core Web Vitals & UX Performance' },
  'missing-or-invalid-sri': { owasp: 'A08:2021 Software & Data Integrity', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 Payment Script Integrity (SRI)', pciScope: 'embedded-or-direct' },
  'unsafe-inline-script-or-csp-drift': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 Inline Script Control', pciScope: 'embedded-or-direct' },
  'unexpected-third-party-request': { owasp: 'A05:2021 Security Misconfiguration', gdpr: 'Art. 32 Security of Processing', privacy: 'ePrivacy / Third-Party Tracker Control' },
  'excessive-initial-payload': { launch: 'Launch / Core Web Vitals & UX Performance' },
  'live-meta-csp-ignored-directive': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 CSP Enforcement', pciScope: 'embedded-or-direct' },
  'live-deprecated-report-to-header': { owasp: 'A05:2021 Security Misconfiguration', launch: 'Launch / HTTP Edge & Browser Standards' },

  // launch-exposure
  'exposed-env-or-git': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'exposed-source-map': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'missing-social-og': { launch: 'Launch / SEO / Discoverability' },
  'robots-blocks-indexing': { launch: 'Launch / SEO / Discoverability' },
  'missing-llms-txt': { launch: 'Launch / AI Readiness' },
  'llms-txt-robots-contradiction': { launch: 'Launch / AI Readiness' },
  'broken-nested-404-assets': { launch: 'Launch / Routing & Asset Integrity' },
  'empty-spa-crawl-shell': { launch: 'Launch / SEO / Discoverability' },

  // auth-flows (Wave B)
  'auth-flow-failure': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // semgrep (Wave B)
  'semgrep-sast-finding': { owasp: 'A03:2021 Injection', soc2: 'CC7.1 System Monitoring' },

  // domain-email-auth (WeldDomain)
  'mixed-content-asset': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 4.2.1 HTTPS Transport Integrity', pciScope: 'all' },
  'missing-email-auth': { launch: 'Launch / Domain & Email Deliverability' },
  'expiring-tls-cert': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 4.2.1 Valid TLS Certificate', pciScope: 'all' },
  'unaligned-outbound-email-auth': { launch: 'Launch / Domain & Email Deliverability' },

  // python-backend (Wave 2)
  'python-cors-wildcard-or-debug': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'python-code-injection-sink': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'python-unpinned-deps': { owasp: 'A06:2021 Vulnerable Components', soc2: 'CC8.1 Change Management' },

  // live-bundle-api-probe (WeldXRay)
  'live-bundle-secret-leak': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'live-cors-origin-reflection': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'live-exposed-api-docs-or-admin': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },

  // supabase-firebase-rules (Wave 2 extensions)
  'supabase-public-storage-bucket': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'nextjs-unprotected-server-action': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // injection-and-upload (Wave 2)
  'sql-raw-query-interpolation': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 6.2.4 Injection Prevention', pciScope: 'direct-only' },
  'ssrf-unvalidated-fetch': { owasp: 'A10:2021 Server-Side Request Forgery', soc2: 'CC6.6 Boundary Protection' },
  'open-redirect-unvalidated': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'mass-assignment-orm-write': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.1 Logical Access' },
  'unsafe-file-upload-handling': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection' },

  // llm-agent-security (Wave 2)
  'llm-unbounded-token-cost': { owasp: 'A04:2021 Insecure Design', soc2: 'CC7.1 System Monitoring' },
  'llm-rag-missing-tenant-filter': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'llm-unsafe-tool-execution': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },

  // supply-chain-hygiene & governed suppressions (Wave 3)
  'risky-install-lifecycle-script': { owasp: 'A08:2021 Software & Data Integrity', soc2: 'CC8.1 Change Management' },
  'unpinned-git-or-url-dependency': { owasp: 'A06:2021 Vulnerable Components', soc2: 'CC8.1 Change Management' },
  'hallucinated-dependency-package': { owasp: 'A06:2021 Vulnerable Components', soc2: 'CC8.1 Change Management' },
  'expired-or-invalid-suppression': { soc2: 'CC7.1 System Monitoring', launch: 'Governance / Suppression Policy' },

  // auth-crypto (Pack A)
  'jwt-unverified-decode': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'weak-password-hashing': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'client-token-localstorage': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'non-constant-time-secret-compare': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.6 Boundary Protection' },
  'fail-open-missing-secret-default': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // stripe-auth billing depth (Pack B)
  'client-controlled-price-amount': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.2 Payment Integrity', pciScope: 'all' },
  'webhook-missing-idempotency': { owasp: 'A08:2021 Integrity Failures', soc2: 'CC8.1 Change Management' },
  'webhook-parsed-json-before-verify': { owasp: 'A08:2021 Integrity Failures', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.2 Payment Webhook Verification', pciScope: 'all' },

  // api-framework-security (Pack C)
  'command-injection-shell-exec': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing' },
  'path-traversal-fs-sink': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'graphql-introspection-or-depth-unbounded': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'unprotected-trpc-or-cron-endpoint': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },

  // infra-config (Pack D)
  'docker-root-or-secret-arg': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'nextjs-unsafe-config': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC8.1 Change Management' },
  'vite-config-raw-process-env': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC8.1 Change Management' },
  'destructive-db-migration-unprotected': { owasp: 'A04:2021 Insecure Design', soc2: 'CC8.1 Change Management', gdpr: 'Art. 32 Security of Processing' },

  // oauth-session-security (Pack E)
  'oauth-missing-state-or-pkce': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'oauth-unverified-email-account-takeover': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'jwt-missing-expiration-or-alg-pinning': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'session-cookie-unsafe-options': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', privacy: 'ePrivacy / Session Cookie Flags' },

  // billing-webhook-replay (Pack F)
  'webhook-replay-timestamp-unguarded': { owasp: 'A08:2021 Integrity Failures', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.2 Webhook Replay Protection', pciScope: 'all' },
  'stripe-checkout-unverified-payment-status': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.2 Payment Status Verification', pciScope: 'all' },
  'stripe-subscription-lifecycle-gap': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.1 Logical Access' },
  'stripe-billing-portal-or-cancel-idor': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // graphql-trpc-security (Pack G)
  'graphql-batching-or-csrf-unprotected': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'graphql-resolver-missing-auth-guard': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'trpc-missing-input-validation-or-idor': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // db-migration-safety (Pack H)
  'migration-unsafe-table-lock-ddl': { owasp: 'A04:2021 Insecure Design', soc2: 'CC8.1 Change Management' },
  'migration-destructive-column-or-schema-drop': { owasp: 'A04:2021 Insecure Design', soc2: 'CC8.1 Change Management', gdpr: 'Art. 32 Security of Processing' },
  'orm-destructive-reset-in-ci-or-script': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC8.1 Change Management', gdpr: 'Art. 32 Security of Processing' },
  'db-backup-and-connection-safety-gap': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', gdpr: 'Art. 32 Security of Processing' },

  // payment-readiness (ArcCharter)
  'missing-legal-policy-pages': { launch: 'Launch / Pre-Stripe & Payment Readiness' },
  'missing-refund-policy': { launch: 'Launch / Pre-Stripe & Payment Readiness' },
  'csp-blocks-payment-checkout': { launch: 'Launch / Pre-Stripe & Payment Readiness', pci: 'PCI Req 6.4.3 Checkout CSP Compatibility', pciScope: 'embedded-or-direct' },
  'corp-blocks-public-embed': { launch: 'Launch / Pre-Stripe & Payment Readiness' },

  // interaction-resilience (WeldInteract)
  'dead-or-cosmetic-control': { launch: 'Launch / Live Functional & UX Readiness' },
  'noop-playback-or-canvas-control': { launch: 'Launch / Live Functional & Interactive Playback Readiness' },
  'popover-escape-focus-strand': { wcag: 'WCAG 2.2 AA 2.1.1 / 2.4.3 Keyboard Focus Restoration' },
  'guest-dom-secret-or-pii-leak': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'keyboard-or-live-region-gap': { wcag: 'WCAG 2.2 AA 2.1.1 / 2.4.7 / 4.1.3 Keyboard & Status Messages' },
  'history-or-doubleclick-instability': { soc2: 'CC7.1 System Monitoring' },
  'spa-memory-or-cpu-budget-regression': { launch: 'Launch / Core Web Vitals & UX Performance' },

  // artifact-sync (WeldManifest)
  'robots-sitemap-mismatch': { launch: 'Launch / SEO / Discoverability' },
  'sitemap-public-page-drift': { launch: 'Launch / SEO / Discoverability' },
  'security-txt-expired-or-broken': { owasp: 'A05:2021 Security Misconfiguration', launch: 'Launch / Security Disclosure (RFC 9116)' },

  // Wave 1 self-evolving audit loops (Tracks A & C)
  'deprecated-permissions-policy-directive': { owasp: 'A05:2021 Security Misconfiguration', launch: 'Launch / HTTP Edge & Browser Standards' },
  'live-deprecated-permissions-policy-header': { owasp: 'A05:2021 Security Misconfiguration', launch: 'Launch / HTTP Edge & Browser Standards' },
  'crlf-lf-manifest-hash-drift': { soc2: 'CC8.1 Change Management' },
  'build-env-leaking-into-unit-tests': { soc2: 'CC8.1 Change Management' },
  'hash-router-root-query-drop': { launch: 'Launch / Client Routing & URL Integrity' },
  'unstyled-disabled-button': { wcag: 'WCAG 2.2 AA 1.4.1 / 4.1.2 Disabled State Contrast & Cues' },
  'auditor-negative-mutation-self-test': { soc2: 'CC8.1 Change Management' },
  'deprecated-http-header-or-csp': { owasp: 'A05:2021 Security Misconfiguration', launch: 'Launch / HTTP Edge & Browser Standards' },
  'deprecated-browser-api': { launch: 'Launch / Browser API Compatibility' },
  'meta-csp-ignored-directive': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 CSP Enforcement', pciScope: 'embedded-or-direct' },

  // Wave 3 promoted P0/P1 audit-exchange gaps
  'blind-comma-strip-numeric-parser': { owasp: 'A04:2021 Insecure Design', launch: 'Launch / Numeric Input & Locale Integrity' },
  'unguarded-prefix-parseint-input': { owasp: 'A03:2021 Injection', launch: 'Launch / Strict Input Validation' },
  'unvalidated-200-binary-download': { owasp: 'A08:2021 Software and Data Integrity Failures', launch: 'Launch / Binary Download Integrity' },
  'api-middleware-html-error-leak': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC7.1 System Monitoring' },
  'portal-modal-useeffect-webkit-race': { wcag: 'WCAG 2.2 AA 2.1.1 Keyboard & Dialog Lifecycle', launch: 'Launch / Cross-Browser Modal Stability' },
  'lazy-chunk-missing-transient-retry': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Network Resilience' },
  'unvalidated-generative-output-safety': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / Generative Output Safety' },
  'rate-limiter-quadratic-eviction-dos': { owasp: 'A04:2021 Insecure Design', soc2: 'CC7.1 System Monitoring' },
  'virtual-keypad-separator-or-fallback-shadow': { wcag: 'WCAG 2.2 AA 2.1.1 Keyboard & Touch Input Contract', launch: 'Launch / Virtual Keypad Usability' },
  'incomplete-edge-header-canary-paths': { owasp: 'A05:2021 Security Misconfiguration', launch: 'Launch / Live Edge Header Monitoring' },
  'canary-silent-subpath-strip': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC7.1 System Monitoring', launch: 'Launch / Live Canary URL Integrity' },
  'canary-frame-ancestors-wildcard-clickjacking': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / Clickjacking Protection' },
  'canary-static-html-misses-dynamic-third-party': { owasp: 'A08:2021 Software and Data Integrity Failures', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / Runtime Third-Party Integrity' },
  'canary-antibot-interstitial-false-signal': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC7.1 System Monitoring', launch: 'Launch / Live Canary Anti-Bot Classification' },
  'narrow-regex-parseint-static-audit': { soc2: 'CC8.1 Change Management' },

  // invariant-fuzzer (WeldChaos)
  'fuzz-uncaught-runtime-crash': { owasp: 'A04:2021 Insecure Design', soc2: 'CC7.1 System Monitoring' },
  'fuzz-unexpected-third-party-request': { owasp: 'A05:2021 Security Misconfiguration', gdpr: 'Art. 32 Security of Processing', privacy: 'ePrivacy / Third-Party Tracker Control' },
  'fuzz-csp-violation': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'fuzz-resource-leak-growth': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Stability' },
  'fuzz-auth-boundary-leak': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // pwa-service-worker (WeldPWA)
  'sw-caches-sensitive-api-or-token': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'pwa-incomplete-manifest-or-icons': { launch: 'Launch / PWA & Installability' },
  'pwa-missing-mobile-viewport-meta': { wcag: 'WCAG 2.1 AA 1.4.10 Reflow', launch: 'Launch / Mobile & PWA Readiness' },

  // desktop-companion-security (ArcDesktop)
  'electron-insecure-webpreferences': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'electron-unvalidated-ipc-or-shell': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'local-server-non-loopback-bind': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'local-server-missing-host-or-token-guard': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },

  // postmessage-origin (ArcSignal)
  'postmessage-missing-origin-check': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'postmessage-wildcard-secret-leak': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'broadcast-channel-unvalidated-action': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection' },

  // websocket-security (ArcSocket)
  'websocket-missing-origin-check': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'websocket-unauthenticated-connection': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'websocket-missing-payload-limit': { owasp: 'A04:2021 Insecure Design', soc2: 'CC7.1 System Monitoring' },

  // edge-cache-and-resilience (ArcBuffer)
  'edge-cache-auth-leak': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'outbound-fetch-missing-timeout': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Resilience' },
  'csv-formula-injection': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },

  // iac-cloud-exposure (ArcBastion)
  'iac-public-ingress-or-bucket': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing' },
  'k8s-privileged-container': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'iac-hardcoded-wildcard-iam': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },

  // media-export-pipeline (WeldMedia)
  'unsafe-media-command-interpolation': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'unbounded-media-process-spawn': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Resilience' },
  'unclosed-media-browser-or-stream': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Stability' },
  'unverified-pdf-export-pipeline': { launch: 'Launch / Document Export Integrity' },

  // injection-and-upload (ArcCrucible) extension
  'path-prefix-traversal': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },

  // desktop-companion-security (ArcDesktop) extension
  'local-server-token-or-export-leak': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },

  // file-parsing-prototype (ArcParse)
  'zip-slip-archive-extraction': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'prototype-pollution-unsafe-merge': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'xml-xxe-external-entity': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'redos-catastrophic-regex': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Resilience' },

  // browser-extension-security (ArcChrome)
  'mv3-overbroad-host-permissions': { owasp: 'A01:2021 Broken Access Control', gdpr: 'Art. 32 Security of Processing' },
  'mv3-wildcard-externally-connectable': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'mv3-content-script-unsafe-dom': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'mv3-weak-extension-csp': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },

  // rich-media-canvas (WeldCanvas)
  'video-missing-captions-track': { wcag: 'WCAG 2.2 AA 1.2.2 Captions' },
  'media-autoplay-unmuted': { wcag: 'WCAG 2.2 AA 1.4.2 Audio Control' },
  'missing-reduced-motion-guard': { wcag: 'WCAG 2.2 AA 2.3.3 Animation from Interactions' },
  'canvas-or-svg-missing-accessible-name': { wcag: 'WCAG 2.2 AA 1.1.1 Non-text Content' },

  // privacy-consent (WeldConsent)
  'pre-consent-tracker-firing': { gdpr: 'Art. 6/7 Lawfulness & Consent', launch: 'Launch / Privacy Readiness', privacy: 'ePrivacy / Pre-Consent Tracker Blocking' },
  'pii-in-url-query-string': { owasp: 'A02:2021 Cryptographic Failures', gdpr: 'Art. 32 Security of Processing', privacy: 'Privacy / PII Query String Hygiene' },
  'uncloseable-modal-or-cookie-trap': { wcag: 'WCAG 2.2 AA 2.1.2 No Keyboard Trap', privacy: 'ePrivacy / Dismissible Consent UI' },

  // graphql-trpc-security (ArcSchema) extensions
  'graphql-introspection-enabled-prod': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'graphql-missing-depth-or-complexity-limit': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / API Resilience' },

  // llm-agent-security (ArcGovernor) MCP extensions
  'mcp-tool-unvalidated-sink': { owasp: 'A03:2021 Injection / OWASP MCP05', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / AI Readiness' },
  'mcp-tool-prompt-poisoning-pattern': { owasp: 'A03:2021 Injection / OWASP MCP03', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / AI Readiness' },
  'mcp-unpinned-remote-endpoint': { owasp: 'A05:2021 Security Misconfiguration / OWASP MCP04', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / AI Readiness' },
  'mcp-tool-rug-pull-unpinned': { owasp: 'A08:2021 Software & Data Integrity / OWASP MCP04', soc2: 'CC8.1 Change Management', launch: 'Launch / AI Readiness' },
  'mcp-cross-server-tool-shadowing': { owasp: 'A03:2021 Injection / OWASP MCP03', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / AI Readiness' },
  'mcp-unguarded-destructive-tool': { owasp: 'A01:2021 Broken Access Control / OWASP MCP06', soc2: 'CC6.1 Logical Access', launch: 'Launch / AI Readiness' },
  'mcp-oauth-token-passthrough': { owasp: 'A07:2021 Auth Failures / OWASP MCP02', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', launch: 'Launch / AI Readiness' },
  'llm-agent-runaway-loop-or-drain': { owasp: 'A04:2021 Insecure Design / OWASP LLM10 Unbounded Consumption', soc2: 'CC7.1 System Monitoring', launch: 'Launch / AI Readiness' },

  // Wave E3: Revenue, Checkout & Launch Continuity
  'live-checkout-or-pricing-funnel-broken': { owasp: 'A04:2021 Insecure Design', launch: 'Launch / Revenue & Checkout Continuity', pci: 'PCI Req 6.2 Payment Flow Integrity', pciScope: 'all' },
  'broken-auth-or-checkout-return-url': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.6 Boundary Protection', launch: 'Launch / Revenue & Checkout Continuity' },
  'pr-accidental-noindex-or-bad-canonical': { launch: 'Launch / SEO & Organic Traffic Continuity' },

  // oauth-session-security (ArcLatch) extensions
  'oauth-wildcard-redirect-uri': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access' },
  'session-fixation-missing-regenerate': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access' },

  // semantic DOM preservation diff
  'semantic-dom-regression': { wcag: 'WCAG 2.2 AA 1.3.1 Info and Relationships', launch: 'Launch / UI Preservation' },

  // Launch-reality & Edge Ops checks
  'pwa-manifest-missing-credentials': { owasp: 'A07:2021 Auth Failures', launch: 'Mobile PWA Installability' },
  'live-pwa-manifest-auth-redirect': { owasp: 'A07:2021 Auth Failures', launch: 'Mobile PWA Installability' },
  'iac-placeholder-binding-id': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC8.1 Change Management', launch: 'Production Edge IaC' },
  'live-webhook-auth-redirect-trap': { owasp: 'A08:2021 Integrity Failures', soc2: 'CC6.6 Boundary Protection', launch: 'Zero-Trust Callback Routing' },
  'webhook-zero-trust-bypass-undocumented': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', launch: 'Zero-Trust Callback Routing' },
  'edge-optional-binding-no-fallback': { soc2: 'A1.2 Availability', launch: 'Edge Storage Resilience' },
  'mobile-url-input-blocks-bare-domain': { wcag: 'WCAG 2.2 AA Mobile Input UX', launch: 'Mobile Conversion UX' },

  // 2026 promoted blind spots (ArcCrucible, ArcDesktop, ArcVault, ArcCage, ArcHost)
  'js-template-sandbox-escape': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing' },
  'host-header-dns-rebinding': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'log-secret-leakage': { owasp: 'A09:2021 Security Logging & Monitoring Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 3.4 / 10.2 Log Redaction', pciScope: 'direct-only' },
  'vm2-sandbox-escape-usage': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing' },
  'dynamic-function-code-sink': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing' },
  'unsafe-template-compiler-sink': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 32 Security of Processing' },
  'untrusted-host-header-url': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'dns-rebinding-unguarded-local-server': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'spoofable-ip-header-trust': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'unbounded-response-stream-and-callback-ordering': { owasp: 'A04:2021 Insecure Design', soc2: 'A1.2 Availability' },
  'promise-all-batch-wipeout': { owasp: 'A04:2021 Insecure Design', soc2: 'A1.2 Availability' },
  'symlink-webroot-escape': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },
  'url-userinfo-credential-or-bypass': { owasp: 'A10:2021 Server-Side Request Forgery', soc2: 'CC6.6 Boundary Protection' },
  'fake-verified-test-stub': { soc2: 'CC8.1 Change Management', launch: 'Launch / Anti-False-Green Test Integrity' },
  'lockless-state-file-race': { owasp: 'A04:2021 Insecure Design', soc2: 'A1.2 Availability' },

  // Edge teaser / instant scan checks
  'edge-https-transport': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', pci: 'PCI Req 4.2.1 HTTPS Transport', pciScope: 'all' },
  'edge-csp-header': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 Edge CSP Enforcement', pciScope: 'embedded-or-direct' },
  'edge-hsts-header': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.7 Transmission Security', pci: 'PCI Req 4.2.1 HSTS Transport', pciScope: 'all' },
  'edge-clickjacking-guard': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'edge-nosniff-and-referrer': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'edge-coop-corp-isolation': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'edge-security-headers': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'edge-client-bundle-secrets': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 3.5 Secret & Key Protection', pciScope: 'all' },
  'edge-browser-ai-api-call': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access' },
  'edge-dotfile-exposure': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'edge-legal-policy-links': { launch: 'Launch / Pre-Stripe & Legal Readiness' },
  'edge-robots-ai-crawlers': { launch: 'AI Crawler & GEO Readiness' },
  'edge-llms-txt-readiness': { launch: 'AI Crawler & GEO Readiness' },
  'edge-structured-data-og': { launch: 'SEO & Social Launch Metadata' },
  'edge-security-txt-contact': { soc2: 'CC7.3 Security Disclosure', launch: 'Security Disclosure' },

  // Wave B: GitHub Actions CI/CD Security (ArcPipeline)
  'github-actions-unpinned-sha': { owasp: 'A08:2021 Software and Data Integrity Failures', soc2: 'CC8.1 Change Management' },
  'github-actions-missing-permissions': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access' },
  'github-actions-script-injection': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'ci-checkout-timeout-and-dockerfile-digest': { owasp: 'A08:2021 Software and Data Integrity Failures', soc2: 'CC8.1 Change Management' },

  // Wave B: Vibe-Coded Structural & Modern Framework Pack (ArcFrame)
  'orm-n-plus-one-loop': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Database Scalability' },
  'non-atomic-balance-race': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection' },
  'mutation-missing-idempotency': { owasp: 'A04:2021 Insecure Design', soc2: 'CC7.1 System Monitoring' },
  'react-ssr-hydration-or-effect-race': { launch: 'Launch / SSR Hydration & Lifecycle Stability' },
  'modern-framework-security-gap': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },

  // Wave F0: Promoted Audit-Exchange Upgrades & Universal Detectors
  'child-useeffect-unmount-clobbers-layout-policy': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / React Lifecycle Policy Integrity' },
  'lazy-route-policy-deferral-and-param-fail-open': { owasp: 'A01:2021 Broken Access Control', launch: 'Launch / SPA Route Policy Enforcement' },
  'unguarded-browser-feature-detect-getter': { launch: 'Launch / Hardened Browser Resilience' },
  'conditional-aria-live-mount': { wcag: 'WCAG 2.2 AA 4.1.3 Status Messages' },
  'js-smooth-scroll-reduced-motion': { wcag: 'WCAG 2.2 AA 2.3.3 Animation from Interactions' },
  'unchecked-clipboard-copy-feedback': { launch: 'Launch / Interactive UX Truthfulness' },
  'api-error-missing-no-store-header': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection' },
  'collapsed-download-error-feedback': { launch: 'Launch / Resilient Download Error UX' },
  'fetch-json-unchecked-response': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / HTTP Response Integrity' },
  'url-restriction-flag-case-or-search-bypass': { owasp: 'A01:2021 Broken Access Control', launch: 'Launch / Client Routing & URL Integrity' },
  'reserved-healthz-path': { launch: 'Launch / Managed Cloud Routing Compatibility' },
  'api-html-404-fallback': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC7.1 System Monitoring' },
  'live-api-html-404-fallback': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC7.1 System Monitoring' },
  'persistent-aria-live-region-and-print-chrome': { wcag: 'WCAG 2.2 AA 4.1.3 Status Messages & Print Usability' },
  'forced-colors-and-reduced-motion-audit': { wcag: 'WCAG 2.2 AA 1.4.11 Non-text Contrast & 2.3.3 Motion' },
  'secondary-tab-and-svg-touch-target-floor': { wcag: 'WCAG 2.2 AA 2.5.8 Target Size (44px mobile floor)' },
  'web-audio-autoplay-and-concurrency-safety': { wcag: 'WCAG 2.2 AA 1.4.2 Audio Control', launch: 'Launch / Web Audio Stability' },

  // Wave G: ArcContext v2, Schema RLS Drift & CSP3 Nonce Reuse
  'middleware-matcher-bypass': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'security-theater-stub': { owasp: 'A07:2021 Auth Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'schema-rls-operation-drift': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 7.2 Access Control', pciScope: 'direct-only' },
  'csp-static-nonce-reuse': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', pci: 'PCI Req 6.4.3 / 11.6.1 Payment Page Script Integrity', pciScope: 'embedded-or-direct' },

  // Wave H: Cross-Layer Schema/RSC/ORM Depth, Taint-Lite & Active Proof Fusion
  'silent-pii-credential-overfetch': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 3.4 Data Exposure', pciScope: 'direct-only' },
  'schema-tenant-scope-omitted': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 7.2 Access Control', pciScope: 'direct-only' },
  'rsc-closure-capture-leak': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Secret Management', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 3.5 Key Management', pciScope: 'direct-only' },
  'rsc-flight-secret-or-pii-leak': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Secret Management', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 3.4 Data Exposure', pciScope: 'embedded-or-direct' },

  // Wave I: Agentic Chains (ForgeOverlord v2) & FastAPI/Pydantic Parity
  'agent-toxic-dataflow-chain': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'agent-llm-tenant-id-confusion': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 7.2 Access Control', pciScope: 'direct-only' },
  'python-agent-toxic-dataflow': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'python-llm-tenant-id-confusion': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing', pci: 'PCI Req 7.2 Access Control', pciScope: 'direct-only' },

  // Wave J.2: Reality-Check Graduated Detectors (6 bug classes -> 274 total)
  'claim-vs-runtime-subprocessor-contradiction': { owasp: 'A05:2021 Security Misconfiguration', gdpr: 'Art. 13/14 Transparency & Subprocessor Disclosure', privacy: 'Privacy / Subprocessor Claim Honesty', launch: 'Launch / Privacy Claim Integrity' },
  'live-security-claim-header-drift': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'CC6.6 Boundary Protection', gdpr: 'Art. 13/14 Transparency & Cookie Honesty', privacy: 'Privacy / Security Claim Parity', launch: 'Launch / Security Claim Integrity' },
  'stealth-subprocessor-claim-contradiction': { owasp: 'A05:2021 Security Misconfiguration', gdpr: 'Art. 13/14 Transparency & Subprocessor Disclosure', privacy: 'Privacy / Subprocessor Claim Honesty', launch: 'Launch / Privacy Claim Integrity' },
  'ui-stub-cta-or-fake-backend': { launch: 'Launch / Interactive CTA & Backend Integrity' },
  'mobile-workspace-fold-starvation': { wcag: 'WCAG 2.2 AA 1.4.10 Reflow', launch: 'Launch / Mobile Workspace Usability' },
  'mobile-desktop-interaction-hint': { wcag: 'WCAG 2.2 AA 2.5.1 Pointer Gestures', launch: 'Launch / Mobile Touch UX' },
  'locale-toggle-header-desync': { wcag: 'WCAG 2.2 AA 3.1.1 Language of Page', launch: 'Launch / Internationalization Parity' },
  'primary-cta-aborted-or-failed-post': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Primary CTA & API Reliability' },

  // Tier S security upgrades (290 -> 295 bug classes)
  'localhost-bridge-missing-origin-rejection': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'unpinned-action-in-exported-template': { owasp: 'A08:2021 Software & Data Integrity', soc2: 'CC8.1 Change Management' },
  'upload-decompression-bomb-uncapped': { owasp: 'A04:2021 Insecure Design', soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Resilience' },
  'archive-extract-path-escape': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'weak-crypto-key-or-tls-minimum': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // Approval Hub Tier 1 Slam Dunks (295 -> 299 bug classes)
  'unvalidated-open-redirect': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'checkout-plan-idor': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', pci: 'PCI Req 6.2 Payment Flow Integrity', pciScope: 'all' },
  'api-response-secret-egress': { owasp: 'A02:2021 Cryptographic Failures', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },
  'unchecked-db-mutation-error': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Resilience' },

  // Live Runtime & UX Hardening (299 -> 301 bug classes)
  'live-rendered-placeholder-text': { launch: 'Launch / Live UI Data Integrity' },
  'live-unexplained-disabled-button': { wcag: 'WCAG 2.2 AA 3.3.2 Labels or Instructions', launch: 'Launch / Interactive Control Clarity' },

  // Option 1 Bridge Promotion Batch (301 -> 305 bug classes)
  'unicode-confusable-safety-bypass': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'missing-validation': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'http-handler-sync-subprocess-block': { soc2: 'A1.2 Availability & Resilience', launch: 'Launch / Runtime Resilience' },
  'unauthenticated-sibling-status-route': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.1 Logical Access', gdpr: 'Art. 32 Security of Processing' },

  // WeldBench 9-Gem Promotion Batch (305 -> 314 bug classes)
  'symlink-junction-root-escape': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'prototype-pollution-and-instance-hijack': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' },
  'object-prototype-collision-bypass': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.6 Boundary Protection' },
  'redos-quadratic-regex': { owasp: 'A05:2021 Security Misconfiguration', soc2: 'A1.2 Availability & Resilience', launch: 'Launch / Runtime Resilience' },
  'exec-argv-eval-fork-loop': { owasp: 'A03:2021 Injection', soc2: 'A1.2 Availability & Resilience' },
  'url-normalization-userinfo-drop-and-scheme-confusion': { owasp: 'A01:2021 Broken Access Control', soc2: 'CC6.6 Boundary Protection' },
  'feature-flag-bypass': { owasp: 'A04:2021 Insecure Design', soc2: 'CC6.1 Logical Access' },
  'stateful-global-regexp-lastindex': { soc2: 'CC7.1 System Monitoring', launch: 'Launch / Runtime Resilience' },
  'ansi-control-char-injection': { owasp: 'A03:2021 Injection', soc2: 'CC6.6 Boundary Protection' }
};

export function getComplianceMapping(bugClass: string): ComplianceControl {
  return COMPLIANCE_MAP[bugClass] ?? {};
}

export function formatComplianceTags(bugClass: string): string[] {
  const c = getComplianceMapping(bugClass);
  const tags: string[] = [];
  if (c.owasp) tags.push(c.owasp);
  if (c.soc2) tags.push(`SOC2 ${c.soc2}`);
  if (c.gdpr) tags.push(`GDPR ${c.gdpr}`);
  if (c.wcag) tags.push(c.wcag);
  if (c.launch) tags.push(c.launch);
  if (c.pci) tags.push(c.pci);
  if (c.privacy) tags.push(c.privacy);
  return tags;
}

export type ComplianceFrameworkName =
  | 'OWASP Top 10'
  | 'SOC 2'
  | 'GDPR Art. 32'
  | 'WCAG 2.2 AA'
  | 'Launch / AI Readiness'
  | 'PCI DSS v4.0.1'
  | 'Privacy & Cookie Consent';

export interface FrameworkSummaryRow {
  framework: ComplianceFrameworkName;
  controlsChecked: number;
  controlsClean: number;
  openFindings: number;
  status: ComplianceStatus;
  scopeReason?: string;
  attestationRequired?: boolean;
}

function pciControlAppliesToMode(
  controlScope: PciScopeTier | undefined,
  paymentMode: 'none' | 'hosted-redirect' | 'embedded-elements' | 'direct-card-form'
): boolean {
  if (paymentMode === 'none') return false;
  const scope = controlScope ?? 'all';
  if (paymentMode === 'hosted-redirect') {
    // PCI SSC FAQ 1588: full redirect (e.g. buy.stripe.com) is exempt from Req 6.4.3 / 11.6.1 client script checks
    return scope === 'all';
  }
  if (paymentMode === 'embedded-elements') {
    return scope === 'all' || scope === 'embedded-or-direct';
  }
  return true;
}

export function summarizeCompliance(report: AuditReport): FrameworkSummaryRow[] {
  const surface = report.surfaceProfile;
  const coreFrameworks: ComplianceFrameworkName[] = [
    'OWASP Top 10',
    'SOC 2',
    'GDPR Art. 32',
    'WCAG 2.2 AA',
    'Launch / AI Readiness'
  ];

  const buckets: Record<
    ComplianceFrameworkName,
    { checked: Set<string>; failed: Set<string>; hits: number }
  > = {
    'OWASP Top 10': { checked: new Set(), failed: new Set(), hits: 0 },
    'SOC 2': { checked: new Set(), failed: new Set(), hits: 0 },
    'GDPR Art. 32': { checked: new Set(), failed: new Set(), hits: 0 },
    'WCAG 2.2 AA': { checked: new Set(), failed: new Set(), hits: 0 },
    'Launch / AI Readiness': { checked: new Set(), failed: new Set(), hits: 0 },
    'PCI DSS v4.0.1': { checked: new Set(), failed: new Set(), hits: 0 },
    'Privacy & Cookie Consent': { checked: new Set(), failed: new Set(), hits: 0 }
  };

  for (const cov of report.bugClassCoverage ?? []) {
    if (cov.status === 'SKIPPED') continue;
    const c = getComplianceMapping(cov.bugClass);
    const failed = cov.findingCount > 0 || cov.status === 'ERROR';
    if (c.owasp) {
      buckets['OWASP Top 10'].checked.add(cov.bugClass);
      if (failed) { buckets['OWASP Top 10'].failed.add(cov.bugClass); buckets['OWASP Top 10'].hits += cov.findingCount; }
    }
    if (c.soc2) {
      buckets['SOC 2'].checked.add(cov.bugClass);
      if (failed) { buckets['SOC 2'].failed.add(cov.bugClass); buckets['SOC 2'].hits += cov.findingCount; }
    }
    if (c.gdpr) {
      buckets['GDPR Art. 32'].checked.add(cov.bugClass);
      if (failed) { buckets['GDPR Art. 32'].failed.add(cov.bugClass); buckets['GDPR Art. 32'].hits += cov.findingCount; }
    }
    if (c.wcag) {
      buckets['WCAG 2.2 AA'].checked.add(cov.bugClass);
      if (failed) { buckets['WCAG 2.2 AA'].failed.add(cov.bugClass); buckets['WCAG 2.2 AA'].hits += cov.findingCount; }
    }
    if (c.launch) {
      buckets['Launch / AI Readiness'].checked.add(cov.bugClass);
      if (failed) { buckets['Launch / AI Readiness'].failed.add(cov.bugClass); buckets['Launch / AI Readiness'].hits += cov.findingCount; }
    }
    if (surface && c.pci && pciControlAppliesToMode(c.pciScope, surface.payments)) {
      buckets['PCI DSS v4.0.1'].checked.add(cov.bugClass);
      if (failed) { buckets['PCI DSS v4.0.1'].failed.add(cov.bugClass); buckets['PCI DSS v4.0.1'].hits += cov.findingCount; }
    }
    if (surface && c.privacy) {
      buckets['Privacy & Cookie Consent'].checked.add(cov.bugClass);
      if (failed) { buckets['Privacy & Cookie Consent'].failed.add(cov.bugClass); buckets['Privacy & Cookie Consent'].hits += cov.findingCount; }
    }
  }

  const rows: FrameworkSummaryRow[] = coreFrameworks.map((framework) => {
    const b = buckets[framework];
    if (
      framework === 'GDPR Art. 32' &&
      surface &&
      !surface.piiData &&
      !surface.authSession &&
      !surface.cookiesTracking &&
      b.hits === 0
    ) {
      return {
        framework,
        controlsChecked: b.checked.size,
        controlsClean: b.checked.size,
        openFindings: 0,
        status: 'NOT_APPLICABLE',
        scopeReason: 'Surface Not Detected — no PII collection, user accounts, or tracking cookies observed'
      };
    }

    const status: ComplianceStatus =
      b.checked.size === 0 ? 'SKIPPED' : b.failed.size === 0 ? 'PASS' : 'GAP_DETECTED';
    return {
      framework,
      controlsChecked: b.checked.size,
      controlsClean: b.checked.size - b.failed.size,
      openFindings: b.hits,
      status
    };
  });

  // Emit PCI DSS v4.0.1 and Privacy & Cookie Consent rows whenever surfaceProfile is present
  if (surface) {
    const pciBucket = buckets['PCI DSS v4.0.1'];
    if (surface.payments === 'none') {
      rows.push({
        framework: 'PCI DSS v4.0.1',
        controlsChecked: 0,
        controlsClean: 0,
        openFindings: 0,
        status: 'NOT_APPLICABLE',
        scopeReason: 'Surface Not Detected — no payment links, checkout embeds, or cardholder data flows observed'
      });
    } else {
      const pciReason =
        surface.payments === 'hosted-redirect'
          ? 'SAQ-A (Full Redirect) — Req 6.4.3 / 11.6.1 client-side script monitoring exempt per PCI SSC FAQ 1588; formal merchant attestation required'
          : surface.payments === 'embedded-elements'
            ? 'SAQ-A (Embedded Checkout) — SAQ A Rev 1 script & transport pre-checks evaluated; formal merchant attestation required'
            : 'SAQ A-EP / SAQ D — direct cardholder form detected; formal QSA/SAQ attestation required';
      rows.push({
        framework: 'PCI DSS v4.0.1',
        controlsChecked: pciBucket.checked.size,
        controlsClean: pciBucket.checked.size - pciBucket.failed.size,
        openFindings: pciBucket.hits,
        status: pciBucket.failed.size > 0 ? 'GAP_DETECTED' : 'MANUAL_ATTESTATION_REQUIRED',
        scopeReason: pciReason,
        attestationRequired: true
      });
    }

    const privBucket = buckets['Privacy & Cookie Consent'];
    if (!surface.cookiesTracking && privBucket.hits === 0) {
      rows.push({
        framework: 'Privacy & Cookie Consent',
        controlsChecked: privBucket.checked.size,
        controlsClean: privBucket.checked.size,
        openFindings: 0,
        status: 'NOT_APPLICABLE',
        scopeReason: 'Zero-cookie / zero-tracker surface — no Set-Cookie headers, trackers, or consent banners observed'
      });
    } else {
      const privStatus: ComplianceStatus =
        privBucket.checked.size === 0
          ? 'SKIPPED'
          : privBucket.failed.size === 0
            ? 'PASS'
            : 'GAP_DETECTED';
      rows.push({
        framework: 'Privacy & Cookie Consent',
        controlsChecked: privBucket.checked.size,
        controlsClean: privBucket.checked.size - privBucket.failed.size,
        openFindings: privBucket.hits,
        status: privStatus,
        ...(surface.cookiesTrackingEvidence.length > 0
          ? { scopeReason: `Active cookie/tracking signals (${surface.cookiesTrackingEvidence.slice(0, 2).join('; ')})` }
          : {})
      });
    }
  }

  return rows;
}
