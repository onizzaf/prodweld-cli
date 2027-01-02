/**
 * Pure, zero-Node-dependency mapping from ProdWeld bugClass IDs to semantic
 * defect families. Safe to import from Node CLI, Vite browser bundles, and
 * Cloudflare Workers/Pages Functions.
 */
export const BUG_CLASS_FAMILY_MAP: Readonly<Record<string, string>> = {
  // api-abuse-cors
  'cors-wildcard': 'cors-policy',
  'browser-llm-api-call': 'client-llm-api-call',
  'missing-api-rate-limit': 'rate-limiting',
  'idor-missing-owner-scope': 'authorization-idor',

  // api-framework-security
  'command-injection-shell-exec': 'command-injection',
  'path-traversal-fs-sink': 'path-traversal',
  'graphql-introspection-or-depth-unbounded': 'graphql-hardening',
  'unprotected-trpc-or-cron-endpoint': 'api-auth-guard',

  // artifact-sync
  'robots-sitemap-mismatch': 'seo-metadata',
  'sitemap-public-page-drift': 'seo-metadata',
  'security-txt-expired-or-broken': 'security-disclosure',
  'pr-accidental-noindex-or-bad-canonical': 'seo-metadata',

  // auth-crypto
  'jwt-unverified-decode': 'jwt-validation',
  'weak-password-hashing': 'password-cryptography',
  'client-token-localstorage': 'token-storage',
  'non-constant-time-secret-compare': 'timing-safe-compare',
  'fail-open-missing-secret-default': 'auth-configuration',

  // billing-webhook-replay
  'webhook-replay-timestamp-unguarded': 'webhook-verification',
  'stripe-checkout-unverified-payment-status': 'billing-integrity',
  'stripe-subscription-lifecycle-gap': 'billing-integrity',
  'stripe-billing-portal-or-cancel-idor': 'authorization-idor',
  'webhook-zero-trust-bypass-undocumented': 'zero-trust-callback-routing',

  // db-migration-safety
  'migration-unsafe-table-lock-ddl': 'database-migration-safety',
  'migration-destructive-column-or-schema-drop': 'database-migration-safety',
  'orm-destructive-reset-in-ci-or-script': 'database-migration-safety',
  'db-backup-and-connection-safety-gap': 'database-transport-security',

  // false-green
  'false-green-test': 'test-integrity',
  'skipped-test-suite': 'test-integrity',
  'masked-ci-failure': 'ci-gate-integrity',
  'vacuous-source-substring-test': 'test-integrity',
  'fake-verified-test-stub': 'test-integrity',

  // graphql-trpc-security
  'graphql-batching-or-csrf-unprotected': 'graphql-hardening',
  'graphql-resolver-missing-auth-guard': 'api-auth-guard',
  'trpc-missing-input-validation-or-idor': 'api-input-validation',

  // hygiene
  'xss-sink': 'xss-injection',
  'unsafe-external-link': 'reverse-tabnabbing',
  'ai-scaffold-leftover': 'code-hygiene',
  'missing-gitignore': 'ci-portability',

  // infra-config
  'docker-root-or-secret-arg': 'container-hardening',
  'nextjs-unsafe-config': 'framework-security-config',
  'vite-config-raw-process-env': 'build-env-hygiene',
  'destructive-db-migration-unprotected': 'database-migration-safety',
  'iac-placeholder-binding-id': 'iac-placeholder-config',
  'edge-optional-binding-no-fallback': 'edge-binding-resilience',

  // injection-and-upload
  'sql-raw-query-interpolation': 'sql-injection',
  'ssrf-unvalidated-fetch': 'ssrf-protection',
  'open-redirect-unvalidated': 'open-redirect',
  'mass-assignment-orm-write': 'mass-assignment',
  'unsafe-file-upload-handling': 'file-upload-security',

  // llm-agent-security
  'llm-unbounded-token-cost': 'rate-limiting',
  'llm-rag-missing-tenant-filter': 'tenant-isolation',
  'llm-unsafe-tool-execution': 'command-injection',

  // oauth-session-security
  'oauth-missing-state-or-pkce': 'oauth-security',
  'oauth-unverified-email-account-takeover': 'oauth-security',
  'jwt-missing-expiration-or-alg-pinning': 'jwt-validation',
  'session-cookie-unsafe-options': 'session-security',

  // python-backend
  'python-cors-wildcard-or-debug': 'cors-policy',
  'python-code-injection-sink': 'code-injection',
  'python-unpinned-deps': 'dependency-pinning',

  // secrets
  'secret-exposure': 'secret-exposure',
  'committed-env': 'secret-exposure',
  'client-bundle-secret-leak': 'secret-exposure',
  'git-history-secret': 'secret-exposure',

  // stripe-auth
  'unverified-stripe-webhook': 'webhook-verification',
  'insecure-auth-config': 'auth-configuration',
  'tls-verification-disabled': 'tls-verification',
  'client-controlled-price-amount': 'billing-integrity',
  'webhook-missing-idempotency': 'webhook-verification',
  'webhook-parsed-json-before-verify': 'webhook-verification',

  // supabase-firebase-rules
  'missing-rls': 'database-access-control',
  'open-firestore-rules': 'database-access-control',
  'client-service-role-key': 'secret-exposure',
  'supabase-public-storage-bucket': 'storage-access-control',
  'nextjs-unprotected-server-action': 'api-auth-guard',

  // dependencies
  'missing-lockfile': 'ci-portability',
  'unpinned-dependency': 'ci-portability',
  'missing-ci-gate': 'ci-portability',
  'known-dependency-cve': 'dependency-vulnerability',

  // semgrep
  'semgrep-sast-finding': 'static-security-analysis',

  // supply-chain-hygiene
  'risky-install-lifecycle-script': 'supply-chain-security',
  'unpinned-git-or-url-dependency': 'supply-chain-security',
  'hallucinated-dependency-package': 'supply-chain-security',

  // a11y
  'missing-document-lang': 'accessibility-wcag',
  'missing-landmark': 'accessibility-wcag',
  'missing-alt-text': 'accessibility-wcag',
  'unlabeled-control': 'accessibility-wcag',
  'heading-hierarchy-skip': 'accessibility-wcag',
  'missing-skip-link': 'accessibility-wcag',
  'a11y-color-contrast': 'accessibility-wcag',
  'a11y-axe-violation': 'accessibility-wcag',

  // auth-flows
  'auth-flow-failure': 'auth-flow-reliability',

  // domain-email-auth
  'mixed-content-asset': 'transport-security',
  'missing-email-auth': 'email-authentication',
  'expiring-tls-cert': 'tls-certificate',
  'unaligned-outbound-email-auth': 'email-authentication',

  // interaction-resilience
  'dead-or-cosmetic-control': 'broken-ui-control',
  'noop-playback-or-canvas-control': 'broken-playback-control',
  'popover-escape-focus-strand': 'keyboard-focus-management',
  'guest-dom-secret-or-pii-leak': 'dom-pii-leak',
  'keyboard-or-live-region-gap': 'broken-ui-control',
  'history-or-doubleclick-instability': 'broken-ui-control',
  'spa-memory-or-cpu-budget-regression': 'runtime-performance-budget',
  'mobile-url-input-blocks-bare-domain': 'mobile-form-usability',

  // launch-exposure
  'exposed-env-or-git': 'sensitive-endpoint-exposure',
  'exposed-source-map': 'sensitive-endpoint-exposure',
  'missing-social-og': 'seo-metadata',
  'robots-blocks-indexing': 'seo-metadata',
  'missing-llms-txt': 'seo-metadata',
  'llms-txt-robots-contradiction': 'seo-metadata',
  'broken-nested-404-assets': 'routing-asset-integrity',
  'empty-spa-crawl-shell': 'seo-metadata',

  // live-bundle-api-probe
  'live-bundle-secret-leak': 'secret-exposure',
  'live-cors-origin-reflection': 'cors-policy',
  'live-exposed-api-docs-or-admin': 'sensitive-endpoint-exposure',
  'live-pwa-manifest-auth-redirect': 'pwa-manifest-credentials',
  'live-webhook-auth-redirect-trap': 'zero-trust-callback-routing',

  // payment-readiness
  'missing-legal-policy-pages': 'payment-compliance',
  'missing-refund-policy': 'payment-compliance',
  'csp-blocks-payment-checkout': 'checkout-csp-compatibility',
  'corp-blocks-public-embed': 'cross-origin-resource-policy',
  'live-checkout-or-pricing-funnel-broken': 'billing-integrity',
  'broken-auth-or-checkout-return-url': 'oauth-redirect-validation',

  // responsive
  'horizontal-overflow': 'responsive-layout',
  'undersized-tap-target': 'accessibility-touch-target',
  'dom-or-svg-geometry-collision': 'svg-layout-overlap',
  'mobile-sticky-header-occlusion': 'responsive-layout',
  'initial-load-scroll-hijack': 'scroll-behavior',
  'mobile-stateful-control-label-hidden': 'mobile-state-visibility',
  'mobile-keyboard-occludes-primary-cta': 'mobile-form-usability',

  // runtime-errors
  'console-error': 'console-warnings',
  'uncaught-exception': 'console-warnings',
  'failed-network-request': 'network-reliability',
  'broken-image': 'asset-integrity',

  // security-perf
  'missing-security-headers': 'security-headers',
  'weak-csp-policy': 'csp-inline-script',
  'missing-hsts': 'security-headers',
  'insecure-cookie-flags': 'security-headers',
  'missing-seo-meta': 'seo-metadata',
  'oversized-asset': 'asset-payload-budget',
  'slow-page-load': 'page-load-performance',
  'poor-core-web-vitals': 'core-web-vitals',
  'missing-or-invalid-sri': 'security-headers',
  'unsafe-inline-script-or-csp-drift': 'csp-inline-script',
  'unexpected-third-party-request': 'third-party-privacy',
  'excessive-initial-payload': 'asset-payload-budget',
  'live-deprecated-permissions-policy-header': 'permissions-policy-deprecation',
  'live-meta-csp-ignored-directive': 'csp-meta-ignored-directive',
  'live-deprecated-report-to-header': 'web-platform-deprecation',

  // Wave 1 promoted gaps & deprecation registry
  'deprecated-permissions-policy-directive': 'permissions-policy-deprecation',
  'crlf-lf-manifest-hash-drift': 'cross-os-determinism',
  'build-env-leaking-into-unit-tests': 'test-env-isolation',
  'hash-router-root-query-drop': 'client-routing-integrity',
  'unstyled-disabled-button': 'accessibility-disabled-state',
  'auditor-negative-mutation-self-test': 'auditor-mutation-integrity',
  'deprecated-http-header-or-csp': 'web-platform-deprecation',
  'deprecated-browser-api': 'web-platform-deprecation',
  'meta-csp-ignored-directive': 'csp-meta-ignored-directive',

  // Wave 2 invariant fuzzer (WeldChaos)
  'fuzz-uncaught-runtime-crash': 'invariant-fuzz-stability',
  'fuzz-unexpected-third-party-request': 'third-party-privacy',
  'fuzz-csp-violation': 'csp-inline-script',
  'fuzz-resource-leak-growth': 'runtime-performance-budget',
  'fuzz-auth-boundary-leak': 'authorization-idor',

  // Phase 3 Track 3B consumer auditors
  // pwa-service-worker (WeldPWA)
  'sw-caches-sensitive-api-or-token': 'service-worker-cache-boundary',
  'pwa-incomplete-manifest-or-icons': 'pwa-manifest-integrity',
  'pwa-missing-mobile-viewport-meta': 'responsive-layout',
  'pwa-manifest-missing-credentials': 'pwa-manifest-credentials',

  // desktop-companion-security (ArcDesktop)
  'electron-insecure-webpreferences': 'electron-sandbox-hardening',
  'electron-unvalidated-ipc-or-shell': 'electron-ipc-validation',
  'local-server-non-loopback-bind': 'local-companion-exposure',
  'local-server-missing-host-or-token-guard': 'local-companion-auth',

  // postmessage-origin (ArcSignal)
  'postmessage-missing-origin-check': 'postmessage-origin-validation',
  'postmessage-wildcard-secret-leak': 'postmessage-origin-validation',
  'broadcast-channel-unvalidated-action': 'cross-context-messaging',

  // websocket-security (ArcSocket)
  'websocket-missing-origin-check': 'websocket-origin-validation',
  'websocket-unauthenticated-connection': 'websocket-auth-guard',
  'websocket-missing-payload-limit': 'websocket-dos-protection',

  // edge-cache-and-resilience (ArcBuffer)
  'edge-cache-auth-leak': 'edge-cache-control',
  'outbound-fetch-missing-timeout': 'outbound-request-timeout',
  'csv-formula-injection': 'csv-injection',

  // iac-cloud-exposure (ArcBastion)
  'iac-public-ingress-or-bucket': 'iac-public-exposure',
  'k8s-privileged-container': 'kubernetes-pod-security',
  'iac-hardcoded-wildcard-iam': 'iac-least-privilege-iam',

  // media-export-pipeline (WeldMedia)
  'unsafe-media-command-interpolation': 'command-injection',
  'unbounded-media-process-spawn': 'resource-exhaustion-timeout',
  'unclosed-media-browser-or-stream': 'resource-handle-leak',
  'unverified-pdf-export-pipeline': 'document-export-integrity',

  // injection-and-upload (ArcCrucible) extension
  'path-prefix-traversal': 'path-traversal',
  'js-template-sandbox-escape': 'sandbox-escape',

  // secrets (ArcVault) extension
  'log-secret-leakage': 'log-secret-exposure',

  // desktop-companion-security (ArcDesktop) extension
  'local-server-token-or-export-leak': 'local-companion-auth',
  'host-header-dns-rebinding': 'host-header-rebinding',

  // file-parsing-prototype (ArcParse)
  'zip-slip-archive-extraction': 'path-traversal',
  'prototype-pollution-unsafe-merge': 'prototype-pollution',
  'xml-xxe-external-entity': 'xml-external-entity',
  'redos-catastrophic-regex': 'redos-regex',

  // browser-extension-security (ArcChrome)
  'mv3-overbroad-host-permissions': 'extension-least-privilege',
  'mv3-wildcard-externally-connectable': 'extension-origin-boundary',
  'mv3-content-script-unsafe-dom': 'xss-dom-sink',
  'mv3-weak-extension-csp': 'csp-inline-script',

  // rich-media-canvas (WeldCanvas)
  'video-missing-captions-track': 'accessibility-media-captions',
  'media-autoplay-unmuted': 'accessibility-audio-control',
  'missing-reduced-motion-guard': 'accessibility-reduced-motion',
  'canvas-or-svg-missing-accessible-name': 'accessibility-non-text-name',

  // privacy-consent (WeldConsent)
  'pre-consent-tracker-firing': 'third-party-privacy',
  'pii-in-url-query-string': 'pii-url-exposure',
  'uncloseable-modal-or-cookie-trap': 'accessibility-keyboard-trap',

  // graphql-trpc-security (ArcSchema) extensions
  'graphql-introspection-enabled-prod': 'graphql-schema-exposure',
  'graphql-missing-depth-or-complexity-limit': 'graphql-dos-protection',

  // llm-agent-security (ArcGovernor) MCP extensions
  'mcp-tool-unvalidated-sink': 'mcp-tool-safety',
  'mcp-tool-prompt-poisoning-pattern': 'mcp-prompt-poisoning',
  'mcp-unpinned-remote-endpoint': 'mcp-transport-pinning',
  'mcp-tool-rug-pull-unpinned': 'mcp-transport-pinning',
  'mcp-cross-server-tool-shadowing': 'mcp-prompt-poisoning',
  'mcp-unguarded-destructive-tool': 'mcp-tool-safety',
  'mcp-oauth-token-passthrough': 'mcp-token-passthrough',
  'llm-agent-runaway-loop-or-drain': 'rate-limiting',

  // oauth-session-security (ArcLatch) extensions
  'oauth-wildcard-redirect-uri': 'oauth-redirect-validation',
  'session-fixation-missing-regenerate': 'session-fixation-protection',

  // js-sandbox-template (ArcCage)
  'vm2-sandbox-escape-usage': 'sandbox-escape',
  'dynamic-function-code-sink': 'code-injection',
  'unsafe-template-compiler-sink': 'template-injection',

  // host-header-rebinding (ArcHost)
  'untrusted-host-header-url': 'host-header-rebinding',
  'dns-rebinding-unguarded-local-server': 'host-header-rebinding',
  'spoofable-ip-header-trust': 'host-header-rebinding',
  'unbounded-response-stream-and-callback-ordering': 'edge-cache-and-resilience',
  'promise-all-batch-wipeout': 'edge-cache-and-resilience',
  'symlink-webroot-escape': 'path-traversal',
  'url-userinfo-credential-or-bypass': 'ssrf-protection',
  'lockless-state-file-race': 'transaction-race-condition',

  // semantic DOM preservation diff
  'semantic-dom-regression': 'semantic-dom-preservation',

  // Wave 3 promoted P0/P1 audit-exchange gaps (elementary-math-audit)
  'blind-comma-strip-numeric-parser': 'numeric-input-locale-integrity',
  'unguarded-prefix-parseint-input': 'numeric-input-validation',
  'unvalidated-200-binary-download': 'api-response-content-validation',
  'api-middleware-html-error-leak': 'server-error-hygiene',
  'portal-modal-useeffect-webkit-race': 'modal-lifecycle-webkit-race',
  'lazy-chunk-missing-transient-retry': 'lazy-chunk-resilience',
  'unvalidated-generative-output-safety': 'generative-output-validation',
  'rate-limiter-quadratic-eviction-dos': 'rate-limit-dos-resilience',
  'virtual-keypad-separator-or-fallback-shadow': 'virtual-keypad-input-contract',
  'incomplete-edge-header-canary-paths': 'edge-header-canary-coverage',
  'canary-silent-subpath-strip': 'live-canary-url-integrity',
  'canary-frame-ancestors-wildcard-clickjacking': 'live-csp-policy-strength',
  'canary-static-html-misses-dynamic-third-party': 'live-third-party-runtime-detection',
  'canary-antibot-interstitial-false-signal': 'live-canary-antibot-classification',
  'narrow-regex-parseint-static-audit': 'auditor-regex-coverage',

  // Wave B: GitHub Actions CI/CD Security (ArcPipeline)
  'github-actions-unpinned-sha': 'ci-workflow-security',
  'github-actions-missing-permissions': 'ci-workflow-security',
  'github-actions-script-injection': 'ci-script-injection',
  'ci-checkout-timeout-and-dockerfile-digest': 'supply-chain-ci-hardening',

  // Wave B: Vibe-Coded Structural & Modern Framework Pack (ArcFrame)
  'orm-n-plus-one-loop': 'orm-query-performance',
  'non-atomic-balance-race': 'transaction-race-condition',
  'mutation-missing-idempotency': 'mutation-idempotency',
  'react-ssr-hydration-or-effect-race': 'react-ssr-lifecycle',
  'modern-framework-security-gap': 'modern-framework-security',

  // Wave F0: Promoted Audit-Exchange Upgrades & Universal Detectors
  'child-useeffect-unmount-clobbers-layout-policy': 'react-effect-lifecycle-race',
  'lazy-route-policy-deferral-and-param-fail-open': 'spa-route-policy-enforcement',
  'unguarded-browser-feature-detect-getter': 'restricted-browser-api-resilience',
  'conditional-aria-live-mount': 'accessibility-live-regions-print',
  'js-smooth-scroll-reduced-motion': 'accessibility-reduced-motion',
  'unchecked-clipboard-copy-feedback': 'broken-ui-control',
  'api-error-missing-no-store-header': 'api-error-cache-control',
  'collapsed-download-error-feedback': 'resilient-error-feedback',
  'fetch-json-unchecked-response': 'api-response-content-validation',
  'url-restriction-flag-case-or-search-bypass': 'url-policy-enforcement',
  'reserved-healthz-path': 'framework-security-config',
  'api-html-404-fallback': 'server-error-hygiene',
  'live-api-html-404-fallback': 'server-error-hygiene',
  'persistent-aria-live-region-and-print-chrome': 'accessibility-live-regions-print',
  'forced-colors-and-reduced-motion-audit': 'accessibility-forced-colors-motion',
  'secondary-tab-and-svg-touch-target-floor': 'mobile-touch-target-coverage',
  'web-audio-autoplay-and-concurrency-safety': 'web-audio-resilience',

  // Wave G: ArcContext v2, Schema RLS Drift & CSP3 Nonce Reuse
  'middleware-matcher-bypass': 'api-auth-guard',
  'security-theater-stub': 'api-auth-guard',
  'schema-rls-operation-drift': 'database-access-control',
  'csp-static-nonce-reuse': 'csp-inline-script',

  // Wave H: Cross-Layer Schema/RSC/ORM Depth, Taint-Lite & Active Proof Fusion
  'silent-pii-credential-overfetch': 'dom-pii-leak',
  'schema-tenant-scope-omitted': 'authorization-idor',
  'rsc-closure-capture-leak': 'secret-exposure',
  'rsc-flight-secret-or-pii-leak': 'dom-pii-leak',

  // Wave I: Agentic Chains (ForgeOverlord v2) & FastAPI/Pydantic Parity
  'agent-toxic-dataflow-chain': 'mcp-tool-safety',
  'agent-llm-tenant-id-confusion': 'mcp-tool-safety',
  'python-agent-toxic-dataflow': 'mcp-tool-safety',
  'python-llm-tenant-id-confusion': 'mcp-tool-safety',

  // Wave J.2: Reality-Check Graduated Detectors (6 bug classes -> 274 total)
  'claim-vs-runtime-subprocessor-contradiction': 'third-party-privacy',
  'live-security-claim-header-drift': 'third-party-privacy',
  'stealth-subprocessor-claim-contradiction': 'third-party-privacy',
  'ui-stub-cta-or-fake-backend': 'broken-ui-control',
  'mobile-workspace-fold-starvation': 'responsive-layout',
  'mobile-desktop-interaction-hint': 'mobile-form-usability',
  'locale-toggle-header-desync': 'broken-ui-control',
  'primary-cta-aborted-or-failed-post': 'network-reliability',

  // Cloud Edge instant scan bug classes (apps/cloud-app/functions/api/cloud/scans/edge.ts)
  'edge-https-transport': 'transport-security',
  'edge-csp-header': 'csp-inline-script',
  'edge-hsts-header': 'security-headers',
  'edge-clickjacking-guard': 'security-headers',
  'edge-nosniff-and-referrer': 'security-headers',
  'edge-coop-corp-isolation': 'cross-origin-resource-policy',
  'edge-security-headers': 'security-headers',
  'edge-client-bundle-secrets': 'secret-exposure',
  'edge-browser-ai-api-call': 'client-llm-api-call',
  'edge-dotfile-exposure': 'sensitive-endpoint-exposure',
  'edge-legal-policy-links': 'payment-compliance',
  'edge-robots-ai-crawlers': 'seo-metadata',
  'edge-llms-txt-readiness': 'seo-metadata',
  'edge-structured-data-og': 'seo-metadata',
  'edge-security-txt-contact': 'security-disclosure',

  // Tier S security upgrades (290 -> 295 bug classes)
  'localhost-bridge-missing-origin-rejection': 'local-companion-auth',
  'unpinned-action-in-exported-template': 'ci-workflow-security',
  'upload-decompression-bomb-uncapped': 'file-upload-security',
  'archive-extract-path-escape': 'path-traversal',
  'weak-crypto-key-or-tls-minimum': 'cryptography-strength',

  // Approval Hub Tier 1 Slam Dunks (295 -> 299 bug classes)
  'unvalidated-open-redirect': 'open-redirect',
  'checkout-plan-idor': 'authorization-idor',
  'api-response-secret-egress': 'secret-exposure',
  'unchecked-db-mutation-error': 'error-handling-resilience',

  // Live Runtime & UX Hardening (299 -> 301 bug classes)
  'live-rendered-placeholder-text': 'runtime-errors',
  'live-unexplained-disabled-button': 'a11y-control-clarity',

  // Option 1 Bridge Promotion Batch (301 -> 305 bug classes)
  'unicode-confusable-safety-bypass': 'input-normalization-bypass',
  'missing-validation': 'api-input-validation',
  'http-handler-sync-subprocess-block': 'event-loop-blocking-io',
  'unauthenticated-sibling-status-route': 'api-auth-guard',

  // WeldBench 9-Gem Promotion Batch (305 -> 314 bug classes)
  'symlink-junction-root-escape': 'path-traversal',
  'prototype-pollution-and-instance-hijack': 'prototype-pollution',
  'object-prototype-collision-bypass': 'prototype-pollution',
  'redos-quadratic-regex': 'redos-regex',
  'exec-argv-eval-fork-loop': 'command-injection',
  'url-normalization-userinfo-drop-and-scheme-confusion': 'ssrf-protection',
  'feature-flag-bypass': 'api-auth-guard',
  'stateful-global-regexp-lastindex': 'runtime-errors',
  'ansi-control-char-injection': 'input-normalization-bypass'
};
