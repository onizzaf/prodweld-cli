import fs from 'node:fs';
import path from 'node:path';
import { discoverAuditors } from '../registry/auditorLoader.js';
import type { ProdWeldAuditor } from '../types.js';
import type { ExchangeRuleCatalogEntry } from './schema.js';

import { BUG_CLASS_FAMILY_MAP } from './bugClassFamilyMap.js';

export { BUG_CLASS_FAMILY_MAP };

export type ExchangeRuleCategory =
  | 'security'
  | 'a11y'
  | 'seo'
  | 'performance'
  | 'reliability'
  | 'ci-hygiene'
  | 'privacy'
  | 'compliance';

export interface BuildRuleCatalogOptions {
  auditors?: readonly ProdWeldAuditor[];
  exchangeDir?: string;
}

const BUG_CLASS_CATEGORY_MAP: Readonly<Record<string, ExchangeRuleCategory>> = {
  // a11y
  'missing-document-lang': 'a11y',
  'missing-landmark': 'a11y',
  'missing-alt-text': 'a11y',
  'unlabeled-control': 'a11y',
  'heading-hierarchy-skip': 'a11y',
  'missing-skip-link': 'a11y',
  'a11y-color-contrast': 'a11y',
  'a11y-axe-violation': 'a11y',
  'horizontal-overflow': 'a11y',
  'undersized-tap-target': 'a11y',
  'dom-or-svg-geometry-collision': 'a11y',
  'mobile-sticky-header-occlusion': 'a11y',
  'mobile-stateful-control-label-hidden': 'a11y',
  'mobile-keyboard-occludes-primary-cta': 'a11y',
  'popover-escape-focus-strand': 'a11y',
  'initial-load-scroll-hijack': 'reliability',
  'pwa-missing-mobile-viewport-meta': 'a11y',
  'pwa-incomplete-manifest-or-icons': 'reliability',
  'pwa-manifest-missing-credentials': 'reliability',
  'live-pwa-manifest-auth-redirect': 'reliability',
  'iac-placeholder-binding-id': 'reliability',
  'edge-optional-binding-no-fallback': 'reliability',
  'live-webhook-auth-redirect-trap': 'reliability',
  'webhook-zero-trust-bypass-undocumented': 'security',
  'mobile-url-input-blocks-bare-domain': 'a11y',
  'outbound-fetch-missing-timeout': 'reliability',
  'keyboard-or-live-region-gap': 'a11y',
  'unstyled-disabled-button': 'a11y',
  'portal-modal-useeffect-webkit-race': 'a11y',
  'virtual-keypad-separator-or-fallback-shadow': 'a11y',
  'conditional-aria-live-mount': 'a11y',
  'js-smooth-scroll-reduced-motion': 'a11y',
  'persistent-aria-live-region-and-print-chrome': 'a11y',
  'forced-colors-and-reduced-motion-audit': 'a11y',
  'secondary-tab-and-svg-touch-target-floor': 'a11y',

  // seo
  'missing-seo-meta': 'seo',
  'missing-social-og': 'seo',
  'robots-blocks-indexing': 'seo',
  'missing-llms-txt': 'seo',
  'llms-txt-robots-contradiction': 'seo',
  'empty-spa-crawl-shell': 'seo',
  'robots-sitemap-mismatch': 'seo',
  'sitemap-public-page-drift': 'seo',
  'pr-accidental-noindex-or-bad-canonical': 'seo',

  // performance
  'oversized-asset': 'performance',
  'slow-page-load': 'performance',
  'poor-core-web-vitals': 'performance',
  'excessive-initial-payload': 'performance',
  'spa-memory-or-cpu-budget-regression': 'performance',
  'fuzz-resource-leak-growth': 'performance',

  // privacy
  'guest-dom-secret-or-pii-leak': 'privacy',
  'unexpected-third-party-request': 'privacy',
  'fuzz-unexpected-third-party-request': 'privacy',

  // compliance
  'missing-legal-policy-pages': 'compliance',
  'missing-refund-policy': 'compliance',
  'csp-blocks-payment-checkout': 'compliance',
  'live-checkout-or-pricing-funnel-broken': 'reliability',
  'broken-auth-or-checkout-return-url': 'security',
  'security-txt-expired-or-broken': 'compliance',

  // ci-hygiene
  'false-green-test': 'ci-hygiene',
  'skipped-test-suite': 'ci-hygiene',
  'masked-ci-failure': 'ci-hygiene',
  'vacuous-source-substring-test': 'ci-hygiene',
  'ai-scaffold-leftover': 'ci-hygiene',
  'missing-gitignore': 'ci-hygiene',
  'missing-lockfile': 'ci-hygiene',
  'unpinned-dependency': 'ci-hygiene',
  'missing-ci-gate': 'ci-hygiene',
  'python-unpinned-deps': 'ci-hygiene',
  'crlf-lf-manifest-hash-drift': 'ci-hygiene',
  'build-env-leaking-into-unit-tests': 'ci-hygiene',
  'auditor-negative-mutation-self-test': 'ci-hygiene',
  'narrow-regex-parseint-static-audit': 'ci-hygiene',

  // reliability
  'console-error': 'reliability',
  'uncaught-exception': 'reliability',
  'failed-network-request': 'reliability',
  'broken-image': 'reliability',
  'broken-nested-404-assets': 'reliability',
  'auth-flow-failure': 'reliability',
  'dead-or-cosmetic-control': 'reliability',
  'noop-playback-or-canvas-control': 'reliability',
  'history-or-doubleclick-instability': 'reliability',
  'corp-blocks-public-embed': 'reliability',
  'migration-unsafe-table-lock-ddl': 'reliability',
  'migration-destructive-column-or-schema-drop': 'reliability',
  'orm-destructive-reset-in-ci-or-script': 'reliability',
  'destructive-db-migration-unprotected': 'reliability',
  'stripe-subscription-lifecycle-gap': 'reliability',
  'webhook-missing-idempotency': 'reliability',
  'hash-router-root-query-drop': 'reliability',
  'deprecated-browser-api': 'reliability',
  'fuzz-uncaught-runtime-crash': 'reliability',
  'blind-comma-strip-numeric-parser': 'reliability',
  'unguarded-prefix-parseint-input': 'reliability',
  'unicode-confusable-safety-bypass': 'security',
  'missing-validation': 'security',
  'http-handler-sync-subprocess-block': 'reliability',
  'unauthenticated-sibling-status-route': 'security',
  'unvalidated-200-binary-download': 'reliability',
  'lazy-chunk-missing-transient-retry': 'reliability',
  'child-useeffect-unmount-clobbers-layout-policy': 'reliability',
  'lazy-route-policy-deferral-and-param-fail-open': 'reliability',
  'unguarded-browser-feature-detect-getter': 'reliability',
  'unchecked-clipboard-copy-feedback': 'reliability',
  'collapsed-download-error-feedback': 'reliability',
  'fetch-json-unchecked-response': 'reliability',
  'reserved-healthz-path': 'reliability',
  'api-html-404-fallback': 'reliability',
  'live-api-html-404-fallback': 'reliability',
  'web-audio-autoplay-and-concurrency-safety': 'reliability',
  'ci-checkout-timeout-and-dockerfile-digest': 'reliability',
  'canary-silent-subpath-strip': 'reliability',
  'canary-antibot-interstitial-false-signal': 'reliability',
  'unbounded-response-stream-and-callback-ordering': 'reliability',
  'promise-all-batch-wipeout': 'reliability',
  'lockless-state-file-race': 'reliability',
  'fake-verified-test-stub': 'reliability',
  'symlink-webroot-escape': 'security',
  'url-userinfo-credential-or-bypass': 'security',
  'ui-stub-cta-or-fake-backend': 'reliability',
  'canary-static-html-misses-dynamic-third-party': 'security',
  'live-security-claim-header-drift': 'privacy',
  'spoofable-ip-header-trust': 'security',
  'fail-open-missing-secret-default': 'security',
  'canary-frame-ancestors-wildcard-clickjacking': 'security',
  'live-rendered-placeholder-text': 'reliability',
  'live-unexplained-disabled-button': 'a11y',
  'symlink-junction-root-escape': 'security',
  'prototype-pollution-and-instance-hijack': 'security',
  'object-prototype-collision-bypass': 'security',
  'redos-quadratic-regex': 'security',
  'exec-argv-eval-fork-loop': 'security',
  'url-normalization-userinfo-drop-and-scheme-confusion': 'security',
  'feature-flag-bypass': 'security',
  'stateful-global-regexp-lastindex': 'reliability',
  'ansi-control-char-injection': 'security'
};

const BUG_CLASS_STATIC_ALIASES: Readonly<Record<string, readonly string[]>> = {
  'unsafe-inline-script-or-csp-drift': ['csp-unsafe-inline', 'inline-script-csp'],
  'meta-csp-ignored-directive': ['meta-csp-frame-ancestors', 'meta-csp-report-only'],
  'live-meta-csp-ignored-directive': ['live-meta-csp-frame-ancestors', 'live-meta-csp-report-only'],
  'live-deprecated-report-to-header': ['deprecated-report-to-header', 'reporting-api-v1-report-to'],
  'llms-txt-robots-contradiction': ['ai-search-crawler-contradiction', 'llms-robots-conflict'],
  'weak-csp-policy': ['content-security-policy-weak', 'csp-header-weak'],
  'missing-security-headers': ['http-security-headers', 'response-headers-missing'],
  'missing-hsts': ['strict-transport-security-missing', 'hsts-header'],
  'insecure-cookie-flags': ['cookie-security-flags', 'set-cookie-insecure'],
  'missing-or-invalid-sri': ['subresource-integrity', 'sri-missing'],
  'missing-api-rate-limit': ['api-rate-limit', 'rate-limit-missing'],
  'missing-seo-meta': ['meta-description-missing', 'seo-meta-tags'],
  'missing-social-og': ['open-graph-missing', 'og-meta-tags'],
  'robots-blocks-indexing': ['robots-noindex', 'crawl-blocked'],
  'undersized-tap-target': ['touch-target-size', 'tap-target-too-small'],
  'dom-or-svg-geometry-collision': ['svg-overlap', 'element-overlap'],
  'a11y-color-contrast': ['color-contrast', 'wcag-contrast'],
  'missing-document-lang': ['html-has-lang', 'document-lang'],
  'missing-alt-text': ['image-alt', 'img-alt-missing'],
  'console-error': ['browser-console-error', 'console-errors'],
  'uncaught-exception': ['pageerror', 'unhandled-runtime-error'],
  'dead-or-cosmetic-control': ['noop-button', 'dead-control'],
  'noop-playback-or-canvas-control': ['dead-play-button', 'frozen-canvas-control', 'autoplay-fail'],
  'popover-escape-focus-strand': ['disclosure-escape-focus-strand', 'popover-focus-loss'],
  'mobile-stateful-control-label-hidden': ['hidden-mobile-speed-label', 'unlabeled-mobile-toggle'],
  'missing-ci-gate': ['ci-workflow-missing', 'github-actions-missing'],
  'missing-lockfile': ['lockfile-missing', 'package-lock-missing'],
  'unpinned-dependency': ['floating-dependency-range'],
  'missing-gitignore': ['gitignore-missing'],
  'secret-exposure': ['hardcoded-secret', 'credential-leak'],
  'sql-raw-query-interpolation': ['sql-injection', 'sqli'],
  'command-injection-shell-exec': ['command-injection', 'os-command-injection'],
  'xss-sink': ['cross-site-scripting', 'dom-xss'],
  'sw-caches-sensitive-api-or-token': ['sw-cache-leak', 'service-worker-cache-poisoning'],
  'electron-insecure-webpreferences': ['electron-node-integration', 'electron-context-isolation'],
  'electron-unvalidated-ipc-or-shell': ['electron-ipc-injection', 'shell-openexternal-unvalidated'],
  'local-server-non-loopback-bind': ['bind-all-interfaces', 'wildcard-host-bind'],
  'postmessage-missing-origin-check': ['window-message-origin', 'cross-origin-postmessage'],
  'websocket-missing-origin-check': ['cswsh', 'ws-origin-check'],
  'websocket-unauthenticated-connection': ['ws-auth-missing', 'socketio-unauth'],
  'edge-cache-auth-leak': ['cache-control-public-auth', 'cdn-cache-deception'],
  'outbound-fetch-missing-timeout': ['fetch-no-timeout', 'missing-abort-signal'],
  'csv-formula-injection': ['formula-injection', 'spreadsheet-injection'],
  'iac-public-ingress-or-bucket': ['terraform-open-cidr', 'public-s3-bucket'],
  'k8s-privileged-container': ['kubernetes-privileged', 'pod-security-context'],
  'iac-hardcoded-wildcard-iam': ['iam-wildcard-policy', 'iam-admin-star'],
  'pwa-manifest-missing-credentials': ['manifest-crossorigin-use-credentials', 'authenticated-pwa-manifest'],
  'live-pwa-manifest-auth-redirect': ['manifest-302-login', 'manifest-html-redirect'],
  'iac-placeholder-binding-id': ['wrangler-placeholder-id', 'zero-uuid-binding'],
  'live-webhook-auth-redirect-trap': ['zero-trust-webhook-302', 'sso-callback-redirect'],
  'webhook-zero-trust-bypass-undocumented': ['cloudflare-access-webhook-bypass'],
  'edge-optional-binding-no-fallback': ['r2-optional-put-404-cliff', 'unbound-bucket-404'],
  'mobile-url-input-blocks-bare-domain': ['input-type-url-bare-domain', 'mobile-url-keyboard-friction'],
  'mcp-tool-rug-pull-unpinned': ['mcp-unpinned-lockfile', 'mcp-rug-pull', 'mcp-tool-digest-missing'],
  'mcp-cross-server-tool-shadowing': ['mcp-tool-shadowing', 'mcp-hidden-unicode-bidi', 'mcp-prompt-hijack'],
  'mcp-unguarded-destructive-tool': ['mcp-missing-destructive-hint', 'mcp-destructive-tool-unguarded'],
  'mcp-oauth-token-passthrough': ['mcp-token-passthrough', 'mcp-confused-deputy-oauth'],
  'llm-agent-runaway-loop-or-drain': ['llm-denial-of-wallet', 'ai-sdk-missing-max-steps', 'agent-unbounded-loop'],
  'live-checkout-or-pricing-funnel-broken': ['broken-checkout-link', 'dead-pricing-toggle', 'test-mode-stripe-prod'],
  'broken-auth-or-checkout-return-url': ['localhost-redirect-uri', 'insecure-checkout-return-url'],
  'mobile-keyboard-occludes-primary-cta': ['soft-keyboard-hides-pay-cta', 'mobile-form-cta-occluded'],
  'pr-accidental-noindex-or-bad-canonical': ['accidental-noindex', 'localhost-canonical-tag'],
  'live-api-html-404-fallback': ['live-api-404-text-html']
};

export function normalizeRuleToken(value: string): string {
  return value
    .trim()
    .toLowerCase()
    .replace(/[_\s]+/g, '-')
    .replace(/-{2,}/g, '-')
    .replace(/^-+|-+$/g, '');
}

export function resolveRuleFamily(bugClass: string): string {
  const mapped = BUG_CLASS_FAMILY_MAP[bugClass];
  if (mapped) {
    return mapped;
  }
  const normalized = normalizeRuleToken(bugClass);
  return normalized || 'general';
}

export function resolveRuleCategory(
  bugClass: string,
  auditorId?: string
): ExchangeRuleCategory {
  const direct = BUG_CLASS_CATEGORY_MAP[bugClass];
  if (direct) {
    return direct;
  }
  if (bugClass in BUG_CLASS_FAMILY_MAP) {
    return 'security';
  }

  const combined = `${bugClass} ${auditorId ?? ''}`.toLowerCase();
  if (/(?:a11y|wcag|contrast|tap-target|aria|keyboard|alt-text|landmark|skip-link)/.test(combined)) {
    return 'a11y';
  }
  if (/(?:seo|sitemap|robots|llms-txt|social-og|crawl)/.test(combined)) {
    return 'seo';
  }
  if (/(?:perf|vitals|load|payload|oversized|memory|cpu|budget)/.test(combined)) {
    return 'performance';
  }
  if (/(?:privacy|pii|third-party)/.test(combined)) {
    return 'privacy';
  }
  if (/(?:legal|refund|compliance|policy|consent|payment-readiness)/.test(combined)) {
    return 'compliance';
  }
  if (/(?:ci|lockfile|dependency|unpinned|test|gitignore|scaffold)/.test(combined)) {
    return 'ci-hygiene';
  }
  if (/(?:console|exception|network|broken|migration|dead-or-cosmetic|history|reliability|auth-flow)/.test(combined)) {
    return 'reliability';
  }
  return 'security';
}

interface PersistedAliasMaps {
  byRuleId: Map<string, string[]>;
  byRuleFamily: Map<string, string[]>;
}

function loadPersistedAliases(exchangeDir: string): PersistedAliasMaps {
  const byRuleId = new Map<string, string[]>();
  const byRuleFamily = new Map<string, string[]>();
  const aliasesPath = path.join(exchangeDir, 'rule-aliases.json');

  if (!fs.existsSync(aliasesPath)) {
    return { byRuleId, byRuleFamily };
  }

  let parsed: unknown;
  try {
    const raw = fs.readFileSync(aliasesPath, 'utf8');
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Invalid rule-aliases ledger at "${aliasesPath}": ${detail}`);
  }

  if (
    parsed === null ||
    typeof parsed !== 'object' ||
    Array.isArray(parsed) ||
    !Array.isArray((parsed as Record<string, unknown>).mappings)
  ) {
    throw new Error(
      `Invalid rule-aliases ledger at "${aliasesPath}": expected JSON object with a "mappings" array.`
    );
  }

  const mappings = (parsed as { mappings: unknown[] }).mappings;
  for (let i = 0; i < mappings.length; i += 1) {
    const item = mappings[i];
    if (item === null || typeof item !== 'object' || Array.isArray(item)) {
      throw new Error(
        `Invalid rule-aliases ledger at "${aliasesPath}": mappings[${i}] must be an object.`
      );
    }
    const rec = item as Record<string, unknown>;
    if (typeof rec.alias !== 'string' || rec.alias.trim().length === 0) {
      throw new Error(
        `Invalid rule-aliases ledger at "${aliasesPath}": mappings[${i}].alias must be a non-empty string.`
      );
    }
    const alias = rec.alias.trim();
    if (typeof rec.ruleId === 'string' && rec.ruleId.trim().length > 0) {
      const key = rec.ruleId.trim();
      const list = byRuleId.get(key) ?? [];
      list.push(alias);
      byRuleId.set(key, list);
    } else if (typeof rec.ruleFamily === 'string' && rec.ruleFamily.trim().length > 0) {
      const key = normalizeRuleToken(rec.ruleFamily);
      const list = byRuleFamily.get(key) ?? [];
      list.push(alias);
      byRuleFamily.set(key, list);
    }
  }

  return { byRuleId, byRuleFamily };
}

export async function buildRuleCatalog(
  options: BuildRuleCatalogOptions = {}
): Promise<ExchangeRuleCatalogEntry[]> {
  const exchangeDir = options.exchangeDir
    ? path.resolve(options.exchangeDir)
    : path.resolve(process.cwd(), 'audit-exchange');
  const auditors = options.auditors ?? (await discoverAuditors());
  const persisted = loadPersistedAliases(exchangeDir);

  const entries: ExchangeRuleCatalogEntry[] = [];
  const seenRuleIds = new Set<string>();

  for (const auditor of auditors) {
    for (const bugClass of auditor.bugClasses) {
      if (seenRuleIds.has(bugClass)) {
        continue;
      }
      seenRuleIds.add(bugClass);

      const ruleFamily = resolveRuleFamily(bugClass);
      const normRuleId = normalizeRuleToken(bugClass);
      const aliasSet = new Set<string>();

      const addAlias = (candidate: string): void => {
        const trimmed = candidate.trim();
        if (!trimmed) return;
        if (trimmed === bugClass || normalizeRuleToken(trimmed) === normRuleId) {
          return;
        }
        aliasSet.add(trimmed);
      };

      for (const staticAlias of BUG_CLASS_STATIC_ALIASES[bugClass] ?? []) {
        addAlias(staticAlias);
      }
      for (const persistedForRule of persisted.byRuleId.get(bugClass) ?? []) {
        addAlias(persistedForRule);
      }
      for (const persistedForFamily of persisted.byRuleFamily.get(normalizeRuleToken(ruleFamily)) ?? []) {
        addAlias(persistedForFamily);
      }

      entries.push({
        ruleId: bugClass,
        ruleFamily,
        aliases: [...aliasSet].sort((a, b) => a.localeCompare(b)),
        description: `${auditor.displayName}: ${auditor.description}`
      });
    }
  }

  entries.sort((a, b) => a.ruleId.localeCompare(b.ruleId));
  return entries;
}

export function findCatalogMatch(
  proposal: { ruleFamily: string; suggestedRuleId: string },
  catalog: readonly ExchangeRuleCatalogEntry[]
): ExchangeRuleCatalogEntry | undefined {
  const normSuggested = normalizeRuleToken(proposal.suggestedRuleId);
  const normFamily = normalizeRuleToken(proposal.ruleFamily);

  // 1. Exact ruleId === suggestedRuleId
  if (normSuggested) {
    const exactSuggested = catalog
      .filter((entry) => normalizeRuleToken(entry.ruleId) === normSuggested)
      .sort((a, b) => a.ruleId.localeCompare(b.ruleId));
    if (exactSuggested[0]) {
      return exactSuggested[0];
    }
  }

  // 2. Exact ruleId === ruleFamily
  if (normFamily) {
    const exactFamilyAsId = catalog
      .filter((entry) => normalizeRuleToken(entry.ruleId) === normFamily)
      .sort((a, b) => a.ruleId.localeCompare(b.ruleId));
    if (exactFamilyAsId[0]) {
      return exactFamilyAsId[0];
    }
  }

  // 3. Matching ruleFamily sorted by ruleId ascending
  if (normFamily) {
    const familyMatches = catalog
      .filter((entry) => normalizeRuleToken(entry.ruleFamily) === normFamily)
      .sort((a, b) => a.ruleId.localeCompare(b.ruleId));
    if (familyMatches[0]) {
      return familyMatches[0];
    }
  }

  // 4. Matching alias (against suggestedRuleId or ruleFamily) sorted by ruleId ascending
  if (normSuggested || normFamily) {
    const aliasMatches = catalog
      .filter((entry) =>
        entry.aliases.some((alias) => {
          const normAlias = normalizeRuleToken(alias);
          return (
            (normSuggested.length > 0 && normAlias === normSuggested) ||
            (normFamily.length > 0 && normAlias === normFamily)
          );
        })
      )
      .sort((a, b) => a.ruleId.localeCompare(b.ruleId));
    if (aliasMatches[0]) {
      return aliasMatches[0];
    }
  }

  return undefined;
}
