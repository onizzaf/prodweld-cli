/**
 * Pure, zero-Node-dependency catalog of ProdWeld deterministic auto-fix codemods (36 verified safe codemods).
 * Safe to import from Node CLI, Vite browser bundles (Desktop & Cloud PWA), and Cloudflare Workers.
 * Explicitly registered in P7 BROWSER_WORKER_SAFE_MODULES.
 */
export type DeterministicCodemodId =
  | 'gitignore-hardening'
  | 'noopener-noreferrer-links'
  | 'html-baseline-meta'
  | 'edge-security-headers'
  | 'deprecated-permissions-policy-cleanup'
  | 'deprecated-http-headers-cleanup'
  | 'cookie-secure-flags'
  | 'cors-env-allowlist'
  | 'timing-safe-secret-compare'
  | 'express-json-error-no-store'
  | 'strict-digit-parseint'
  | 'fetch-abort-signal-timeout'
  | 'proto-pollution-key-guard'
  | 'nextjs-powered-by-false'
  | 'dockerfile-non-root-user'
  | 'github-actions-permissions-least-privilege'
  | 'github-actions-sha-pinning'
  | 'reachable-cve-package-bump'
  | 'meta-csp-ignored-cleanup'
  | 'report-to-to-reporting-endpoints'
  | 'hono-cors-allowlist'
  | 'svelte-astro-html-sanitize'
  | 'react-ssr-window-guard'
  | 'react-effect-style-restore'
  | 'bullmq-worker-retention-bounds'
  | 'llm-max-tokens-cap'
  | 'llm-agent-max-steps-cap'
  | 'mcp-tool-shell-false'
  | 'mcp-destructive-tool-hint'
  | 'production-noindex-guard'
  | 'python-fastapi-cors-allowlist'
  | 'python-debug-mode-false'
  | 'tls-reject-unauthorized-true'
  | 'electron-hardened-webpreferences'
  | 'github-actions-timeout-minutes'
  | 'js-smooth-scroll-reduced-motion-guard';

export interface DeterministicCodemodSpec {
  id: DeterministicCodemodId;
  bugClasses: readonly string[];
  description: string;
}

export const DETERMINISTIC_CODEMOD_CATALOG: readonly DeterministicCodemodSpec[] = [
  { id: 'gitignore-hardening', bugClasses: ['missing-gitignore'], description: 'Ensure .gitignore excludes node_modules/, dist/, out/, .env*' },
  { id: 'noopener-noreferrer-links', bugClasses: ['unsafe-external-link'], description: 'Add rel="noopener noreferrer" to target="_blank" anchors' },
  { id: 'html-baseline-meta', bugClasses: ['missing-document-lang', 'pwa-missing-mobile-viewport-meta'], description: 'Add lang="en" and responsive viewport meta to index.html' },
  { id: 'edge-security-headers', bugClasses: ['missing-security-headers'], description: 'Generate baseline public/_headers with strict security headers' },
  { id: 'deprecated-permissions-policy-cleanup', bugClasses: ['deprecated-permissions-policy-directive'], description: 'Strip deprecated Permissions-Policy tokens (interest-cohort, document-domain, etc.)' },
  { id: 'deprecated-http-headers-cleanup', bugClasses: ['deprecated-http-header-or-csp'], description: 'Remove retired X-XSS-Protection / Expect-CT / Public-Key-Pins headers' },
  { id: 'cookie-secure-flags', bugClasses: ['session-cookie-unsafe-options', 'insecure-cookie-flags'], description: 'Enforce httpOnly, secure, and sameSite: "lax" on 2-arg and 3-arg res.cookie() calls' },
  { id: 'cors-env-allowlist', bugClasses: ['cors-wildcard'], description: 'Replace wildcard Access-Control-Allow-Origin "*" with env allowlist' },
  { id: 'timing-safe-secret-compare', bugClasses: ['non-constant-time-secret-compare'], description: 'Replace raw === signature comparisons with crypto.timingSafeEqual' },
  { id: 'express-json-error-no-store', bugClasses: ['edge-cache-auth-leak', 'api-middleware-html-error-leak'], description: 'Add Cache-Control: no-store to sensitive API/error responses' },
  { id: 'strict-digit-parseint', bugClasses: ['unguarded-prefix-parseint-input'], description: 'Guard parseInt(x, 10) inputs with strict /^\\d+$/ digit validation' },
  { id: 'fetch-abort-signal-timeout', bugClasses: ['outbound-fetch-missing-timeout'], description: 'Attach AbortSignal.timeout(10_000) to unbounded server fetch() calls' },
  { id: 'proto-pollution-key-guard', bugClasses: ['prototype-pollution-unsafe-merge'], description: 'Reject __proto__, constructor, and prototype keys in merge loops' },
  { id: 'nextjs-powered-by-false', bugClasses: ['nextjs-unsafe-config'], description: 'Set poweredByHeader: false in next.config.*' },
  { id: 'dockerfile-non-root-user', bugClasses: ['docker-root-or-secret-arg'], description: 'Add non-root USER directive to Dockerfile' },
  { id: 'github-actions-permissions-least-privilege', bugClasses: ['github-actions-missing-permissions'], description: 'Add top-level permissions: contents: read to GitHub workflows' },
  { id: 'github-actions-sha-pinning', bugClasses: ['github-actions-unpinned-sha'], description: 'Pin official actions/*@v4 tags to immutable 40-char commit SHAs' },
  { id: 'reachable-cve-package-bump', bugClasses: ['known-dependency-cve'], description: 'Bump ForgeSupply-reachable or KEV OSV packages to verified fixedIn versions' },
  { id: 'meta-csp-ignored-cleanup', bugClasses: ['meta-csp-ignored-directive'], description: 'Strip ignored directives (frame-ancestors/sandbox/report-uri/report-to) or Report-Only from <meta> CSP and migrate frame-ancestors to public/_headers' },
  { id: 'report-to-to-reporting-endpoints', bugClasses: ['deprecated-http-header-or-csp'], description: 'Migrate non-NEL single-group Report-To headers in _headers to W3C Reporting-Endpoints (strictly skipping cf-nel / NEL)' },
  { id: 'hono-cors-allowlist', bugClasses: ['modern-framework-security-gap'], description: 'Replace wildcard CORS origin in Hono cors() middleware with an environment origin allowlist' },
  { id: 'svelte-astro-html-sanitize', bugClasses: ['modern-framework-security-gap'], description: 'Wrap Svelte {@html} / Astro set:html sinks with DOMPurify.sanitize() strictly when dompurify or isomorphic-dompurify is already installed' },
  { id: 'react-ssr-window-guard', bugClasses: ['react-ssr-hydration-or-effect-race'], description: 'AST-guard browser globals (localStorage/sessionStorage/window) inside React useState() initializers with typeof window !== "undefined"' },
  { id: 'react-effect-style-restore', bugClasses: ['react-ssr-hydration-or-effect-race'], description: 'AST-save and restore previous document.body/documentElement.style values in React useEffect cleanup callbacks' },
  { id: 'bullmq-worker-retention-bounds', bugClasses: ['modern-framework-security-gap'], description: 'Add concurrency, removeOnComplete, and removeOnFail retention bounds to BullMQ Worker instances' },
  { id: 'llm-max-tokens-cap', bugClasses: ['llm-unbounded-token-cost'], description: 'Attach explicit max_tokens / maxTokens / maxOutputTokens bounds to unbounded LLM API calls' },
  { id: 'llm-agent-max-steps-cap', bugClasses: ['llm-agent-runaway-loop-or-drain'], description: 'Attach explicit maxSteps: 5 bound to Vercel AI SDK agentic tool-calling invocations' },
  { id: 'mcp-tool-shell-false', bugClasses: ['mcp-tool-unvalidated-sink'], description: 'Enforce shell: false on spawn/execFile child-process calls inside MCP tool handlers' },
  { id: 'mcp-destructive-tool-hint', bugClasses: ['mcp-unguarded-destructive-tool'], description: 'Add annotations: { destructiveHint: true } to destructive MCP tool registrations' },
  { id: 'production-noindex-guard', bugClasses: ['pr-accidental-noindex-or-bad-canonical'], description: 'Remove unconditional production noindex tags/headers or gate Next.js metadata.robots on production env' },
  { id: 'python-fastapi-cors-allowlist', bugClasses: ['python-cors-wildcard-or-debug'], description: 'Replace wildcard allow_origins=["*"] in Python FastAPI CORSMiddleware with an environment allowlist' },
  { id: 'python-debug-mode-false', bugClasses: ['python-cors-wildcard-or-debug'], description: 'Disable production debug=True / DEBUG = True flags in Python web backends' },
  { id: 'tls-reject-unauthorized-true', bugClasses: ['tls-verification-disabled'], description: 'Restore rejectUnauthorized: true and NODE_TLS_REJECT_UNAUTHORIZED = "1" TLS verification' },
  { id: 'electron-hardened-webpreferences', bugClasses: ['electron-insecure-webpreferences'], description: 'Enforce nodeIntegration: false, contextIsolation: true, and webSecurity: true in Electron webPreferences' },
  { id: 'github-actions-timeout-minutes', bugClasses: ['ci-checkout-timeout-and-dockerfile-digest'], description: 'Add explicit timeout-minutes: 30 to deploy/release GitHub Actions jobs missing job timeouts' },
  { id: 'js-smooth-scroll-reduced-motion-guard', bugClasses: ['js-smooth-scroll-reduced-motion'], description: 'Guard programmatic scrollTo/scrollIntoView({ behavior: "smooth" }) with prefers-reduced-motion matchMedia check' }
];

export const AUTOFIXABLE_BUG_CLASSES: ReadonlySet<string> = new Set(
  DETERMINISTIC_CODEMOD_CATALOG.flatMap((c) => c.bugClasses)
);

export type MultiFileRecipeCatalogId =
  | 'wire-existing-auth-guard-to-sibling-routes'
  | 'supabase-column-matched-rls-migration'
  | 'explicit-pii-select-projection'
  | 'nextjs-server-action-helper-guard'
  | 'workspace-synced-reachable-cve-bump'
  | 'framework-cors-cookie-drizzle-hardening';

export interface MultiFileRecipeSpec {
  id: MultiFileRecipeCatalogId;
  bugClasses: readonly string[];
  description: string;
}

export const MULTI_FILE_RECIPE_UI_CATALOG: readonly MultiFileRecipeSpec[] = [
  {
    id: 'wire-existing-auth-guard-to-sibling-routes',
    bugClasses: ['idor-missing-owner-scope', 'unguarded-sibling-route', 'missing-route-auth-guard', 'unauthenticated-admin-route'],
    description: 'Wire verified repository auth guard middleware onto unguarded sibling routes'
  },
  {
    id: 'supabase-column-matched-rls-migration',
    bugClasses: ['missing-rls', 'schema-rls-operation-drift', 'supabase-missing-rls', 'rls-disabled'],
    description: 'Generate column-matched Supabase Row-Level Security SQL migration'
  },
  {
    id: 'explicit-pii-select-projection',
    bugClasses: ['silent-pii-credential-overfetch', 'pii-overfetch', 'unprojected-pii-query'],
    description: 'Add explicit safe Prisma select projections to prevent PII over-fetching'
  },
  {
    id: 'nextjs-server-action-helper-guard',
    bugClasses: ['nextjs-unprotected-server-action'],
    description: 'Wire verified server session guard into unprotected Next.js Server Actions'
  },
  {
    id: 'workspace-synced-reachable-cve-bump',
    bugClasses: ['known-dependency-cve', 'reachable-dependency-cve', 'vulnerable-dependency'],
    description: 'Bump reachable or KEV vulnerable packages consistently across workspace manifests'
  },
  {
    id: 'framework-cors-cookie-drizzle-hardening',
    bugClasses: ['non-constant-time-secret-compare', 'prototype-pollution-unsafe-merge', 'schema-tenant-scope-omitted', 'drizzle-unscoped-mutation', 'no-unscoped-orm-mutation'],
    description: 'Apply timing-safe compare, prototype-pollution key guard, and Drizzle WHERE scoping'
  }
];

export const RECIPE_AUTOFIXABLE_BUG_CLASSES: ReadonlySet<string> = new Set(
  MULTI_FILE_RECIPE_UI_CATALOG.flatMap((r) => r.bugClasses)
);
