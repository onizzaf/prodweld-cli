import fs from 'node:fs';
import path from 'node:path';
import { AUDITOR_PROPRIETARY_REGISTRY } from '../report/sanitization.js';
import { BUG_CLASS_FAMILY_MAP } from './catalog.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type ExchangeRuleCatalogEntry,
  type ExchangeSeverity,
  type RuleGapProposal
} from './schema.js';

export type StackCoverageStatus = 'covered' | 'partial' | 'uncovered' | 'out-of-lane';

const OUT_OF_LANE_STACKS = new Set([
  'go',
  'rust',
  'java',
  'csharp-dotnet',
  'ruby',
  'php',
  'swift-ios',
  'kotlin-android'
]);

export interface StackCoverageGap {
  stack: string;
  evidence: string;
  status: StackCoverageStatus;
  matchedAuditors: string[];
  recommendation: string;
}

export interface StackRadarReport {
  detectedStacks: string[];
  gaps: StackCoverageGap[];
  uncoveredCount: number;
  partialCount: number;
}

export interface RadarFileLike {
  relPath: string;
  readText?: () => string;
}

export interface RunStackRadarInput {
  repoRoot?: string;
  files?: readonly RadarFileLike[];
  ruleCatalog?: readonly ExchangeRuleCatalogEntry[];
  auditorIds?: readonly string[];
}

interface StackRuleSpec {
  stack: string;
  severity: ExchangeSeverity;
  fullAuditors: readonly string[];
  partialAuditors: readonly string[];
  catalogTokens: readonly string[];
  recommendation: string;
}

const STACK_COVERAGE_SPECS: Readonly<Record<string, StackRuleSpec>> = {
  electron: {
    stack: 'electron',
    severity: 'P1',
    fullAuditors: ['desktop-companion-security', 'electron-security', 'desktop-security'],
    partialAuditors: ['hygiene', 'secrets'],
    catalogTokens: ['electron', 'electron-insecure-webpreferences', 'electron-unvalidated-ipc-or-shell', 'context-isolation', 'node-integration'],
    recommendation: 'Add dedicated Electron security checks (contextIsolation, nodeIntegration, sandbox, webSecurity, IPC validation).'
  },
  tauri: {
    stack: 'tauri',
    severity: 'P1',
    fullAuditors: ['desktop-companion-security', 'tauri-security', 'desktop-security'],
    partialAuditors: ['hygiene'],
    catalogTokens: ['tauri', 'tauri-csp', 'tauri-allowlist'],
    recommendation: 'Add dedicated Tauri capability/allowlist and CSP security checks.'
  },
  ws: {
    stack: 'ws',
    severity: 'P1',
    fullAuditors: ['websocket-security', 'realtime-security'],
    partialAuditors: ['api-abuse-cors'],
    catalogTokens: ['websocket', 'websocket-missing-origin-check', 'websocket-unauthenticated-connection', 'websocket-missing-payload-limit', 'ws-origin', 'ws-auth'],
    recommendation: 'Add WebSocket origin verification, authentication handshake, and message rate-limit checks.'
  },
  'socket.io': {
    stack: 'socket.io',
    severity: 'P1',
    fullAuditors: ['websocket-security', 'realtime-security'],
    partialAuditors: ['api-abuse-cors'],
    catalogTokens: ['socket-io', 'socketio', 'websocket', 'websocket-missing-origin-check', 'websocket-unauthenticated-connection'],
    recommendation: 'Add Socket.IO CORS origin checks, middleware auth verification, and room authorization checks.'
  },
  hono: {
    stack: 'hono',
    severity: 'P1',
    fullAuditors: ['vibe-code-structural', 'hono-security', 'edge-framework-security'],
    partialAuditors: ['api-framework-security', 'api-abuse-cors'],
    catalogTokens: ['hono', 'modern-framework-security-gap'],
    recommendation: 'Add Hono-specific middleware ordering, CORS, secureHeaders, and route validation checks.'
  },
  'drizzle-orm': {
    stack: 'drizzle-orm',
    severity: 'P2',
    fullAuditors: ['vibe-code-structural', 'drizzle-security'],
    partialAuditors: ['db-migration-safety', 'injection-and-upload'],
    catalogTokens: ['drizzle', 'orm-n-plus-one-loop', 'modern-framework-security-gap'],
    recommendation: 'Add Drizzle ORM sql.raw interpolation and migration safety checks.'
  },
  prisma: {
    stack: 'prisma',
    severity: 'P2',
    fullAuditors: ['vibe-code-structural', 'prisma-security'],
    partialAuditors: ['db-migration-safety', 'injection-and-upload'],
    catalogTokens: ['prisma', 'orm-n-plus-one-loop', 'non-atomic-balance-race'],
    recommendation: 'Add Prisma $queryRawUnsafe and schema migration drift checks.'
  },
  bullmq: {
    stack: 'bullmq',
    severity: 'P1',
    fullAuditors: ['vibe-code-structural', 'queue-worker-security', 'bullmq-security'],
    partialAuditors: ['injection-and-upload'],
    catalogTokens: ['bullmq', 'job-queue', 'modern-framework-security-gap'],
    recommendation: 'Add BullMQ job payload validation, Redis TLS/auth checks, and idempotent retry guards.'
  },
  'cloudflare-workers': {
    stack: 'cloudflare-workers',
    severity: 'P1',
    fullAuditors: ['cloudflare-workers-security', 'edge-workers-security'],
    partialAuditors: ['secrets', 'infra-config'],
    catalogTokens: ['cloudflare-worker', 'wrangler'],
    recommendation: 'Add Cloudflare Workers wrangler config hardening, binding isolation, and secret hygiene checks.'
  },
  svelte: {
    stack: 'svelte',
    severity: 'P2',
    fullAuditors: ['vibe-code-structural', 'svelte-security'],
    partialAuditors: ['hygiene'],
    catalogTokens: ['svelte', 'html-tag-xss', 'modern-framework-security-gap'],
    recommendation: 'Add Svelte {@html} XSS sink and SvelteKit form action CSRF/auth checks.'
  },
  astro: {
    stack: 'astro',
    severity: 'P2',
    fullAuditors: ['vibe-code-structural', 'astro-security'],
    partialAuditors: ['hygiene', 'artifact-sync'],
    catalogTokens: ['astro', 'set-html-xss', 'modern-framework-security-gap'],
    recommendation: 'Add Astro set:html XSS sink, SSR endpoint auth, and security header checks.'
  },
  'service-worker': {
    stack: 'service-worker',
    severity: 'P2',
    fullAuditors: ['pwa-service-worker', 'service-worker-pwa', 'pwa-security'],
    partialAuditors: ['security-perf'],
    catalogTokens: ['service-worker', 'sw-caches-sensitive-api-or-token', 'sw-cache'],
    recommendation: 'Add Service Worker cache-poisoning, authenticated API caching, and update lifecycle checks.'
  },
  pwa: {
    stack: 'pwa',
    severity: 'P2',
    fullAuditors: ['pwa-service-worker', 'service-worker-pwa', 'pwa-security'],
    partialAuditors: ['launch-exposure', 'security-perf'],
    catalogTokens: ['pwa', 'pwa-incomplete-manifest-or-icons', 'pwa-missing-mobile-viewport-meta', 'webmanifest'],
    recommendation: 'Add PWA manifest integrity, icon coverage, and offline cache boundary checks.'
  },
  'desktop-win': {
    stack: 'desktop-win',
    severity: 'P1',
    fullAuditors: ['desktop-companion-security', 'desktop-win-security', 'desktop-security'],
    partialAuditors: ['supply-chain-hygiene'],
    catalogTokens: ['desktop-win', 'local-server-non-loopback-bind', 'local-server-missing-host-or-token-guard', 'windows-installer', 'code-signing'],
    recommendation: 'Add Windows packaging integrity, installer privilege, and updater signing checks.'
  },
  'github-actions': {
    stack: 'github-actions',
    severity: 'P1',
    fullAuditors: ['github-actions-security', 'ci-actions-security'],
    partialAuditors: ['dependencies', 'false-green'],
    catalogTokens: ['github-actions', 'workflow-permissions', 'action-sha-pin'],
    recommendation: 'Add GitHub Actions SHA pinning, least-privilege permissions blocks, and script-injection checks.'
  },
  terraform: {
    stack: 'terraform',
    severity: 'P1',
    fullAuditors: ['iac-cloud-exposure', 'terraform-security', 'iac-security'],
    partialAuditors: ['secrets', 'infra-config'],
    catalogTokens: ['terraform', 'iac-public-ingress-or-bucket', 'iac-hardcoded-wildcard-iam', 'iac-'],
    recommendation: 'Add Terraform state encryption, open ingress CIDR, and IAM wildcard policy checks.'
  },
  'media-export-pipeline': {
    stack: 'media-export-pipeline',
    severity: 'P1',
    fullAuditors: ['media-export-pipeline'],
    partialAuditors: ['injection-and-upload'],
    catalogTokens: ['media-export-pipeline', 'unsafe-media-command-interpolation', 'unbounded-media-process-spawn', 'unclosed-media-browser-or-stream', 'unverified-pdf-export-pipeline'],
    recommendation: 'Harden media/PDF export pipelines against command interpolation, unbounded spawns, unclosed browser/stream handles, and unverified PDF outputs.'
  },
  'browser-extension': {
    stack: 'browser-extension',
    severity: 'P1',
    fullAuditors: ['browser-extension-security'],
    partialAuditors: ['hygiene', 'postmessage-origin'],
    catalogTokens: ['browser-extension', 'mv3-overbroad-host-permissions', 'mv3-wildcard-externally-connectable', 'mv3-content-script-unsafe-dom', 'mv3-weak-extension-csp'],
    recommendation: 'Audit Chrome/WebExtension manifest permissions, externally_connectable wildcards, extension CSP, and content-script DOM sinks.'
  },
  kubernetes: {
    stack: 'kubernetes',
    severity: 'P1',
    fullAuditors: ['iac-cloud-exposure', 'kubernetes-security', 'iac-security'],
    partialAuditors: ['infra-config'],
    catalogTokens: ['kubernetes', 'k8s-privileged-container', 'k8s-', 'pod-security'],
    recommendation: 'Add Kubernetes securityContext, runAsNonRoot, privilege escalation, and network policy checks.'
  },
  fastapi: {
    stack: 'fastapi',
    severity: 'P1',
    fullAuditors: ['python-backend'],
    partialAuditors: [],
    catalogTokens: ['python-cors', 'fastapi'],
    recommendation: 'Maintain FastAPI CORS, debug mode, and dependency pinning coverage.'
  },
  flask: {
    stack: 'flask',
    severity: 'P1',
    fullAuditors: ['python-backend'],
    partialAuditors: [],
    catalogTokens: ['python-cors', 'flask'],
    recommendation: 'Maintain Flask debug mode, secret key, and injection sink coverage.'
  },
  django: {
    stack: 'django',
    severity: 'P1',
    fullAuditors: ['python-backend'],
    partialAuditors: [],
    catalogTokens: ['python-cors', 'django'],
    recommendation: 'Maintain Django DEBUG/ALLOWED_HOSTS, CSRF, and injection sink coverage.'
  },
  nextjs: {
    stack: 'nextjs',
    severity: 'P1',
    fullAuditors: ['infra-config', 'supabase-firebase-rules'],
    partialAuditors: [],
    catalogTokens: ['nextjs-unsafe-config', 'nextjs-unprotected-server-action'],
    recommendation: 'Maintain Next.js config hardening and Server Action auth coverage.'
  },
  stripe: {
    stack: 'stripe',
    severity: 'P0',
    fullAuditors: ['stripe-auth', 'billing-webhook-replay'],
    partialAuditors: ['payment-readiness'],
    catalogTokens: ['stripe-', 'webhook-'],
    recommendation: 'Maintain Stripe webhook signature, replay, and checkout integrity coverage.'
  },
  supabase: {
    stack: 'supabase',
    severity: 'P0',
    fullAuditors: ['supabase-firebase-rules'],
    partialAuditors: [],
    catalogTokens: ['missing-rls', 'supabase-'],
    recommendation: 'Maintain Supabase RLS, public storage bucket, and service-role key leak coverage.'
  },
  firebase: {
    stack: 'firebase',
    severity: 'P0',
    fullAuditors: ['supabase-firebase-rules'],
    partialAuditors: [],
    catalogTokens: ['open-firestore-rules', 'firebase'],
    recommendation: 'Maintain Firestore/Storage security rule checks.'
  },
  graphql: {
    stack: 'graphql',
    severity: 'P1',
    fullAuditors: ['graphql-trpc-security', 'api-framework-security'],
    partialAuditors: [],
    catalogTokens: ['graphql-'],
    recommendation: 'Maintain GraphQL introspection, depth, batching, and resolver auth checks.'
  },
  trpc: {
    stack: 'trpc',
    severity: 'P1',
    fullAuditors: ['graphql-trpc-security', 'api-framework-security'],
    partialAuditors: [],
    catalogTokens: ['trpc-'],
    recommendation: 'Maintain tRPC input validation, auth middleware, and ownership checks.'
  },
  openai: {
    stack: 'openai',
    severity: 'P1',
    fullAuditors: ['llm-agent-security', 'api-abuse-cors'],
    partialAuditors: [],
    catalogTokens: ['llm-', 'browser-llm-api-call'],
    recommendation: 'Maintain server-side LLM proxy, token budget, and tool-execution guards.'
  },
  anthropic: {
    stack: 'anthropic',
    severity: 'P1',
    fullAuditors: ['llm-agent-security', 'api-abuse-cors'],
    partialAuditors: [],
    catalogTokens: ['llm-', 'browser-llm-api-call'],
    recommendation: 'Maintain server-side LLM proxy, token budget, and tool-execution guards.'
  },
  'cloudflare-pages-d1-r2': {
    stack: 'cloudflare-pages-d1-r2',
    severity: 'P0',
    fullAuditors: ['infra-config', 'edge-cache-and-resilience'],
    partialAuditors: ['secrets'],
    catalogTokens: ['iac-placeholder-binding-id', 'edge-optional-binding-no-fallback', 'edge-cache-auth-leak'],
    recommendation: 'Verify production wrangler D1/R2 binding IDs are non-placeholder and optional R2 writes pair with D1/KV read fallbacks.'
  },
  'cloudflare-access-zero-trust': {
    stack: 'cloudflare-access-zero-trust',
    severity: 'P0',
    fullAuditors: ['live-bundle-api-probe', 'billing-webhook-replay'],
    partialAuditors: ['oauth-session-security'],
    catalogTokens: ['live-webhook-auth-redirect-trap', 'webhook-zero-trust-bypass-undocumented'],
    recommendation: 'Verify Cloudflare Access Bypass policies exist for machine webhook/callback/bridge endpoints and never return 302 login redirects to POST probes.'
  },
  'authenticated-pwa': {
    stack: 'authenticated-pwa',
    severity: 'P1',
    fullAuditors: ['pwa-service-worker', 'live-bundle-api-probe'],
    partialAuditors: ['security-perf'],
    catalogTokens: ['pwa-manifest-missing-credentials', 'live-pwa-manifest-auth-redirect', 'sw-caches-sensitive-api-or-token'],
    recommendation: 'Verify authenticated PWA manifests include crossorigin="use-credentials", Service Worker fetches manifest with credentials: "same-origin", and /manifest.webmanifest returns 200 JSON.'
  },
  'canvas-svg-hud': {
    stack: 'canvas-svg-hud',
    severity: 'P2',
    fullAuditors: ['rich-media-canvas', 'responsive'],
    partialAuditors: ['a11y'],
    catalogTokens: ['canvas-or-svg-missing-accessible-name', 'dom-or-svg-geometry-collision', 'missing-reduced-motion-guard'],
    recommendation: 'Verify interactive Canvas/SVG HUD stages have accessible names, reduced-motion guards, and zero DOM/SVG geometry collisions.'
  },
  'mobile-form-inputs': {
    stack: 'mobile-form-inputs',
    severity: 'P2',
    fullAuditors: ['interaction-resilience', 'responsive'],
    partialAuditors: ['a11y'],
    catalogTokens: ['mobile-url-input-blocks-bare-domain', 'undersized-tap-target'],
    recommendation: 'Verify general website URL inputs tolerate bare domains on mobile keyboards (type="text" inputMode="url" + auto-https://) and meet >=44x44px tap targets.'
  }
};

function toPosix(p: string): string {
  return p.split('\\').join('/').replace(/^\.\//, '');
}

function readPackageJsonDeps(
  repoRoot?: string,
  files?: readonly RadarFileLike[]
): { deps: Set<string>; scriptsText: string; source: string } {
  const deps = new Set<string>();
  let scriptsText = '';
  let source = 'package.json';

  const pkgFiles = (files ?? []).filter((f) => {
    const rel = toPosix(f.relPath);
    return rel === 'package.json' || rel.endsWith('/package.json');
  });

  const parsePkg = (raw: string, label: string): void => {
    try {
      const parsed = JSON.parse(raw) as Record<string, unknown>;
      for (const field of [
        'dependencies',
        'devDependencies',
        'peerDependencies',
        'optionalDependencies'
      ] as const) {
        const group = parsed[field];
        if (group && typeof group === 'object' && !Array.isArray(group)) {
          for (const key of Object.keys(group as Record<string, unknown>)) {
            deps.add(key.toLowerCase());
          }
        }
      }
      if (parsed.scripts && typeof parsed.scripts === 'object' && !Array.isArray(parsed.scripts)) {
        scriptsText += ' ' + Object.values(parsed.scripts as Record<string, unknown>).join(' ');
      }
      if (!source || source === 'package.json') {
        source = label;
      }
    } catch {
      // Ignore malformed package.json during fingerprinting.
    }
  };

  if (pkgFiles.length > 0) {
    for (const pf of pkgFiles) {
      if (typeof pf.readText === 'function') {
        const txt = pf.readText();
        if (txt) parsePkg(txt, toPosix(pf.relPath));
      } else if (repoRoot) {
        try {
          const abs = path.join(repoRoot, pf.relPath);
          if (fs.existsSync(abs)) {
            parsePkg(fs.readFileSync(abs, 'utf8'), toPosix(pf.relPath));
          }
        } catch {
          // ignore unreadable package.json
        }
      }
    }
    return { deps, scriptsText: scriptsText.toLowerCase(), source };
  }

  if (repoRoot) {
    const rootPkg = path.join(repoRoot, 'package.json');
    if (fs.existsSync(rootPkg) && fs.statSync(rootPkg).isFile()) {
      try {
        parsePkg(fs.readFileSync(rootPkg, 'utf8'), 'package.json');
      } catch {
        // ignore unreadable package.json
      }
    }
  }

  return { deps, scriptsText: scriptsText.toLowerCase(), source };
}

function readPythonManifestText(
  repoRoot?: string,
  files?: readonly RadarFileLike[]
): string {
  const chunks: string[] = [];
  const pyManifestRe = /(?:^|\/)(?:requirements(?:[-_.][a-z0-9]+)*\.txt|pyproject\.toml|pipfile)$/i;

  const matched = (files ?? []).filter((f) => pyManifestRe.test(toPosix(f.relPath)));
  if (matched.length > 0) {
    for (const mf of matched) {
      if (typeof mf.readText === 'function') {
        const txt = mf.readText();
        if (txt) chunks.push(txt);
      } else if (repoRoot) {
        try {
          const abs = path.join(repoRoot, mf.relPath);
          if (fs.existsSync(abs)) {
            chunks.push(fs.readFileSync(abs, 'utf8'));
          }
        } catch {
          // ignore
        }
      }
    }
  } else if (repoRoot) {
    for (const candidate of ['requirements.txt', 'pyproject.toml', 'Pipfile']) {
      try {
        const abs = path.join(repoRoot, candidate);
        if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
          chunks.push(fs.readFileSync(abs, 'utf8'));
        }
      } catch {
        // ignore
      }
    }
  }

  return chunks.join('\n').toLowerCase();
}

function hasDepPrefix(deps: ReadonlySet<string>, prefix: string): string | undefined {
  for (const dep of deps) {
    if (dep === prefix || dep.startsWith(prefix)) {
      return dep;
    }
  }
  return undefined;
}

export function detectTargetStacks(
  repoRoot?: string,
  files?: readonly RadarFileLike[]
): Array<{ stack: string; evidence: string }> {
  const detected = new Map<string, string>();
  const add = (stack: string, evidence: string): void => {
    if (!detected.has(stack)) {
      detected.set(stack, evidence);
    }
  };

  const relPaths = (files ?? []).map((f) => toPosix(f.relPath));
  const findFile = (re: RegExp): string | undefined => relPaths.find((p) => re.test(p));

  const rootHas = (rel: string): boolean => {
    if (!repoRoot) return false;
    try {
      return fs.existsSync(path.join(repoRoot, rel));
    } catch {
      return false;
    }
  };

  const { deps, scriptsText, source: pkgSource } = readPackageJsonDeps(repoRoot, files);
  const pyText = readPythonManifestText(repoRoot, files);

  const checkDep = (stack: string, depNames: readonly string[]): void => {
    for (const name of depNames) {
      if (name.endsWith('/')) {
        const match = hasDepPrefix(deps, name);
        if (match) {
          add(stack, `${pkgSource}: ${match}`);
          return;
        }
      } else if (deps.has(name)) {
        add(stack, `${pkgSource}: ${name}`);
        return;
      }
    }
  };

  // electron
  checkDep('electron', ['electron', 'electron-builder', 'electron-vite', 'electron-forge']);
  const electronFile = findFile(/(?:^|\/)(?:electron-builder\.(?:yml|yaml|json|cjs|js)|electron\/main\.[cm]?[jt]s)$/i);
  if (electronFile) add('electron', `file: ${electronFile}`);

  // tauri
  checkDep('tauri', ['@tauri-apps/api', '@tauri-apps/cli']);
  const tauriFile = findFile(/(?:^|\/)src-tauri\/tauri\.conf\.json$/i);
  if (tauriFile || rootHas('src-tauri/tauri.conf.json')) {
    add('tauri', `file: ${tauriFile ?? 'src-tauri/tauri.conf.json'}`);
  }

  // ws
  checkDep('ws', ['ws', 'isomorphic-ws', '@types/ws']);

  // socket.io
  checkDep('socket.io', ['socket.io', 'socket.io-client']);

  // hono
  checkDep('hono', ['hono', '@hono/']);

  // drizzle-orm
  checkDep('drizzle-orm', ['drizzle-orm', 'drizzle-kit']);
  const drizzleFile = findFile(/(?:^|\/)drizzle\.config\.[cm]?[jt]s$/i);
  if (drizzleFile) add('drizzle-orm', `file: ${drizzleFile}`);

  // prisma
  checkDep('prisma', ['prisma', '@prisma/client']);
  const prismaFile = findFile(/(?:^|\/)prisma\/schema\.prisma$/i);
  if (prismaFile || rootHas('prisma/schema.prisma')) {
    add('prisma', `file: ${prismaFile ?? 'prisma/schema.prisma'}`);
  }

  // bullmq
  checkDep('bullmq', ['bullmq']);

  // cloudflare-workers
  checkDep('cloudflare-workers', ['wrangler', '@cloudflare/']);
  const wranglerFile = findFile(/(?:^|\/)wrangler\.(?:toml|jsonc|json)$/i);
  if (wranglerFile || rootHas('wrangler.toml') || rootHas('wrangler.jsonc') || rootHas('wrangler.json')) {
    add(
      'cloudflare-workers',
      `file: ${wranglerFile ?? (rootHas('wrangler.toml') ? 'wrangler.toml' : rootHas('wrangler.jsonc') ? 'wrangler.jsonc' : 'wrangler.json')}`
    );
  }
  if (scriptsText.includes('wrangler ')) {
    add('cloudflare-workers', `${pkgSource}: scripts reference wrangler`);
  }

  // svelte
  checkDep('svelte', ['svelte', '@sveltejs/kit']);
  const svelteFile = findFile(/(?:^|\/)svelte\.config\.[cm]?[jt]s$|\.svelte$/i);
  if (svelteFile) add('svelte', `file: ${svelteFile}`);

  // astro
  checkDep('astro', ['astro', '@astrojs/']);
  const astroFile = findFile(/(?:^|\/)astro\.config\.[cm]?[jt]s$|\.astro$/i);
  if (astroFile) add('astro', `file: ${astroFile}`);

  // service-worker
  const swFile = findFile(/(?:^|\/)(?:sw|service-worker)\.[cm]?[jt]s$|(?:^|\/)workbox-config\.[cm]?[jt]s$/i);
  if (swFile) add('service-worker', `file: ${swFile}`);

  // pwa
  checkDep('pwa', ['vite-plugin-pwa', 'next-pwa', 'workbox-window', 'workbox-precaching']);
  const pwaFile = findFile(/(?:^|\/)(?:manifest\.webmanifest|site\.webmanifest|public\/manifest\.json)$/i);
  if (pwaFile) add('pwa', `file: ${pwaFile}`);

  // desktop-win (narrowed off .csproj/.sln so pure C#/.NET backends classify as csharp-dotnet out-of-lane)
  checkDep('desktop-win', ['electron-winstaller', 'electron-squirrel-startup', 'node-windows']);
  const winFile = findFile(/\.(?:nsi|wxs|iss)$|(?:^|\/)builddesktopwin\.[cm]?[jt]s$/i);
  if (winFile) add('desktop-win', `file: ${winFile}`);

  // Out-of-lane application languages (explicitly disclosed; never queued to audit-exchange/gap-inbox.json)
  const goFile = findFile(/(?:^|\/)go\.mod$|\.go$/i);
  if (goFile || rootHas('go.mod')) add('go', `file: ${goFile ?? 'go.mod'}`);
  const rustFile = findFile(/(?:^|\/)Cargo\.toml$|\.rs$/i);
  if (rustFile || rootHas('Cargo.toml')) add('rust', `file: ${rustFile ?? 'Cargo.toml'}`);
  const javaFile = findFile(/(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?)$|\.java$/i);
  if (javaFile || rootHas('pom.xml')) add('java', `file: ${javaFile ?? 'pom.xml'}`);
  const csharpFile = findFile(/\.(?:csproj|sln|cs)$/i);
  if (csharpFile) add('csharp-dotnet', `file: ${csharpFile}`);
  const rubyFile = findFile(/(?:^|\/)Gemfile$|\.rb$/i);
  if (rubyFile || rootHas('Gemfile')) add('ruby', `file: ${rubyFile ?? 'Gemfile'}`);
  const phpFile = findFile(/(?:^|\/)composer\.json$|\.php$/i);
  if (phpFile || rootHas('composer.json')) add('php', `file: ${phpFile ?? 'composer.json'}`);
  const swiftFile = findFile(/(?:^|\/)Package\.swift$|\.swift$/i);
  if (swiftFile || rootHas('Package.swift')) add('swift-ios', `file: ${swiftFile ?? 'Package.swift'}`);
  const kotlinFile = findFile(/\.kts?$/i);
  if (kotlinFile && !/build\.gradle\.kts$/i.test(kotlinFile)) add('kotlin-android', `file: ${kotlinFile}`);

  // github-actions
  const ghaFile = findFile(/(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i);
  if (ghaFile) {
    add('github-actions', `file: ${ghaFile}`);
  } else if (rootHas('.github/workflows')) {
    try {
      const wfEntries = fs.readdirSync(path.join(repoRoot!, '.github', 'workflows'));
      const firstWf = wfEntries.find((e) => /\.ya?ml$/i.test(e));
      if (firstWf) add('github-actions', `file: .github/workflows/${firstWf}`);
    } catch {
      // ignore
    }
  }

  // terraform
  const tfFile = findFile(/\.(?:tf|tfvars)$|(?:^|\/)\.terraform\.lock\.hcl$/i);
  if (tfFile) add('terraform', `file: ${tfFile}`);

  // kubernetes
  const k8sFile = findFile(/(?:^|\/)(?:Chart\.ya?ml|kustomization\.ya?ml|(?:k8s|kubernetes|helm)\/[^/]+\.ya?ml)$/i);
  if (k8sFile) {
    add('kubernetes', `file: ${k8sFile}`);
  } else {
    for (const f of files ?? []) {
      const rel = toPosix(f.relPath);
      if (!/\.ya?ml$/i.test(rel) || /\.github\/workflows\//i.test(rel)) continue;
      if (typeof f.readText === 'function') {
        const txt = f.readText();
        if (/^apiVersion:\s*\S+/m.test(txt) && /^kind:\s*(?:Deployment|StatefulSet|DaemonSet|Service|Ingress|Pod|ConfigMap|Secret|CronJob)\b/m.test(txt)) {
          add('kubernetes', `file: ${rel}`);
          break;
        }
      }
    }
  }

  // fastapi / flask / django
  if (/\bfastapi\b/.test(pyText)) add('fastapi', 'python manifest: fastapi');
  if (/\bflask\b/.test(pyText)) add('flask', 'python manifest: flask');
  if (/\bdjango\b/.test(pyText)) add('django', 'python manifest: django');
  const managePy = findFile(/(?:^|\/)manage\.py$/i);
  if (managePy || rootHas('manage.py')) {
    add('django', `file: ${managePy ?? 'manage.py'}`);
  }

  // media-export-pipeline
  checkDep('media-export-pipeline', [
    'pdf-lib',
    'jspdf',
    'pdfkit',
    'fluent-ffmpeg',
    'ffmpeg-static',
    'canvas',
    '@napi-rs/canvas',
    'sharp'
  ]);
  if (/\b(?:ffmpeg|ffprobe)\b/.test(scriptsText)) {
    add('media-export-pipeline', `${pkgSource}: scripts reference ffmpeg/ffprobe`);
  }

  // browser-extension
  for (const f of files ?? []) {
    const rel = toPosix(f.relPath);
    if (!/(?:^|\/)manifest\.json$/i.test(rel)) continue;
    if (typeof f.readText === 'function') {
      const txt = f.readText();
      if (/"manifest_version"\s*:\s*[23]/.test(txt)) {
        add('browser-extension', `file: ${rel}`);
        break;
      }
    }
  }

  // nextjs
  checkDep('nextjs', ['next']);
  const nextFile = findFile(/(?:^|\/)next\.config\.[cm]?[jt]s$/i);
  if (nextFile) add('nextjs', `file: ${nextFile}`);

  // stripe
  checkDep('stripe', ['stripe', '@stripe/']);
  if (/\bstripe\b/.test(pyText)) add('stripe', 'python manifest: stripe');

  // supabase
  checkDep('supabase', ['@supabase/']);
  const supabaseFile = findFile(/(?:^|\/)supabase\/config\.toml$/i);
  if (supabaseFile || rootHas('supabase/config.toml')) {
    add('supabase', `file: ${supabaseFile ?? 'supabase/config.toml'}`);
  }

  // firebase
  checkDep('firebase', ['firebase', 'firebase-admin', 'firebase-functions']);
  const firebaseFile = findFile(/(?:^|\/)(?:firebase\.json|firestore\.rules|storage\.rules)$/i);
  if (firebaseFile || rootHas('firebase.json') || rootHas('firestore.rules')) {
    add('firebase', `file: ${firebaseFile ?? (rootHas('firebase.json') ? 'firebase.json' : 'firestore.rules')}`);
  }

  // graphql
  checkDep('graphql', ['graphql', '@apollo/', 'graphql-yoga', 'urql', 'type-graphql']);
  const graphqlFile = findFile(/\.(?:graphql|gql)$/i);
  if (graphqlFile) add('graphql', `file: ${graphqlFile}`);

  // trpc
  checkDep('trpc', ['@trpc/']);

  // openai
  checkDep('openai', ['openai', '@ai-sdk/openai']);
  if (/\bopenai\b/.test(pyText)) add('openai', 'python manifest: openai');

  // anthropic
  checkDep('anthropic', ['@anthropic-ai/sdk', '@ai-sdk/anthropic']);
  if (/\banthropic\b/.test(pyText)) add('anthropic', 'python manifest: anthropic');

  // Helper to read text from RadarFileLike or disk safely
  const readRadarText = (f: RadarFileLike): string => {
    if (typeof f.readText === 'function') return f.readText();
    if (repoRoot) {
      try {
        const abs = path.join(repoRoot, f.relPath);
        if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
          return fs.readFileSync(abs, 'utf8');
        }
      } catch {
        // ignore
      }
    }
    return '';
  };

  // Collect candidate source files (from files[] when provided, or bounded shallow walk of repoRoot)
  let seamFiles: readonly RadarFileLike[] = files ?? [];
  if ((!files || files.length === 0) && repoRoot) {
    const collected: RadarFileLike[] = [];
    const skipDirs = new Set(['node_modules', '.git', 'dist', 'out', 'coverage', 'fixtures', '.next', 'test-results', 'playwright-report']);
    const walk = (dir: string, depth: number): void => {
      if (depth > 5 || collected.length >= 400) return;
      let entries: fs.Dirent[];
      try {
        entries = fs.readdirSync(dir, { withFileTypes: true });
      } catch {
        return;
      }
      for (const entry of entries) {
        if (collected.length >= 400) break;
        if (entry.isDirectory()) {
          if (!skipDirs.has(entry.name)) {
            walk(path.join(dir, entry.name), depth + 1);
          }
        } else if (
          entry.isFile() &&
          /(?:wrangler\.(?:toml|jsonc|json)$|(?:sw|service-worker)\.[cm]?[jt]s$|manifest\.webmanifest$|\.(?:html|tsx|jsx|ts|js)$)/i.test(entry.name) &&
          !/\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$/i.test(entry.name)
        ) {
          const abs = path.join(dir, entry.name);
          const rel = toPosix(path.relative(repoRoot, abs));
          collected.push({
            relPath: rel,
            readText: () => {
              try {
                return fs.readFileSync(abs, 'utf8');
              } catch {
                return '';
              }
            }
          });
        }
      }
    };
    walk(repoRoot, 0);
    seamFiles = collected;
  }

  let hasPwaSeamSignal: string | null = null;
  let hasCookieOrZeroTrustAuthSignal: string | null = null;

  for (const f of seamFiles) {
    const rel = toPosix(f.relPath);
    if (/(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|__tests__)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$/i.test(rel)) {
      continue;
    }
    const text = readRadarText(f);
    if (!text) continue;

    // 1. cloudflare-pages-d1-r2
    if (!detected.has('cloudflare-pages-d1-r2')) {
      if (
        /(?:^|\/)wrangler\.(?:toml|jsonc|json)$/i.test(rel) &&
        /\b(?:d1_databases|r2_buckets|pages_build_output_dir)\b/.test(text)
      ) {
        add('cloudflare-pages-d1-r2', `file: ${rel}`);
      } else if (
        /(?:^|\/)functions\/api\//i.test(rel) &&
        /\b(?:D1Database|R2Bucket|REPORTS_BUCKET|env\.DB\b)/.test(text)
      ) {
        add('cloudflare-pages-d1-r2', `file: ${rel}`);
      }
    }

    // 2. cloudflare-access-zero-trust
    if (
      !detected.has('cloudflare-access-zero-trust') &&
      /\bCf-Access-Jwt-Assertion\b|\bCF_ACCESS_(?:AUD|TEAM_DOMAIN)\b|cloudflareaccess\.com/i.test(text)
    ) {
      add('cloudflare-access-zero-trust', `file: ${rel}`);
    }

    // Track auth & PWA signals for authenticated-pwa
    if (
      !hasPwaSeamSignal &&
      (/(?:^|\/)(?:manifest|site)\.webmanifest$/i.test(rel) ||
        /<link\b[^>]*\brel\s*=\s*['"]manifest['"]/i.test(text))
    ) {
      hasPwaSeamSignal = rel;
    }
    if (
      !hasCookieOrZeroTrustAuthSignal &&
      /\bCf-Access-Jwt-Assertion\b|\bCF_ACCESS_(?:AUD|TEAM_DOMAIN)\b|Set-Cookie[^\n]{0,100}(?:HttpOnly|session|auth)|credentials\s*:\s*['"](?:include|same-origin)['"]|\b(?:express-session|cookie-session|next-auth|iron-session)\b/i.test(
        text
      )
    ) {
      hasCookieOrZeroTrustAuthSignal = rel;
    }

    // 4. canvas-svg-hud
    if (
      !detected.has('canvas-svg-hud') &&
      /\.(?:tsx|jsx|ts|js|html)$/i.test(rel) &&
      (/<canvas\b|getContext\s*\(\s*['"]2d['"]\s*\)|CanvasRenderingContext2D/i.test(text) ||
        (/<svg\b[^>]*viewBox=/i.test(text) && /\b(?:hud|arena|stage|radar|telemetry|gauge|meter)\b/i.test(rel + ' ' + text.slice(0, 4000))))
    ) {
      add('canvas-svg-hud', `file: ${rel}`);
    }

    // 5. mobile-form-inputs
    if (
      !detected.has('mobile-form-inputs') &&
      /\.(?:tsx|jsx|html)$/i.test(rel) &&
      /<input\b[^>]*(?:type\s*=\s*['"]url['"]|inputMode\s*=\s*['"]url['"]|inputmode\s*=\s*['"]url['"])/i.test(text)
    ) {
      add('mobile-form-inputs', `file: ${rel}`);
    }
  }

  // 3. authenticated-pwa
  if (hasPwaSeamSignal && hasCookieOrZeroTrustAuthSignal) {
    add('authenticated-pwa', `files: ${hasPwaSeamSignal} + ${hasCookieOrZeroTrustAuthSignal}`);
  }

  return [...detected.entries()]
    .map(([stack, evidence]) => ({ stack, evidence }))
    .sort((a, b) => a.stack.localeCompare(b.stack));
}

export function runStackRadar(input: RunStackRadarInput): StackRadarReport {
  const detected = detectTargetStacks(input.repoRoot, input.files);

  const hasExplicitAuditors = input.auditorIds !== undefined;
  const hasExplicitCatalog = input.ruleCatalog !== undefined;

  const auditorSet = new Set<string>(
    hasExplicitAuditors
      ? input.auditorIds!
      : hasExplicitCatalog
        ? []
        : Object.keys(AUDITOR_PROPRIETARY_REGISTRY)
  );

  const catalogTokensAvailable: string[] = hasExplicitCatalog
    ? input.ruleCatalog!.flatMap((entry) => [entry.ruleId.toLowerCase(), entry.ruleFamily.toLowerCase()])
    : hasExplicitAuditors
      ? []
      : [
          ...Object.keys(BUG_CLASS_FAMILY_MAP).map((k) => k.toLowerCase()),
          ...Object.values(BUG_CLASS_FAMILY_MAP).map((v) => v.toLowerCase())
        ];

  const gaps: StackCoverageGap[] = [];

  for (const { stack, evidence } of detected) {
    if (OUT_OF_LANE_STACKS.has(stack)) {
      gaps.push({
        stack,
        evidence,
        status: 'out-of-lane',
        matchedAuditors: [],
        recommendation: `Out of ProdWeld's owned web/AI lane (${stack}): covered by Universal Checks only (Secrets, Supply Chain, IaC, CI, Live URL) per docs/PRODUCT_SCOPE_CHARTER.md.`
      });
      continue;
    }

    const spec = STACK_COVERAGE_SPECS[stack];
    if (!spec) {
      gaps.push({
        stack,
        evidence,
        status: 'uncovered',
        matchedAuditors: [],
        recommendation: `Add dedicated audit coverage for detected stack "${stack}".`
      });
      continue;
    }

    const matchedFull = spec.fullAuditors.filter((id) => auditorSet.has(id));
    const matchedPartial = spec.partialAuditors.filter((id) => auditorSet.has(id));
    const catalogHit = spec.catalogTokens.some((tok) => {
      const lower = tok.toLowerCase();
      return catalogTokensAvailable.some((item) => item === lower || item.includes(lower));
    });

    let status: StackCoverageStatus;
    if (matchedFull.length > 0 || catalogHit) {
      status = 'covered';
    } else if (matchedPartial.length > 0) {
      status = 'partial';
    } else {
      status = 'uncovered';
    }

    gaps.push({
      stack,
      evidence,
      status,
      matchedAuditors: [...new Set([...matchedFull, ...matchedPartial])].sort((a, b) => a.localeCompare(b)),
      recommendation: spec.recommendation
    });
  }

  return {
    detectedStacks: detected.map((d) => d.stack),
    gaps,
    uncoveredCount: gaps.filter((g) => g.status === 'uncovered').length,
    partialCount: gaps.filter((g) => g.status === 'partial').length
  };
}

export interface BuildStackGapProposalsOptions {
  includePartial?: boolean;
}

export function buildStackGapProposals(
  report: StackRadarReport,
  sourceTool = 'arc-radar',
  options: BuildStackGapProposalsOptions = {}
): RuleGapProposal[] {
  const discoveredAt = new Date().toISOString();
  const includePartial = options.includePartial === true;

  return report.gaps
    .filter(
      (gap) =>
        gap.status !== 'out-of-lane' &&
        (gap.status === 'uncovered' || (includePartial && gap.status === 'partial'))
    )
    .map((gap) => {
      const spec = STACK_COVERAGE_SPECS[gap.stack];
      const safeStack = gap.stack.toLowerCase().replace(/[^a-z0-9-]+/g, '-').replace(/^-+|-+$/g, '') || 'stack';
      const isPartial = gap.status === 'partial';
      return {
        schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
        gapId: `stack-gap-${safeStack}`,
        sourceTool: sourceTool.trim() || 'arc-radar',
        discoveredAt,
        ruleFamily: `stack-coverage-${safeStack}`,
        severity: spec?.severity ?? 'P1',
        title: isPartial
          ? `Partial audit coverage for stack/seam "${gap.stack}"`
          : `Missing dedicated audit coverage for stack "${gap.stack}"`,
        genericPattern:
          spec?.recommendation ??
          `Detect security and reliability misconfigurations specific to ${gap.stack}.`,
        whyMissed: isPartial
          ? `Target repository uses ${gap.stack} with only partial coverage (${gap.matchedAuditors.join(', ') || 'generic checks'}); dedicated launch-seam checks are missing.`
          : `Target repository uses ${gap.stack} but no dedicated auditor or rule family covers it yet.`,
        sanitizedExample: `Detected stack "${gap.stack}" via ${gap.evidence.replaceAll('\\', '/')}`,
        suggestedRuleId: `${safeStack}-security-baseline`,
        status: 'proposed',
        seenCount: 1,
        generalizable: true
      };
    });
}
