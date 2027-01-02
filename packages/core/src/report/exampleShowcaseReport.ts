/**
 * Pure, zero-Node-dependency Interactive Example Scan Showcase fixture ("Best-of-ProdWeld Tour").
 * Safe to import from Node CLI, Vite browser bundles (prodweld.com, Desktop, Cloud PWA),
 * and Cloudflare Workers. Explicitly registered in P7 BROWSER_WORKER_SAFE_MODULES.
 *
 * Strictly ephemeral, 100% deterministic, zero network calls, and WeldShield-clean.
 * Never persisted to local/D1 Runs history or audit-exchange/.
 */
import { analyzeAiCrawlerAccess } from '../analysis/aiCrawlerMatrix.js';
import type { EdgeFingerprintReport } from '../analysis/edgeFingerprint.js';
import type { ScopeCoverageReport } from '../analysis/scopeCoverage.js';
import type { SurfaceProfile } from '../analysis/surfaceSignals.js';
import type {
  AuditDiffReport,
  AuditFinding,
  AuditReport,
  AuditorResult,
  BugClassCoverageEntry,
  CompoundExploitChain,
  KeystoneFixRecommendation
} from '../types.js';
import { summarizeCompliance, type FrameworkSummaryRow } from './complianceMap.js';
import { buildWeldedShutProofModel, type WeldedShutProofModel } from './weldedShutProof.js';

export const EXAMPLE_SHOWCASE_BADGE = 'INTERACTIVE EXAMPLE SCAN';
export const EXAMPLE_SHOWCASE_RUN_ID = 'example-showcase-demo';
export const EXAMPLE_SHOWCASE_TARGET_LABEL = 'Acme Billing SaaS (Interactive Example)';

export interface ExampleShowcaseBundle {
  badge: string;
  beforeReport: AuditReport;
  afterReport: AuditReport;
  diffReport: AuditDiffReport;
  beforeCompliance: FrameworkSummaryRow[];
  afterCompliance: FrameworkSummaryRow[];
  beforeAfterProofModel: WeldedShutProofModel;
}

const SHOWCASE_TIMESTAMP = '2026-04-12T18:00:00.000Z';

const SHOWCASE_ROBOTS_TXT = [
  'User-agent: *',
  'Allow: /',
  '',
  'User-agent: GPTBot',
  'Disallow: /',
  '',
  'User-agent: ClaudeBot',
  'Disallow: /',
  '',
  'User-agent: CCBot',
  'Disallow: /',
  '',
  'User-agent: Google-Extended',
  'Disallow: /',
  '',
  'Sitemap: https://demo.example-saas.test/sitemap.xml'
].join('\n');

function buildShowcaseFindings(): AuditFinding[] {
  return [
    {
      id: 'ex-vault-01',
      auditorId: 'secrets',
      bugClass: 'secret-exposure',
      severity: 'P0',
      title: 'Hardcoded service credential pattern in client bundle config',
      detail: 'A high-entropy service token placeholder was referenced in a client-exposed module instead of server-only environment bindings.',
      evidence: 'PW-ENV-VAULT: SERVICE_ROLE_TOKEN assigned inside client-imported config module',
      filePath: 'src/lib/supabaseClient.ts',
      line: 14,
      recommendation: 'Move privileged service credentials strictly to server-only route handlers and rotate affected keys.'
    },
    {
      id: 'ex-fence-02',
      auditorId: 'supabase-firebase-rules',
      bugClass: 'missing-rls',
      severity: 'P0',
      title: 'Postgres tenant table missing Row-Level Security (RLS) policy',
      detail: 'The public.invoices table is queried with an unguarded client token without ENABLE ROW LEVEL SECURITY.',
      evidence: 'CREATE TABLE public.invoices (...) without ALTER TABLE ... ENABLE ROW LEVEL SECURITY',
      filePath: 'supabase/migrations/20260401_invoices.sql',
      line: 8,
      recommendation: 'Enable Row-Level Security on public.invoices and enforce auth.uid() = tenant_id policies.'
    },
    {
      id: 'ex-mint-03',
      auditorId: 'stripe-auth',
      bugClass: 'unverified-stripe-webhook',
      severity: 'P0',
      title: 'Payment webhook handler parses JSON without signature verification',
      detail: 'The billing webhook endpoint accepts raw JSON payloads without verifying the Stripe-Signature header against the raw request body.',
      evidence: 'POST /api/billing/webhook reads req.json() without constructEvent(rawBody, sig, secret)',
      filePath: 'src/api/billing/webhook.ts',
      line: 22,
      recommendation: 'Verify the raw request payload with stripe.webhooks.constructEvent() before fulfilling subscriptions.'
    },
    {
      id: 'ex-supply-04',
      auditorId: 'dependencies',
      bugClass: 'known-dependency-cve',
      severity: 'P0',
      isMaliciousPackage: true,
      fixAvailable: true,
      fixedIn: '2.4.1',
      title: 'MAL-2026-0419 in "fast-csv-helper@1.0.3" [MALICIOUS PACKAGE]: Postinstall credential exfiltration',
      detail: 'OSV.dev flagged an active OpenSSF Malicious Package (MAL-2026-0419) imported in the invoice export route.',
      evidence: 'package=fast-csv-helper, ecosystem=npm, version=1.0.3, advisory=MAL-2026-0419, isMaliciousPackage=true',
      filePath: 'package-lock.json',
      line: 412,
      recommendation: 'Remove malicious package "fast-csv-helper", pin clean replacement >= 2.4.1, and rotate build credentials.'
    },
    {
      id: 'ex-pipe-05',
      auditorId: 'github-actions-security',
      bugClass: 'github-actions-script-injection',
      severity: 'P1',
      title: 'Untrusted pull-request title interpolated directly in GitHub Actions run shell',
      detail: 'Interpolating github.event.pull_request.title inside a run: block allows arbitrary command execution during CI builds.',
      evidence: 'run: echo "Checking ${{ github.event.pull_request.title }}" in .github/workflows/deploy.yml',
      filePath: '.github/workflows/deploy.yml',
      line: 29,
      recommendation: 'Pass untrusted event fields through an env: variable and quote "$PR_TITLE" inside the shell script.'
    },
    {
      id: 'ex-frame-06',
      auditorId: 'vibe-code-structural',
      bugClass: 'orm-n-plus-one-loop',
      severity: 'P1',
      title: 'ORM N+1 database query executed inside async loop over tenant invoices',
      detail: 'Awaiting prisma.invoiceItem.findMany() inside a for..of loop causes connection-pool exhaustion under traffic spikes.',
      evidence: 'for (const inv of invoices) { await prisma.invoiceItem.findMany({ where: { invoiceId: inv.id } }); }',
      filePath: 'src/api/invoices/list.ts',
      line: 41,
      recommendation: 'Batch-load related invoice items with include: { items: true } or a single WHERE invoiceId IN (...) query.'
    },
    {
      id: 'ex-edge-07',
      auditorId: 'security-perf',
      bugClass: 'live-meta-csp-ignored-directive',
      severity: 'P1',
      title: 'HTML <meta> CSP declares frame-ancestors directive ignored by browsers',
      detail: 'Browsers silently ignore frame-ancestors inside <meta http-equiv="Content-Security-Policy">, leaving checkout open to clickjacking.',
      evidence: '<meta http-equiv="Content-Security-Policy" content="default-src \'self\'; frame-ancestors \'none\'">',
      filePath: 'public/index.html',
      url: 'https://demo.example-saas.test/',
      line: 6,
      recommendation: 'Move frame-ancestors \'none\' into the HTTP Content-Security-Policy response header in public/_headers.'
    },
    {
      id: 'ex-edge-08',
      auditorId: 'security-perf',
      bugClass: 'missing-seo-meta',
      severity: 'P2',
      title: 'Pricing route missing canonical Open Graph description metadata',
      detail: 'Missing og:description reduces rich preview fidelity when sharing checkout and documentation links.',
      evidence: 'GET https://demo.example-saas.test/pricing missing meta[property="og:description"]',
      url: 'https://demo.example-saas.test/pricing',
      recommendation: 'Add a concise <meta property="og:description"> tag on public landing and pricing pages.'
    }
  ];
}

function buildShowcaseChains(findings: readonly AuditFinding[]): CompoundExploitChain[] {
  const vault = findings[0]!;
  const fence = findings[1]!;
  const supply = findings[3]!;
  const pipe = findings[4]!;

  return [
    {
      id: 'ex-chain-siphon',
      chainType: 'database-exfiltration-fusion',
      title: 'Client Credential Leak + Missing Postgres RLS Enables Cross-Tenant Exfiltration',
      megaAuditorName: 'ForgeSiphon',
      megaAuditorCode: 'PW-FORGE-SIPHON',
      severity: 'P0',
      fusionKind: 'exploit-chain',
      sharedAssets: ['public.invoices', 'PW-DB-RULES'],
      confidence: 'LIKELY',
      confidenceScore: 86,
      verificationBasis: 'SYMBOL_CALL_REACHABLE',
      confidenceRationale: 'Client-exposed privileged token reaches public.invoices directly with zero Row-Level Security policies enabled.',
      attackPath: {
        summary: 'Browser bundle exposes service credential -> unguarded Supabase client -> public.invoices without RLS -> full tenant billing dump.',
        stages: [
          {
            role: 'entry',
            label: 'Client Bundle Credential Exposure',
            detail: 'Client-side supabaseClient.ts exposes privileged service role config.',
            target: vault.filePath,
            status: 'exposed'
          },
          {
            role: 'guard',
            label: 'Missing Postgres Row-Level Security',
            detail: 'public.invoices lacks ENABLE ROW LEVEL SECURITY and tenant_id policy.',
            target: fence.filePath,
            status: 'missing'
          },
          {
            role: 'sink',
            label: 'Direct Tenant Table Read',
            detail: 'Any unauthenticated caller can enumerate every customer invoice row.',
            target: 'public.invoices',
            status: 'verified'
          },
          {
            role: 'impact',
            label: 'Cross-Tenant Billing Exfiltration',
            detail: 'Complete leakage of customer billing records across all SaaS workspaces.',
            status: 'verified'
          }
        ]
      },
      auditorIds: ['secrets', 'supabase-firebase-rules'],
      proprietaryNames: ['ArcVault', 'ArcFence'],
      findingIds: [vault.id, fence.id],
      links: [
        {
          findingId: vault.id,
          auditorId: 'secrets',
          proprietaryName: 'ArcVault',
          bugClass: vault.bugClass,
          severity: 'P0',
          target: vault.filePath!,
          featureDomain: 'Authentication & Secrets'
        },
        {
          findingId: fence.id,
          auditorId: 'supabase-firebase-rules',
          proprietaryName: 'ArcFence',
          bugClass: fence.bugClass,
          severity: 'P0',
          target: fence.filePath!,
          featureDomain: 'Database & Multi-Tenant Access'
        }
      ],
      impactedFeatures: ['Billing & Invoices', 'Multi-Tenant Isolation'],
      appImpactSummary: 'Combines client credential leakage with missing Postgres RLS to allow one-request exfiltration of every tenant invoice.',
      remediationOrder: [
        'Enable Postgres RLS on public.invoices with strict tenant_id = auth.uid() policy.',
        'Remove privileged service credentials from client-imported src/lib/supabaseClient.ts and rotate keys.'
      ],
      targetScope: 'src/lib/supabaseClient.ts -> supabase/migrations/20260401_invoices.sql'
    },
    {
      id: 'ex-chain-supply',
      chainType: 'reachable-cve-fusion',
      title: 'Reachable Malicious Package + CI Script Injection Compromises Build Pipeline',
      megaAuditorName: 'ForgeSupply',
      megaAuditorCode: 'PW-FORGE-SUPPLY',
      severity: 'P0',
      fusionKind: 'exploit-chain',
      sharedAssets: ['fast-csv-helper@1.0.3', '.github/workflows/deploy.yml'],
      confidence: 'LIKELY',
      confidenceScore: 85,
      verificationBasis: 'SYMBOL_CALL_REACHABLE',
      hasMaliciousPackage: true,
      confidenceRationale: 'MAL-2026-0419 malicious package is imported in live export routes while CI workflow permits untrusted PR shell injection.',
      attackPath: {
        summary: 'PR title injects shell payload in deploy.yml -> CI installs MAL-2026-0419 package -> build secrets exfiltrated.',
        stages: [
          {
            role: 'entry',
            label: 'Untrusted PR Title in CI Workflow',
            detail: 'deploy.yml interpolates github.event.pull_request.title inside run: shell.',
            target: pipe.filePath,
            status: 'exposed'
          },
          {
            role: 'guard',
            label: 'Missing Least-Privilege CI Permissions',
            detail: 'Workflow executes with default token scope during npm install.',
            target: '.github/workflows/deploy.yml',
            status: 'weak'
          },
          {
            role: 'sink',
            label: 'Reachable OpenSSF Malicious Package',
            detail: 'fast-csv-helper@1.0.3 (MAL-2026-0419) executes during build and export.',
            target: supply.filePath,
            status: 'verified'
          },
          {
            role: 'impact',
            label: 'Supply-Chain & Deploy Secret Takeover',
            detail: 'Production deploy credentials and release artifacts can be silently poisoned.',
            status: 'verified'
          }
        ]
      },
      auditorIds: ['dependencies', 'github-actions-security'],
      proprietaryNames: ['WeldSupply', 'ArcPipeline'],
      findingIds: [supply.id, pipe.id],
      links: [
        {
          findingId: supply.id,
          auditorId: 'dependencies',
          proprietaryName: 'WeldSupply',
          bugClass: supply.bugClass,
          severity: 'P0',
          target: supply.filePath!,
          featureDomain: 'Supply Chain & Dependencies'
        },
        {
          findingId: pipe.id,
          auditorId: 'github-actions-security',
          proprietaryName: 'ArcPipeline',
          bugClass: pipe.bugClass,
          severity: 'P1',
          target: pipe.filePath!,
          featureDomain: 'CI/CD Pipeline Integrity'
        }
      ],
      impactedFeatures: ['CI/CD Release Pipeline', 'Invoice CSV Export'],
      appImpactSummary: 'Chains a live-imported OpenSSF MAL-* package with GitHub Actions shell injection for full CI/CD takeover.',
      remediationOrder: [
        'Remove fast-csv-helper@1.0.3 (MAL-2026-0419) and regenerate package-lock.json with a verified release.',
        'Bind github.event.pull_request.title via env: in .github/workflows/deploy.yml and pin permissions: contents: read.'
      ],
      targetScope: 'package-lock.json -> .github/workflows/deploy.yml'
    }
  ];
}

function buildShowcaseKeystones(
  findings: readonly AuditFinding[],
  chains: readonly CompoundExploitChain[]
): KeystoneFixRecommendation[] {
  return [
    {
      target: 'supabase/migrations/20260401_invoices.sql',
      chainsBrokenCount: 1,
      chainIds: [chains[0]!.id],
      chainNames: ['ForgeSiphon'],
      findingsResolvedCount: 2,
      findingIds: [findings[0]!.id, findings[1]!.id],
      impactedFeatures: ['Billing & Invoices', 'Multi-Tenant Isolation'],
      highestSeverity: 'P0',
      leverageScore: 96,
      chainBreakerRecipe: {
        actionTitle: 'Enable Postgres RLS on public.invoices & isolate service credentials server-side',
        steps: [
          'Add ALTER TABLE public.invoices ENABLE ROW LEVEL SECURITY; with auth.uid() = tenant_id.',
          'Replace client-side service key usage in src/lib/supabaseClient.ts with anon key + server API routes.'
        ],
        agentPrompt: 'Enable RLS on public.invoices and move privileged Supabase service credentials into server-only handlers.',
        regressionAssertion: 'Re-run ProdWeld check:fast and verify 0 missing-rls and 0 ForgeSiphon chains.'
      },
      summary: 'Breaks ForgeSiphon exploit chain and seals cross-tenant invoice access.'
    },
    {
      target: 'package-lock.json',
      chainsBrokenCount: 1,
      chainIds: [chains[1]!.id],
      chainNames: ['ForgeSupply'],
      findingsResolvedCount: 2,
      findingIds: [findings[3]!.id, findings[4]!.id],
      impactedFeatures: ['CI/CD Release Pipeline', 'Invoice CSV Export'],
      highestSeverity: 'P0',
      leverageScore: 92,
      chainBreakerRecipe: {
        actionTitle: 'Purge MAL-2026-0419 package & harden GitHub Actions env quoting',
        steps: [
          'Remove fast-csv-helper@1.0.3 and bump to clean verified >= 2.4.1 via WeldPatch.',
          'Move ${{ github.event.pull_request.title }} into an env: block in .github/workflows/deploy.yml.'
        ],
        agentPrompt: 'Remove MAL-2026-0419 from package-lock.json and eliminate shell interpolation in .github/workflows/deploy.yml.',
        regressionAssertion: 'Re-run ProdWeld check:push --online and verify 0 MAL-* advisories and 0 ForgeSupply chains.'
      },
      summary: 'Breaks ForgeSupply malicious-package chain and locks CI/CD permissions.'
    }
  ];
}

function buildAuditorResults(findings: readonly AuditFinding[], clean: boolean): AuditorResult[] {
  const byAuditor = (id: string) => (clean ? [] : findings.filter((f) => f.auditorId === id));
  const statusFor = (fs: readonly AuditFinding[]) =>
    fs.some((f) => f.severity === 'P0' || f.severity === 'P1') ? 'FAIL' : 'PASS';

  return [
    {
      auditorId: 'auth-crypto',
      displayName: 'ArcLatch — OAuth 2.0, JWT & Session Cookie Auditor',
      scope: 'repo',
      tier: 'fast',
      status: 'PASS',
      checksEvaluated: 4,
      bugClassesDeclared: ['oauth-missing-state-or-pkce', 'session-cookie-unsafe-options'],
      findings: [],
      durationMs: 18
    },
    {
      auditorId: 'secrets',
      displayName: 'ArcVault — Secrets & Env Leak Scanner',
      scope: 'repo',
      tier: 'fast',
      status: statusFor(byAuditor('secrets')),
      checksEvaluated: 6,
      bugClassesDeclared: ['secret-exposure', 'committed-env'],
      findings: byAuditor('secrets'),
      durationMs: 24
    },
    {
      auditorId: 'supabase-firebase-rules',
      displayName: 'ArcFence — Supabase RLS & Firestore Rules Auditor',
      scope: 'repo',
      tier: 'fast',
      status: statusFor(byAuditor('supabase-firebase-rules')),
      checksEvaluated: 4,
      bugClassesDeclared: ['missing-rls', 'open-firestore-rules'],
      findings: byAuditor('supabase-firebase-rules'),
      durationMs: 21
    },
    {
      auditorId: 'stripe-auth',
      displayName: 'ArcMint — Stripe Billing & Webhook Auditor',
      scope: 'repo',
      tier: 'fast',
      status: statusFor(byAuditor('stripe-auth')),
      checksEvaluated: 5,
      bugClassesDeclared: ['unverified-stripe-webhook', 'client-controlled-price-amount'],
      findings: byAuditor('stripe-auth'),
      durationMs: 19
    },
    {
      auditorId: 'github-actions-security',
      displayName: 'ArcPipeline — GitHub Actions CI/CD Security Auditor',
      scope: 'repo',
      tier: 'fast',
      status: statusFor(byAuditor('github-actions-security')),
      checksEvaluated: 3,
      bugClassesDeclared: [
        'github-actions-unpinned-sha',
        'github-actions-missing-permissions',
        'github-actions-script-injection'
      ],
      findings: byAuditor('github-actions-security'),
      durationMs: 16
    },
    {
      auditorId: 'vibe-code-structural',
      displayName: 'ArcFrame — Vibe-Coded Structural & Modern Framework Auditor',
      scope: 'repo',
      tier: 'fast',
      status: statusFor(byAuditor('vibe-code-structural')),
      checksEvaluated: 5,
      bugClassesDeclared: ['orm-n-plus-one-loop', 'non-atomic-balance-race'],
      findings: byAuditor('vibe-code-structural'),
      durationMs: 28
    },
    {
      auditorId: 'dependencies',
      displayName: 'WeldSupply — Dependencies, Lockfile & Live CVE Auditor',
      scope: 'repo',
      tier: 'push',
      status: statusFor(byAuditor('dependencies')),
      checksEvaluated: 4,
      bugClassesDeclared: ['missing-lockfile', 'known-dependency-cve'],
      findings: byAuditor('dependencies'),
      durationMs: 42
    },
    {
      auditorId: 'domain-email-auth',
      displayName: 'WeldDomain — Live TLS, Mixed Content & Email Auth Auditor',
      scope: 'url',
      tier: 'release',
      status: 'PASS',
      checksEvaluated: 4,
      bugClassesDeclared: ['mixed-content-asset', 'expiring-tls-cert'],
      findings: [],
      durationMs: 31
    },
    {
      auditorId: 'security-perf',
      displayName: 'WeldEdge — Live HTTP Edge Security & CWV Auditor',
      scope: 'url',
      tier: 'release',
      status: statusFor(byAuditor('security-perf')),
      checksEvaluated: 7,
      bugClassesDeclared: ['live-meta-csp-ignored-directive', 'missing-hsts', 'missing-seo-meta'],
      findings: byAuditor('security-perf'),
      durationMs: 47
    }
  ];
}

function buildCoverage(results: readonly AuditorResult[]): BugClassCoverageEntry[] {
  const entries: BugClassCoverageEntry[] = [];
  for (const r of results) {
    for (const bc of r.bugClassesDeclared) {
      const hits = r.findings.filter((f) => f.bugClass === bc).length;
      entries.push({
        bugClass: bc,
        auditorId: r.auditorId,
        scope: r.scope,
        tier: r.tier,
        status: hits > 0 ? 'FAILED' : 'PROVEN_CLEAN',
        findingCount: hits
      });
    }
  }
  return entries;
}

export function buildExampleShowcaseBundle(): ExampleShowcaseBundle {
  const beforeFindings = buildShowcaseFindings();
  const chains = buildShowcaseChains(beforeFindings);
  const keystones = buildShowcaseKeystones(beforeFindings, chains);
  const beforeResults = buildAuditorResults(beforeFindings, false);
  const afterResults = buildAuditorResults([], true);

  const aiCrawlerMatrix = analyzeAiCrawlerAccess({
    robotsStatus: 200,
    robotsBody: SHOWCASE_ROBOTS_TXT,
    robotsUrl: 'https://demo.example-saas.test/robots.txt',
    llmsTxtStatus: 200,
    llmsTxtBody: '# Acme Billing SaaS\n> Interactive Example Scan AI-discovery manifest.\n'
  });

  const edgeFingerprint: EdgeFingerprintReport = {
    edgeProvider: 'Cloudflare',
    popCode: 'IAD',
    wafPassiveSummary:
      'Cloudflare edge headers observed (passive read-only inspection — active WAF/rate-limit rules are not probed).',
    evidenceHeaders: ['server: cloudflare', 'cf-ray: redacted-IAD', 'strict-transport-security'],
    stack: [
      {
        name: 'React',
        version: '19.0.0',
        versionSource: 'EXACT_LOCKFILE',
        displayLabel: 'React 19.0.0'
      },
      {
        name: 'Vite',
        version: '6.3.5',
        versionSource: 'EXACT_LOCKFILE',
        displayLabel: 'Vite 6.3.5'
      },
      {
        name: 'Prisma',
        version: '6.4.0',
        versionSource: 'EXACT_LOCKFILE',
        displayLabel: 'Prisma 6.4.0'
      },
      {
        name: 'Cloudflare Edge',
        version: null,
        versionSource: 'DETECTED_VERSION_CONCEALED',
        displayLabel: 'Cloudflare Edge (version concealed)'
      }
    ]
  };

  const surfaceProfile: SurfaceProfile = {
    source: 'hybrid',
    payments: 'embedded-elements',
    paymentEvidence: ['Stripe Elements checkout mount in /checkout'],
    authSession: true,
    authEvidence: ['OAuth 2.0 + HttpOnly session middleware'],
    cookiesTracking: false,
    cookiesTrackingEvidence: [],
    piiData: true,
    piiEvidence: ['Customer billing & invoice tables (public.invoices)']
  };

  const scopeCoverage: ScopeCoverageReport = {
    tier: 'FULL_IN_LANE',
    badgeScopeLabel: 'Full-Stack Verified',
    badgeEligibleByScope: true,
    inLaneAppFileCount: 28,
    universalSchemaIacFileCount: 4,
    outOfLaneAppFileCount: 0,
    outOfLaneRatio: 0,
    outOfLaneLanguages: [],
    disclosureNote: 'Full TypeScript + Postgres + Cloudflare Edge coverage (Interactive Example Scan).'
  };

  const appContextSummary = {
    authGuards: [
      { name: 'requireSession', fileCount: 6 },
      { name: 'requireWorkspaceAdmin', fileCount: 3 }
    ],
    globalSecurity: {
      hasGlobalHelmet: true,
      hasGlobalRateLimit: true,
      hasEdgeHeadersFile: true,
      hasEdgeCsp: true,
      hasEdgeHsts: true,
      hasCorsAllowlist: true,
      configFileCount: 2
    },
    totalRoutes: 12,
    paymentRoutes: [
      { method: 'POST', path: '/api/billing/checkout', hasAuthGuard: true },
      { method: 'POST', path: '/api/billing/webhook', hasAuthGuard: false }
    ],
    dbLayers: ['PostgreSQL (Supabase)', 'Prisma ORM'],
    unguardedSiblingRoutes: [{ method: 'POST', path: '/api/billing/webhook', isAdminOrSensitive: true }],
    importEdgeCount: 28,
    importedPackageCount: 19
  };

  const beforeReport: AuditReport = {
    schemaVersion: '1.0.0',
    brand: 'ProdWeld',
    generatedAt: SHOWCASE_TIMESTAMP,
    target: {
      label: EXAMPLE_SHOWCASE_TARGET_LABEL,
      url: 'https://demo.example-saas.test'
    },
    tier: 'release',
    summary: {
      score: 38,
      grade: 'F',
      p0Count: 4,
      p1Count: 3,
      p2Count: 1,
      status: 'FAIL',
      totalChecksEvaluated: 42,
      auditorsRun: beforeResults.length,
      auditorsPassed: beforeResults.filter((r) => r.status === 'PASS').length,
      auditorsFailed: beforeResults.filter((r) => r.status === 'FAIL').length,
      auditorsSkipped: 0,
      auditorsErrored: 0,
      suppressedCount: 1,
      overturnedCount: 2,
      compoundChainCount: chains.length,
      p0ChainCount: chains.length,
      corroboratedRootCauseCount: 0,
      liveConfirmedChainCount: 0,
      chainZeroStatus: 'BLOCKED',
      keystoneFixCount: keystones.length,
      scopeCoverageTier: 'FULL_IN_LANE',
      categorySubscores: {
        security: { key: 'security', label: 'Security', score: 26, grade: 'F', p0Count: 3, p1Count: 2, p2Count: 0 },
        packagesReliability: { key: 'packagesReliability', label: 'Packages & Reliability', score: 52, grade: 'F', p0Count: 1, p1Count: 1, p2Count: 0 },
        accessibilityMobile: {
          key: 'accessibilityMobile',
          label: 'Accessibility & Mobile',
          score: 100,
          grade: 'A',
          p0Count: 0,
          p1Count: 0,
          p2Count: 0,
          notRun: true,
          notRunReason: 'live browser accessibility and mobile layout checks did not run in this sample'
        },
        launchPerf: { key: 'launchPerf', label: 'Launch & Performance', score: 98, grade: 'A', p0Count: 0, p1Count: 0, p2Count: 1 }
      }
    },
    bugClassCoverage: buildCoverage(beforeResults),
    results: beforeResults,
    findings: beforeFindings,
    suppressedFindings: [
      {
        findingId: 'ex-sup-01',
        bugClass: 'ai-scaffold-leftover',
        filePath: 'docs/demo-notes.md',
        reason: 'Intentional onboarding template comment reviewed by security lead',
        owner: 'platform-sec',
        expiresAt: '2026-09-01'
      }
    ],
    overturnedFindings: [
      {
        id: 'ex-arb-01',
        auditorId: 'api-abuse-cors',
        bugClass: 'missing-api-rate-limit',
        severity: 'P1',
        title: 'Rate limiter verified globally in ArcContext edge middleware',
        detail: 'Route handler did not declare inline rate limiting, but global middleware enforces 60 req/min.',
        evidence: 'ArcContext globalSecurity.hasGlobalRateLimit=true',
        filePath: 'src/api/invoices/list.ts',
        recommendation: 'No action required — mitigated globally.',
        adjudication: 'OVERTURNED',
        adjudicationReason: 'Global edge rate limiter covers /api/* routes (WeldArbiter verified).'
      }
    ],
    compoundChains: chains,
    keystoneFixes: keystones,
    appContextSummary,
    aiCrawlerMatrix,
    edgeFingerprint,
    surfaceProfile,
    scopeCoverage
  };

  const afterReport: AuditReport = {
    ...beforeReport,
    generatedAt: '2026-04-12T18:04:00.000Z',
    summary: {
      score: 100,
      grade: 'A',
      p0Count: 0,
      p1Count: 0,
      p2Count: 0,
      status: 'PASS',
      totalChecksEvaluated: 42,
      auditorsRun: afterResults.length,
      auditorsPassed: afterResults.length,
      auditorsFailed: 0,
      auditorsSkipped: 0,
      auditorsErrored: 0,
      suppressedCount: 1,
      overturnedCount: 2,
      compoundChainCount: 0,
      p0ChainCount: 0,
      corroboratedRootCauseCount: 0,
      liveConfirmedChainCount: 0,
      chainZeroStatus: 'PASS',
      keystoneFixCount: 0,
      scopeCoverageTier: 'FULL_IN_LANE',
      categorySubscores: {
        security: { key: 'security', label: 'Security', score: 100, grade: 'A', p0Count: 0, p1Count: 0, p2Count: 0 },
        packagesReliability: { key: 'packagesReliability', label: 'Packages & Reliability', score: 100, grade: 'A', p0Count: 0, p1Count: 0, p2Count: 0 },
        accessibilityMobile: {
          key: 'accessibilityMobile',
          label: 'Accessibility & Mobile',
          score: 100,
          grade: 'A',
          p0Count: 0,
          p1Count: 0,
          p2Count: 0,
          notRun: true,
          notRunReason: 'live browser accessibility and mobile layout checks did not run in this sample'
        },
        launchPerf: { key: 'launchPerf', label: 'Launch & Performance', score: 100, grade: 'A', p0Count: 0, p1Count: 0, p2Count: 0 }
      }
    },
    bugClassCoverage: buildCoverage(afterResults),
    results: afterResults,
    findings: [],
    compoundChains: [],
    keystoneFixes: []
  };

  const beforeCompliance = summarizeCompliance(beforeReport);
  const afterCompliance = summarizeCompliance(afterReport);

  const diffReport: AuditDiffReport = {
    schemaVersion: '1.0.0',
    brand: 'ProdWeld',
    generatedAt: afterReport.generatedAt,
    beforeLabel: `${EXAMPLE_SHOWCASE_TARGET_LABEL} (Before)`,
    afterLabel: `${EXAMPLE_SHOWCASE_TARGET_LABEL} (Welded Shut)`,
    scoreBefore: 38,
    scoreAfter: 100,
    scoreDelta: 62,
    gradeBefore: 'F',
    gradeAfter: 'A',
    p0Before: 4,
    p0After: 0,
    p1Before: 3,
    p1After: 0,
    p2Before: 1,
    p2After: 0,
    resolvedFindings: beforeFindings,
    remainingFindings: [],
    newRegressions: [],
    resolvedCompoundChains: chains,
    newCompoundChains: [],
    chainsBeforeCount: 2,
    chainsAfterCount: 0,
    keystoneTargetsResolved: ['PW-DB-RULES', 'PW-ENV-VAULT', 'PW-PAY-HOOK', 'PW-CI-GATE'],
    afterScopeCoverage: scopeCoverage,
    afterCompliance,
    afterAiCrawlerSummary: {
      searchAllowed: aiCrawlerMatrix.summary.searchAllowed,
      searchBlocked: aiCrawlerMatrix.summary.searchBlocked,
      trainingOptOutActive: aiCrawlerMatrix.summary.trainingOptOutActive,
      llmsTxtPresent: aiCrawlerMatrix.llmsTxtPresent
    },
    afterEdgeLabel: 'Edge Proxy / Cloudflare (IAD) — passive scan',
    verdict: 'HARDENED'
  };

  const beforeAfterProofModel = buildWeldedShutProofModel({
    mode: 'before-after',
    diff: diffReport,
    labelOverride: EXAMPLE_SHOWCASE_TARGET_LABEL
  });

  return {
    badge: EXAMPLE_SHOWCASE_BADGE,
    beforeReport,
    afterReport,
    diffReport,
    beforeCompliance,
    afterCompliance,
    beforeAfterProofModel
  };
}
