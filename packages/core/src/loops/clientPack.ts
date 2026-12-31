import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { diffReports } from '../report/diff.js';
import { renderDueDiligenceExecutiveVerdictHtml } from '../report/dueDiligenceRenderer.js';
import { renderCursorClaudeFixPlan } from '../report/fixPlanRenderer.js';
import { renderDiffHtml, renderScorecardHtml } from '../report/htmlRenderer.js';
import { renderHtmlToPdf } from '../report/pdfRenderer.js';
import { renderRedTeamHuntPrompt } from '../report/redTeamPromptRenderer.js';
import { renderSarif } from '../report/sarifRenderer.js';
import {
  buildWeldedShutProofModel,
  writeWeldedShutProofArtifacts
} from '../report/weldedShutProofRenderer.js';
import { checkBadgeEligibility, renderVerifiedBadge } from '../report/badgeRenderer.js';
import { verifyCleanroomPack } from '../report/cleanroomXray.js';
import {
  applyWeldShieldPublicTransform,
  assertNoPrivateTerms,
  sanitizeTextForWeldShield,
  toWeldShieldPublicJsonReport
} from '../report/sanitization.js';
import { runAudit } from '../runner/runAudit.js';
import type { AuditDiffReport, AuditFinding, AuditReport } from '../types.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

export interface ClientPackOptions {
  clientName: string;
  packageName?: string;
  repoPath?: string;
  url?: string;
  staticDir?: string;
  routes?: readonly string[];
  crawl?: boolean;
  maxPages?: number;
  concurrency?: number;
  online?: boolean;
  semgrep?: boolean;
  storageStatePath?: string;
  smokeFlows?: import('../types.js').SmokeFlowDefinition[];
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  /** Optional caller-specific forbidden terms checked by WeldShield in addition to built-in rules. */
  extraForbiddenPatterns?: readonly RegExp[];
  badgeUrl?: string;
  brand?: string;
  outDir?: string;
  renderPdf?: boolean;
  /** Optional precomputed report (for tests or reusing an existing run). */
  precomputedReport?: AuditReport;
  /** Optional before-state report for hydrating DELIVERY_HANDOFF.md metrics. */
  beforeReport?: AuditReport;
}

export interface ClientPackFileEntry {
  fileName: string;
  absPath: string;
  bytes: number;
}

export interface ClientPackResult {
  clientName: string;
  clientSlug: string;
  packageName: string;
  outDir: string;
  score: number;
  grade: AuditReport['summary']['grade'];
  status: AuditReport['summary']['status'];
  p0Count: number;
  p1Count: number;
  p2Count: number;
  badgeIncluded: boolean;
  badgeReason?: string;
  weldShieldVerified: boolean;
  files: ClientPackFileEntry[];
  manifestPath: string;
  report: AuditReport;
}

const BINARY_EXTENSIONS = new Set(['.pdf', '.png', '.jpg', '.jpeg', '.webp', '.zip']);

const PACK_FORBIDDEN_PATTERNS: readonly RegExp[] = [
  new RegExp('[A-Za-z]:(?:\\\\\\\\|\\\\)[Uu]sers(?:\\\\\\\\|\\\\)[^\\\\/\\s"]+'),
  new RegExp('[A-Za-z]:/[Uu]sers/[^/\\\\\\s"]+'),
  /\/Users\/[^/\s"]+/,
  new RegExp('/home/[^/\\s"]+'),
  new RegExp('\\bOne' + 'Drive\\b', 'i'),
  new RegExp(
    '(?:^|[\\\\/\\s"\'\\x60(\\[])\\.(?:' +
      'gem' +
      'ini|' +
      'clau' +
      'de|' +
      'co' +
      'dex|' +
      'cur' +
      'sor)(?=$|[\\\\/\\s"\'\\x60),:;\\]])',
    'i'
  ),
  new RegExp('\\bbr' + 'ain(?:\\\\\\\\|[\\\\/])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b', 'i'),
  /sk_live_[0-9A-Za-z]{8,}/,
  /sk_test_[0-9A-Za-z]{8,}/,
  /AIza[0-9A-Za-z_-]{20,}/,
  /ghp_[0-9A-Za-z]{20,}/,
  /AKIA[0-9A-Z]{16}/,
  /BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY/,
  /\{\{[A-Z0-9_]+\}\}/,
  /\baxe-core\b/i,
  /\bSemgrep\b/i,
  /\bPlaywright\b/i,
  /\bChromium\b/i,
  /\bAntigravity\b/i,
  /\bVitest\b/i,
  /\bnpm\s+audit\b/i
];

const FALLBACK_HANDOFF_TEMPLATE = `# ProdWeld Hardening Sprint — Delivery Handoff

## Summary
- **Before Score:** {{BEFORE_SCORE}}/100 (Grade {{BEFORE_GRADE}})
- **After Score:** {{AFTER_SCORE}}/100 (Grade {{AFTER_GRADE}})
- **P0 Blockers Resolved:** {{P0_FIXED}}
- **P1 High Issues Resolved:** {{P1_FIXED}}
- **Regressions Introduced:** {{REGRESSIONS}}

## What Was Included
1. \`scorecard.json\` & \`scorecard.html\` — \`WeldShield\`-sanitized verification scorecards.
2. \`CURSOR_CLAUDE_FIX_PLAN.md\` — Prioritized remediation prompts.
3. \`RED_TEAM_HUNT.md\` — Targeted business-logic adversarial review guide.
4. \`DELIVERY_MANIFEST.md\` — Complete file inventory and zero-leak verification summary.

## Verification Commands
\`\`\`bash
npm run typecheck
npm test
npm run build
\`\`\`
`;

export function slugifyClientName(name: string): string {
  const cleaned = name
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 64);
  return cleaned || 'client';
}

function readFirstExisting(candidates: readonly string[]): string | undefined {
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) {
      return fs.readFileSync(candidate, 'utf8');
    }
  }
  return undefined;
}

function loadSowTemplate(): string | undefined {
  const candidates = [
    path.resolve(__dirname, 'launch-kit', '05-one-page-sow-and-consent.md'),
    path.resolve(__dirname, '..', 'launch-kit', '05-one-page-sow-and-consent.md'),
    path.resolve(__dirname, '..', '..', '..', '..', 'launch-kit', '05-one-page-sow-and-consent.md'),
    path.resolve(process.cwd(), 'launch-kit', '05-one-page-sow-and-consent.md')
  ];
  return readFirstExisting(candidates);
}

function loadHandoffTemplate(): string {
  const candidates = [
    path.resolve(__dirname, 'templates', 'DELIVERY_HANDOFF.md'),
    path.resolve(__dirname, '..', 'templates', 'DELIVERY_HANDOFF.md'),
    path.resolve(__dirname, '..', '..', '..', 'client-kit', 'templates', 'DELIVERY_HANDOFF.md'),
    path.resolve(process.cwd(), 'packages', 'client-kit', 'templates', 'DELIVERY_HANDOFF.md'),
    path.resolve(process.cwd(), 'dist', 'templates', 'DELIVERY_HANDOFF.md')
  ];
  return readFirstExisting(candidates) ?? FALLBACK_HANDOFF_TEMPLATE;
}

function safeRemoveIfExists(filePath: string): void {
  if (fs.existsSync(filePath)) {
    fs.unlinkSync(filePath);
  }
}

export function verifyPackWeldShield(
  outDir: string,
  fileNames: readonly string[],
  extraForbiddenPatterns: readonly RegExp[] = []
): void {
  const absOutDir = path.resolve(outDir);
  const patterns =
    extraForbiddenPatterns.length > 0
      ? [...PACK_FORBIDDEN_PATTERNS, ...extraForbiddenPatterns]
      : PACK_FORBIDDEN_PATTERNS;
  for (const fileName of fileNames) {
    const ext = path.extname(fileName).toLowerCase();
    if (BINARY_EXTENSIONS.has(ext)) continue;
    const fullPath = path.join(absOutDir, fileName);
    if (!fs.existsSync(fullPath)) {
      throw new Error(`[WeldShield] Expected pack deliverable missing: ${fileName}`);
    }
    const content = fs.readFileSync(fullPath, 'utf8');
    assertNoPrivateTerms(content, patterns, `client-pack:${fileName}`);
  }
}

function stripRepoAliasPrefix(value: string, alias = 'repo://pw-target'): string {
  const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  return value.replace(new RegExp(`${escaped}[\\\\/]+`, 'g'), '');
}

function buildClientPrivateReport(
  rawReport: AuditReport,
  redactPaths: readonly string[]
): AuditReport {
  const alias = 'repo://pw-target';
  const base = applyWeldShieldPublicTransform(rawReport, {
    repoAlias: alias,
    redactPaths,
    anonymizeFilePaths: false,
    rewriteToolNames: true
  });

  const cleanFinding = (f: AuditFinding): AuditFinding => ({
    ...f,
    title: stripRepoAliasPrefix(f.title, alias),
    detail: stripRepoAliasPrefix(f.detail, alias),
    evidence: stripRepoAliasPrefix(f.evidence, alias),
    recommendation: stripRepoAliasPrefix(f.recommendation, alias),
    ...(f.filePath !== undefined
      ? { filePath: stripRepoAliasPrefix(f.filePath, alias) }
      : {})
  });

  return {
    ...base,
    target: {
      ...base.target,
      ...(base.target.repoPath !== undefined ? { repoPath: '.' } : {})
    },
    results: base.results.map((r) => ({
      ...r,
      findings: r.findings.map(cleanFinding)
    })),
    findings: base.findings.map(cleanFinding)
  };
}

function hydrateSowDocument(
  rawTemplate: string,
  meta: {
    clientName: string;
    targetDisplay: string;
    packageName: string;
    dateIso: string;
  },
  redactPaths: readonly string[]
): string {
  const body = rawTemplate
    .replaceAll('[Client Name / Company]', meta.clientName)
    .replaceAll('[URL or GitHub Repo]', meta.targetDisplay)
    .replace(
      /\*\*Package:\*\*\s*`\[[^\]]+\]`/,
      `**Package:** \`${meta.packageName}\``
    )
    .replaceAll('[YYYY-MM-DD]', meta.dateIso);

  return sanitizeTextForWeldShield(body, { redactPaths });
}

function isReadOnlyAuditPackage(packageName: string): boolean {
  if (/\b(sprint|rescue)\b/i.test(packageName)) return false;
  return /\b(audit|due diligence|snapshot|trial)\b/i.test(packageName);
}

function hydrateHandoffDocument(
  rawTemplate: string,
  report: AuditReport,
  beforeReport: AuditReport | undefined,
  diff: AuditDiffReport | undefined,
  packageName: string,
  deliveredFiles: readonly string[],
  redactPaths: readonly string[]
): string {
  const afterScore = report.summary.score;
  const afterGrade = report.summary.grade;
  const beforeScore = beforeReport ? beforeReport.summary.score : afterScore;
  const beforeGrade = beforeReport ? beforeReport.summary.grade : afterGrade;
  const p0Fixed = beforeReport
    ? Math.max(0, beforeReport.summary.p0Count - report.summary.p0Count)
    : 0;
  const p1Fixed = beforeReport
    ? Math.max(0, beforeReport.summary.p1Count - report.summary.p1Count)
    : 0;
  const regressionsLabel = diff ? String(diff.newRegressions.length) : 'N/A (no baseline provided)';

  let body: string;
  if (isReadOnlyAuditPackage(packageName)) {
    const fileBullets = deliveredFiles.map((f, i) => `${i + 1}. \`${f}\``).join('\n');
    const title = /due diligence/i.test(packageName)
      ? `# ProdWeld Technical Due Diligence — Delivery Handoff`
      : `# ProdWeld ${packageName} — Delivery Handoff`;
    body = [
      title,
      '',
      '## Summary',
      `- **Package:** ${packageName}`,
      ...(beforeReport
        ? [
            `- **Before Score:** ${beforeScore}/100 (Grade ${beforeGrade})`,
            `- **After Score:** ${afterScore}/100 (Grade ${afterGrade})`,
            `- **P0 Blockers Resolved:** ${p0Fixed}`,
            `- **P1 High Issues Resolved:** ${p1Fixed}`,
            `- **Regressions Introduced:** ${regressionsLabel}`
          ]
        : [
            `- **Score:** ${afterScore}/100 (Grade ${afterGrade})`,
            `- **Status:** ${report.summary.status}`,
            `- **Open Findings:** ${report.summary.p0Count} P0 · ${report.summary.p1Count} P1 · ${report.summary.p2Count} P2`,
            `- **Regressions Introduced:** ${regressionsLabel}`
          ]),
      '',
      '## Deliverables Included (Read-Only Engagement)',
      fileBullets,
      '',
      '> Note: This read-only package does not modify your repository or install `prodweld.config.json` / CI workflow files. Upgrade to a Hardening Sprint or Full Rescue to apply fixes and install `WeldGate` CI directly.',
      '',
      '## Re-Verification Command',
      '```bash',
      'node dist/prodweld.mjs check:release --repo "." --out out/prodweld',
      '```',
      '',
      '## Optional Ongoing Protection — ProdWeld Drift Watch',
      'AI-generated edits and dependency updates cause silent drift over time. **ProdWeld Watch** runs weekly automated scans against your live production URL, tracks score drift, and alerts you immediately if any P0/P1 regression returns.',
      ''
    ].join('\n');
  } else {
    body = rawTemplate
      .replaceAll('{{BEFORE_SCORE}}', String(beforeScore))
      .replaceAll('{{BEFORE_GRADE}}', String(beforeGrade))
      .replaceAll('{{AFTER_SCORE}}', String(afterScore))
      .replaceAll('{{AFTER_GRADE}}', String(afterGrade))
      .replaceAll('{{P0_FIXED}}', String(p0Fixed))
      .replaceAll('{{P1_FIXED}}', String(p1Fixed))
      .replaceAll('{{REGRESSIONS}}', regressionsLabel)
      .replace(
        /- \*\*Regressions Introduced:\*\* .*$/m,
        `- **Regressions Introduced:** ${regressionsLabel}`
      );
  }

  return sanitizeTextForWeldShield(body, { redactPaths });
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export async function runClientPack(opts: ClientPackOptions): Promise<ClientPackResult> {
  const clientName = opts.clientName.trim();
  if (!clientName) {
    throw new Error('clientPack requires a non-empty clientName.');
  }

  const packageName = (opts.packageName ?? 'Express Deep Audit').trim() || 'Express Deep Audit';
  const clientSlug = slugifyClientName(clientName);
  const outDir = path.resolve(opts.outDir ?? path.join('out', 'client-packs', clientSlug));
  fs.mkdirSync(outDir, { recursive: true });

  const rawReport =
    opts.precomputedReport ??
    (await runAudit({
      label: clientName,
      brand: opts.brand ?? 'ProdWeld',
      tier: 'release',
      repoPath: opts.repoPath,
      url: opts.url,
      staticDir: opts.staticDir,
      routes: opts.routes,
      ...(opts.crawl ? { crawl: true } : {}),
      ...(opts.maxPages !== undefined ? { maxPages: opts.maxPages } : {}),
      concurrency: opts.concurrency,
      online: Boolean(opts.online),
      semgrep: Boolean(opts.semgrep),
      ...(opts.storageStatePath !== undefined ? { storageStatePath: opts.storageStatePath } : {}),
      ...(opts.smokeFlows !== undefined ? { smokeFlows: opts.smokeFlows } : {}),
      ...(opts.ignoreDirs ? { ignoreDirs: opts.ignoreDirs } : {}),
      ...(opts.ignoreFiles ? { ignoreFiles: opts.ignoreFiles } : {}),
      outDir
    }));

  const redactPaths = [
    ...(opts.repoPath ? [opts.repoPath] : []),
    ...(opts.staticDir ? [opts.staticDir] : []),
    ...(rawReport.target.repoPath ? [rawReport.target.repoPath] : []),
    ...(rawReport.target.staticDir ? [rawReport.target.staticDir] : []),
    outDir
  ];

  const sanitizedReport = applyWeldShieldPublicTransform(rawReport, { redactPaths });
  const publicJsonReport = toWeldShieldPublicJsonReport(sanitizedReport);
  const clientPrivateReport = buildClientPrivateReport(rawReport, redactPaths);
  const beforePublic = opts.beforeReport
    ? toWeldShieldPublicJsonReport(
        applyWeldShieldPublicTransform(opts.beforeReport, { redactPaths })
      )
    : undefined;
  const diff = beforePublic ? diffReports(beforePublic, publicJsonReport) : undefined;
  const dateIso = /^\d{4}-\d{2}-\d{2}/.test(sanitizedReport.generatedAt)
    ? sanitizedReport.generatedAt.slice(0, 10)
    : new Date().toISOString().slice(0, 10);

  const safeClientName = sanitizeTextForWeldShield(clientName, { redactPaths });
  const safePackageName = sanitizeTextForWeldShield(packageName, { redactPaths });
  const targetDisplay = sanitizeTextForWeldShield(
    sanitizedReport.target.url ?? sanitizedReport.target.label ?? 'repo://pw-target',
    { redactPaths }
  );

  const writtenNames: string[] = [];

  // 1. SOW_AND_SCAN_CONSENT.md (emitted only when the internal SOW template exists on disk)
  const sowTemplate = loadSowTemplate();
  if (sowTemplate) {
    const sowText = hydrateSowDocument(
      sowTemplate,
      {
        clientName: safeClientName,
        targetDisplay,
        packageName: safePackageName,
        dateIso
      },
      redactPaths
    );
    fs.writeFileSync(path.join(outDir, 'SOW_AND_SCAN_CONSENT.md'), sowText, 'utf8');
    writtenNames.push('SOW_AND_SCAN_CONSENT.md');
  }

  // 2. scorecard.json (WeldShield-sanitized public identifiers)
  fs.writeFileSync(
    path.join(outDir, 'scorecard.json'),
    JSON.stringify(publicJsonReport, null, 2),
    'utf8'
  );
  writtenNames.push('scorecard.json');

  // 3. scorecard.html
  const html = renderScorecardHtml(sanitizedReport, { publicMode: true });
  fs.writeFileSync(path.join(outDir, 'scorecard.html'), html, 'utf8');
  writtenNames.push('scorecard.html');

  // 4. scorecard.pdf (optional)
  if (opts.renderPdf !== false) {
    await renderHtmlToPdf(html, path.join(outDir, 'scorecard.pdf'));
    writtenNames.push('scorecard.pdf');
  }

  // 5. scorecard.sarif (client-private repo-relative paths, zero operator paths/tool leaks)
  const sarifText = sanitizeTextForWeldShield(renderSarif(clientPrivateReport), {
    redactPaths
  });
  fs.writeFileSync(path.join(outDir, 'scorecard.sarif'), sarifText, 'utf8');
  writtenNames.push('scorecard.sarif');

  // 6. CURSOR_CLAUDE_FIX_PLAN.md (client-private repo-relative paths)
  const fixPlan = sanitizeTextForWeldShield(renderCursorClaudeFixPlan(clientPrivateReport), {
    redactPaths
  });
  fs.writeFileSync(path.join(outDir, 'CURSOR_CLAUDE_FIX_PLAN.md'), fixPlan, 'utf8');
  writtenNames.push('CURSOR_CLAUDE_FIX_PLAN.md');

  // 7. RED_TEAM_HUNT.md (client-facing: strips internal blindspot:add instructions)
  const redTeam = sanitizeTextForWeldShield(
    renderRedTeamHuntPrompt(clientPrivateReport, { includeInternalCommands: false }),
    { redactPaths }
  );
  fs.writeFileSync(path.join(outDir, 'RED_TEAM_HUNT.md'), redTeam, 'utf8');
  writtenNames.push('RED_TEAM_HUNT.md');

  // 8. Optional Before -> After Diff Report (when beforeReport provided)
  if (diff) {
    fs.writeFileSync(
      path.join(outDir, 'diff-report.json'),
      JSON.stringify(diff, null, 2),
      'utf8'
    );
    writtenNames.push('diff-report.json');

    const diffHtml = renderDiffHtml(diff);
    fs.writeFileSync(path.join(outDir, 'diff-report.html'), diffHtml, 'utf8');
    writtenNames.push('diff-report.html');

    if (opts.renderPdf !== false) {
      await renderHtmlToPdf(diffHtml, path.join(outDir, 'diff-report.pdf'));
      writtenNames.push('diff-report.pdf');
    }
  }

  // 8b. Shareable "Welded Shut" Proof Card (self-contained HTML + Markdown + optional 1200x630 PNG)
  const proofModel = diff
    ? buildWeldedShutProofModel({
        mode: 'before-after',
        diff,
        redactPaths,
        labelOverride: safeClientName
      })
    : buildWeldedShutProofModel({
        mode: 'single-audit',
        report: sanitizedReport,
        redactPaths,
        labelOverride: safeClientName
      });
  const proofArtifacts = await writeWeldedShutProofArtifacts(proofModel, outDir, {
    skipPng: opts.renderPdf === false
  });
  writtenNames.push('welded-shut-proof.html', 'welded-shut-proof.md');
  if (proofArtifacts.pngWritten) {
    writtenNames.push('welded-shut-proof.png');
  }

  // 9. Optional Due Diligence Executive Verdict (2-page PROCEED / RE-PRICE / WALK AWAY)
  if (/due diligence/i.test(safePackageName)) {
    const verdictHtml = renderDueDiligenceExecutiveVerdictHtml(sanitizedReport, {
      clientName: safeClientName,
      targetUrl: sanitizedReport.target.url,
      dateIso,
      redactPaths
    });
    fs.writeFileSync(path.join(outDir, 'executive-verdict.html'), verdictHtml, 'utf8');
    writtenNames.push('executive-verdict.html');

    if (opts.renderPdf !== false) {
      await renderHtmlToPdf(verdictHtml, path.join(outDir, 'executive-verdict.pdf'));
      writtenNames.push('executive-verdict.pdf');
    }
  }

  // 10. DELIVERY_HANDOFF.md (package-aware + real diff regression counts)
  const handoff = hydrateHandoffDocument(
    loadHandoffTemplate(),
    sanitizedReport,
    beforePublic,
    diff,
    safePackageName,
    [...writtenNames, 'DELIVERY_HANDOFF.md', 'DELIVERY_MANIFEST.md'],
    redactPaths
  );
  fs.writeFileSync(path.join(outDir, 'DELIVERY_HANDOFF.md'), handoff, 'utf8');
  writtenNames.push('DELIVERY_HANDOFF.md');

  // 11. verified-badge.svg + badge-embed.md (strictly gated at 95-100/100 PASS & 0 P0 / 0 P1)
  const eligibility = checkBadgeEligibility(sanitizedReport);
  let badgeIncluded = false;
  let badgeReason: string | undefined;

  if (eligibility.eligible) {
    const badgeBundle = renderVerifiedBadge(sanitizedReport, {
      scorecardUrl: opts.badgeUrl,
      label: safeClientName,
      verifiedDate: dateIso
    });
    fs.writeFileSync(path.join(outDir, 'verified-badge.svg'), badgeBundle.svg, 'utf8');
    fs.writeFileSync(
      path.join(outDir, 'badge-embed.md'),
      sanitizeTextForWeldShield(badgeBundle.embedMarkdown, { redactPaths }),
      'utf8'
    );
    writtenNames.push('verified-badge.svg', 'badge-embed.md');
    badgeIncluded = true;
  } else {
    badgeReason = eligibility.reason;
    safeRemoveIfExists(path.join(outDir, 'verified-badge.svg'));
    safeRemoveIfExists(path.join(outDir, 'badge-embed.md'));
  }

  // Collect byte sizes for all generated deliverables prior to writing manifest
  const fileEntries: ClientPackFileEntry[] = writtenNames.map((fileName) => {
    const absPath = path.join(outDir, fileName);
    const stats = fs.statSync(absPath);
    return { fileName, absPath, bytes: stats.size };
  });

  // 9. DELIVERY_MANIFEST.md
  const manifestLines = [
    `# ProdWeld Client Delivery Manifest — ${safeClientName}`,
    '',
    `- **Client:** ${safeClientName} (\`${clientSlug}\`)`,
    `- **Package:** ${safePackageName}`,
    `- **Target:** ${targetDisplay}`,
    `- **Verified Date:** ${dateIso}`,
    `- **Score:** ${sanitizedReport.summary.score}/100 (Grade ${sanitizedReport.summary.grade})`,
    `- **Status:** ${sanitizedReport.summary.status}`,
    `- **Findings:** ${sanitizedReport.summary.p0Count} P0 · ${sanitizedReport.summary.p1Count} P1 · ${sanitizedReport.summary.p2Count} P2`,
    `- **Verified Clean Badge:** ${badgeIncluded ? 'INCLUDED (`verified-badge.svg`, `badge-embed.md`)' : `OMITTED — ${sanitizeTextForWeldShield(badgeReason ?? 'Below 95-100/100 PASS threshold', { redactPaths })}`}`,
    `- **WeldShield Zero-Leak Check:** Verified`,
    '',
    '## Deliverables',
    '',
    '| File | Size |',
    '| :--- | ---: |',
    ...fileEntries.map((entry) => `| \`${entry.fileName}\` | ${formatBytes(entry.bytes)} |`),
    ''
  ];

  const manifestContent = sanitizeTextForWeldShield(manifestLines.join('\n'), { redactPaths });
  const manifestPath = path.join(outDir, 'DELIVERY_MANIFEST.md');
  fs.writeFileSync(manifestPath, manifestContent, 'utf8');
  const manifestStats = fs.statSync(manifestPath);
  const allEntries: ClientPackFileEntry[] = [
    ...fileEntries,
    { fileName: 'DELIVERY_MANIFEST.md', absPath: manifestPath, bytes: manifestStats.size }
  ];

  // Final zero-leak WeldShield gate across all text/JSON/HTML/SVG/MD deliverables
  verifyPackWeldShield(
    outDir,
    allEntries.map((e) => e.fileName),
    opts.extraForbiddenPatterns
  );

  // Cleanroom Deliverable X-Ray & Zero-Contradiction Verdict gate
  const xray = verifyCleanroomPack({
    packDir: outDir,
    report: sanitizedReport,
    publicMode: true
  });
  if (!xray.ok) {
    throw new Error(`Cleanroom X-Ray failed for client pack "${safeClientName}": ${xray.errors.join(' | ')}`);
  }

  return {
    clientName: safeClientName,
    clientSlug,
    packageName: safePackageName,
    outDir,
    score: sanitizedReport.summary.score,
    grade: sanitizedReport.summary.grade,
    status: sanitizedReport.summary.status,
    p0Count: sanitizedReport.summary.p0Count,
    p1Count: sanitizedReport.summary.p1Count,
    p2Count: sanitizedReport.summary.p2Count,
    badgeIncluded,
    ...(badgeReason ? { badgeReason } : {}),
    weldShieldVerified: true,
    files: allEntries,
    manifestPath,
    report: sanitizedReport
  };
}
