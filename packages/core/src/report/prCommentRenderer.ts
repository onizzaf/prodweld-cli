import type { AuditDiffReport, AuditFinding, AuditReport } from '../types.js';
import { summarizeCompliance } from './complianceMap.js';
import { formatGroupedSummaryBadge, groupFindingsForHumanView } from './findingGrouping.js';
import { getPlainAuditorLabel } from './sanitization.js';

interface SuggestionEntry {
  lang: string;
  code: string;
}

export const DETERMINISTIC_SUGGESTIONS: Readonly<Record<string, SuggestionEntry>> = {
  'cors-wildcard': {
    lang: 'ts',
    code: "const allowedOrigin = process.env.ALLOWED_ORIGIN;\nif (allowedOrigin) res.setHeader('Access-Control-Allow-Origin', allowedOrigin);"
  },
  'session-cookie-unsafe-options': {
    lang: 'ts',
    code: "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });"
  },
  'insecure-cookie-flags': {
    lang: 'ts',
    code: "res.cookie('session', token, { httpOnly: true, secure: true, sameSite: 'lax' });"
  },
  'non-constant-time-secret-compare': {
    lang: 'ts',
    code: 'crypto.timingSafeEqual(Buffer.from(provided), Buffer.from(expected))'
  },
  'nextjs-unsafe-config': {
    lang: 'js',
    code: 'poweredByHeader: false,'
  },
  'docker-root-or-secret-arg': {
    lang: 'dockerfile',
    code: 'USER 1000:1000'
  },
  'outbound-fetch-missing-timeout': {
    lang: 'ts',
    code: 'fetch(url, { signal: AbortSignal.timeout(10_000) })'
  },
  'github-actions-missing-permissions': {
    lang: 'yaml',
    code: 'permissions:\n  contents: read'
  },
  'edge-cache-auth-leak': {
    lang: 'ts',
    code: "res.setHeader('Cache-Control', 'private, no-store');"
  },
  'meta-csp-ignored-directive': {
    lang: 'http',
    code: 'Content-Security-Policy: frame-ancestors \'none\''
  },
  'deprecated-http-header-or-csp': {
    lang: 'http',
    code: 'Reporting-Endpoints: csp-endpoint="/api/csp-reports"'
  },
  'tls-verification-disabled': {
    lang: 'ts',
    code: 'rejectUnauthorized: true'
  },
  'electron-insecure-webpreferences': {
    lang: 'ts',
    code: 'webPreferences: { nodeIntegration: false, contextIsolation: true, webSecurity: true }'
  },
  'llm-unbounded-token-cost': {
    lang: 'ts',
    code: 'max_tokens: 1024,'
  },
  'llm-agent-runaway-loop-or-drain': {
    lang: 'ts',
    code: 'maxSteps: 5,'
  },
  'mcp-unguarded-destructive-tool': {
    lang: 'ts',
    code: '{ annotations: { destructiveHint: true } },'
  },
  'pr-accidental-noindex-or-bad-canonical': {
    lang: 'ts',
    code: "robots: process.env.VERCEL_ENV === 'production' ? { index: true, follow: true } : { index: false, follow: false }"
  },
  'python-cors-wildcard-or-debug': {
    lang: 'python',
    code: 'allow_origins=[o.strip() for o in os.environ.get("ALLOWED_ORIGINS", "").split(",") if o.strip()]'
  }
};

export interface PrRealDiffEdit {
  filePath: string;
  bugClass?: string;
  description: string;
  beforeContent: string | null;
  afterContent: string;
  sourceId: string;
}

export interface PrCommentRenderOptions {
  /** Real file-anchored codemod/recipe edits planned against the target repository. */
  realDiffEdits?: readonly PrRealDiffEdit[];
}

export interface PrReviewSuggestionItem {
  path: string;
  line: number;
  start_line?: number;
  side: 'RIGHT';
  bugClass: string;
  title: string;
  body: string;
}

interface AnchoredHunk {
  startLine: number;
  endLine: number;
  replacementCode: string;
  unifiedDiff: string;
}

function extractAnchoredDiffHunk(
  beforeContent: string | null,
  afterContent: string
): AnchoredHunk | null {
  if (beforeContent === afterContent) return null;
  const beforeLines = beforeContent !== null ? beforeContent.split(/\r?\n/) : [];
  const afterLines = afterContent.split(/\r?\n/);

  let firstDiff = 0;
  const minLen = Math.min(beforeLines.length, afterLines.length);
  while (firstDiff < minLen && beforeLines[firstDiff] === afterLines[firstDiff]) {
    firstDiff += 1;
  }
  let bEnd = beforeLines.length - 1;
  let aEnd = afterLines.length - 1;
  while (bEnd >= firstDiff && aEnd >= firstDiff && beforeLines[bEnd] === afterLines[aEnd]) {
    bEnd -= 1;
    aEnd -= 1;
  }

  const rawAddedLines = afterLines.slice(firstDiff, aEnd + 1);
  let startLine = firstDiff + 1;
  let endLine = Math.max(startLine, bEnd + 1);
  let replacementLines = rawAddedLines;

  // For pure insertions (0 lines deleted: bEnd < firstDiff), GitHub PR `suggestion` blocks
  // REPLACE the anchored line(s) on the RIGHT side — so we must include the existing anchor line
  // to avoid deleting user code when clicking "Commit suggestion".
  if (beforeContent !== null && bEnd < firstDiff && rawAddedLines.length > 0) {
    if (firstDiff < beforeLines.length) {
      startLine = firstDiff + 1;
      endLine = firstDiff + 1;
      replacementLines = [...rawAddedLines, beforeLines[firstDiff]!];
    } else if (beforeLines.length > 0) {
      startLine = beforeLines.length;
      endLine = beforeLines.length;
      replacementLines = [beforeLines[beforeLines.length - 1]!, ...rawAddedLines];
    }
  }

  const ctxStart = Math.max(0, firstDiff - 2);
  const bCtxEnd = Math.min(beforeLines.length, Math.max(firstDiff, bEnd + 1) + 2);
  const aCtxEnd = Math.min(afterLines.length, Math.max(firstDiff, aEnd + 1) + 2);

  const oldCount = Math.max(0, bCtxEnd - ctxStart);
  const newCount = Math.max(0, aCtxEnd - ctxStart);
  const diffLines: string[] = [`@@ -${ctxStart + 1},${oldCount} +${ctxStart + 1},${newCount} @@`];
  for (let i = ctxStart; i < firstDiff; i += 1) {
    diffLines.push(` ${beforeLines[i] ?? ''}`);
  }
  for (let i = firstDiff; i <= bEnd && i < beforeLines.length; i += 1) {
    diffLines.push(`-${beforeLines[i] ?? ''}`);
  }
  for (let i = firstDiff; i <= aEnd && i < afterLines.length; i += 1) {
    diffLines.push(`+${afterLines[i] ?? ''}`);
  }
  for (let i = aEnd + 1; i < aCtxEnd; i += 1) {
    diffLines.push(` ${afterLines[i] ?? ''}`);
  }

  return {
    startLine,
    endLine,
    replacementCode: replacementLines.join('\n'),
    unifiedDiff: diffLines.join('\n').slice(0, 1400)
  };
}

/**
 * Builds diff-anchored 1-click GitHub Pull Request Review suggestions (`POST /repos/{owner}/{repo}/pulls/{pr}/reviews`),
 * where GitHub renders clickable "Commit suggestion" buttons on PR diff lines.
 */
export interface PrDiffFilePatch {
  filename: string;
  patch?: string;
}

/**
 * Parses a GitHub unified diff `patch` string and returns the set of valid RIGHT-side
 * line numbers (context + added lines) eligible for GitHub Pull Request Review comments.
 */
export function parseRightSideDiffLines(patch: string | undefined): Set<number> {
  const lines = new Set<number>();
  if (!patch) return lines;
  let rightLine = 0;
  let inHunk = false;
  for (const rawLine of patch.split(/\r?\n/)) {
    const hunkMatch = /^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,\d+)?\s+@@/.exec(rawLine);
    if (hunkMatch) {
      rightLine = Number.parseInt(hunkMatch[1]!, 10);
      inHunk = true;
      continue;
    }
    if (!inHunk) continue;
    if (rawLine.startsWith('+')) {
      lines.add(rightLine);
      rightLine += 1;
    } else if (rawLine.startsWith(' ')) {
      lines.add(rightLine);
      rightLine += 1;
    } else if (rawLine.startsWith('-')) {
      // Removed lines exist only on LEFT side
    }
  }
  return lines;
}

/**
 * Filters candidate PR review suggestions strictly to `(path, line)` pairs present in the
 * PR's actual diff hunks so `POST /repos/{owner}/{repo}/pulls/{pr}/reviews` never fails
 * with HTTP 422 due to untouched lines.
 */
export function filterSuggestionsToPrDiff(
  suggestions: readonly PrReviewSuggestionItem[],
  prFiles: readonly PrDiffFilePatch[]
): PrReviewSuggestionItem[] {
  const validLinesByPath = new Map<string, Set<number>>();
  for (const f of prFiles) {
    if (!f.filename || !f.patch) continue;
    const norm = f.filename.replace(/\\/g, '/').replace(/^\.\//, '');
    validLinesByPath.set(norm, parseRightSideDiffLines(f.patch));
  }
  return suggestions.filter((item) => {
    const norm = item.path.replace(/\\/g, '/').replace(/^\.\//, '');
    const allowed = validLinesByPath.get(norm);
    return Boolean(allowed && allowed.has(item.line));
  });
}

export function buildPrReviewSuggestionsPayload(
  report: AuditReport,
  maxSuggestions = 10,
  opts?: PrCommentRenderOptions
): PrReviewSuggestionItem[] {
  const out: PrReviewSuggestionItem[] = [];
  const seen = new Set<string>();
  const coveredFiles = new Set<string>();

  // 1. Prefer real file-anchored codemod/recipe diff hunks when available
  for (const edit of opts?.realDiffEdits ?? []) {
    if (out.length >= maxSuggestions) break;
    if (edit.beforeContent === null) continue; // Newly created files cannot be line-anchored in existing PR review hunks
    const hunk = extractAnchoredDiffHunk(edit.beforeContent, edit.afterContent);
    if (!hunk || !hunk.replacementCode) continue;
    const cleanPath = edit.filePath.replace(/\\/g, '/').replace(/^\.\//, '');
    const key = `${cleanPath}:${hunk.endLine}`;
    if (seen.has(key)) continue;
    seen.add(key);
    coveredFiles.add(cleanPath);
    const matchingFinding = report.findings.find(
      (f) =>
        f.filePath?.replace(/\\/g, '/').replace(/^\.\//, '') === cleanPath &&
        (!edit.bugClass || f.bugClass === edit.bugClass)
    );
    const bugClass = edit.bugClass ?? matchingFinding?.bugClass ?? edit.sourceId;
    const sev = matchingFinding?.severity ?? 'P1';
    const title = matchingFinding?.title ?? edit.description;

    out.push({
      path: cleanPath,
      line: hunk.endLine,
      ...(hunk.startLine < hunk.endLine ? { start_line: hunk.startLine } : {}),
      side: 'RIGHT',
      bugClass,
      title,
      body: `**ProdWeld (${sev} · \`${bugClass}\`):** ${title}\n\n\`\`\`suggestion\n${hunk.replacementCode}\n\`\`\``
    });
  }

  // 2. Fallback deterministic suggestions for findings not covered by a real planned edit
  const sevRank = { P0: 0, P1: 1, P2: 2 };
  const sorted = [...report.findings].sort(
    (a, b) => sevRank[a.severity] - sevRank[b.severity]
  );

  for (const f of sorted) {
    if (out.length >= maxSuggestions) break;
    if (!f.filePath || typeof f.line !== 'number' || f.line < 1) continue;
    const entry = DETERMINISTIC_SUGGESTIONS[f.bugClass];
    if (!entry) continue;
    const cleanPath = f.filePath.replace(/\\/g, '/').replace(/^\.\//, '');
    if (coveredFiles.has(cleanPath)) continue;
    const key = `${cleanPath}:${f.line}`;
    if (seen.has(key)) continue;
    seen.add(key);

    out.push({
      path: cleanPath,
      line: f.line,
      side: 'RIGHT',
      bugClass: f.bugClass,
      title: f.title,
      body: `**ProdWeld (${f.severity} · \`${f.bugClass}\`):** ${f.title}\n\n\`\`\`suggestion\n${entry.code}\n\`\`\``
    });
  }
  return out;
}

function renderRealDiffHunks(realDiffEdits: readonly PrRealDiffEdit[]): string {
  const blocks: string[] = [];
  for (const edit of realDiffEdits) {
    const hunk = extractAnchoredDiffHunk(edit.beforeContent, edit.afterContent);
    if (!hunk) continue;
    const cleanPath = edit.filePath.replace(/\\/g, '/').replace(/^\.\//, '');
    const loc =
      edit.beforeContent === null
        ? `${cleanPath} (new file)`
        : `${cleanPath}:${hunk.startLine}`;
    const tag = edit.bugClass ? ` (\`${edit.bugClass}\`)` : '';
    blocks.push(
      `#### \`${loc}\` — ${edit.description}${tag}\n\`\`\`diff\n${hunk.unifiedDiff}\n\`\`\``
    );
    if (blocks.length >= 4) break;
  }
  if (blocks.length === 0) return '';
  return `\n### Verified Auto-Fix Diff Hunks\n${blocks.join('\n\n')}\n`;
}

function renderDeterministicSuggestions(
  findings: readonly AuditFinding[],
  opts?: PrCommentRenderOptions
): string {
  if (opts?.realDiffEdits && opts.realDiffEdits.length > 0) {
    const realBlock = renderRealDiffHunks(opts.realDiffEdits);
    if (realBlock) return realBlock;
  }
  const blocks: string[] = [];
  for (const f of findings) {
    if (!f.filePath) continue;
    const suggestion = DETERMINISTIC_SUGGESTIONS[f.bugClass];
    if (!suggestion) continue;
    const loc = f.line ? `${f.filePath}:${f.line}` : f.filePath;
    // Issue comments on GitHub do NOT render clickable ```suggestion blocks;
    // use clean language-tagged code blocks here and post clickable suggestions via POST /pulls/{pr}/reviews.
    blocks.push(
      `#### \`${loc}\` — ${f.title} (\`${f.bugClass}\`)\n\`\`\`${suggestion.lang}\n${suggestion.code}\n\`\`\``
    );
    if (blocks.length >= 3) break;
  }
  if (blocks.length === 0) return '';
  return `\n### Deterministic Quick-Fix Snippets\n${blocks.join('\n\n')}\n`;
}

export function renderPrCommentMarkdown(
  report: AuditReport,
  diff?: AuditDiffReport,
  opts?: PrCommentRenderOptions
): string {
  const { summary } = report;
  const badge = summary.status === 'PASS' ? 'PASS' : 'BLOCKED';
  const deltaLine = diff
    ? `\n- **Before → After:** ${diff.scoreBefore} (${diff.gradeBefore}) → **${diff.scoreAfter} (${diff.gradeAfter})** (${diff.scoreDelta >= 0 ? '+' : ''}${diff.scoreDelta} pts, verdict \`${diff.verdict}\`)`
    : '';

  const overturnedCount = summary.overturnedCount ?? report.overturnedFindings?.length ?? 0;
  const suppressedCount = summary.suppressedCount ?? report.suppressedFindings?.length ?? 0;
  const governanceNotes: string[] = [];
  if (overturnedCount > 0) {
    governanceNotes.push(`**Auto-Filtered False Positives:** ${overturnedCount} FP${overturnedCount === 1 ? '' : 's'} filtered`);
  }
  if (suppressedCount > 0) {
    governanceNotes.push(`**Governed Suppressions:** ${suppressedCount}`);
  }
  if (report.previewProvenance) {
    governanceNotes.push(
      `**Preview Fusion:** \`${report.previewProvenance.previewProvider}\` (\`${report.previewProvenance.previewUrlSanitized}\`)`
    );
  }
  const governanceLine = governanceNotes.length > 0 ? `\n- ${governanceNotes.join(' | ')}` : '';

  const complianceRows = summarizeCompliance(report)
    .map(
      (r) =>
        `| ${r.framework} | ${r.controlsClean}/${r.controlsChecked} | ${r.openFindings} | \`${r.status}\` | ${r.scopeReason ?? '—'} |`
    )
    .join('\n');

  const edgeTelemetryParts: string[] = [];
  if (report.scopeCoverage) {
    edgeTelemetryParts.push(
      `**Scope:** \`${report.scopeCoverage.badgeScopeLabel}\`${report.scopeCoverage.bannerTitle ? ` — ${report.scopeCoverage.bannerTitle}` : ''}`
    );
  }
  if (report.edgeFingerprint) {
    edgeTelemetryParts.push(
      `**Edge/WAF:** ${report.edgeFingerprint.edgeProvider ?? 'No public CDN signature'} (passive)`
    );
  }
  if (report.aiCrawlerMatrix) {
    const m = report.aiCrawlerMatrix;
    edgeTelemetryParts.push(
      `**AI Search:** ${m.summary.searchAllowed}/9 live search bots allowed${m.summary.trainingOptOutActive ? ' · Training opt-out active (neutral)' : ''}`
    );
  }
  const edgeTelemetryLine =
    edgeTelemetryParts.length > 0 ? `\n- ${edgeTelemetryParts.join(' | ')}` : '';

  const chains = report.compoundChains ?? [];
  const exploitChains = chains.filter((c) => c.fusionKind !== 'corroborated-root-cause');
  const corroboratedChains = chains.filter((c) => c.fusionKind === 'corroborated-root-cause');
  const liveConfirmedTag = report.previewProvenance ? '`LIVE-CONFIRMED (Preview)`' : '`LIVE-CONFIRMED`';

  let fusionSection = '';
  if (chains.length > 0) {
    const chainRows = [
      ...exploitChains.map((c) => {
        const badges: string[] = [];
        if (c.liveProof?.verified) badges.push(liveConfirmedTag);
        else if (c.confidence) badges.push(`\`${c.confidence}\``);
        const badgeStr = badges.length > 0 ? ` ${badges.join(' ')}` : '';
        return `| **${c.severity}** | ${c.title}${badgeStr} | \`${c.targetScope}\` | ${c.findingIds.length} findings |`;
      }),
      ...corroboratedChains.map((c) => {
        return `| **${c.severity}** | ${c.title} \`CORROBORATED\` | \`${c.targetScope}\` | ${c.findingIds.length} findings |`;
      })
    ];
    fusionSection = `\n### Compound Exploit Chains (${exploitChains.length} active${corroboratedChains.length > 0 ? `, ${corroboratedChains.length} corroborated` : ''})\n| Sev | Compound Risk | Target Scope | Evidence |\n| :--- | :--- | :--- | :--- |\n${chainRows.join('\n')}\n`;
  }

  const keystones = report.keystoneFixes ?? [];
  let keystoneSection = '';
  if (keystones.length > 0) {
    const keystoneLines = keystones.slice(0, 5).map((k, idx) => {
      const action = k.chainBreakerRecipe?.actionTitle ?? k.summary;
      return `${idx + 1}. **\`${k.target}\`** (${k.highestSeverity}) — breaks **${k.chainsBrokenCount}** chain${k.chainsBrokenCount === 1 ? '' : 's'}, resolves **${k.findingsResolvedCount}** finding${k.findingsResolvedCount === 1 ? '' : 's'}: ${action}`;
    });
    keystoneSection = `\n### Keystone Chain-Breaker Order\n${keystoneLines.join('\n')}\n`;
  }

  const displayGroups = groupFindingsForHumanView(report.findings, { maxPerClass: 3 });
  const topFindings: AuditFinding[] = [];
  const groupedTableRows: string[] = [];
  const nonP0RowCap = 12;
  let nonP0RepRows = 0;
  let omittedNonP0Findings = 0;
  let omittedNonP0Groups = 0;
  for (const g of displayGroups) {
    if (g.severity === 'P0') {
      // P0 findings are ALWAYS rendered individually outside rowCap, never grouped or dropped.
      for (const f of g.shownFindings) {
        topFindings.push(f);
        const loc = f.filePath ? (f.line ? `${f.filePath}:${f.line}` : f.filePath) : (f.url ?? '-');
        groupedTableRows.push(
          `| **${f.severity}** | ${getPlainAuditorLabel(f.auditorId)} | \`${f.bugClass}\` | ${f.title} | \`${loc}\` |`
        );
      }
      continue;
    }

    let renderedReps = 0;
    for (const f of g.shownFindings) {
      topFindings.push(f);
      if (nonP0RepRows < nonP0RowCap) {
        const loc = f.filePath ? (f.line ? `${f.filePath}:${f.line}` : f.filePath) : (f.url ?? '-');
        groupedTableRows.push(
          `| **${f.severity}** | ${getPlainAuditorLabel(f.auditorId)} | \`${f.bugClass}\` | ${f.title} | \`${loc}\` |`
        );
        nonP0RepRows += 1;
        renderedReps += 1;
      }
    }
    if (renderedReps === 0) {
      // Never emit an orphaned (+N more) summary row when zero representative rows rendered.
      omittedNonP0Findings += g.totalCount;
      omittedNonP0Groups += 1;
      continue;
    }
    const effectiveHidden = g.shownFindings.length - renderedReps + g.hiddenCount;
    if (effectiveHidden > 0) {
      const badge =
        renderedReps === g.shownFindings.length
          ? g.summarySuffix
          : formatGroupedSummaryBadge(effectiveHidden, g.uniqueFileCount);
      groupedTableRows.push(
        `| **${g.severity}** | ${getPlainAuditorLabel(g.auditorId)} | \`${g.bugClass}\` | _${badge}_ | — |`
      );
    }
  }
  if (omittedNonP0Findings > 0) {
    groupedTableRows.push(
      `| — | — | — | _(+${omittedNonP0Findings} more P1/P2 finding${omittedNonP0Findings === 1 ? '' : 's'} across ${omittedNonP0Groups} group${omittedNonP0Groups === 1 ? '' : 's'} omitted from preview — run with \`--verbose\` for all)_ | — |`
    );
  }

  const findingsSection =
    groupedTableRows.length === 0
      ? 'Zero P0/P1/P2 findings detected.'
      : [
          '| Sev | Category | Bug Class | Title | Location |',
          '| :--- | :--- | :--- | :--- | :--- |',
          ...groupedTableRows
        ].join('\n');

  const suggestionsSection = renderDeterministicSuggestions(topFindings.slice(0, 8), opts);

  const diagWarnings = report.diagnosticWarnings ?? [];
  const covWarnings = report.coverageWarnings ?? [];
  let advisoriesSection = '';
  if (diagWarnings.length > 0 || covWarnings.length > 0) {
    const lines: string[] = [
      '',
      `### Self-Check & Coverage Advisories (Non-Blocking · ${diagWarnings.length + covWarnings.length})`
    ];
    for (const w of diagWarnings.slice(0, 5)) {
      lines.push(`- **[\`${w.code}\`]** ${w.message} _(${w.guidance})_`);
    }
    for (const w of covWarnings.slice(0, 5)) {
      lines.push(`- **[\`${w.code}\`]** ${w.message}`);
    }
    advisoriesSection = `${lines.join('\n')}\n`;
  }

  const subscoresLine = summary.categorySubscores
    ? `\n- **Category Subscores:** ${[
        summary.categorySubscores.security,
        summary.categorySubscores.packagesReliability,
        summary.categorySubscores.accessibilityMobile,
        summary.categorySubscores.launchPerf
      ]
        .map((s) =>
          !s.unverified && (s.notRun || s.score === null || s.grade === null)
            ? `${s.label}: N/A (not run)`
            : `${s.label}: ${s.score ?? 0}/100 (${s.grade ?? 'F'}${s.unverified ? ' · Unverified' : ''})`
        )
        .join(' · ')}`
    : '';

  return `## ProdWeld Pre-Deploy Gate — **${badge}** (${summary.score}/100 · Grade ${summary.grade})

- **P0 Blockers:** ${summary.p0Count} | **P1 High:** ${summary.p1Count} | **P2 Polish:** ${summary.p2Count} | **Checks Evaluated:** ${summary.totalChecksEvaluated}${subscoresLine}${deltaLine}${governanceLine}${edgeTelemetryLine}
${fusionSection}${keystoneSection}${advisoriesSection}
### Compliance Snapshot
| Framework | Controls Clean | Open Hits | Status | Scope / Notes |
| :--- | :--- | :--- | :--- | :--- |
${complianceRows}

### Top Findings
${findingsSection}
${suggestionsSection}`;
}
