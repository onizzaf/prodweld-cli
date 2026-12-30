import type { AuditDiffReport, AuditFinding, AuditReport } from '../types.js';
import { summarizeCompliance } from './complianceMap.js';
import { getPlainAuditorLabel } from './sanitization.js';

interface SuggestionEntry {
  lang: string;
  code: string;
}

const DETERMINISTIC_SUGGESTIONS: Readonly<Record<string, SuggestionEntry>> = {
  'cors-wildcard': {
    lang: 'ts',
    code: "res.setHeader('Access-Control-Allow-Origin', process.env.ALLOWED_ORIGIN ?? 'https://app.example.com');"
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
    code: 'Reporting-Endpoints: csp-endpoint="https://example.com/csp-reports"'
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
    code: 'allow_origins=[os.environ.get("ALLOWED_ORIGIN", "https://app.example.com")]'
  }
};

export interface PrReviewSuggestionItem {
  path: string;
  line: number;
  side: 'RIGHT';
  bugClass: string;
  title: string;
  body: string;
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
  maxSuggestions = 10
): PrReviewSuggestionItem[] {
  const out: PrReviewSuggestionItem[] = [];
  const seen = new Set<string>();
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

function renderDeterministicSuggestions(findings: readonly AuditFinding[]): string {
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

export function renderPrCommentMarkdown(report: AuditReport, diff?: AuditDiffReport): string {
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

  const topFindings = [...report.findings]
    .sort((a, b) => ({ P0: 0, P1: 1, P2: 2 }[a.severity] - { P0: 0, P1: 1, P2: 2 }[b.severity]))
    .slice(0, 8);

  const findingsSection =
    topFindings.length === 0
      ? 'Zero P0/P1/P2 findings detected.'
      : [
          '| Sev | Category | Bug Class | Title | Location |',
          '| :--- | :--- | :--- | :--- | :--- |',
          ...topFindings.map((f) => {
            const loc = f.filePath ? (f.line ? `${f.filePath}:${f.line}` : f.filePath) : (f.url ?? '-');
            return `| **${f.severity}** | ${getPlainAuditorLabel(f.auditorId)} | \`${f.bugClass}\` | ${f.title} | \`${loc}\` |`;
          })
        ].join('\n');

  const suggestionsSection = renderDeterministicSuggestions(topFindings);

  return `## ProdWeld Pre-Deploy Gate — **${badge}** (${summary.score}/100 · Grade ${summary.grade})

- **P0 Blockers:** ${summary.p0Count} | **P1 High:** ${summary.p1Count} | **P2 Polish:** ${summary.p2Count} | **Checks Evaluated:** ${summary.totalChecksEvaluated}${deltaLine}${governanceLine}${edgeTelemetryLine}
${fusionSection}${keystoneSection}
### Compliance Snapshot
| Framework | Controls Clean | Open Hits | Status | Scope / Notes |
| :--- | :--- | :--- | :--- | :--- |
${complianceRows}

### Top Findings
${findingsSection}
${suggestionsSection}`;
}
