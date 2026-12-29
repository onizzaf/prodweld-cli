import fs from 'node:fs';
import path from 'node:path';
import { checkBadgeEligibility, renderVerifiedBadge } from '../report/badgeRenderer.js';
import { diffReports } from '../report/diff.js';
import { runAudit } from '../runner/runAudit.js';
import type { AuditDiffReport, AuditReport } from '../types.js';

export type DriftWatchStatus = 'INITIALIZED' | 'NO_DRIFT' | 'DRIFT_DETECTED';

export interface WatchHistoryEntry {
  checkedAt: string;
  score: number;
  grade: AuditReport['summary']['grade'];
  p0Count: number;
  p1Count: number;
  p2Count: number;
  status: DriftWatchStatus;
}

export interface WatchState {
  schemaVersion: '1.0.0';
  targetLabel: string;
  lastKnownGood: AuditReport;
  history: WatchHistoryEntry[];
}

export interface DriftWatchResult {
  status: DriftWatchStatus;
  currentReport: AuditReport;
  diff?: AuditDiffReport;
  statePath: string;
  alertPath?: string;
  refreshedBadgePath?: string;
  historyCount: number;
}

export interface DriftComparisonOutcome {
  diff: AuditDiffReport;
  drifted: boolean;
  status: DriftWatchStatus;
  alertMarkdown?: string;
}

export function evaluateDriftWatchComparison(
  lastKnownGood: AuditReport,
  currentReport: AuditReport
): DriftComparisonOutcome {
  const diff = diffReports(lastKnownGood, currentReport);
  const newChains = diff.newCompoundChains ?? [];
  const drifted =
    diff.newRegressions.length > 0 ||
    newChains.length > 0 ||
    currentReport.summary.score < lastKnownGood.summary.score ||
    currentReport.summary.p0Count > lastKnownGood.summary.p0Count;

  const status: DriftWatchStatus = drifted ? 'DRIFT_DETECTED' : 'NO_DRIFT';
  if (!drifted) {
    return { diff, drifted, status };
  }

  const regList =
    diff.newRegressions.length > 0
      ? diff.newRegressions.map((f) => `- **${f.severity} (${f.bugClass}):** ${f.title}`).join('\n')
      : '- Score dropped below last-known-good baseline.';
  const tripwireSection =
    newChains.length > 0
      ? `\n## Chain-Completion Tripwire Triggered (${newChains.length})\n${newChains
          .map(
            (c) =>
              `- **[${c.severity}${c.confidence ? ` · ${c.confidence}` : ''}] ${c.title}** (\`${c.megaAuditorName}\` / \`${c.megaAuditorCode}\`) @ \`${c.targetScope}\`${c.attackPath ? ` — Path: ${c.attackPath.summary}` : ''}`
          )
          .join('\n')}\n`
      : '';
  const alertMarkdown = `# ProdWeld Drift Alert — ${currentReport.target.label}

- **Checked:** ${currentReport.generatedAt}
- **Score Shift:** ${diff.scoreBefore} (${diff.gradeBefore}) → **${diff.scoreAfter} (${diff.gradeAfter})** (${diff.scoreDelta >= 0 ? '+' : ''}${diff.scoreDelta})
- **P0 Blockers:** ${diff.p0Before} → ${diff.p0After}
- **New Regressions:** ${diff.newRegressions.length}
- **New Exploit Chains Completed:** ${newChains.length}
${tripwireSection}
## Regressions Detected
${regList}

Re-run \`prodweld loop:start\` to triage and fix these regressions cleanly.
`;

  return { diff, drifted, status, alertMarkdown };
}

export function maybeRefreshLivingTrustBadge(
  report: AuditReport,
  badgeOutputPath: string,
  opts?: { scorecardUrl?: string; ttlDays?: number }
): string | undefined {
  const eligibility = checkBadgeEligibility(report);
  if (!eligibility.eligible) return undefined;
  const bundle = renderVerifiedBadge(report, {
    label: report.target.label,
    scorecardUrl: opts?.scorecardUrl,
    livingBadge: true,
    ttlDays: opts?.ttlDays ?? 30
  });
  fs.mkdirSync(path.dirname(badgeOutputPath), { recursive: true });
  fs.writeFileSync(badgeOutputPath, bundle.svg, 'utf8');
  return badgeOutputPath;
}

/**
 * Loop 5: Continuous Drift-Watch Loop ($49/mo ProdWeld Watch engine).
 * Compares live production against `lastKnownGood`, appends history, writes DRIFT_ALERT.md on regressions,
 * and auto-refreshes Living Trust Badges (30d TTL) on clean passes.
 */
export async function runDriftWatch(opts: {
  url?: string;
  staticDir?: string;
  routes?: readonly string[];
  crawl?: boolean;
  maxPages?: number;
  concurrency?: number;
  statePath: string;
  outDir: string;
  label?: string;
  refreshBadgePath?: string;
  badgeScorecardUrl?: string;
  badgeTtlDays?: number;
}): Promise<DriftWatchResult> {
  const outDir = path.resolve(opts.outDir);
  const statePath = path.resolve(opts.statePath);
  fs.mkdirSync(outDir, { recursive: true });
  fs.mkdirSync(path.dirname(statePath), { recursive: true });

  const currentReport = await runAudit({
    label: opts.label ?? opts.url ?? (opts.staticDir ? path.basename(opts.staticDir) : 'watch-target'),
    tier: 'release',
    url: opts.url,
    staticDir: opts.staticDir,
    routes: opts.routes,
    ...(opts.crawl ? { crawl: true } : {}),
    ...(opts.maxPages !== undefined ? { maxPages: opts.maxPages } : {}),
    online: true,
    concurrency: opts.concurrency,
    outDir
  });

  if (!fs.existsSync(statePath)) {
    const initialState: WatchState = {
      schemaVersion: '1.0.0',
      targetLabel: currentReport.target.label,
      lastKnownGood: currentReport,
      history: [
        {
          checkedAt: currentReport.generatedAt,
          score: currentReport.summary.score,
          grade: currentReport.summary.grade,
          p0Count: currentReport.summary.p0Count,
          p1Count: currentReport.summary.p1Count,
          p2Count: currentReport.summary.p2Count,
          status: 'INITIALIZED'
        }
      ]
    };
    fs.writeFileSync(statePath, JSON.stringify(initialState, null, 2), 'utf8');
    const badgeTarget = opts.refreshBadgePath
      ? path.resolve(opts.refreshBadgePath)
      : path.join(outDir, 'verified-badge.svg');
    const refreshedBadgePath = maybeRefreshLivingTrustBadge(currentReport, badgeTarget, {
      scorecardUrl: opts.badgeScorecardUrl,
      ttlDays: opts.badgeTtlDays
    });
    return {
      status: 'INITIALIZED',
      currentReport,
      statePath,
      ...(refreshedBadgePath ? { refreshedBadgePath } : {}),
      historyCount: 1
    };
  }

  const state = JSON.parse(fs.readFileSync(statePath, 'utf8')) as WatchState;
  const { diff, drifted, status, alertMarkdown } = evaluateDriftWatchComparison(
    state.lastKnownGood,
    currentReport
  );

  state.history.push({
    checkedAt: currentReport.generatedAt,
    score: currentReport.summary.score,
    grade: currentReport.summary.grade,
    p0Count: currentReport.summary.p0Count,
    p1Count: currentReport.summary.p1Count,
    p2Count: currentReport.summary.p2Count,
    status
  });

  let alertPath: string | undefined;
  let refreshedBadgePath: string | undefined;
  if (drifted && alertMarkdown) {
    alertPath = path.join(outDir, 'DRIFT_ALERT.md');
    fs.writeFileSync(alertPath, alertMarkdown, 'utf8');
    fs.writeFileSync(path.join(outDir, 'DRIFT_ALERT.json'), JSON.stringify(diff, null, 2), 'utf8');
  } else {
    state.lastKnownGood = currentReport;
    const badgeTarget = opts.refreshBadgePath
      ? path.resolve(opts.refreshBadgePath)
      : path.join(outDir, 'verified-badge.svg');
    refreshedBadgePath = maybeRefreshLivingTrustBadge(currentReport, badgeTarget, {
      scorecardUrl: opts.badgeScorecardUrl,
      ttlDays: opts.badgeTtlDays
    });
  }

  fs.writeFileSync(statePath, JSON.stringify(state, null, 2), 'utf8');
  return {
    status,
    currentReport,
    diff,
    statePath,
    ...(alertPath ? { alertPath } : {}),
    ...(refreshedBadgePath ? { refreshedBadgePath } : {}),
    historyCount: state.history.length
  };
}
