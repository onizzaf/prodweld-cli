import fs from 'node:fs';
import path from 'node:path';
import type { CalibrationReport } from './types.js';

function mdCell(raw: string): string {
  return raw.replace(/\|/g, '\\|').replace(/\r?\n/g, ' ').trim();
}

export function renderCalibrationMarkdown(report: CalibrationReport): string {
  const s = report.summary;
  const lines: string[] = [
    `# WeldLab Calibration & Blind-Spot Report — \`${report.targetId}\``,
    '',
    `> Generated: \`${report.generatedAt}\` · Engine Fingerprint: \`${report.engineFingerprint.slice(0, 12)}\` · Targets: \`${s.targetCount}\``,
    '',
    '## Executive Summary',
    '',
    '| Metric | Value |',
    '| :--- | :--- |',
    `| Git Commits Indexed | **${s.totalCommitsIndexed}** |`,
    `| Live Deploys Aligned (\`repo+url\`) | **${s.totalDeploysAligned}** |`,
    `| Failed Deploys Skipped (\`repo-only\`) | **${s.failedDeploysSkipped}** |`,
    `| High-Signal Pairs Replayed | **${s.pairsReplayed}** |`,
    `| Unique Snapshots Evaluated | **${s.uniqueSnapshotsReplayed}** (${s.cacheHits} cache hit, ${s.cacheMisses} live) |`,
    `| URL -> Repo-Only Fallbacks | **${s.urlFallbackToRepoOnlyCount}** |`,
    `| Fix-Intent Catch Rate (Recall) | **${s.caughtFixPairs}/${s.fixIntentPairs} (${s.catchRatePct}%)** |`,
    `| Resolved Findings Across Pairs | **${s.totalResolvedFindings}** |`,
    `| New Regressions Observed | **${s.totalRegressions}** |`,
    `| Blind-Spot Candidates Surfaced | **${s.blindSpotCandidateCount}** |`,
    `| Noise / Severity Review Rules | **${s.highNoiseRuleCount} high-noise · ${s.reviewSeverityRuleCount} review-severity** |`,
    `| Mined Real-World Fix Patterns | **${s.fixPatternCount}** |`,
    ''
  ];

  // Longitudinal Anchor Trajectory
  lines.push('## 1. Longitudinal Score Trajectory (Stride Anchors)', '');
  if (report.anchors.length === 0) {
    lines.push('_No stride anchors evaluated._', '');
  } else {
    lines.push(
      '| Date | Commit | Mode | Score | Grade | P0 / P1 / P2 | Subject |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
    );
    for (const a of report.anchors) {
      const date = a.timestamp.slice(0, 10);
      const sha = a.snapshotId.slice(0, 8);
      const subj = mdCell((a.commitSubject ?? '').slice(0, 72));
      lines.push(
        `| ${date} | \`${sha}\` | \`${a.mode}\` | **${a.score}/100** | ${a.grade} | ${a.p0Count} / ${a.p1Count} / ${a.p2Count} | ${subj} |`
      );
    }
    lines.push('');
  }

  // Blind-Spot Candidates (Recall)
  lines.push('## 2. Top Blind-Spot Candidates (Recall Gaps)', '');
  if (report.blindSpotCandidates.length === 0) {
    lines.push('_Zero missed fix-intent commits in this replay._', '');
  } else {
    for (const c of report.blindSpotCandidates.slice(0, 15)) {
      lines.push(
        `### ${c.candidateId} — [${c.confidence.toUpperCase()} / \`${c.inferredCategory}\`] \`${c.commitSha.slice(0, 8)}\``,
        `- **Commit:** ${c.commitSubject}`,
        `- **Pair:** \`${c.pairId}\``,
        `- **Why Missed:** ${c.reasonMissed}`,
        `- **Changed Files (${c.changedFiles.length}):** ${c.changedFiles.slice(0, 6).map((f) => `\`${f}\``).join(', ')}`,
        '- **Promote Command:**',
        '```powershell',
        c.suggestedScaffoldCmd,
        '```',
        ''
      );
    }
  }

  // Persistence & Noise Leaderboard (Precision)
  lines.push('## 3. Rule Persistence & Noise Leaderboard (Precision)', '');
  if (s.targetCount === 1) {
    lines.push(
      '> **Multi-Site Diversity Guard:** Single-site dataset (`targetCount = 1`). Never downgrade rule severities globally until validated across >= 2 independent repos/stacks.',
      ''
    );
  }
  if (report.rulePrecision.length === 0) {
    lines.push('_No findings recorded across replayed pairs or anchors._', '');
  } else {
    lines.push(
      '| Auditor | Bug Class | Severity | Sightings | Resolved | Max Anchor Persistence | Risk | Note |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
    );
    for (const r of report.rulePrecision.slice(0, 25)) {
      lines.push(
        `| \`${r.auditorId}\` | \`${r.bugClass}\` | ${r.severity} | ${r.totalSightings} | ${r.resolvedCount} | ${r.persistedAcrossAnchors} | \`${r.noiseRisk}\` | ${mdCell(r.note ?? '')} |`
      );
    }
    lines.push('');
  }

  // Mined Fix Patterns
  lines.push('## 4. Mined Real-World Fix Patterns', '');
  if (report.fixPatterns.length === 0) {
    lines.push('_No resolved findings paired with diffs in this replay._', '');
  } else {
    for (const fp of report.fixPatterns.slice(0, 12)) {
      const deltaStr = fp.scoreDelta >= 0 ? `+${fp.scoreDelta}` : String(fp.scoreDelta);
      lines.push(
        `### \`${fp.bugClass}\` (\`${fp.auditorId}\`) — \`${fp.pairId}\` (${deltaStr} pts)`,
        `- **Surface Pattern:** \`${fp.filePattern}\``,
        '```diff',
        fp.diffSummary.slice(0, 900),
        '```',
        ''
      );
    }
  }

  // Pair Results Table
  lines.push('## 5. Replayed Pair Diff Matrix', '');
  if (report.pairResults.length === 0) {
    lines.push('_No pairs replayed._', '');
  } else {
    lines.push(
      '| Pair | Mode | Score Δ | Verdict | Resolved | Regressions | Caught? | Commit |',
      '| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |'
    );
    for (const p of report.pairResults) {
      const delta = p.scoreDelta >= 0 ? `+${p.scoreDelta}` : String(p.scoreDelta);
      const subj = mdCell((p.afterCommitSubject ?? '').slice(0, 60));
      lines.push(
        `| \`${p.pairId}\` | \`${p.comparableMode}\` | ${p.scoreBefore}→${p.scoreAfter} (${delta}) | \`${p.verdict}\` | ${p.resolvedCount} | ${p.regressionCount} | ${p.caughtAtBefore ? 'YES' : 'NO'} | ${subj} |`
      );
    }
    lines.push('');
  }

  return lines.join('\n');
}

export function writeCalibrationArtifacts(
  report: CalibrationReport,
  outDir: string
): { reportJsonPath: string; reportMdPath: string; fixPatternsPath: string } {
  const absOut = path.resolve(outDir);
  fs.mkdirSync(absOut, { recursive: true });

  const reportJsonPath = path.join(absOut, 'calibration-report.json');
  const reportMdPath = path.join(absOut, 'CALIBRATION_REPORT.md');
  const fixPatternsPath = path.join(absOut, 'fix-patterns.json');

  fs.writeFileSync(reportJsonPath, JSON.stringify(report, null, 2), 'utf8');
  fs.writeFileSync(reportMdPath, renderCalibrationMarkdown(report), 'utf8');
  fs.writeFileSync(fixPatternsPath, JSON.stringify(report.fixPatterns, null, 2), 'utf8');

  return { reportJsonPath, reportMdPath, fixPatternsPath };
}
