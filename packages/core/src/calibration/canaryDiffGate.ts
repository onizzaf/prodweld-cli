import fs from 'node:fs';
import path from 'node:path';
import { runAudit } from '../runner/runAudit.js';
import type { AuditReport, AuditTier } from '../types.js';

export interface CanaryRepoEntry {
  repoId: string;
  status: 'PASS' | 'FAIL';
  score: number;
  grade: string;
  p0Count: number;
  p1Count: number;
  p2Count: number;
  totalFindings: number;
  topBugClasses: string[];
  findingCountsByRule: Record<string, number>;
  /** Optional P0/P1-only counts per rule for accurate noise-spike attribution. */
  p0p1CountsByRule?: Record<string, number>;
}

export interface CanaryShelfSnapshot {
  schemaVersion: '1.0.0';
  generatedAt: string;
  sourceKind: 'reports-dir' | 'shelf-scan';
  repoCount: number;
  repos: Record<string, CanaryRepoEntry>;
  warnings: string[];
}

export type CanaryRegressionKind = 'pass-to-fail' | 'p0p1-noise-spike';

export interface CanaryRepoDiff {
  repoId: string;
  baselineStatus: 'PASS' | 'FAIL';
  currentStatus: 'PASS' | 'FAIL';
  baselineP0P1: number;
  currentP0P1: number;
  p0p1Delta: number;
  /** Percentage spike vs baseline, or null when baselineP0P1 === 0 and currentP0P1 > 0. */
  p0p1SpikePct: number | null;
  newP0P1FromZero: boolean;
  scoreDelta: number;
  regressions: CanaryRegressionKind[];
  spikedRules: Array<{ ruleId: string; baseline: number; current: number; delta: number }>;
}

export interface CanaryDiffResult {
  schemaVersion: '1.0.0';
  passed: boolean;
  maxNoiseSpikePct: number;
  sharedRepoCount: number;
  passToFailCount: number;
  noiseSpikeCount: number;
  aggregateBaselineP0P1: number;
  aggregateCurrentP0P1: number;
  aggregateP0P1Delta: number;
  aggregateSpikePct: number | null;
  aggregateSpikeFlagged: boolean;
  repoDiffs: CanaryRepoDiff[];
  topSpikingRules: Array<{ ruleId: string; delta: number }>;
  addedRepos: string[];
  missingRepos: string[];
  warnings: string[];
}

export interface CanaryDiffOptions {
  /** Maximum allowed P0/P1 percentage increase before flagging a noise spike (default: 20). */
  maxNoiseSpikePct?: number;
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function sanitizeCount(value: unknown): number {
  return typeof value === 'number' && Number.isFinite(value) && value >= 0
    ? Math.trunc(value)
    : 0;
}

function exceedsSpikePct(baseCount: number, currCount: number, maxSpikePct: number): boolean {
  if (currCount <= baseCount) return false;
  if (baseCount === 0) return currCount > 0;
  // Compare with exact ratio to avoid floating-point false positives at the exact threshold (e.g. 5 -> 6 at 20%).
  const delta = currCount - baseCount;
  if (Number.isInteger(maxSpikePct)) {
    return delta * 100 > baseCount * maxSpikePct;
  }
  return (delta / baseCount) * 100 > maxSpikePct + 1e-9;
}

function computeSpikePct(baseCount: number, currCount: number): number | null {
  if (baseCount === 0) {
    return currCount === 0 ? 0 : null;
  }
  return Math.round((((currCount - baseCount) / baseCount) * 100) * 100) / 100;
}

export function extractCanaryRepoEntry(repoId: string, report: AuditReport): CanaryRepoEntry {
  const countsMap = new Map<string, number>();
  const p0p1Map = new Map<string, number>();
  let computedP0 = 0;
  let computedP1 = 0;
  let computedP2 = 0;

  const findings = Array.isArray(report.findings) ? report.findings : [];
  for (const f of findings) {
    if (!f || typeof f !== 'object') continue;
    const rule = typeof f.bugClass === 'string' && f.bugClass.trim() ? f.bugClass.trim() : 'unknown';
    countsMap.set(rule, (countsMap.get(rule) ?? 0) + 1);
    const sev = String(f.severity ?? '').trim().toUpperCase();
    if (sev === 'P0') {
      computedP0 += 1;
      p0p1Map.set(rule, (p0p1Map.get(rule) ?? 0) + 1);
    } else if (sev === 'P1') {
      computedP1 += 1;
      p0p1Map.set(rule, (p0p1Map.get(rule) ?? 0) + 1);
    } else if (sev === 'P2') {
      computedP2 += 1;
    }
  }

  const summary = report.summary;
  const p0Count = typeof summary?.p0Count === 'number' ? sanitizeCount(summary.p0Count) : computedP0;
  const p1Count = typeof summary?.p1Count === 'number' ? sanitizeCount(summary.p1Count) : computedP1;
  const p2Count = typeof summary?.p2Count === 'number' ? sanitizeCount(summary.p2Count) : computedP2;
  const status: 'PASS' | 'FAIL' =
    summary?.status === 'PASS' ? 'PASS' : summary?.status === 'FAIL' ? 'FAIL' : p0Count + p1Count > 0 ? 'FAIL' : 'PASS';
  const score =
    typeof summary?.score === 'number' && Number.isFinite(summary.score) ? summary.score : 0;
  const grade = typeof summary?.grade === 'string' && summary.grade.trim() ? summary.grade.trim() : 'N/A';

  const sortedRules = [...countsMap.entries()].sort((a, b) => {
    if (b[1] !== a[1]) return b[1] - a[1];
    return a[0].localeCompare(b[0]);
  });

  const findingCountsByRule: Record<string, number> = Object.create(null);
  for (const [rule, count] of sortedRules) {
    findingCountsByRule[rule] = count;
  }

  const sortedP0P1 = [...p0p1Map.entries()].sort((a, b) => {
    if (b[1] !== a[1]) return b[1] - a[1];
    return a[0].localeCompare(b[0]);
  });
  const p0p1CountsByRule: Record<string, number> = Object.create(null);
  for (const [rule, count] of sortedP0P1) {
    p0p1CountsByRule[rule] = count;
  }

  return {
    repoId,
    status,
    score,
    grade,
    p0Count,
    p1Count,
    p2Count,
    totalFindings: findings.length,
    topBugClasses: sortedRules.slice(0, 5).map(([rule]) => rule),
    findingCountsByRule,
    p0p1CountsByRule
  };
}

/**
 * Compares baseline and current local canary snapshots without network access.
 * Flags any PASS -> FAIL regression and any P0/P1 noise spike strictly greater than maxNoiseSpikePct (default 20%).
 */
export function evaluateCanaryDiff(
  baseline: CanaryShelfSnapshot,
  current: CanaryShelfSnapshot,
  options: CanaryDiffOptions = {}
): CanaryDiffResult {
  if (
    options.maxNoiseSpikePct !== undefined &&
    (typeof options.maxNoiseSpikePct !== 'number' ||
      !Number.isFinite(options.maxNoiseSpikePct) ||
      options.maxNoiseSpikePct < 0)
  ) {
    throw new Error(`maxNoiseSpikePct must be a finite number >= 0 (received ${options.maxNoiseSpikePct}).`);
  }
  const maxNoiseSpikePct = options.maxNoiseSpikePct ?? 20;

  const warnings: string[] = [];
  const baseRepos = isPlainObject(baseline?.repos) ? baseline.repos : {};
  const currRepos = isPlainObject(current?.repos) ? current.repos : {};

  const baseKeys = Object.keys(baseRepos).filter((k) => Object.prototype.hasOwnProperty.call(baseRepos, k)).sort();
  const currKeys = Object.keys(currRepos).filter((k) => Object.prototype.hasOwnProperty.call(currRepos, k)).sort();
  const baseSet = new Set(baseKeys);
  const currSet = new Set(currKeys);

  const sharedKeys = baseKeys.filter((k) => currSet.has(k));
  const addedRepos = currKeys.filter((k) => !baseSet.has(k));
  const missingRepos = baseKeys.filter((k) => !currSet.has(k));

  if (sharedKeys.length === 0) {
    warnings.push('No shared repos between baseline and current snapshots.');
  }
  if (missingRepos.length > 0) {
    warnings.push(`${missingRepos.length} baseline repo(s) missing from current snapshot.`);
  }

  let passToFailCount = 0;
  let noiseSpikeCount = 0;
  let invalidSharedCount = 0;
  let aggregateBaselineP0P1 = 0;
  let aggregateCurrentP0P1 = 0;
  const globalRuleDeltas = new Map<string, number>();
  const repoDiffs: CanaryRepoDiff[] = [];

  for (const repoId of sharedKeys) {
    const base = baseRepos[repoId];
    const curr = currRepos[repoId];
    if (!isPlainObject(base) || !isPlainObject(curr)) {
      invalidSharedCount += 1;
      warnings.push(`Invalid snapshot entry for shared repo "${repoId}".`);
      continue;
    }

    const baseP0P1 = sanitizeCount(base.p0Count) + sanitizeCount(base.p1Count);
    const currP0P1 = sanitizeCount(curr.p0Count) + sanitizeCount(curr.p1Count);
    aggregateBaselineP0P1 += baseP0P1;
    aggregateCurrentP0P1 += currP0P1;

    const baseStatus: 'PASS' | 'FAIL' = base.status === 'PASS' ? 'PASS' : 'FAIL';
    const currStatus: 'PASS' | 'FAIL' = curr.status === 'PASS' ? 'PASS' : 'FAIL';
    const regressions: CanaryRegressionKind[] = [];

    if (baseStatus === 'PASS' && currStatus === 'FAIL') {
      regressions.push('pass-to-fail');
      passToFailCount += 1;
    }

    const newP0P1FromZero = baseP0P1 === 0 && currP0P1 > 0;
    const spiked = exceedsSpikePct(baseP0P1, currP0P1, maxNoiseSpikePct);
    if (spiked) {
      regressions.push('p0p1-noise-spike');
      noiseSpikeCount += 1;
    }

    const useP0P1Attribution =
      isPlainObject(base.p0p1CountsByRule) && isPlainObject(curr.p0p1CountsByRule);
    const baseRules = useP0P1Attribution
      ? base.p0p1CountsByRule!
      : isPlainObject(base.findingCountsByRule)
        ? base.findingCountsByRule
        : {};
    const currRules = useP0P1Attribution
      ? curr.p0p1CountsByRule!
      : isPlainObject(curr.findingCountsByRule)
        ? curr.findingCountsByRule
        : {};
    const allRuleKeys = new Set([
      ...Object.keys(baseRules).filter((k) => Object.prototype.hasOwnProperty.call(baseRules, k)),
      ...Object.keys(currRules).filter((k) => Object.prototype.hasOwnProperty.call(currRules, k))
    ]);

    const spikedRules: Array<{ ruleId: string; baseline: number; current: number; delta: number }> = [];
    for (const ruleId of allRuleKeys) {
      const bCount = sanitizeCount(baseRules[ruleId]);
      const cCount = sanitizeCount(currRules[ruleId]);
      const delta = cCount - bCount;
      if (delta > 0) {
        spikedRules.push({ ruleId, baseline: bCount, current: cCount, delta });
        globalRuleDeltas.set(ruleId, (globalRuleDeltas.get(ruleId) ?? 0) + delta);
      }
    }
    spikedRules.sort((a, b) => b.delta - a.delta || a.ruleId.localeCompare(b.ruleId));

    repoDiffs.push({
      repoId,
      baselineStatus: baseStatus,
      currentStatus: currStatus,
      baselineP0P1: baseP0P1,
      currentP0P1: currP0P1,
      p0p1Delta: currP0P1 - baseP0P1,
      p0p1SpikePct: computeSpikePct(baseP0P1, currP0P1),
      newP0P1FromZero,
      scoreDelta:
        (typeof curr.score === 'number' && Number.isFinite(curr.score) ? curr.score : 0) -
        (typeof base.score === 'number' && Number.isFinite(base.score) ? base.score : 0),
      regressions,
      spikedRules: spikedRules.slice(0, 5)
    });
  }

  const aggregateSpikeFlagged =
    repoDiffs.length > 0 &&
    exceedsSpikePct(aggregateBaselineP0P1, aggregateCurrentP0P1, maxNoiseSpikePct);

  const topSpikingRules = [...globalRuleDeltas.entries()]
    .map(([ruleId, delta]) => ({ ruleId, delta }))
    .sort((a, b) => b.delta - a.delta || a.ruleId.localeCompare(b.ruleId))
    .slice(0, 10);

  const passed =
    repoDiffs.length > 0 &&
    invalidSharedCount === 0 &&
    passToFailCount === 0 &&
    noiseSpikeCount === 0 &&
    !aggregateSpikeFlagged;

  return {
    schemaVersion: '1.0.0',
    passed,
    maxNoiseSpikePct,
    sharedRepoCount: repoDiffs.length,
    passToFailCount,
    noiseSpikeCount,
    aggregateBaselineP0P1,
    aggregateCurrentP0P1,
    aggregateP0P1Delta: aggregateCurrentP0P1 - aggregateBaselineP0P1,
    aggregateSpikePct: computeSpikePct(aggregateBaselineP0P1, aggregateCurrentP0P1),
    aggregateSpikeFlagged,
    repoDiffs,
    topSpikingRules,
    addedRepos,
    missingRepos,
    warnings
  };
}

export function buildCanarySnapshotFromReportsDir(reportsDir: string): CanaryShelfSnapshot {
  const absDir = path.resolve(reportsDir);
  if (!fs.existsSync(absDir)) {
    throw new Error(`Canary reports directory not found: ${absDir}`);
  }
  const entries = fs
    .readdirSync(absDir, { withFileTypes: true })
    .filter((e) => e.isFile() && e.name.endsWith('.json'))
    .sort((a, b) => a.name.localeCompare(b.name));

  const repos: Record<string, CanaryRepoEntry> = Object.create(null);
  const warnings: string[] = [];
  let repoCount = 0;

  for (const entry of entries) {
    const fullPath = path.join(absDir, entry.name);
    try {
      const parsed = JSON.parse(fs.readFileSync(fullPath, 'utf8'));
      if (!isPlainObject(parsed) || (!isPlainObject(parsed.summary) && !Array.isArray(parsed.findings))) {
        warnings.push(`Skipped non-report JSON: ${entry.name}`);
        continue;
      }
      const repoId = entry.name.replace(/\.json$/i, '');
      repos[repoId] = extractCanaryRepoEntry(repoId, parsed as unknown as AuditReport);
      repoCount += 1;
    } catch (err) {
      warnings.push(
        `Skipped unreadable JSON ${entry.name}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  return {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    sourceKind: 'reports-dir',
    repoCount,
    repos,
    warnings
  };
}

export async function buildCanarySnapshotFromShelfDir(
  shelfDir: string,
  options: { tier?: AuditTier } = {}
): Promise<CanaryShelfSnapshot> {
  const absShelf = path.resolve(shelfDir);
  if (!fs.existsSync(absShelf)) {
    throw new Error(`Canary shelf directory not found: ${absShelf}`);
  }
  const tier: AuditTier = options.tier ?? 'fast';
  const subdirs = fs
    .readdirSync(absShelf, { withFileTypes: true })
    .filter((e) => e.isDirectory() && !e.name.startsWith('.') && e.name !== 'node_modules')
    .sort((a, b) => a.name.localeCompare(b.name));

  const repos: Record<string, CanaryRepoEntry> = Object.create(null);
  const warnings: string[] = [];
  let repoCount = 0;

  for (const dir of subdirs) {
    const repoPath = path.join(absShelf, dir.name);
    try {
      const report = await runAudit({
        repoPath,
        tier,
        online: false
      });
      repos[dir.name] = extractCanaryRepoEntry(dir.name, report);
      repoCount += 1;
    } catch (err) {
      warnings.push(
        `Failed to scan shelf repo ${dir.name}: ${err instanceof Error ? err.message : String(err)}`
      );
    }
  }

  return {
    schemaVersion: '1.0.0',
    generatedAt: new Date().toISOString(),
    sourceKind: 'shelf-scan',
    repoCount,
    repos,
    warnings
  };
}

export function loadCanarySnapshot(filePath: string): CanaryShelfSnapshot {
  const abs = path.resolve(filePath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Canary snapshot file not found: ${abs}`);
  }
  const parsed = JSON.parse(fs.readFileSync(abs, 'utf8'));
  if (!isPlainObject(parsed) || !isPlainObject(parsed.repos)) {
    throw new Error(`Invalid canary snapshot format in ${abs}: expected object with "repos".`);
  }
  for (const key of Object.keys(parsed.repos)) {
    if (!Object.prototype.hasOwnProperty.call(parsed.repos, key)) continue;
    if (!isPlainObject(parsed.repos[key])) {
      throw new Error(
        `Invalid canary snapshot format in ${abs}: repo entry "${key}" must be a JSON object.`
      );
    }
  }
  return parsed as unknown as CanaryShelfSnapshot;
}

export function saveCanarySnapshot(filePath: string, snapshot: CanaryShelfSnapshot): string {
  const abs = path.resolve(filePath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, JSON.stringify(snapshot, null, 2) + '\n', 'utf8');
  return abs;
}

export function renderCanaryDiffText(diff: CanaryDiffResult): string {
  const lines: string[] = [];
  const verdict = diff.passed ? 'PASS' : 'FAIL';
  lines.push(`=== ProdWeld Local Canary Diff Gate: ${verdict} ===`);
  const aggPctLabel =
    diff.aggregateSpikePct === null ? 'new from 0' : `${diff.aggregateSpikePct >= 0 ? '+' : ''}${diff.aggregateSpikePct}%`;
  lines.push(
    `Shared repos: ${diff.sharedRepoCount} | PASS->FAIL regressions: ${diff.passToFailCount} | P0/P1 noise spikes (>${diff.maxNoiseSpikePct}%): ${diff.noiseSpikeCount}`
  );
  lines.push(
    `Aggregate P0/P1: ${diff.aggregateBaselineP0P1} -> ${diff.aggregateCurrentP0P1} (${diff.aggregateP0P1Delta >= 0 ? '+' : ''}${diff.aggregateP0P1Delta}, ${aggPctLabel})${diff.aggregateSpikeFlagged ? ' [SPIKE FLAGGED]' : ''}`
  );

  const flagged = diff.repoDiffs.filter((r) => r.regressions.length > 0);
  if (flagged.length > 0) {
    lines.push('');
    lines.push('Regressed repos:');
    for (const r of flagged) {
      const pct = r.newP0P1FromZero
        ? 'new from 0'
        : r.p0p1SpikePct === null
          ? 'n/a'
          : `${r.p0p1SpikePct >= 0 ? '+' : ''}${r.p0p1SpikePct}%`;
      lines.push(
        `  - ${r.repoId}: ${r.baselineStatus}->${r.currentStatus} | P0/P1 ${r.baselineP0P1}->${r.currentP0P1} (${pct}) [${r.regressions.join(', ')}]`
      );
      if (r.spikedRules.length > 0) {
        lines.push(
          `    spiked: ${r.spikedRules.map((s) => `${s.ruleId} (+${s.delta})`).join(', ')}`
        );
      }
    }
  }

  if (diff.topSpikingRules.length > 0) {
    lines.push('');
    lines.push(
      `Top rule deltas: ${diff.topSpikingRules.slice(0, 5).map((s) => `${s.ruleId} (+${s.delta})`).join(', ')}`
    );
  }

  if (diff.warnings.length > 0) {
    lines.push('');
    lines.push('Warnings:');
    for (const w of diff.warnings) {
      lines.push(`  - ${w}`);
    }
  }

  return lines.join('\n');
}
