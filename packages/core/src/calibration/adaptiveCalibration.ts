import fs from 'node:fs';
import path from 'node:path';
import { loadFalsePositiveInbox } from '../exchange/fpQueue.js';
import type { FalsePositiveProposal } from '../exchange/schema.js';
import type { AuditFinding } from '../types.js';

export interface AdaptiveCalibrationAction {
  findingId: string;
  bugClass: string;
  severity: AuditFinding['severity'];
  filePath?: string;
  action: 'suppressed-p2' | 'downgraded-p1-to-p2' | 'blocked-by-p0-rail';
  matchedFpId: string;
  seenCount: number;
  reason: string;
}

export interface AdaptiveCalibrationResult {
  findings: AuditFinding[];
  suppressedFindings: AuditFinding[];
  actions: AdaptiveCalibrationAction[];
  p0RailBlockedCount: number;
  downgradedP1Count: number;
  suppressedP2Count: number;
  loadedFpCount: number;
}

export const REPO_LOCAL_ADAPTIVE_SOURCE_ALLOWLIST = new Set<string>([
  'prodweld-cli',
  'prodweld-patch-breaker',
  'prodweld-dashboard'
]);

function normalizeRelPath(p?: string): string {
  if (!p) return '';
  return p.replace(/\\/g, '/').replace(/^\.\//, '').toLowerCase();
}

function matchFpEntryForFinding(
  finding: AuditFinding,
  fps: readonly FalsePositiveProposal[]
): { fp: FalsePositiveProposal; exactTargetMatch: boolean } | undefined {
  const normFile = normalizeRelPath(finding.filePath);
  const bc = finding.bugClass.toLowerCase();
  const aid = finding.auditorId.toLowerCase();

  let bestRepoWide: FalsePositiveProposal | undefined;

  for (const fp of fps) {
    // Only active open/confirmed-fix repo-local FP feedback tunes heuristics; resolved/wont-fix entries must never hide future regressions
    if (fp.status === 'wont-fix' || fp.status === 'resolved') continue;
    // Strict allowlist: only repo-local human/breaker sources may suppress or downgrade local findings
    // (both exact-target and repo-wide). Cross-repo logs (weld-corpus-arbiter, bench-messy,
    // wild-corpus-adjudication, weld-arbiter) must never auto-suppress unrelated local repositories,
    // even when generic relative paths like src/app.ts happen to coincide.
    if (!REPO_LOCAL_ADAPTIVE_SOURCE_ALLOWLIST.has(fp.sourceTool.trim().toLowerCase())) continue;
    if (fp.ruleId.toLowerCase() !== bc) continue;
    if (fp.auditorId && fp.auditorId.toLowerCase() !== aid && fp.auditorId !== '*') continue;

    const fpTarget = normalizeRelPath(fp.target);
    if (fpTarget && normFile && (normFile === fpTarget || normFile.endsWith(`/${fpTarget}`))) {
      return { fp, exactTargetMatch: true };
    }
    if (!bestRepoWide || fp.seenCount > bestRepoWide.seenCount) {
      bestRepoWide = fp;
    }
  }

  return bestRepoWide ? { fp: bestRepoWide, exactTargetMatch: false } : undefined;
}

/**
 * Repo-local adaptive calibration engine with an unbypassable P0 safety rail.
 *
 * Reads confirmed false-positive feedback from `fp-inbox.json` and:
 * - **Hard P0 Rail:** Strictly refuses to suppress or downgrade any `P0` finding
 *   (logged transparently in `actions` with `action: 'blocked-by-p0-rail'`).
 * - **P1 tuning:** When an exact `(bugClass, filePath)` has >= 2 recorded FP signals,
 *   downgrades the heuristic `P1` to `P2` advisory with an explicit audit trail rather than silently dropping it.
 * - **P2 noise tuning:** Suppresses noisy `P2` heuristics when exact `(bugClass, filePath)` matches
 *   or when repo-wide FP `seenCount >= 3`.
 */
export function applyRepoLocalAdaptiveCalibration(
  findings: readonly AuditFinding[],
  fps: readonly FalsePositiveProposal[]
): AdaptiveCalibrationResult {
  if (fps.length === 0 || findings.length === 0) {
    return {
      findings: [...findings],
      suppressedFindings: [],
      actions: [],
      p0RailBlockedCount: 0,
      downgradedP1Count: 0,
      suppressedP2Count: 0,
      loadedFpCount: fps.length
    };
  }

  const outFindings: AuditFinding[] = [];
  const suppressedFindings: AuditFinding[] = [];
  const actions: AdaptiveCalibrationAction[] = [];
  let p0RailBlockedCount = 0;
  let downgradedP1Count = 0;
  let suppressedP2Count = 0;

  for (const finding of findings) {
    const match = matchFpEntryForFinding(finding, fps);
    if (!match) {
      outFindings.push(finding);
      continue;
    }

    const { fp, exactTargetMatch } = match;
    const normalizedSeverity = String(finding.severity ?? '').trim().toUpperCase();

    // HARD P0 RAIL: Verified or static P0 findings can NEVER be auto-suppressed or downgraded
    if (normalizedSeverity === 'P0') {
      p0RailBlockedCount += 1;
      actions.push({
        findingId: finding.id,
        bugClass: finding.bugClass,
        severity: 'P0',
        ...(finding.filePath ? { filePath: finding.filePath } : {}),
        action: 'blocked-by-p0-rail',
        matchedFpId: fp.fpId,
        seenCount: fp.seenCount,
        reason: `Hard P0 rail prevented auto-suppression of P0 "${finding.bugClass}" despite FP record "${fp.fpId}".`
      });
      outFindings.push(finding);
      continue;
    }

    if (normalizedSeverity === 'P2' && (exactTargetMatch || fp.seenCount >= 3)) {
      suppressedP2Count += 1;
      suppressedFindings.push(finding);
      actions.push({
        findingId: finding.id,
        bugClass: finding.bugClass,
        severity: 'P2',
        ...(finding.filePath ? { filePath: finding.filePath } : {}),
        action: 'suppressed-p2',
        matchedFpId: fp.fpId,
        seenCount: fp.seenCount,
        reason: exactTargetMatch
          ? `Repo-local FP record "${fp.fpId}" matched exact target for P2 heuristic.`
          : `Repo-local FP record "${fp.fpId}" reached seenCount=${fp.seenCount} (>=3) for P2 heuristic.`
      });
      continue;
    }

    if (normalizedSeverity === 'P1' && exactTargetMatch && fp.seenCount >= 2) {
      downgradedP1Count += 1;
      const tuned: AuditFinding = {
        ...finding,
        severity: 'P2',
        signalTier: finding.signalTier ?? 'hygiene',
        detail: `${finding.detail} [Adaptive calibration: downgraded P1→P2 based on ${fp.seenCount} repo-local FP signal(s) in ${fp.fpId}]`
      };
      outFindings.push(tuned);
      actions.push({
        findingId: finding.id,
        bugClass: finding.bugClass,
        severity: 'P1',
        ...(finding.filePath ? { filePath: finding.filePath } : {}),
        action: 'downgraded-p1-to-p2',
        matchedFpId: fp.fpId,
        seenCount: fp.seenCount,
        reason: `Repo-local FP record "${fp.fpId}" matched exact target with seenCount=${fp.seenCount} (>=2); downgraded P1 to P2 advisory.`
      });
      continue;
    }

    outFindings.push(finding);
  }

  return {
    findings: outFindings,
    suppressedFindings,
    actions,
    p0RailBlockedCount,
    downgradedP1Count,
    suppressedP2Count,
    loadedFpCount: fps.length
  };
}

/**
 * Loads repo-local `fp-inbox.json` from `<repoRoot>/.prodweld/fp-inbox.json` or
 * `<repoRoot>/audit-exchange/fp-inbox.json` (or an explicit exchangeDir override).
 */
export function loadRepoLocalFpFeedback(
  repoRoot: string,
  explicitExchangeDir?: string
): FalsePositiveProposal[] {
  const candidates = explicitExchangeDir
    ? [path.resolve(explicitExchangeDir)]
    : [path.join(repoRoot, '.prodweld'), path.join(repoRoot, 'audit-exchange')];

  for (const dir of candidates) {
    const inboxFile = path.join(dir, 'fp-inbox.json');
    if (!fs.existsSync(inboxFile)) continue;
    try {
      const ledger = loadFalsePositiveInbox(dir);
      if (ledger && ledger.fps.length > 0) {
        return ledger.fps;
      }
    } catch {
      // Ignore malformed optional repo-local calibration files without crashing audit
    }
  }
  return [];
}
