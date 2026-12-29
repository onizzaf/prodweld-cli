import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { discoverAuditors } from '../registry/auditorLoader.js';
import { collectRepoFiles, DEFAULT_IGNORE_DIRS, runAudit } from '../runner/runAudit.js';
import { diffReports } from '../report/diff.js';
import { renderDiffHtml, renderScorecardHtml } from '../report/htmlRenderer.js';
import { renderHtmlToPdf } from '../report/pdfRenderer.js';
import { findingStableKey, type AuditFinding, type AuditReport } from '../types.js';

export type FixLoopStatus =
  | 'BASELINE_PINNED'
  | 'LOOP_IN_PROGRESS'
  | 'LOOP_CONVERGED_PENDING_FULL_GATE'
  | 'RELEASE_VERIFIED'
  | 'FINAL_GATE_FAILED';

export interface FixLoopIteration {
  iteration: number;
  timestamp: string;
  changedFiles: string[];
  globalBlastTriggered: boolean;
  blastReason?: string;
  auditorsReplayed: string[];
  resolvedCount: number;
  remainingCount: number;
  newRegressionCount: number;
  status: FixLoopStatus;
}

export interface FixLoopState {
  schemaVersion: '1.0.0';
  createdAt: string;
  repoPath: string;
  staticDir?: string;
  url?: string;
  routes: string[];
  concurrency: number;
  ignoreDirs: string[];
  ignoreFiles: string[];
  baselineReportPath: string;
  baselineScore: number;
  baselineGrade: AuditReport['summary']['grade'];
  baselineP0: number;
  baselineP1: number;
  failingAuditorIds: string[];
  fileHashes: Record<string, string>;
  iterations: FixLoopIteration[];
}

export interface FixLoopStartOptions {
  repoPath: string;
  staticDir?: string;
  url?: string;
  routes?: readonly string[];
  concurrency?: number;
  outDir?: string;
  ignoreDirs?: readonly string[];
  ignoreFiles?: readonly string[];
  label?: string;
}

export interface FixLoopStepResult {
  status: FixLoopStatus;
  releaseSigned: false;
  changedFiles: string[];
  globalBlastTriggered: boolean;
  blastReason?: string;
  auditorsReplayed: string[];
  resolvedCount: number;
  remainingCount: number;
  newRegressions: AuditFinding[];
  staleWarning?: string;
}

export interface FixLoopFinalizeResult {
  status: 'RELEASE_VERIFIED' | 'FINAL_GATE_FAILED';
  releaseSigned: boolean;
  finalReport: AuditReport;
  diffVerdict: string;
  scoreBefore: number;
  scoreAfter: number;
  resolvedCount: number;
  newRegressionsCount: number;
  outDir: string;
}

const GLOBAL_BLAST_PATTERNS: Array<{ pattern: RegExp; reason: string }> = [
  { pattern: /^package(?:-lock)?\.json$/i, reason: 'Dependency manifest or lockfile changed' },
  { pattern: /^(?:vite|vitest)\.config\./i, reason: 'Build/test configuration changed' },
  { pattern: /^tsconfig.*\.json$/i, reason: 'TypeScript configuration changed' },
  { pattern: /^prodweld\.config\.ts$/i, reason: 'ProdWeld audit config changed' },
  { pattern: /(?:^|\/)_headers$/i, reason: 'Security headers file changed' },
  { pattern: /(?:^|\/)(?:index\.html|app\.tsx|layout\.tsx?)$/i, reason: 'Root app shell/layout changed' },
  { pattern: /\.css$/i, reason: 'Stylesheet changed (possible cross-viewport layout impact)' },
  { pattern: /(?:firestore|storage)\.rules$|\.sql$/i, reason: 'Database security rules/migrations changed' }
];

const UI_FILE_RE = /\.(?:html|css|tsx|jsx)$|(?:^|\/)_headers$/i;

export function computeFileHashes(
  repoPath: string,
  ignoreDirs: readonly string[] = DEFAULT_IGNORE_DIRS,
  ignoreFiles: readonly string[] = []
): Record<string, string> {
  const files = collectRepoFiles(repoPath, ignoreDirs, ignoreFiles);
  const hashes: Record<string, string> = {};
  for (const file of files) {
    const buf = fs.readFileSync(file.absPath);
    hashes[file.relPath] = crypto.createHash('sha256').update(buf).digest('hex');
  }
  return hashes;
}

function detectChangedFiles(prev: Record<string, string>, curr: Record<string, string>): string[] {
  const changed = new Set<string>();
  for (const [k, v] of Object.entries(curr)) {
    if (prev[k] !== v) changed.add(k);
  }
  for (const k of Object.keys(prev)) {
    if (!(k in curr)) changed.add(k);
  }
  return [...changed].sort((a, b) => a.localeCompare(b));
}

function detectGlobalBlast(changedFiles: readonly string[]): { triggered: boolean; reason?: string } {
  for (const file of changedFiles) {
    for (const rule of GLOBAL_BLAST_PATTERNS) {
      if (rule.pattern.test(file)) {
        return { triggered: true, reason: `${rule.reason} (${file})` };
      }
    }
  }
  return { triggered: false };
}

export async function startFixLoop(opts: FixLoopStartOptions): Promise<{
  status: 'BASELINE_PINNED';
  state: FixLoopState;
  baseline: AuditReport;
  outDir: string;
}> {
  const outDir = path.resolve(opts.outDir ?? path.join(opts.repoPath, 'out', 'fix-loop'));
  fs.mkdirSync(outDir, { recursive: true });
  const ignoreDirs = [...(opts.ignoreDirs ?? DEFAULT_IGNORE_DIRS)];
  const ignoreFiles = [...(opts.ignoreFiles ?? [])];
  const routes = [...(opts.routes ?? ['/'])];
  const concurrency = opts.concurrency ?? 3;

  const baseline = await runAudit({
    label: opts.label ?? `${path.basename(path.resolve(opts.repoPath))} (Baseline)`,
    tier: 'release',
    repoPath: opts.repoPath,
    staticDir: opts.staticDir,
    url: opts.url,
    routes,
    concurrency,
    ignoreDirs,
    ignoreFiles,
    outDir: path.join(outDir, 'baseline')
  });

  const baselineReportPath = path.join(outDir, 'baseline.json');
  fs.writeFileSync(baselineReportPath, JSON.stringify(baseline, null, 2), 'utf8');

  const failingAuditorIds = baseline.results
    .filter((r) => r.status === 'FAIL' || r.status === 'ERROR')
    .map((r) => r.auditorId);

  const fileHashes = computeFileHashes(opts.repoPath, ignoreDirs, ignoreFiles);
  const state: FixLoopState = {
    schemaVersion: '1.0.0',
    createdAt: new Date().toISOString(),
    repoPath: path.resolve(opts.repoPath),
    ...(opts.staticDir ? { staticDir: path.resolve(opts.staticDir) } : {}),
    ...(opts.url ? { url: opts.url } : {}),
    routes,
    concurrency,
    ignoreDirs,
    ignoreFiles,
    baselineReportPath,
    baselineScore: baseline.summary.score,
    baselineGrade: baseline.summary.grade,
    baselineP0: baseline.summary.p0Count,
    baselineP1: baseline.summary.p1Count,
    failingAuditorIds,
    fileHashes,
    iterations: []
  };

  fs.writeFileSync(path.join(outDir, 'loop-state.json'), JSON.stringify(state, null, 2), 'utf8');
  return { status: 'BASELINE_PINNED', state, baseline, outDir };
}

export async function stepFixLoop(outDirInput: string): Promise<FixLoopStepResult> {
  const outDir = path.resolve(outDirInput);
  const statePath = path.join(outDir, 'loop-state.json');
  if (!fs.existsSync(statePath)) {
    throw new Error(`No fix loop state found at "${statePath}". Run "prodweld loop:start" first.`);
  }

  const state = JSON.parse(fs.readFileSync(statePath, 'utf8')) as FixLoopState;
  const baseline = JSON.parse(fs.readFileSync(state.baselineReportPath, 'utf8')) as AuditReport;

  const ageHours = (Date.now() - Date.parse(state.createdAt)) / 3_600_000;
  const staleWarning = ageHours > 24
    ? `Baseline is ${Math.round(ageHours)}h old — consider refreshing with loop:start before trusting deltas.`
    : undefined;

  const currentHashes = computeFileHashes(state.repoPath, state.ignoreDirs, state.ignoreFiles);
  const changedFiles = detectChangedFiles(state.fileHashes, currentHashes);
  const blast = detectGlobalBlast(changedFiles);

  // Select targeted auditors dynamically from the auto-discovery loader (zero hardcoded auditor ID lists)
  const discovered = await discoverAuditors();
  const fastRepoIds = discovered.filter((a) => a.scope === 'repo' && a.tier === 'fast').map((a) => a.id);
  const urlAuditorIds = discovered.filter((a) => a.scope === 'url').map((a) => a.id);

  const replayIds = new Set<string>(state.failingAuditorIds);
  if (changedFiles.length > 0) {
    for (const id of fastRepoIds) replayIds.add(id);
  }
  if (blast.triggered || changedFiles.some((f) => UI_FILE_RE.test(f))) {
    for (const id of urlAuditorIds) replayIds.add(id);
  }
  if (replayIds.size === 0) {
    for (const id of fastRepoIds) replayIds.add(id);
  }
  const auditorsReplayed = [...replayIds].sort((a, b) => a.localeCompare(b));

  const stepDir = path.join(outDir, `step-${state.iterations.length + 1}`);
  const stepReport = await runAudit({
    label: `${path.basename(state.repoPath)} (Loop Step ${state.iterations.length + 1})`,
    tier: 'release',
    repoPath: state.repoPath,
    staticDir: state.staticDir,
    url: state.url,
    routes: state.routes,
    concurrency: state.concurrency,
    ignoreDirs: state.ignoreDirs,
    ignoreFiles: state.ignoreFiles,
    onlyAuditorIds: auditorsReplayed,
    outDir: stepDir
  });

  // Track baseline findings that belong to auditors we actually replayed vs. still-unreplayed failures
  const replayedSet = new Set(auditorsReplayed);
  const baselineKeys = new Set(baseline.findings.map(findingStableKey));
  const currentKeys = new Set(stepReport.findings.map(findingStableKey));

  const resolvedFindings = baseline.findings.filter(
    (f) => replayedSet.has(f.auditorId) && !currentKeys.has(findingStableKey(f))
  );
  const remainingBaseline = baseline.findings.filter(
    (f) => !replayedSet.has(f.auditorId) || currentKeys.has(findingStableKey(f))
  );
  const newRegressions = stepReport.findings.filter((f) => !baselineKeys.has(findingStableKey(f)));

  const status: FixLoopStatus =
    remainingBaseline.length === 0 && newRegressions.length === 0
      ? 'LOOP_CONVERGED_PENDING_FULL_GATE'
      : 'LOOP_IN_PROGRESS';

  const latestFailing = new Set<string>(
    stepReport.results.filter((r) => r.status === 'FAIL' || r.status === 'ERROR').map((r) => r.auditorId)
  );
  // Keep any unreplayed failing auditor IDs until actually re-tested and cleared
  for (const prevFail of state.failingAuditorIds) {
    if (!replayedSet.has(prevFail)) latestFailing.add(prevFail);
  }

  state.failingAuditorIds = [...latestFailing].sort((a, b) => a.localeCompare(b));
  state.fileHashes = currentHashes;
  state.iterations.push({
    iteration: state.iterations.length + 1,
    timestamp: new Date().toISOString(),
    changedFiles,
    globalBlastTriggered: blast.triggered,
    ...(blast.reason ? { blastReason: blast.reason } : {}),
    auditorsReplayed,
    resolvedCount: resolvedFindings.length,
    remainingCount: remainingBaseline.length,
    newRegressionCount: newRegressions.length,
    status
  });
  fs.writeFileSync(statePath, JSON.stringify(state, null, 2), 'utf8');

  return {
    status,
    releaseSigned: false,
    changedFiles,
    globalBlastTriggered: blast.triggered,
    ...(blast.reason ? { blastReason: blast.reason } : {}),
    auditorsReplayed,
    resolvedCount: resolvedFindings.length,
    remainingCount: remainingBaseline.length,
    newRegressions,
    ...(staleWarning ? { staleWarning } : {})
  };
}

export async function finalizeFixLoop(
  outDirInput: string,
  options: { renderPdf?: boolean } = {}
): Promise<FixLoopFinalizeResult> {
  const outDir = path.resolve(outDirInput);
  const statePath = path.join(outDir, 'loop-state.json');
  if (!fs.existsSync(statePath)) {
    throw new Error(`No fix loop state found at "${statePath}". Run "prodweld loop:start" first.`);
  }
  const state = JSON.parse(fs.readFileSync(statePath, 'utf8')) as FixLoopState;
  const baseline = JSON.parse(fs.readFileSync(state.baselineReportPath, 'utf8')) as AuditReport;

  // MANDATORY 100% UN-FILTERED FULL RELEASE AUDIT (Zero skipping allowed)
  const finalReport = await runAudit({
    label: `${path.basename(state.repoPath)} (Final Release Gate)`,
    tier: 'release',
    repoPath: state.repoPath,
    staticDir: state.staticDir,
    url: state.url,
    routes: state.routes,
    concurrency: state.concurrency,
    ignoreDirs: state.ignoreDirs,
    ignoreFiles: state.ignoreFiles,
    outDir: path.join(outDir, 'final')
  });

  const diff = diffReports(baseline, finalReport);
  const finalHtml = renderScorecardHtml(finalReport);
  const diffHtml = renderDiffHtml(diff);

  fs.writeFileSync(path.join(outDir, 'final-scorecard.json'), JSON.stringify(finalReport, null, 2), 'utf8');
  fs.writeFileSync(path.join(outDir, 'final-scorecard.html'), finalHtml, 'utf8');
  fs.writeFileSync(path.join(outDir, 'diff-report.json'), JSON.stringify(diff, null, 2), 'utf8');
  fs.writeFileSync(path.join(outDir, 'diff-report.html'), diffHtml, 'utf8');

  if (options.renderPdf !== false) {
    await renderHtmlToPdf(finalHtml, path.join(outDir, 'final-scorecard.pdf'));
    await renderHtmlToPdf(diffHtml, path.join(outDir, 'diff-report.pdf'));
  }

  const verified = finalReport.summary.status === 'PASS' && diff.newRegressions.length === 0;
  return {
    status: verified ? 'RELEASE_VERIFIED' : 'FINAL_GATE_FAILED',
    releaseSigned: verified,
    finalReport,
    diffVerdict: diff.verdict,
    scoreBefore: diff.scoreBefore,
    scoreAfter: diff.scoreAfter,
    resolvedCount: diff.resolvedFindings.length,
    newRegressionsCount: diff.newRegressions.length,
    outDir
  };
}
