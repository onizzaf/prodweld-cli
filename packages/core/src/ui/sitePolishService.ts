/**
 * Strictly isolated local Site Polish service & async background runner for 5th-Grade-Math-Studio.
 *
 * Isolation guarantee:
 * - NEVER reads or writes Evo Lab hubs, GENEALOGY.json, WILD_TARGET_ROSTER.json, or audit-exchange/.
 * - Only executes strictly allowlisted `scripts/polishScan.ts` arguments via `shell: false`.
 * - Keeps heavy PNG screenshots strictly on local PC disk (`reports/polish-inbox-shots/`).
 */
import { execFile, spawn, type ChildProcess } from 'node:child_process';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { DashboardHttpError } from './contract.js';
import { scrubEvoLabText } from './evoLabCloudBridge.js';
import {
  clampSnoozeDays,
  isValidSitePolishFindingId,
  sanitizeSitePolishInboxReport,
  sanitizeSitePolishReason,
  SITE_POLISH_CLOUD_SNAPSHOT_SCHEMA,
  SITE_POLISH_GITHUB_ACTIONS_URL,
  SITE_POLISH_GITHUB_REF,
  SITE_POLISH_GITHUB_REPO,
  SITE_POLISH_GITHUB_WORKFLOW,
  SITE_POLISH_SITE_KEY,
  SITE_POLISH_TARGET_SITE,
  type SitePolishCloudSnapshot,
  type SitePolishInboxReport,
  type SitePolishJobState,
  type SitePolishMode,
  type SitePolishOverviewResponse,
  type SitePolishRunRecord
} from './sitePolishCloudBridge.js';

const SAFE_SHOT_FILE_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,119}\.png$/i;
const MAX_PROGRESS_LINES = 25;
const MAX_LOCAL_RUN_HISTORY = 12;
const STATE_CMD_TIMEOUT_MS = 30_000;
const CLOUD_CHECK_TIMEOUT_MS = 20_000;

export interface SitePolishExecResult {
  code: number;
  stdout: string;
  stderr: string;
}

export type SitePolishExecFn = (
  cmd: string,
  args: readonly string[],
  opts: { cwd: string; timeoutMs: number }
) => Promise<SitePolishExecResult>;

export interface SitePolishSpawnedProcess {
  stdout: NodeJS.ReadableStream | null;
  stderr: NodeJS.ReadableStream | null;
  kill(): boolean;
  on(event: 'close', listener: (code: number | null, signal: NodeJS.Signals | null) => void): this;
  on(event: 'error', listener: (err: Error) => void): this;
}

export type SitePolishSpawnFn = (
  cmd: string,
  args: readonly string[],
  opts: { cwd: string }
) => SitePolishSpawnedProcess;

export interface SitePolishManagerOptions {
  repoDir?: string;
  execFn?: SitePolishExecFn;
  spawnFn?: SitePolishSpawnFn;
  onJobComplete?: (job: SitePolishJobState, snapshot: SitePolishCloudSnapshot) => void | Promise<void>;
}

function defaultExecFn(
  cmd: string,
  args: readonly string[],
  opts: { cwd: string; timeoutMs: number }
): Promise<SitePolishExecResult> {
  return new Promise((resolve) => {
    execFile(
      cmd,
      [...args],
      {
        cwd: opts.cwd,
        timeout: opts.timeoutMs,
        maxBuffer: 4 * 1024 * 1024,
        shell: false,
        windowsHide: true
      },
      (error, stdout, stderr) => {
        if (error) {
          const code = typeof (error as NodeJS.ErrnoException & { code?: unknown }).code === 'number'
            ? Number((error as { code: number }).code)
            : 1;
          resolve({
            code,
            stdout: String(stdout ?? ''),
            stderr: String(stderr ?? error.message ?? '')
          });
          return;
        }
        resolve({
          code: 0,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? '')
        });
      }
    );
  });
}

function defaultSpawnFn(
  cmd: string,
  args: readonly string[],
  opts: { cwd: string }
): ChildProcess {
  return spawn(cmd, [...args], {
    cwd: opts.cwd,
    shell: false,
    windowsHide: true,
    stdio: ['ignore', 'pipe', 'pipe']
  });
}

export function resolveSitePolishRepoDir(explicitRepoDir?: string): string | null {
  const candidates: string[] = [];
  if (explicitRepoDir && explicitRepoDir.trim()) {
    candidates.push(path.resolve(explicitRepoDir.trim()));
  } else {
    const envDir = process.env.PRODWELD_SITE_POLISH_REPO_DIR?.trim();
    if (envDir) {
      candidates.push(path.resolve(envDir));
    }
    const home = os.homedir();
    candidates.push(
      path.join(home, 'OneDrive', 'Documents', '5th-Grade-Math-Studio'),
      path.join(home, 'Documents', '5th-Grade-Math-Studio'),
      path.resolve(process.cwd(), '..', '5th-Grade-Math-Studio')
    );
  }

  for (const dir of candidates) {
    try {
      if (
        fs.existsSync(path.join(dir, 'package.json')) &&
        fs.existsSync(path.join(dir, 'scripts', 'polishScan.ts'))
      ) {
        return fs.realpathSync(dir);
      }
    } catch {
      // Check next candidate
    }
  }
  return null;
}

function extractStageLabelFromLine(line: string): string | null {
  const m = /\[(\d+(?:\/\d+)?[a-z]?)\]\s+(.+)/i.exec(line);
  if (m) {
    const clean = scrubEvoLabText(`Step ${m[1]}: ${m[2]}`, 120);
    return clean;
  }
  if (/\[polish:scan\]\s+Starting/i.test(line)) {
    return scrubEvoLabText(line.replace(/^\[polish:scan\]\s*/i, ''), 120);
  }
  if (/\[polish:scan\]\s+Complete/i.test(line)) {
    return 'Polish scan complete';
  }
  return null;
}

function cloneJob(job: SitePolishJobState): SitePolishJobState {
  return {
    ...job,
    progressLines: [...job.progressLines]
  };
}

export class SitePolishManager {
  private readonly explicitRepoDir?: string;
  private readonly execFn: SitePolishExecFn;
  private readonly spawnFn: SitePolishSpawnFn;
  private readonly onJobComplete?: (
    job: SitePolishJobState,
    snapshot: SitePolishCloudSnapshot
  ) => void | Promise<void>;

  private currentJob: SitePolishJobState | null = null;
  private activeChild: SitePolishSpawnedProcess | null = null;
  private activeCompletionPromise: Promise<SitePolishJobState> | null = null;
  private readonly localRuns: SitePolishRunRecord[] = [];

  constructor(options: SitePolishManagerOptions = {}) {
    this.explicitRepoDir = options.repoDir;
    this.execFn = options.execFn ?? defaultExecFn;
    this.spawnFn = options.spawnFn ?? defaultSpawnFn;
    this.onJobComplete = options.onJobComplete;
  }

  getRepoDir(): string | null {
    return resolveSitePolishRepoDir(this.explicitRepoDir);
  }

  getJobState(): SitePolishJobState | null {
    return this.currentJob ? cloneJob(this.currentJob) : null;
  }

  isRunning(): boolean {
    return this.currentJob?.status === 'RUNNING';
  }

  async waitForActiveJob(): Promise<SitePolishJobState | null> {
    if (!this.activeCompletionPromise) {
      return this.getJobState();
    }
    return this.activeCompletionPromise;
  }

  readLatestInboxReport(): SitePolishInboxReport | null {
    const repoDir = this.getRepoDir();
    if (!repoDir) return null;
    const inboxPath = path.join(repoDir, 'reports', 'polish-inbox.json');
    if (!fs.existsSync(inboxPath)) return null;
    try {
      const raw = JSON.parse(fs.readFileSync(inboxPath, 'utf8')) as unknown;
      return sanitizeSitePolishInboxReport(raw);
    } catch {
      return null;
    }
  }

  hasLocalScreenshotsDir(): boolean {
    const repoDir = this.getRepoDir();
    if (!repoDir) return false;
    const shotsDir = path.join(repoDir, 'reports', 'polish-inbox-shots');
    try {
      return fs.existsSync(shotsDir) && fs.statSync(shotsDir).isDirectory();
    } catch {
      return false;
    }
  }

  /**
   * Resolves a local PNG screenshot inside `reports/polish-inbox-shots/` with strict
   * filename allowlisting and `fs.realpathSync` containment to block path/symlink traversal.
   */
  resolveLocalScreenshotPath(fileName: string): string {
    const trimmed = fileName.trim();
    if (!SAFE_SHOT_FILE_RE.test(trimmed) || trimmed.includes('..') || /[/\\]/.test(trimmed)) {
      throw new DashboardHttpError(400, 'Invalid screenshot filename.');
    }
    const repoDir = this.getRepoDir();
    if (!repoDir) {
      throw new DashboardHttpError(404, '5th-Grade-Math-Studio repository not found on this PC.');
    }
    const shotsDir = path.join(repoDir, 'reports', 'polish-inbox-shots');
    if (!fs.existsSync(shotsDir)) {
      throw new DashboardHttpError(404, 'Local screenshots directory not found.');
    }
    const realShotsDir = fs.realpathSync(shotsDir);
    const candidate = path.resolve(realShotsDir, trimmed);
    if (!fs.existsSync(candidate) || !fs.statSync(candidate).isFile()) {
      throw new DashboardHttpError(404, `Screenshot "${trimmed}" not found.`);
    }
    const realCandidate = fs.realpathSync(candidate);
    if (!realCandidate.startsWith(realShotsDir + path.sep)) {
      throw new DashboardHttpError(403, 'Screenshot path traversal blocked.');
    }
    return realCandidate;
  }

  getBridgeSnapshot(): SitePolishCloudSnapshot {
    const repoDir = this.getRepoDir();
    const report = repoDir ? this.readLatestInboxReport() : null;
    return {
      schemaVersion: SITE_POLISH_CLOUD_SNAPSHOT_SCHEMA,
      siteKey: SITE_POLISH_SITE_KEY,
      syncedAtUtc: new Date().toISOString(),
      repoAvailable: repoDir !== null,
      report,
      activeJob: this.getJobState()
    };
  }

  getOverview(): SitePolishOverviewResponse {
    const repoDir = this.getRepoDir();
    const report = repoDir ? this.readLatestInboxReport() : null;
    const runs = [...this.localRuns];
    if (report && !runs.some((r) => r.generatedAt === report.generatedAt)) {
      runs.unshift({
        runId: `local-${report.generatedAt.replace(/[^0-9]/g, '').slice(0, 14) || 'latest'}`,
        siteKey: SITE_POLISH_SITE_KEY,
        source: report.mode === 'deep' ? 'pc-deep' : 'pc-quick',
        mode: report.mode,
        status: 'COMPLETED',
        generatedAt: report.generatedAt,
        activeCount: report.counts.active,
        p0Count: report.counts.activeP0,
        p1Count: report.counts.activeP1,
        p2Count: report.counts.activeP2,
        dismissedCount: report.counts.dismissed,
        snoozedCount: report.counts.snoozed,
        shotsCount: report.shots.length,
        workflowRunUrl: null,
        errorMessage: null,
        createdAt: report.generatedAt,
        updatedAt: report.generatedAt
      });
    }

    return {
      siteKey: SITE_POLISH_SITE_KEY,
      targetSite: SITE_POLISH_TARGET_SITE,
      githubRepo: SITE_POLISH_GITHUB_REPO,
      workflowFile: SITE_POLISH_GITHUB_WORKFLOW,
      actionsUrl: SITE_POLISH_GITHUB_ACTIONS_URL,
      cloudMode: false,
      repoAvailable: repoDir !== null,
      localScreenshotsAvailable: this.hasLocalScreenshotsDir(),
      report,
      activeJob: this.getJobState(),
      recentRuns: runs.slice(0, MAX_LOCAL_RUN_HISTORY),
      pendingCommands: [],
      cloudCheckConfig: {
        configured: true,
        ownerAllowed: true,
        repo: SITE_POLISH_GITHUB_REPO,
        workflow: SITE_POLISH_GITHUB_WORKFLOW,
        actionsUrl: SITE_POLISH_GITHUB_ACTIONS_URL
      },
      ...(!repoDir
        ? {
            message:
              '5th-Grade-Math-Studio was not found automatically. Set PRODWELD_SITE_POLISH_REPO_DIR to point to your local checkout.'
          }
        : {})
    };
  }

  private recordRun(record: SitePolishRunRecord): void {
    const idx = this.localRuns.findIndex((r) => r.runId === record.runId);
    if (idx >= 0) {
      this.localRuns[idx] = record;
    } else {
      this.localRuns.unshift(record);
      if (this.localRuns.length > MAX_LOCAL_RUN_HISTORY) {
        this.localRuns.length = MAX_LOCAL_RUN_HISTORY;
      }
    }
  }

  /**
   * Starts an async background `polish:scan` (quick) or `polish:scan:deep` (deep) run.
   * Returns immediately with `RUNNING` state so HTTP calls never time out on 2–10 min runs.
   */
  startScan(
    mode: SitePolishMode,
    triggeredBy: 'desktop' | 'cloud-bridge' = 'desktop',
    opts: { commandId?: string } = {}
  ): SitePolishJobState {
    if (mode !== 'quick' && mode !== 'deep') {
      throw new DashboardHttpError(400, 'mode must be "quick" or "deep".');
    }
    if (this.currentJob && this.currentJob.status === 'RUNNING') {
      throw new DashboardHttpError(
        409,
        `A Site Polish ${this.currentJob.mode} scan (${this.currentJob.jobId}) is already running.`
      );
    }

    const repoDir = this.getRepoDir();
    if (!repoDir) {
      throw new DashboardHttpError(
        503,
        '5th-Grade-Math-Studio checkout not found on this PC. Set PRODWELD_SITE_POLISH_REPO_DIR or verify the local path.'
      );
    }

    const scriptPath = path.join(repoDir, 'scripts', 'polishScan.ts');
    // Strictly allowlisted arguments only — never accepts raw shell commands or arbitrary flags.
    const args: readonly string[] = mode === 'deep' ? [scriptPath, '--deep'] : [scriptPath];

    const now = new Date().toISOString();
    const jobId = `polish-${now.slice(0, 10).replaceAll('-', '')}-${crypto.randomBytes(4).toString('hex')}`;
    const job: SitePolishJobState = {
      jobId,
      status: 'RUNNING',
      mode,
      triggeredBy,
      ...(opts.commandId ? { commandId: opts.commandId } : {}),
      currentStageLabel:
        mode === 'deep'
          ? 'Starting Deep Sweep (~8–10 min, read-only)...'
          : 'Starting Quick Polish (~2–3 min, read-only)...',
      startedAt: now,
      updatedAt: now,
      completedAt: null,
      exitCode: null,
      error: null,
      progressLines: [
        mode === 'deep'
          ? 'Launched allowlisted Deep Sweep (polish:scan:deep --no-sync)'
          : 'Launched allowlisted Quick Polish (polish:scan --no-sync)'
      ]
    };

    this.currentJob = job;
    this.recordRun({
      runId: jobId,
      siteKey: SITE_POLISH_SITE_KEY,
      source: mode === 'deep' ? 'pc-deep' : 'pc-quick',
      mode,
      status: 'RUNNING',
      generatedAt: null,
      activeCount: 0,
      p0Count: 0,
      p1Count: 0,
      p2Count: 0,
      dismissedCount: 0,
      snoozedCount: 0,
      shotsCount: 0,
      workflowRunUrl: null,
      errorMessage: null,
      createdAt: now,
      updatedAt: now
    });

    let child: SitePolishSpawnedProcess;
    try {
      child = this.spawnFn(process.execPath, args, { cwd: repoDir });
    } catch (err) {
      const failAt = new Date().toISOString();
      const safeErr =
        scrubEvoLabText(
          err instanceof Error ? err.message : 'Failed to spawn polishScan.ts',
          220
        ) ?? 'Failed to spawn polishScan.ts';
      job.status = 'FAILED';
      job.exitCode = 1;
      job.completedAt = failAt;
      job.updatedAt = failAt;
      job.currentStageLabel = 'Scan failed to start';
      job.error = safeErr;
      this.activeChild = null;
      this.activeCompletionPromise = null;
      this.recordRun({
        runId: jobId,
        siteKey: SITE_POLISH_SITE_KEY,
        source: mode === 'deep' ? 'pc-deep' : 'pc-quick',
        mode,
        status: 'FAILED',
        generatedAt: failAt,
        activeCount: 0,
        p0Count: 0,
        p1Count: 0,
        p2Count: 0,
        dismissedCount: 0,
        snoozedCount: 0,
        shotsCount: 0,
        workflowRunUrl: null,
        errorMessage: safeErr,
        createdAt: now,
        updatedAt: failAt
      });
      throw new DashboardHttpError(500, `Failed to start Site Polish scan: ${safeErr}`);
    }
    this.activeChild = child;

    let receivedChildOutput = false;
    let lastChildLine: string | null = null;
    const pushLine = (rawLine: string) => {
      const cleaned = scrubEvoLabText(rawLine, 200);
      if (!cleaned) return;
      receivedChildOutput = true;
      lastChildLine = cleaned;
      job.updatedAt = new Date().toISOString();
      const stage = extractStageLabelFromLine(cleaned);
      if (stage) {
        job.currentStageLabel = stage;
      }
      job.progressLines.push(cleaned);
      if (job.progressLines.length > MAX_PROGRESS_LINES) {
        job.progressLines.splice(0, job.progressLines.length - MAX_PROGRESS_LINES);
      }
    };

    let stdoutBuf = '';
    let stderrBuf = '';
    child.stdout?.on('data', (chunk: Buffer | string) => {
      stdoutBuf += String(chunk);
      const parts = stdoutBuf.split(/\r?\n/);
      stdoutBuf = parts.pop() ?? '';
      for (const line of parts) pushLine(line);
    });
    child.stderr?.on('data', (chunk: Buffer | string) => {
      stderrBuf += String(chunk);
      const parts = stderrBuf.split(/\r?\n/);
      stderrBuf = parts.pop() ?? '';
      for (const line of parts) pushLine(line);
    });

    this.activeCompletionPromise = new Promise<SitePolishJobState>((resolve) => {
      let settled = false;
      const finish = (status: SitePolishJobState['status'], code: number | null, errMsg: string | null) => {
        if (settled) return;
        settled = true;
        if (stdoutBuf.trim()) pushLine(stdoutBuf);
        if (stderrBuf.trim()) pushLine(stderrBuf);
        const doneAt = new Date().toISOString();
        job.status = status;
        job.exitCode = code;
        job.completedAt = doneAt;
        job.updatedAt = doneAt;
        job.error = errMsg ? scrubEvoLabText(errMsg, 220) : null;
        if (status === 'COMPLETED') {
          job.currentStageLabel = 'Polish scan complete — ready for your review';
        } else if (status === 'CANCELLED') {
          job.currentStageLabel = 'Scan cancelled';
        } else {
          job.currentStageLabel = 'Scan failed';
        }
        if (this.activeChild === child) {
          this.activeChild = null;
        }
        const latest = this.readLatestInboxReport();
        this.recordRun({
          runId: jobId,
          siteKey: SITE_POLISH_SITE_KEY,
          source: mode === 'deep' ? 'pc-deep' : 'pc-quick',
          mode,
          status: status === 'COMPLETED' ? 'COMPLETED' : 'FAILED',
          generatedAt: latest?.generatedAt ?? doneAt,
          activeCount: latest?.counts.active ?? 0,
          p0Count: latest?.counts.activeP0 ?? 0,
          p1Count: latest?.counts.activeP1 ?? 0,
          p2Count: latest?.counts.activeP2 ?? 0,
          dismissedCount: latest?.counts.dismissed ?? 0,
          snoozedCount: latest?.counts.snoozed ?? 0,
          shotsCount: latest?.shots.length ?? 0,
          workflowRunUrl: null,
          errorMessage: job.error,
          createdAt: now,
          updatedAt: doneAt
        });

        const snapshot = this.getBridgeSnapshot();
        const finalCopy = cloneJob(job);
        Promise.resolve(this.onJobComplete?.(finalCopy, snapshot))
          .catch(() => {
            // Never crash background completion hook
          })
          .finally(() => {
            this.activeCompletionPromise = null;
            resolve(finalCopy);
          });
      };

      child.on('error', (err) => {
        finish('FAILED', 1, err.message || 'Failed to spawn polishScan.ts');
      });

      child.on('close', (code) => {
        if (job.status === 'CANCELLED') {
          finish('CANCELLED', code, 'Cancelled by operator.');
        } else if (code === 0) {
          finish('COMPLETED', 0, null);
        } else {
          const tailErr =
            receivedChildOutput && lastChildLine
              ? `${lastChildLine} (exit code ${String(code ?? 1)})`
              : `polishScan.ts exited with code ${String(code ?? 1)}`;
          finish('FAILED', code ?? 1, tailErr);
        }
      });
    });

    return cloneJob(job);
  }

  cancelScan(): SitePolishJobState {
    if (!this.currentJob || this.currentJob.status !== 'RUNNING') {
      throw new DashboardHttpError(409, 'No Site Polish scan is currently running.');
    }
    this.currentJob.status = 'CANCELLED';
    this.currentJob.updatedAt = new Date().toISOString();
    this.currentJob.currentStageLabel = 'Cancelling scan...';
    try {
      this.activeChild?.kill();
    } catch {
      // Child may already be exiting
    }
    return cloneJob(this.currentJob);
  }

  /**
   * Executes strictly allowlisted `--dismiss <id>` or `--snooze <id> --days <N>` in 5th-Grade-Math-Studio.
   */
  async applyFindingState(input: {
    action: 'dismiss' | 'snooze';
    findingId: string;
    reason?: string;
    days?: number;
  }): Promise<{ ok: true; message: string; overview: SitePolishOverviewResponse }> {
    if (input.action !== 'dismiss' && input.action !== 'snooze') {
      throw new DashboardHttpError(400, 'action must be "dismiss" or "snooze".');
    }
    if (!isValidSitePolishFindingId(input.findingId)) {
      throw new DashboardHttpError(400, 'Invalid findingId. Expected pol-<hex> or evo-<hex>.');
    }
    const repoDir = this.getRepoDir();
    if (!repoDir) {
      throw new DashboardHttpError(
        503,
        '5th-Grade-Math-Studio checkout not found on this PC.'
      );
    }

    const findingId = input.findingId.trim();
    const reason = sanitizeSitePolishReason(input.reason);
    const scriptPath = path.join(repoDir, 'scripts', 'polishScan.ts');
    const args: string[] = [scriptPath];
    let message: string;

    if (input.action === 'dismiss') {
      args.push('--dismiss', findingId);
      if (reason) args.push('--reason', reason);
      args.push('--json');
      message = `Dismissed ${findingId} in 5th-Grade-Math-Studio.`;
    } else {
      const days = clampSnoozeDays(input.days, 7);
      args.push('--snooze', findingId, '--days', String(days));
      if (reason) args.push('--reason', reason);
      args.push('--json');
      message = `Snoozed ${findingId} for ${days} day(s) in 5th-Grade-Math-Studio.`;
    }

    const res = await this.execFn(process.execPath, args, {
      cwd: repoDir,
      timeoutMs: STATE_CMD_TIMEOUT_MS
    });
    if (res.code !== 0) {
      const errDetail = scrubEvoLabText(res.stderr || res.stdout, 200) ?? `Exit code ${res.code}`;
      throw new DashboardHttpError(500, `Failed to update finding state: ${errDetail}`);
    }

    return {
      ok: true,
      message,
      overview: this.getOverview()
    };
  }

  /**
   * Dispatches the existing GitHub Actions workflow `scheduled-site-audit.yml` in
   * `5th-grade-math-studio/5th-grade-math-studio.github.io` using strictly allowlisted literal arguments.
   */
  async dispatchDesktopCloudCheck(): Promise<{
    ok: true;
    runId: string;
    status: 'DISPATCHED';
    workflowUrl: string;
    message: string;
  }> {
    const repoDir = this.getRepoDir() ?? process.cwd();
    const res = await this.execFn(
      'gh',
      [
        'workflow',
        'run',
        SITE_POLISH_GITHUB_WORKFLOW,
        '--repo',
        SITE_POLISH_GITHUB_REPO,
        '--ref',
        SITE_POLISH_GITHUB_REF
      ],
      {
        cwd: repoDir,
        timeoutMs: CLOUD_CHECK_TIMEOUT_MS
      }
    );

    if (res.code !== 0) {
      const detail = scrubEvoLabText(res.stderr || res.stdout, 220) ?? 'gh CLI dispatch failed';
      throw new DashboardHttpError(
        502,
        `GitHub Actions dispatch failed (${detail}). Confirm GitHub CLI is authenticated with actions:write on ${SITE_POLISH_GITHUB_REPO}.`
      );
    }

    const now = new Date().toISOString();
    const runId = `ghcheck-${now.slice(0, 10).replaceAll('-', '')}-${crypto.randomBytes(4).toString('hex')}`;
    this.recordRun({
      runId,
      siteKey: SITE_POLISH_SITE_KEY,
      source: 'github-cloud-check',
      mode: 'cloud-check',
      status: 'DISPATCHED',
      generatedAt: now,
      activeCount: 0,
      p0Count: 0,
      p1Count: 0,
      p2Count: 0,
      dismissedCount: 0,
      snoozedCount: 0,
      shotsCount: 0,
      workflowRunUrl: SITE_POLISH_GITHUB_ACTIONS_URL,
      errorMessage: null,
      createdAt: now,
      updatedAt: now
    });

    return {
      ok: true,
      runId,
      status: 'DISPATCHED',
      workflowUrl: SITE_POLISH_GITHUB_ACTIONS_URL,
      message: `Dispatched ${SITE_POLISH_GITHUB_WORKFLOW} on ${SITE_POLISH_GITHUB_REPO} ($0 GitHub Actions).`
    };
  }

  dispose(): void {
    try {
      this.activeChild?.kill();
    } catch {
      // Ignore cleanup errors
    }
    this.activeChild = null;
  }
}
