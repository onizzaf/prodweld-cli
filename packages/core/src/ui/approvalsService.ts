import { execFile } from 'node:child_process';
import { timingSafeEqual } from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {
  computeRepoAvailableActions,
  DEPLOY_ACTION_KINDS,
  describeApprovalPlan,
  type ApprovalActionKind,
  type ApprovalPlan,
  type ApprovalQueueItem
} from './approvalsActions.js';
import { buildAndWriteDiscoveryFeed } from '../exchange/discoveryFeed.js';
import { loadFalsePositiveInbox, updateFalsePositiveStatus } from '../exchange/fpQueue.js';
import { loadGapInbox, updateGapStatus } from '../exchange/gapQueue.js';
import {
  executeReadyApprovalBatch,
  getLiveReadyApprovalBatch,
  type ExecuteReadyApprovalBatchResult,
  type ReadyApprovalBatch,
  type ReadyApprovalDecisionInput
} from '../exchange/readyApprovalBatch.js';
import { sha256Utf8Hex } from './approvalsActions.js';
import { DashboardHttpError } from './contract.js';
import { validateOperatorPath, validateTargetUrl, type DnsLookupFn } from './validation.js';

export interface MonitoredRepoConfig {
  id: string;
  name: string;
  path: string;
  defaultBranch: string;
  deployScript?: string;
  verifyScript?: string;
  liveUrl?: string;
  githubRepo?: string;
}

export interface ApprovalHistoryRecord {
  timestamp: string;
  itemId: string;
  itemKind: ApprovalQueueItem['itemKind'];
  repoName: string;
  actionKind: ApprovalActionKind;
  displayLabel: string;
  riskTier: ApprovalPlan['riskTier'];
  expectedHeadSha: string;
  planDigest: string;
  status: 'SUCCESS' | 'FAILED';
  steps: Array<{ step: string; status: 'ok' | 'failed'; output?: string }>;
  error?: string;
}

export interface CommandRunResult {
  code: number;
  stdout: string;
  stderr: string;
}

export type ApprovalCommandRunner = (
  cmd: string,
  args: readonly string[],
  opts: { cwd: string; timeoutMs: number }
) => Promise<CommandRunResult>;

export interface ApprovalsServiceOptions {
  configPath?: string;
  historyPath?: string;
  exchangeDir?: string;
  workspaceRoot?: string;
  commandRunner?: ApprovalCommandRunner;
  dnsLookup?: DnsLookupFn;
}

export interface RepoHealthSnapshot {
  repoId: string;
  repoName: string;
  branch: string;
  defaultBranch: string;
  headSha: string;
  uncommittedCount: number;
  aheadCount: number;
  behindCount: number;
  openPrCount: number;
  hasDeployScript: boolean;
  hasIndexLock: boolean;
  recentEditCount: number;
  healthStatus: 'clean' | 'local-changes' | 'remote-sync' | 'warning' | 'missing';
  statusSummary: string;
}

export interface ApprovalsQueueResponse {
  items: ApprovalQueueItem[];
  repoSnapshots: RepoHealthSnapshot[];
  pendingCount: number;
  warnings: string[];
  history: ApprovalHistoryRecord[];
  readyBatch?: ReadyApprovalBatch;
}

export interface ApprovalBatchExecuteRequest {
  decisions: readonly ReadyApprovalDecisionInput[];
  batchDigest?: string;
}

export interface ApprovalBatchExecuteResponse extends ExecuteReadyApprovalBatchResult {
  historyEntry: ApprovalHistoryRecord;
}

export interface ApprovalExecuteRequest {
  itemId: string;
  actionKind: ApprovalActionKind;
  expectedHeadSha: string;
  planDigest: string;
  commitMessage?: string;
}

export interface ApprovalExecuteResponse {
  ok: boolean;
  plan: ApprovalPlan;
  steps: Array<{ step: string; status: 'ok' | 'failed'; output?: string }>;
  historyEntry: ApprovalHistoryRecord;
}

const SCRIPT_NAME_RE = /^[a-zA-Z0-9:_][a-zA-Z0-9:_-]{0,79}$/;
const REPO_ID_RE = /^[a-zA-Z0-9_-]{1,64}$/;
const BRANCH_NAME_RE = /^[a-zA-Z0-9_][a-zA-Z0-9._/-]{0,119}$/;
const GITHUB_REPO_RE = /^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9._-]{1,100}$/;

export function defaultApprovalsConfigPath(): string {
  return path.join(os.homedir(), '.prodweld', 'approvals-repos.json');
}

export function defaultApprovalsHistoryPath(): string {
  return path.join(os.homedir(), '.prodweld', 'approvals-history.jsonl');
}

function npmExecutable(): string {
  return process.platform === 'win32' ? 'npm.cmd' : 'npm';
}

export function resolveWindowsSafeExecInvocation(
  cmd: string,
  args: readonly string[],
  platform: NodeJS.Platform = process.platform
): { file: string; args: string[] } {
  if (platform === 'win32' && /\.(?:cmd|bat)$/i.test(cmd)) {
    const baseLower = path.basename(cmd).toLowerCase();
    if (baseLower === 'npm.cmd') {
      const bundledNpmCli = path.join(
        path.dirname(process.execPath),
        'node_modules',
        'npm',
        'bin',
        'npm-cli.js'
      );
      if (fs.existsSync(bundledNpmCli)) {
        return { file: process.execPath, args: [bundledNpmCli, ...args] };
      }
    }
    return { file: process.env.ComSpec || 'cmd.exe', args: ['/d', '/s', '/c', cmd, ...args] };
  }
  return { file: cmd, args: [...args] };
}

export const defaultCommandRunner: ApprovalCommandRunner = (cmd, args, opts) => {
  const resolved = resolveWindowsSafeExecInvocation(cmd, args);
  return new Promise((resolve) => {
    execFile(
      resolved.file,
      resolved.args,
      {
        cwd: opts.cwd,
        shell: false,
        timeout: opts.timeoutMs,
        maxBuffer: 2 * 1024 * 1024,
        windowsHide: true
      },
      (error, stdout, stderr) => {
        const code =
          error && typeof (error as NodeJS.ErrnoException & { code?: number | string }).code === 'number'
            ? ((error as { code: number }).code)
            : error
              ? 1
              : 0;
        resolve({
          code,
          stdout: String(stdout ?? ''),
          stderr: String(stderr ?? (error ? error.message : ''))
        });
      }
    );
  });
};

function writeFileAtomic(filePath: string, contents: string): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmpPath, contents, 'utf8');
  fs.renameSync(tmpPath, filePath);
}

export function validateScriptName(name: string, label: string): string {
  const trimmed = name.trim();
  if (!SCRIPT_NAME_RE.test(trimmed)) {
    throw new DashboardHttpError(
      400,
      `Invalid ${label} "${trimmed}". Only alphanumeric characters, ":", "_", and "-" are allowed.`
    );
  }
  return trimmed;
}

function readPackageScripts(repoPath: string): Record<string, string> {
  const pkgPath = path.join(repoPath, 'package.json');
  if (!fs.existsSync(pkgPath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { scripts?: Record<string, unknown> };
    const out: Record<string, string> = {};
    if (parsed.scripts && typeof parsed.scripts === 'object') {
      for (const [k, v] of Object.entries(parsed.scripts)) {
        if (typeof v === 'string') out[k] = v;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function assertAllowlistedPackageScript(
  repo: MonitoredRepoConfig,
  scriptName: string,
  kind: 'deployScript' | 'verifyScript'
): string {
  const safeName = validateScriptName(scriptName, kind);
  const configured = kind === 'deployScript' ? repo.deployScript : repo.verifyScript;
  if (!configured || configured !== safeName) {
    throw new DashboardHttpError(
      403,
      `Script "${safeName}" is not allowlisted as ${kind} for repo "${repo.name}".`
    );
  }
  const scripts = readPackageScripts(repo.path);
  if (!(safeName in scripts)) {
    throw new DashboardHttpError(
      400,
      `Allowlisted ${kind} "${safeName}" was not found in ${repo.name}/package.json scripts.`
    );
  }
  return safeName;
}

function parseRepoStatusOutput(stdout: string): {
  branch: string;
  aheadCount: number;
  behindCount: number;
  uncommittedCount: number;
  dirtyFiles: string[];
} {
  const lines = stdout.split(/\r?\n/).filter((l) => l.length > 0);
  let branch = 'HEAD';
  let aheadCount = 0;
  let behindCount = 0;
  let uncommittedCount = 0;
  const dirtyFiles: string[] = [];

  for (const line of lines) {
    if (line.startsWith('## ')) {
      const header = line.slice(3);
      const branchPart = header.split('...')[0]?.split(' ')[0]?.trim();
      if (branchPart) branch = branchPart;
      const aheadMatch = /ahead (\d+)/.exec(header);
      const behindMatch = /behind (\d+)/.exec(header);
      if (aheadMatch?.[1]) aheadCount = Number.parseInt(aheadMatch[1], 10);
      if (behindMatch?.[1]) behindCount = Number.parseInt(behindMatch[1], 10);
    } else {
      uncommittedCount += 1;
      const rawPath = line.slice(3).trim();
      const targetPath = rawPath.includes(' -> ') ? rawPath.split(' -> ').pop()!.trim() : rawPath;
      if (targetPath) dirtyFiles.push(targetPath.replace(/^"|"$/g, ''));
    }
  }
  return { branch, aheadCount, behindCount, uncommittedCount, dirtyFiles };
}

function resolveGitDir(repoPath: string): string | null {
  const dotGitPath = path.join(repoPath, '.git');
  if (!fs.existsSync(dotGitPath)) return null;
  try {
    const stat = fs.statSync(dotGitPath);
    if (stat.isDirectory()) return dotGitPath;
    if (stat.isFile()) {
      const content = fs.readFileSync(dotGitPath, 'utf8');
      const match = /^gitdir:\s*(.+)$/im.exec(content.trim());
      if (match?.[1]) {
        return path.resolve(repoPath, match[1].trim());
      }
    }
  } catch {
    return null;
  }
  return null;
}

function hasGitIndexLock(repoPath: string): boolean {
  const gitDir = resolveGitDir(repoPath);
  if (!gitDir) return false;
  return fs.existsSync(path.join(gitDir, 'index.lock'));
}

function countRecentEdits(repoPath: string, dirtyFiles: readonly string[], windowMs = 10 * 60 * 1000): number {
  const cutoff = Date.now() - windowMs;
  let count = 0;
  for (const rel of dirtyFiles.slice(0, 60)) {
    try {
      const st = fs.statSync(path.join(repoPath, rel));
      if (st.mtimeMs >= cutoff) count += 1;
    } catch {
      // Ignore deleted or unreadable working-tree entries
    }
  }
  return count;
}

interface GhPrRaw {
  number?: number;
  title?: string;
  headRefName?: string;
  baseRefName?: string;
  headRefOid?: string;
  isDraft?: boolean;
  url?: string;
  files?: Array<{ path?: string }>;
}

export class ApprovalsService {
  readonly configPath: string;
  readonly historyPath: string;
  readonly exchangeDir?: string;
  readonly workspaceRoot?: string;
  private readonly runner: ApprovalCommandRunner;
  private readonly dnsLookup?: DnsLookupFn;

  constructor(options: ApprovalsServiceOptions = {}) {
    this.configPath = options.configPath ?? defaultApprovalsConfigPath();
    this.historyPath = options.historyPath ?? defaultApprovalsHistoryPath();
    this.exchangeDir = options.exchangeDir;
    this.workspaceRoot = options.workspaceRoot;
    this.runner = options.commandRunner ?? defaultCommandRunner;
    this.dnsLookup = options.dnsLookup;
  }

  listMonitoredRepos(): MonitoredRepoConfig[] {
    if (!fs.existsSync(this.configPath)) return [];
    const raw = fs.readFileSync(this.configPath, 'utf8').trim();
    if (!raw) return [];
    const parsed = JSON.parse(raw) as unknown;
    const list = Array.isArray(parsed)
      ? parsed
      : parsed && typeof parsed === 'object' && Array.isArray((parsed as { repos?: unknown[] }).repos)
        ? (parsed as { repos: unknown[] }).repos
        : [];
    return list.filter((entry): entry is MonitoredRepoConfig => {
      if (!entry || typeof entry !== 'object') return false;
      const r = entry as Partial<MonitoredRepoConfig>;
      return typeof r.id === 'string' && typeof r.name === 'string' && typeof r.path === 'string';
    });
  }

  saveMonitoredRepos(repos: MonitoredRepoConfig[]): void {
    writeFileAtomic(this.configPath, `${JSON.stringify({ repos }, null, 2)}\n`);
  }

  async upsertMonitoredRepo(raw: Partial<MonitoredRepoConfig>): Promise<MonitoredRepoConfig> {
    const id = typeof raw.id === 'string' ? raw.id.trim() : '';
    const name = typeof raw.name === 'string' ? raw.name.trim() : '';
    const repoPathRaw = typeof raw.path === 'string' ? raw.path.trim() : '';
    const defaultBranch = typeof raw.defaultBranch === 'string' && raw.defaultBranch.trim()
      ? raw.defaultBranch.trim()
      : 'main';

    if (!REPO_ID_RE.test(id)) {
      throw new DashboardHttpError(400, 'Repo id must match /^[a-zA-Z0-9_-]{1,64}$/.');
    }
    if (!name || name.length > 80) {
      throw new DashboardHttpError(400, 'Repo name must be 1-80 characters.');
    }
    if (!BRANCH_NAME_RE.test(defaultBranch) || defaultBranch.includes('..')) {
      throw new DashboardHttpError(400, 'Invalid defaultBranch name.');
    }
    const validatedPath = validateOperatorPath(repoPathRaw, 'dir', this.workspaceRoot);

    const deployScript = raw.deployScript?.trim()
      ? validateScriptName(raw.deployScript, 'deployScript')
      : undefined;
    const verifyScript = raw.verifyScript?.trim()
      ? validateScriptName(raw.verifyScript, 'verifyScript')
      : undefined;

    if (deployScript) {
      const scripts = readPackageScripts(validatedPath);
      if (!(deployScript in scripts)) {
        throw new DashboardHttpError(
          400,
          `deployScript "${deployScript}" does not exist in package.json scripts of "${name}".`
        );
      }
    }
    if (verifyScript) {
      const scripts = readPackageScripts(validatedPath);
      if (!(verifyScript in scripts)) {
        throw new DashboardHttpError(
          400,
          `verifyScript "${verifyScript}" does not exist in package.json scripts of "${name}".`
        );
      }
    }

    let liveUrl: string | undefined;
    if (raw.liveUrl?.trim()) {
      liveUrl = await validateTargetUrl(raw.liveUrl.trim(), 0, true, this.dnsLookup);
    }

    const githubRepo = raw.githubRepo?.trim() || undefined;
    if (githubRepo && (!GITHUB_REPO_RE.test(githubRepo) || githubRepo.includes('..'))) {
      throw new DashboardHttpError(400, 'githubRepo must be in owner/repo format.');
    }

    const next: MonitoredRepoConfig = {
      id,
      name,
      path: validatedPath,
      defaultBranch,
      ...(deployScript ? { deployScript } : {}),
      ...(verifyScript ? { verifyScript } : {}),
      ...(liveUrl ? { liveUrl } : {}),
      ...(githubRepo ? { githubRepo } : {})
    };

    const existing = this.listMonitoredRepos();
    const idx = existing.findIndex((r) => r.id === id);
    if (idx >= 0) {
      existing[idx] = next;
    } else {
      existing.push(next);
    }
    this.saveMonitoredRepos(existing);
    return next;
  }

  deleteMonitoredRepo(id: string): boolean {
    if (!REPO_ID_RE.test(id)) {
      throw new DashboardHttpError(400, 'Invalid repo id.');
    }
    const existing = this.listMonitoredRepos();
    const next = existing.filter((r) => r.id !== id);
    if (next.length === existing.length) return false;
    this.saveMonitoredRepos(next);
    return true;
  }

  readHistory(limit = 30): ApprovalHistoryRecord[] {
    if (!fs.existsSync(this.historyPath)) return [];
    const lines = fs
      .readFileSync(this.historyPath, 'utf8')
      .split(/\r?\n/)
      .filter((l) => l.trim().length > 0);
    const records: ApprovalHistoryRecord[] = [];
    for (let i = lines.length - 1; i >= 0 && records.length < limit; i--) {
      try {
        const parsed = JSON.parse(lines[i]!) as ApprovalHistoryRecord;
        if (parsed && typeof parsed.actionKind === 'string') {
          records.push(parsed);
        }
      } catch {
        // Ignore corrupted trailing line
      }
    }
    return records;
  }

  appendHistory(record: ApprovalHistoryRecord): void {
    fs.mkdirSync(path.dirname(this.historyPath), { recursive: true });
    fs.appendFileSync(this.historyPath, `${JSON.stringify(record)}\n`, 'utf8');
  }

  private async inspectRepo(repo: MonitoredRepoConfig, warnings: string[]): Promise<{
    items: ApprovalQueueItem[];
    snapshot: RepoHealthSnapshot;
  }> {
    const items: ApprovalQueueItem[] = [];
    if (!fs.existsSync(repo.path)) {
      warnings.push(`Repo "${repo.name}" path not found on disk.`);
      return {
        items,
        snapshot: {
          repoId: repo.id,
          repoName: repo.name,
          branch: repo.defaultBranch,
          defaultBranch: repo.defaultBranch,
          headSha: 'missing',
          uncommittedCount: 0,
          aheadCount: 0,
          behindCount: 0,
          openPrCount: 0,
          hasDeployScript: Boolean(repo.deployScript),
          hasIndexLock: false,
          recentEditCount: 0,
          healthStatus: 'missing',
          statusSummary: 'Folder not found on disk'
        }
      };
    }

    const hasIndexLock = hasGitIndexLock(repo.path);
    const activeEditWarning = hasIndexLock
      ? 'Active .git/index.lock detected — another tool or session may currently be editing this repo.'
      : undefined;

    const statusRes = await this.runner('git', ['status', '--porcelain=v1', '--branch'], {
      cwd: repo.path,
      timeoutMs: 10_000
    });
    if (statusRes.code !== 0) {
      warnings.push(`Could not read git status for "${repo.name}".`);
      return {
        items,
        snapshot: {
          repoId: repo.id,
          repoName: repo.name,
          branch: repo.defaultBranch,
          defaultBranch: repo.defaultBranch,
          headSha: 'unknown',
          uncommittedCount: 0,
          aheadCount: 0,
          behindCount: 0,
          openPrCount: 0,
          hasDeployScript: Boolean(repo.deployScript),
          hasIndexLock,
          recentEditCount: 0,
          healthStatus: 'warning',
          statusSummary: 'Unable to read git status'
        }
      };
    }

    const headRes = await this.runner('git', ['rev-parse', 'HEAD'], {
      cwd: repo.path,
      timeoutMs: 10_000
    });
    const headSha = headRes.code === 0 ? headRes.stdout.trim() : 'unborn';
    const parsed = parseRepoStatusOutput(statusRes.stdout);
    const recentEditCount = countRecentEdits(repo.path, parsed.dirtyFiles);

    const hasDeployScript = Boolean(repo.deployScript && repo.deployScript in readPackageScripts(repo.path));
    const repoActions = computeRepoAvailableActions({
      uncommittedCount: parsed.uncommittedCount,
      aheadCount: parsed.aheadCount,
      hasDeployScript
    });

    const combinedActiveWarning =
      activeEditWarning ??
      (recentEditCount > 0
        ? `${recentEditCount} file${recentEditCount === 1 ? '' : 's'} edited in the last 10 minutes — confirm another session is not actively writing.`
        : undefined);

    if (parsed.uncommittedCount > 0 || parsed.aheadCount > 0 || hasDeployScript) {
      const parts: string[] = [];
      if (parsed.uncommittedCount > 0) {
        parts.push(`${parsed.uncommittedCount} uncommitted file${parsed.uncommittedCount === 1 ? '' : 's'}`);
      }
      if (parsed.aheadCount > 0) {
        parts.push(`${parsed.aheadCount} commit${parsed.aheadCount === 1 ? '' : 's'} ahead of origin`);
      }
      if (parts.length === 0) {
        parts.push('Clean working tree (ready for deploy check)');
      }

      items.push({
        itemId: `repo:${repo.id}`,
        itemKind: 'repo',
        repoId: repo.id,
        repoName: repo.name,
        branch: parsed.branch,
        defaultBranch: repo.defaultBranch,
        expectedHeadSha: headSha,
        summary: parts.join(' · '),
        detail: parsed.behindCount > 0 ? `${parsed.behindCount} commit(s) behind origin` : undefined,
        uncommittedCount: parsed.uncommittedCount,
        aheadCount: parsed.aheadCount,
        behindCount: parsed.behindCount,
        ...(hasDeployScript && repo.deployScript ? { deployScript: repo.deployScript } : {}),
        ...(repo.verifyScript ? { verifyScript: repo.verifyScript } : {}),
        ...(repo.liveUrl ? { liveUrl: repo.liveUrl } : {}),
        ...(combinedActiveWarning ? { activeEditWarning: combinedActiveWarning } : {}),
        availableActions: repoActions
      });
    }

    // Open PRs via gh CLI (non-fatal if offline or unauthenticated)
    let openPrCount = 0;
    const prArgs = [
      'pr',
      'list',
      '--state',
      'open',
      '--json',
      'number,title,headRefName,baseRefName,headRefOid,isDraft,url,files'
    ];
    if (repo.githubRepo) {
      prArgs.push('--repo', repo.githubRepo);
    }
    try {
      const prRes = await this.runner('gh', prArgs, { cwd: repo.path, timeoutMs: 12_000 });
      if (prRes.code === 0 && prRes.stdout.trim().startsWith('[')) {
        const prs = JSON.parse(prRes.stdout) as GhPrRaw[];
        for (const pr of prs) {
          if (typeof pr.number !== 'number' || !pr.headRefOid) continue;
          openPrCount += 1;
          const touchesWorkflows = Array.isArray(pr.files)
            ? pr.files.some((f) => typeof f.path === 'string' && f.path.startsWith('.github/workflows/'))
            : false;
          const prActions: ApprovalActionKind[] = ['merge-pr'];
          if (hasDeployScript) prActions.push('merge-pr-and-deploy');
          prActions.push('close-pr');
          items.push({
            itemId: `pr:${repo.id}#${pr.number}`,
            itemKind: 'pr',
            repoId: repo.id,
            repoName: repo.name,
            branch: pr.headRefName ?? '',
            defaultBranch: pr.baseRefName ?? repo.defaultBranch,
            expectedHeadSha: pr.headRefOid,
            prNumber: pr.number,
            prTitle: pr.title ?? `PR #${pr.number}`,
            prUrl: pr.url,
            isDraft: Boolean(pr.isDraft),
            touchesWorkflows,
            summary: `${pr.isDraft ? '[DRAFT] ' : ''}PR #${pr.number}: ${pr.title ?? ''}`.trim(),
            detail: touchesWorkflows ? 'Modifies .github/workflows/ CI/CD definitions' : undefined,
            ...(hasDeployScript && repo.deployScript ? { deployScript: repo.deployScript } : {}),
            ...(repo.verifyScript ? { verifyScript: repo.verifyScript } : {}),
            ...(repo.liveUrl ? { liveUrl: repo.liveUrl } : {}),
            availableActions: prActions
          });
        }
      }
    } catch {
      warnings.push(`gh CLI unavailable for PR check on "${repo.name}".`);
    }

    const healthStatus: RepoHealthSnapshot['healthStatus'] = hasIndexLock
      ? 'warning'
      : parsed.aheadCount > 0 || openPrCount > 0 || parsed.behindCount > 0
        ? 'remote-sync'
        : parsed.uncommittedCount > 0
          ? 'local-changes'
          : 'clean';

    const statusBits: string[] = [];
    if (hasIndexLock) statusBits.push('Git lock active');
    if (parsed.uncommittedCount > 0) statusBits.push(`${parsed.uncommittedCount} edited`);
    if (parsed.aheadCount > 0) statusBits.push(`▲${parsed.aheadCount} ahead`);
    if (parsed.behindCount > 0) statusBits.push(`▼${parsed.behindCount} behind`);
    if (openPrCount > 0) statusBits.push(`${openPrCount} PR${openPrCount === 1 ? '' : 's'}`);
    if (statusBits.length === 0) statusBits.push('Clean & synced');

    return {
      items,
      snapshot: {
        repoId: repo.id,
        repoName: repo.name,
        branch: parsed.branch,
        defaultBranch: repo.defaultBranch,
        headSha,
        uncommittedCount: parsed.uncommittedCount,
        aheadCount: parsed.aheadCount,
        behindCount: parsed.behindCount,
        openPrCount,
        hasDeployScript,
        hasIndexLock,
        recentEditCount,
        healthStatus,
        statusSummary: statusBits.join(' · ')
      }
    };
  }

  private collectExchangeItems(): ApprovalQueueItem[] {
    if (!this.exchangeDir) return [];
    const items: ApprovalQueueItem[] = [];
    try {
      const gapLedger = loadGapInbox(this.exchangeDir);
      if (gapLedger) {
        for (const gap of gapLedger.gaps) {
          if (gap.status === 'proposed' || gap.status === 'accepted') {
            items.push({
              itemId: `gap:${gap.gapId}`,
              itemKind: 'gap',
              repoName: 'ProdWeld Exchange',
              expectedHeadSha: `gap-${gap.gapId}-${gapLedger.updatedAt}`,
              gapId: gap.gapId,
              gapStatus: gap.status,
              summary:
                gap.status === 'accepted'
                  ? `Queued for Build: ${gap.title}`
                  : `Gap Proposal: ${gap.title}`,
              detail: `${gap.severity} · ${gap.ruleFamily} · seen ×${gap.seenCount}`,
              availableActions:
                gap.status === 'proposed' ? ['promote-gap', 'dismiss-gap'] : ['dismiss-gap']
            });
          }
        }
      }
    } catch {
      // Ignore missing/unreadable exchange dir in approvals queue
    }

    try {
      const fpLedger = loadFalsePositiveInbox(this.exchangeDir);
      if (fpLedger) {
        for (const fp of fpLedger.fps) {
          if (fp.status === 'open') {
            items.push({
              itemId: `fp:${fp.fpId}`,
              itemKind: 'fp',
              repoName: 'ProdWeld Exchange',
              expectedHeadSha: `fp-${fp.fpId}-${fpLedger.updatedAt}`,
              fpId: fp.fpId,
              summary: `False Positive: ${fp.auditorId} / ${fp.ruleId}`,
              detail: `${fp.severity} · ${fp.reason}`,
              availableActions: ['resolve-fp']
            });
          }
        }
      }
    } catch {
      // Ignore missing/unreadable exchange dir
    }

    return items;
  }

  async getQueue(): Promise<ApprovalsQueueResponse> {
    const warnings: string[] = [];
    const items: ApprovalQueueItem[] = [];
    const repoSnapshots: RepoHealthSnapshot[] = [];
    const repos = this.listMonitoredRepos();

    for (const repo of repos) {
      const res = await this.inspectRepo(repo, warnings);
      items.push(...res.items);
      repoSnapshots.push(res.snapshot);
    }

    items.push(...this.collectExchangeItems());

    for (const item of items) {
      const plansByAction: Partial<Record<ApprovalActionKind, ApprovalPlan>> = {};
      for (const action of item.availableActions) {
        try {
          plansByAction[action] = describeApprovalPlan(item, action);
        } catch {
          // Skip invalid combinations defensively
        }
      }
      item.plansByAction = plansByAction;
    }

    const pendingCount = items.filter((item) => {
      if (item.itemKind === 'repo') {
        return (item.uncommittedCount ?? 0) > 0 || (item.aheadCount ?? 0) > 0;
      }
      if (item.itemKind === 'gap' && item.gapStatus === 'accepted') {
        return false;
      }
      return true;
    }).length;

    let readyBatch: ReadyApprovalBatch | undefined;
    if (this.exchangeDir) {
      try {
        readyBatch = await getLiveReadyApprovalBatch(this.exchangeDir);
      } catch {
        // Non-fatal if exchange dir is unreadable
      }
    }

    return {
      items,
      repoSnapshots,
      pendingCount,
      warnings,
      history: this.readHistory(30),
      ...(readyBatch ? { readyBatch } : {})
    };
  }

  async executeReadyBatch(
    req: ApprovalBatchExecuteRequest
  ): Promise<ApprovalBatchExecuteResponse> {
    if (!this.exchangeDir) {
      throw new DashboardHttpError(400, 'No audit-exchange directory configured.');
    }
    if (!Array.isArray(req.decisions) || req.decisions.length === 0) {
      throw new DashboardHttpError(
        400,
        'Select at least one Approve or Dismiss decision before executing the batch.'
      );
    }

    const sanitized: ReadyApprovalDecisionInput[] = [];
    for (const entry of req.decisions) {
      if (!entry || typeof entry !== 'object') {
        throw new DashboardHttpError(400, 'Each batch decision must be an object with gapId and decision.');
      }
      const gapId = typeof entry.gapId === 'string' ? entry.gapId.trim() : '';
      if (!gapId) {
        throw new DashboardHttpError(400, 'Each batch decision requires a non-empty gapId.');
      }
      if (entry.decision !== 'approve' && entry.decision !== 'dismiss') {
        throw new DashboardHttpError(
          400,
          `Invalid batch decision "${String(entry.decision)}" for gap "${gapId}". Expected "approve" or "dismiss".`
        );
      }
      sanitized.push({ gapId, decision: entry.decision });
    }

    const expectedDigest = typeof req.batchDigest === 'string' ? req.batchDigest.trim() : '';
    if (expectedDigest) {
      const liveBatch = await getLiveReadyApprovalBatch(this.exchangeDir);
      const a = Buffer.from(liveBatch.batchDigest, 'utf8');
      const b = Buffer.from(expectedDigest, 'utf8');
      if (a.length !== b.length || !timingSafeEqual(a, b)) {
        throw new DashboardHttpError(
          409,
          'Ready-to-Approve batch changed since last load. Review the refreshed batch and click Final Approve again.'
        );
      }
    }

    const result = await executeReadyApprovalBatch({
      exchangeDir: this.exchangeDir,
      decisions: sanitized
    });

    const digest = sha256Utf8Hex(
      JSON.stringify({
        approvedIds: result.approvedIds,
        dismissedIds: result.dismissedIds,
        skippedIds: result.skippedIds
      })
    );
    const historyEntry: ApprovalHistoryRecord = {
      timestamp: new Date().toISOString(),
      itemId: 'batch:ready-approvals',
      itemKind: 'gap',
      repoName: 'ProdWeld Exchange',
      actionKind: 'promote-gap',
      displayLabel: `Batch Approvals (${result.approvedIds.length} approved, ${result.dismissedIds.length} dismissed)`,
      riskTier: 'LOCAL ONLY',
      expectedHeadSha: req.batchDigest || `batch-${digest.slice(0, 12)}`,
      planDigest: digest,
      status: 'SUCCESS',
      steps: [
        {
          step: 'Apply Ready-to-Approve batch decisions',
          status: 'ok',
          output: result.summary
        },
        {
          step: 'Refresh BATCH_PROMOTION_PLAN.md (code edits human-gated)',
          status: 'ok',
          output: `${result.eligibleForPromotionCount} eligible gap(s) queued`
        }
      ]
    };
    this.appendHistory(historyEntry);

    return {
      ...result,
      historyEntry
    };
  }

  async previewAction(input: {
    itemId: string;
    actionKind: ApprovalActionKind;
    commitMessage?: string;
  }): Promise<ApprovalPlan> {
    const queue = await this.getQueue();
    const item = queue.items.find((i) => i.itemId === input.itemId);
    if (!item) {
      throw new DashboardHttpError(404, `Approval item "${input.itemId}" not found.`);
    }
    return describeApprovalPlan(item, input.actionKind, {
      commitMessage: input.commitMessage
    });
  }

  async executeAction(req: ApprovalExecuteRequest): Promise<ApprovalExecuteResponse> {
    const queue = await this.getQueue();
    const item = queue.items.find((i) => i.itemId === req.itemId);
    if (!item) {
      throw new DashboardHttpError(404, `Approval item "${req.itemId}" not found.`);
    }

    if (item.expectedHeadSha !== req.expectedHeadSha) {
      throw new DashboardHttpError(
        409,
        `HEAD drifted since preview (expected ${req.expectedHeadSha.slice(0, 12)}, current ${item.expectedHeadSha.slice(0, 12)}). Re-open confirmation to review updated plan.`
      );
    }

    const plan = describeApprovalPlan(item, req.actionKind, {
      commitMessage: req.commitMessage
    });

    if (plan.planDigest !== req.planDigest) {
      throw new DashboardHttpError(
        409,
        'Approval plan digest mismatch. Re-preview the action before executing.'
      );
    }

    const steps: ApprovalHistoryRecord['steps'] = [];
    const runStep = async (label: string, cmd: string, args: readonly string[], cwd: string, timeoutMs = 60_000): Promise<void> => {
      const res = await this.runner(cmd, args, { cwd, timeoutMs });
      if (res.code !== 0) {
        const msg = (res.stderr || res.stdout || `exit code ${res.code}`).trim().slice(0, 500);
        steps.push({ step: label, status: 'failed', output: msg });
        throw new Error(`Step failed (${label}): ${msg}`);
      }
      steps.push({ step: label, status: 'ok', output: res.stdout.trim().slice(0, 500) || undefined });
    };

    let repo: MonitoredRepoConfig | undefined;
    if (item.itemKind === 'repo' || item.itemKind === 'pr') {
      repo = this.listMonitoredRepos().find((r) => r.id === item.repoId);
      if (!repo) {
        throw new DashboardHttpError(404, `Monitored repo "${item.repoId ?? ''}" not found.`);
      }
      if (DEPLOY_ACTION_KINDS.has(req.actionKind)) {
        assertAllowlistedPackageScript(repo, item.deployScript ?? '', 'deployScript');
      }
    }

    let ok = true;
    let errorMsg: string | undefined;

    try {
      switch (req.actionKind) {
        case 'commit-only':
          await runStep('Stage changes', 'git', ['add', '-A'], repo!.path);
          await runStep('Create commit', 'git', ['commit', '-m', plan.commitMessage ?? 'chore: update'], repo!.path);
          break;
        case 'push-only':
          await runStep('Push existing commits', 'git', ['push', 'origin', 'HEAD'], repo!.path);
          break;
        case 'commit-and-push':
          await runStep('Stage changes', 'git', ['add', '-A'], repo!.path);
          await runStep('Create commit', 'git', ['commit', '-m', plan.commitMessage ?? 'chore: update'], repo!.path);
          await runStep('Push to origin', 'git', ['push', 'origin', 'HEAD'], repo!.path);
          break;
        case 'deploy-only': {
          const d = assertAllowlistedPackageScript(repo!, repo!.deployScript ?? '', 'deployScript');
          await runStep(`Deploy (${d})`, npmExecutable(), ['run', d], repo!.path, 180_000);
          if (repo!.verifyScript) {
            const v = assertAllowlistedPackageScript(repo!, repo!.verifyScript, 'verifyScript');
            await runStep(`Verify (${v})`, npmExecutable(), ['run', v], repo!.path, 120_000);
          }
          break;
        }
        case 'push-and-deploy': {
          await runStep('Push existing commits', 'git', ['push', 'origin', 'HEAD'], repo!.path);
          const d = assertAllowlistedPackageScript(repo!, repo!.deployScript ?? '', 'deployScript');
          await runStep(`Deploy (${d})`, npmExecutable(), ['run', d], repo!.path, 180_000);
          if (repo!.verifyScript) {
            const v = assertAllowlistedPackageScript(repo!, repo!.verifyScript, 'verifyScript');
            await runStep(`Verify (${v})`, npmExecutable(), ['run', v], repo!.path, 120_000);
          }
          break;
        }
        case 'commit-push-and-deploy': {
          await runStep('Stage changes', 'git', ['add', '-A'], repo!.path);
          await runStep('Create commit', 'git', ['commit', '-m', plan.commitMessage ?? 'chore: update'], repo!.path);
          await runStep('Push to origin', 'git', ['push', 'origin', 'HEAD'], repo!.path);
          const d = assertAllowlistedPackageScript(repo!, repo!.deployScript ?? '', 'deployScript');
          await runStep(`Deploy (${d})`, npmExecutable(), ['run', d], repo!.path, 180_000);
          if (repo!.verifyScript) {
            const v = assertAllowlistedPackageScript(repo!, repo!.verifyScript, 'verifyScript');
            await runStep(`Verify (${v})`, npmExecutable(), ['run', v], repo!.path, 120_000);
          }
          break;
        }
        case 'merge-pr': {
          const num = String(item.prNumber);
          if (item.isDraft) {
            await runStep(`Mark PR #${num} ready`, 'gh', ['pr', 'ready', num], repo!.path);
          }
          await runStep(`Merge PR #${num}`, 'gh', ['pr', 'merge', num, '--squash'], repo!.path);
          break;
        }
        case 'merge-pr-and-deploy': {
          const num = String(item.prNumber);
          if (item.isDraft) {
            await runStep(`Mark PR #${num} ready`, 'gh', ['pr', 'ready', num], repo!.path);
          }
          await runStep(`Merge PR #${num}`, 'gh', ['pr', 'merge', num, '--squash'], repo!.path);
          await runStep(`Fast-forward ${repo!.defaultBranch}`, 'git', ['pull', '--ff-only', 'origin', '--', repo!.defaultBranch], repo!.path);
          const d = assertAllowlistedPackageScript(repo!, repo!.deployScript ?? '', 'deployScript');
          await runStep(`Deploy (${d})`, npmExecutable(), ['run', d], repo!.path, 180_000);
          if (repo!.verifyScript) {
            const v = assertAllowlistedPackageScript(repo!, repo!.verifyScript, 'verifyScript');
            await runStep(`Verify (${v})`, npmExecutable(), ['run', v], repo!.path, 120_000);
          }
          break;
        }
        case 'close-pr': {
          const num = String(item.prNumber);
          await runStep(`Close PR #${num}`, 'gh', ['pr', 'close', num], repo!.path);
          break;
        }
        case 'promote-gap': {
          if (!this.exchangeDir) throw new Error('No audit-exchange directory configured.');
          await updateGapStatus({
            gapId: item.gapId!,
            status: 'accepted',
            triageRationale: 'Approved and queued via Approvals Hub',
            exchangeDir: this.exchangeDir
          });
          try {
            await buildAndWriteDiscoveryFeed({ exchangeDir: this.exchangeDir });
          } catch {
            // Non-fatal feed refresh
          }
          steps.push({ step: `Approve and queue gap ${item.gapId}`, status: 'ok' });
          break;
        }
        case 'dismiss-gap': {
          if (!this.exchangeDir) throw new Error('No audit-exchange directory configured.');
          await updateGapStatus({
            gapId: item.gapId!,
            status: 'wont-fix',
            triageRationale: 'Dismissed as out of scope via Approvals Hub',
            exchangeDir: this.exchangeDir
          });
          try {
            await buildAndWriteDiscoveryFeed({ exchangeDir: this.exchangeDir });
          } catch {
            // Non-fatal feed refresh
          }
          steps.push({ step: `Dismiss gap ${item.gapId} (out of scope)`, status: 'ok' });
          break;
        }
        case 'resolve-fp': {
          if (!this.exchangeDir) throw new Error('No audit-exchange directory configured.');
          updateFalsePositiveStatus({ fpId: item.fpId!, status: 'resolved', exchangeDir: this.exchangeDir });
          steps.push({ step: `Resolve false positive ${item.fpId}`, status: 'ok' });
          break;
        }
      }
    } catch (err) {
      ok = false;
      errorMsg = err instanceof Error ? err.message : String(err);
    }

    const historyEntry: ApprovalHistoryRecord = {
      timestamp: new Date().toISOString(),
      itemId: plan.itemId,
      itemKind: plan.itemKind,
      repoName: plan.repoName,
      actionKind: plan.actionKind,
      displayLabel: plan.displayLabel,
      riskTier: plan.riskTier,
      expectedHeadSha: plan.expectedHeadSha,
      planDigest: plan.planDigest,
      status: ok ? 'SUCCESS' : 'FAILED',
      steps,
      ...(errorMsg ? { error: errorMsg } : {})
    };
    this.appendHistory(historyEntry);

    if (!ok) {
      throw new DashboardHttpError(500, errorMsg ?? 'Approval action failed.');
    }

    return { ok, plan, steps, historyEntry };
  }
}
