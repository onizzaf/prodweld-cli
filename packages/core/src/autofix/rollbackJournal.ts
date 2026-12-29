import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export type JournalLifecycleState =
  | 'PENDING'
  | 'BACKED_UP'
  | 'COMMITTING'
  | 'APPLIED'
  | 'ROLLING_BACK'
  | 'ROLLED_BACK'
  | 'PARTIAL_CONFLICT';

export type JournalEntryStatus = 'PENDING' | 'WRITTEN' | 'RESTORED' | 'CONFLICT';

export type DetectedEol = 'CRLF' | 'LF' | 'MIXED' | 'NONE';

export interface JournalFileEntry {
  relPath: string;
  existedBefore: boolean;
  status: JournalEntryStatus;
  beforeSha256: string | null;
  afterSha256: string;
  eol: DetectedEol;
  hasBom: boolean;
  posixMode: number | null;
  preRollbackBlobSha256?: string | null;
  conflictReason?: string;
}

export interface RollbackJournalRecord {
  schemaVersion: 'weldpatch-journal/v1';
  journalId: string;
  createdAt: string;
  updatedAt: string;
  state: JournalLifecycleState;
  gitignored: boolean;
  recipeOrCodemodIds: string[];
  entries: JournalFileEntry[];
  warnings: string[];
}

export interface JournalWriteItem {
  relPath: string;
  contentBytes: Buffer;
  /** Optional TOCTOU guard: `null` expects file not to exist before commit; hex sha256 expects exact byte match. */
  expectedBeforeSha256?: string | null;
}

export interface JournalCommitFsHooks {
  renameSync?: (oldPath: string, newPath: string) => void;
  sleepSync?: (ms: number) => void;
  onBeforeWriteFile?: (relPath: string, index: number) => void;
}

export interface CommitWithRollbackJournalOptions {
  repoRoot: string;
  items: readonly JournalWriteItem[];
  recipeOrCodemodIds?: readonly string[];
  journalId?: string;
  retryDelaysMs?: readonly number[];
  staleLockMs?: number;
  fsHooks?: JournalCommitFsHooks;
}

export interface CommitWithRollbackJournalResult {
  ok: boolean;
  outcome: 'APPLIED' | 'ROLLED_BACK' | 'PARTIAL_CONFLICT' | 'REJECTED_TOCTOU_HASH_DRIFT';
  journalId: string;
  journalPath: string;
  state: JournalLifecycleState;
  appliedFiles: string[];
  rolledBackFiles: string[];
  conflictFiles: string[];
  error?: string;
}

export interface RollbackJournalByIdOptions {
  repoRoot: string;
  journalId: string;
  force?: boolean;
  retryDelaysMs?: readonly number[];
  staleLockMs?: number;
  fsHooks?: JournalCommitFsHooks;
}

export interface RollbackDirtyConflictDetail {
  relPath: string;
  expectedAfterSha256: string;
  actualSha256: string | null;
  hint: string;
}

export interface RollbackByIdResult {
  ok: boolean;
  outcome:
    | 'ROLLED_BACK'
    | 'JOURNAL_NOT_FOUND'
    | 'REJECTED_ROLLBACK_DIRTY_CONFLICT'
    | 'PARTIAL_CONFLICT';
  journalId: string;
  state?: JournalLifecycleState;
  restoredFiles: string[];
  removedFiles: string[];
  conflictedFiles: RollbackDirtyConflictDetail[];
  preRollbackSnapshotCount: number;
  reason: string;
}

const DEFAULT_RETRY_DELAYS_MS = [25, 75, 200] as const;
const DEFAULT_STALE_LOCK_MS = 5 * 60 * 1000;
const TRANSIENT_FS_CODES = new Set(['EPERM', 'EBUSY', 'EACCES']);
const JOURNAL_ID_RE = /^[A-Za-z0-9._-]+$/;

export function sha256Buffer(buf: Buffer): string {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

export function detectBufferEolAndBom(buf: Buffer): { eol: DetectedEol; hasBom: boolean } {
  const hasBom = buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf;
  let crlfCount = 0;
  let lfOnlyCount = 0;
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x0a) {
      if (i > 0 && buf[i - 1] === 0x0d) {
        crlfCount++;
      } else {
        lfOnlyCount++;
      }
    }
  }
  let eol: DetectedEol = 'NONE';
  if (crlfCount > 0 && lfOnlyCount > 0) eol = 'MIXED';
  else if (crlfCount > 0) eol = 'CRLF';
  else if (lfOnlyCount > 0) eol = 'LF';
  return { eol, hasBom };
}

export function isProdWeldGitignored(repoRoot: string): boolean {
  const checkFile = (filePath: string): boolean => {
    if (!fs.existsSync(filePath)) return false;
    try {
      const content = fs.readFileSync(filePath, 'utf8');
      for (const rawLine of content.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line || line.startsWith('#')) continue;
        if (
          line === '.prodweld' ||
          line === '.prodweld/' ||
          line === '/.prodweld' ||
          line === '/.prodweld/' ||
          line === '.prodweld/rollback' ||
          line === '.prodweld/rollback/' ||
          line === '.prodweld/*'
        ) {
          return true;
        }
      }
    } catch {
      return false;
    }
    return false;
  };

  return (
    checkFile(path.join(repoRoot, '.gitignore')) ||
    checkFile(path.join(repoRoot, '.git', 'info', 'exclude'))
  );
}

function assertNoSymlinkPath(targetPath: string, stopAtAncestor?: string): void {
  const resolvedTarget = path.resolve(targetPath);
  const stopResolved = stopAtAncestor ? path.resolve(stopAtAncestor) : undefined;
  const chain: string[] = [];
  let cursor = resolvedTarget;

  while (true) {
    chain.push(cursor);
    if (stopResolved && cursor === stopResolved) break;
    const parent = path.dirname(cursor);
    if (parent === cursor) break;
    cursor = parent;
  }

  for (let i = chain.length - 1; i >= 0; i--) {
    const segPath = chain[i]!;
    try {
      const st = fs.lstatSync(segPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Security refusal: symlink detected at "${segPath}".`);
      }
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') continue;
      throw err;
    }
  }
}

function assertSafeRelPathInRoot(repoRoot: string, rawRelPath: string): { relPath: string; absPath: string } {
  if (!rawRelPath || rawRelPath.trim().length === 0 || rawRelPath.includes('\0')) {
    throw new Error(`Invalid relative path in journal: "${rawRelPath}"`);
  }
  if (path.isAbsolute(rawRelPath) || /^[A-Za-z]:/.test(rawRelPath)) {
    throw new Error(`Absolute or drive path rejected in journal: "${rawRelPath}"`);
  }
  const normalized = rawRelPath.replace(/\\/g, '/');
  const segments = normalized.split('/');
  if (segments.some((s) => s === '..' || s === '.prodweld' || s.startsWith('.prodweld-tmp-'))) {
    throw new Error(`Disallowed path segment in journal: "${rawRelPath}"`);
  }
  const rootReal = fs.realpathSync.native(path.resolve(repoRoot));
  const absPath = path.resolve(rootReal, normalized);
  const rel = path.relative(rootReal, absPath);
  if (!rel || rel === '..' || rel.startsWith(`..${path.sep}`) || path.isAbsolute(rel)) {
    throw new Error(`Path escapes repoRoot: "${rawRelPath}"`);
  }
  assertNoSymlinkPath(absPath, rootReal);
  return { relPath: rel.replace(/\\/g, '/'), absPath };
}

function getRollbackDirs(repoRoot: string): {
  prodweldDir: string;
  rollbackDir: string;
  blobsDir: string;
  lockPath: string;
} {
  const rootReal = fs.realpathSync.native(path.resolve(repoRoot));
  const prodweldDir = path.join(rootReal, '.prodweld');
  const rollbackDir = path.join(prodweldDir, 'rollback');
  const blobsDir = path.join(rollbackDir, 'blobs');
  const lockPath = path.join(rollbackDir, '.lock');
  return { prodweldDir, rollbackDir, blobsDir, lockPath };
}

function ensureSafeRollbackDirs(repoRoot: string): {
  rootReal: string;
  prodweldDir: string;
  rollbackDir: string;
  blobsDir: string;
  lockPath: string;
} {
  const rootReal = fs.realpathSync.native(path.resolve(repoRoot));
  const dirs = getRollbackDirs(rootReal);
  assertNoSymlinkPath(dirs.prodweldDir, rootReal);
  assertNoSymlinkPath(dirs.rollbackDir, rootReal);
  assertNoSymlinkPath(dirs.blobsDir, rootReal);

  fs.mkdirSync(dirs.blobsDir, { recursive: true, mode: 0o700 });
  assertNoSymlinkPath(dirs.blobsDir, rootReal);

  return { rootReal, ...dirs };
}

function sleepBusyWaitMs(ms: number): void {
  if (ms <= 0) return;
  const end = Date.now() + ms;
  while (Date.now() < end) {
    // Bounded short synchronous wait strictly for Windows Defender/OneDrive EPERM/EBUSY retry
  }
}

function isPidAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    return code === 'EPERM';
  }
}

function acquireLock(
  lockPath: string,
  journalId: string,
  staleLockMs: number
): () => void {
  assertNoSymlinkPath(lockPath);
  const writeLockOnce = (): number => {
    const fd = fs.openSync(
      lockPath,
      fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_RDWR,
      0o600
    );
    const payload = JSON.stringify({
      pid: process.pid,
      createdAtMs: Date.now(),
      journalId
    });
    fs.writeSync(fd, payload, 0, 'utf8');
    fs.fsyncSync(fd);
    fs.closeSync(fd);
    return 1;
  };

  let acquired = false;
  try {
    writeLockOnce();
    acquired = true;
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'EEXIST') throw err;

    // Inspect existing lock for stale PID or timestamp expiry > 5 min
    let shouldBreakStale = false;
    try {
      const st = fs.lstatSync(lockPath);
      if (st.isSymbolicLink()) {
        throw new Error(`Security refusal: symlink detected at rollback lock "${lockPath}".`);
      }
      const raw = fs.readFileSync(lockPath, 'utf8');
      const parsed = JSON.parse(raw) as { pid?: number; createdAtMs?: number };
      const ageMs = typeof parsed.createdAtMs === 'number' ? Date.now() - parsed.createdAtMs : Infinity;
      const pidAlive = typeof parsed.pid === 'number' ? isPidAlive(parsed.pid) : false;
      if (ageMs > staleLockMs || !pidAlive) {
        shouldBreakStale = true;
      }
    } catch (parseErr) {
      if (parseErr instanceof Error && parseErr.message.startsWith('Security refusal:')) {
        throw parseErr;
      }
      try {
        const st = fs.lstatSync(lockPath);
        if (Date.now() - st.mtimeMs > staleLockMs) {
          shouldBreakStale = true;
        }
      } catch {
        shouldBreakStale = true;
      }
    }

    if (!shouldBreakStale) {
      throw new Error(`Rollback journal lock busy at "${lockPath}".`);
    }
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // Another contender may have removed or reclaimed it; writeLockOnce below will enforce exclusivity.
    }
    writeLockOnce();
    acquired = true;
  }

  return () => {
    if (!acquired) return;
    try {
      fs.unlinkSync(lockPath);
    } catch {
      // ignore unlock cleanup if already removed
    }
  };
}

function renameWithRetry(
  srcTempPath: string,
  destPath: string,
  retryDelaysMs: readonly number[],
  hooks?: JournalCommitFsHooks
): void {
  const doRename = hooks?.renameSync ?? fs.renameSync;
  const doSleep = hooks?.sleepSync ?? sleepBusyWaitMs;
  const maxRetries = Math.min(3, Math.max(0, retryDelaysMs.length));

  for (let attempt = 0; attempt <= maxRetries; attempt++) {
    try {
      doRename(srcTempPath, destPath);
      return;
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code ?? '';
      if (!TRANSIENT_FS_CODES.has(code) || attempt >= maxRetries) {
        throw err;
      }
      const baseDelay = retryDelaysMs[attempt] ?? DEFAULT_RETRY_DELAYS_MS[attempt] ?? 200;
      const jitter = (attempt * 7 + srcTempPath.length) % 11;
      doSleep(baseDelay + jitter);
    }
  }
}

function atomicWriteBytes(
  targetAbsPath: string,
  data: Buffer,
  journalId: string,
  retryDelaysMs: readonly number[],
  hooks?: JournalCommitFsHooks,
  posixMode?: number | null
): void {
  const targetDir = path.dirname(targetAbsPath);
  fs.mkdirSync(targetDir, { recursive: true });
  const rand = crypto.randomBytes(4).toString('hex');
  const tmpPath = path.join(targetDir, `.prodweld-tmp-${journalId}-${process.pid}-${rand}`);

  try {
    const fd = fs.openSync(tmpPath, 'w', posixMode ?? 0o644);
    try {
      let offset = 0;
      while (offset < data.length) {
        offset += fs.writeSync(fd, data, offset, data.length - offset);
      }
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
    renameWithRetry(tmpPath, targetAbsPath, retryDelaysMs, hooks);
    if (process.platform !== 'win32' && posixMode !== undefined && posixMode !== null) {
      fs.chmodSync(targetAbsPath, posixMode);
    }
  } finally {
    if (fs.existsSync(tmpPath)) {
      try {
        fs.unlinkSync(tmpPath);
      } catch {
        // ignore temp cleanup failure
      }
    }
  }
}

function writeBlobStrict(
  blobsDir: string,
  sha256: string,
  bytes: Buffer,
  journalId: string,
  retryDelaysMs: readonly number[],
  hooks?: JournalCommitFsHooks
): void {
  const blobPath = path.join(blobsDir, sha256);
  assertNoSymlinkPath(blobPath, path.dirname(blobsDir));
  if (fs.existsSync(blobPath)) {
    const existing = fs.readFileSync(blobPath);
    if (sha256Buffer(existing) === sha256) {
      if (process.platform !== 'win32') {
        fs.chmodSync(blobPath, 0o600);
      }
      return;
    }
  }
  atomicWriteBytes(blobPath, bytes, journalId, retryDelaysMs, hooks, 0o600);
  if (process.platform !== 'win32') {
    fs.chmodSync(blobPath, 0o600);
  }
}

function persistJournal(
  journalPath: string,
  record: RollbackJournalRecord,
  retryDelaysMs: readonly number[],
  hooks?: JournalCommitFsHooks
): void {
  record.updatedAt = new Date().toISOString();
  const payload = Buffer.from(`${JSON.stringify(record, null, 2)}\n`, 'utf8');
  atomicWriteBytes(journalPath, payload, record.journalId, retryDelaysMs, hooks, 0o600);
  if (process.platform !== 'win32') {
    fs.chmodSync(journalPath, 0o600);
  }
}

function cleanupOrphanedTemps(repoRoot: string, targetDirs: ReadonlySet<string>, journalId: string): void {
  const prefix = `.prodweld-tmp-${journalId}-`;
  const dirsToScan = new Set<string>([repoRoot, ...targetDirs]);
  for (const dir of dirsToScan) {
    if (!fs.existsSync(dir)) continue;
    try {
      for (const name of fs.readdirSync(dir)) {
        if (name.startsWith(prefix)) {
          try {
            fs.unlinkSync(path.join(dir, name));
          } catch {
            // ignore
          }
        }
      }
    } catch {
      // ignore
    }
  }
}

function restoreEntriesReverse(params: {
  repoRoot: string;
  blobsDir: string;
  journalPath: string;
  record: RollbackJournalRecord;
  retryDelaysMs: readonly number[];
  hooks?: JournalCommitFsHooks;
}): { rolledBackFiles: string[]; removedFiles: string[]; conflictFiles: string[]; allClean: boolean } {
  const { repoRoot, blobsDir, journalPath, record, retryDelaysMs, hooks } = params;
  record.state = 'ROLLING_BACK';
  persistJournal(journalPath, record, retryDelaysMs, hooks);

  const rolledBackFiles: string[] = [];
  const removedFiles: string[] = [];
  const conflictFiles: string[] = [];

  for (let i = record.entries.length - 1; i >= 0; i--) {
    const entry = record.entries[i]!;
    if (entry.status !== 'WRITTEN') continue;

    const { absPath } = assertSafeRelPathInRoot(repoRoot, entry.relPath);
    if (!entry.existedBefore) {
      if (!fs.existsSync(absPath)) {
        entry.status = 'RESTORED';
        continue;
      }
      const curBytes = fs.readFileSync(absPath);
      const curSha = sha256Buffer(curBytes);
      if (curSha !== entry.afterSha256) {
        entry.status = 'CONFLICT';
        entry.conflictReason = `Expected sha256 ${entry.afterSha256}, found ${curSha}`;
        conflictFiles.push(entry.relPath);
        continue;
      }
      fs.unlinkSync(absPath);
      entry.status = 'RESTORED';
      removedFiles.push(entry.relPath);
      rolledBackFiles.push(entry.relPath);
      continue;
    }

    if (!entry.beforeSha256) {
      entry.status = 'CONFLICT';
      entry.conflictReason = 'Missing beforeSha256 metadata for existing file.';
      conflictFiles.push(entry.relPath);
      continue;
    }

    const blobPath = path.join(blobsDir, entry.beforeSha256);
    assertNoSymlinkPath(blobPath, blobsDir);
    if (!fs.existsSync(blobPath)) {
      entry.status = 'CONFLICT';
      entry.conflictReason = `Missing backup blob ${entry.beforeSha256}`;
      conflictFiles.push(entry.relPath);
      continue;
    }

    const origBytes = fs.readFileSync(blobPath);
    if (sha256Buffer(origBytes) !== entry.beforeSha256) {
      entry.status = 'CONFLICT';
      entry.conflictReason = `Corrupted backup blob ${entry.beforeSha256}`;
      conflictFiles.push(entry.relPath);
      continue;
    }

    atomicWriteBytes(absPath, origBytes, record.journalId, retryDelaysMs, hooks, entry.posixMode);
    const restoredSha = sha256Buffer(fs.readFileSync(absPath));
    if (restoredSha !== entry.beforeSha256) {
      entry.status = 'CONFLICT';
      entry.conflictReason = `Post-restore sha256 mismatch: expected ${entry.beforeSha256}, got ${restoredSha}`;
      conflictFiles.push(entry.relPath);
      continue;
    }
    entry.status = 'RESTORED';
    rolledBackFiles.push(entry.relPath);
  }

  const allClean = conflictFiles.length === 0;
  record.state = allClean ? 'ROLLED_BACK' : 'PARTIAL_CONFLICT';
  persistJournal(journalPath, record, retryDelaysMs, hooks);
  return { rolledBackFiles, removedFiles, conflictFiles, allClean };
}

export function commitWithRollbackJournal(
  opts: CommitWithRollbackJournalOptions
): CommitWithRollbackJournalResult {
  const retryDelaysMs = opts.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
  const staleLockMs = opts.staleLockMs ?? DEFAULT_STALE_LOCK_MS;
  const journalId =
    opts.journalId && JOURNAL_ID_RE.test(opts.journalId)
      ? opts.journalId
      : `pj-${Date.now()}-${crypto.randomBytes(4).toString('hex')}`;

  const dirs = ensureSafeRollbackDirs(opts.repoRoot);
  const journalPath = path.join(dirs.rollbackDir, `${journalId}.json`);
  assertNoSymlinkPath(journalPath, dirs.rollbackDir);

  const releaseLock = acquireLock(dirs.lockPath, journalId, staleLockMs);
  const targetDirs = new Set<string>([dirs.rollbackDir, dirs.blobsDir]);

  try {
    const resolvedItems: Array<{
      relPath: string;
      absPath: string;
      contentBytes: Buffer;
      existedBefore: boolean;
      beforeBytes: Buffer | null;
      entry: JournalFileEntry;
    }> = [];

    for (const item of opts.items) {
      const { relPath, absPath } = assertSafeRelPathInRoot(dirs.rootReal, item.relPath);
      targetDirs.add(path.dirname(absPath));

      const existedBefore = fs.existsSync(absPath);
      let beforeBytes: Buffer | null = null;
      let posixMode: number | null = null;
      if (existedBefore) {
        const st = fs.lstatSync(absPath);
        if (st.isSymbolicLink() || !st.isFile()) {
          throw new Error(`Security refusal: target "${relPath}" is not a regular non-symlink file.`);
        }
        beforeBytes = fs.readFileSync(absPath);
        posixMode = st.mode & 0o777;
      }

      const beforeSha256 = beforeBytes !== null ? sha256Buffer(beforeBytes) : null;
      if (item.expectedBeforeSha256 !== undefined && beforeSha256 !== item.expectedBeforeSha256) {
        return {
          ok: false,
          outcome: 'REJECTED_TOCTOU_HASH_DRIFT',
          journalId,
          journalPath,
          state: 'PENDING',
          appliedFiles: [],
          rolledBackFiles: [],
          conflictFiles: [relPath],
          error: `TOCTOU hash mismatch on ${relPath}: expected ${String(item.expectedBeforeSha256)}, found ${String(beforeSha256)}`
        };
      }

      const afterSha256 = sha256Buffer(item.contentBytes);
      const { eol, hasBom } =
        beforeBytes !== null ? detectBufferEolAndBom(beforeBytes) : detectBufferEolAndBom(item.contentBytes);

      resolvedItems.push({
        relPath,
        absPath,
        contentBytes: item.contentBytes,
        existedBefore,
        beforeBytes,
        entry: {
          relPath,
          existedBefore,
          status: 'PENDING',
          beforeSha256,
          afterSha256,
          eol,
          hasBom,
          posixMode
        }
      });
    }

    const gitignored = isProdWeldGitignored(dirs.rootReal);
    const record: RollbackJournalRecord = {
      schemaVersion: 'weldpatch-journal/v1',
      journalId,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      state: 'PENDING',
      gitignored,
      recipeOrCodemodIds: [...(opts.recipeOrCodemodIds ?? [])],
      entries: resolvedItems.map((r) => r.entry),
      warnings: gitignored
        ? []
        : ['.prodweld/ is not listed in .gitignore; ensure rollback blobs are excluded from VCS staging.']
    };

    persistJournal(journalPath, record, retryDelaysMs, opts.fsHooks);

    for (const r of resolvedItems) {
      if (r.beforeBytes !== null && r.entry.beforeSha256) {
        writeBlobStrict(dirs.blobsDir, r.entry.beforeSha256, r.beforeBytes, journalId, retryDelaysMs, opts.fsHooks);
      }
    }

    record.state = 'BACKED_UP';
    persistJournal(journalPath, record, retryDelaysMs, opts.fsHooks);

    record.state = 'COMMITTING';
    persistJournal(journalPath, record, retryDelaysMs, opts.fsHooks);

    const appliedFiles: string[] = [];
    try {
      for (let i = 0; i < resolvedItems.length; i++) {
        const item = resolvedItems[i]!;
        if (opts.fsHooks?.onBeforeWriteFile) {
          opts.fsHooks.onBeforeWriteFile(item.relPath, i);
        }
        atomicWriteBytes(
          item.absPath,
          item.contentBytes,
          journalId,
          retryDelaysMs,
          opts.fsHooks,
          item.entry.posixMode
        );
        item.entry.status = 'WRITTEN';
        appliedFiles.push(item.relPath);
        persistJournal(journalPath, record, retryDelaysMs, opts.fsHooks);
      }

      record.state = 'APPLIED';
      persistJournal(journalPath, record, retryDelaysMs, opts.fsHooks);

      return {
        ok: true,
        outcome: 'APPLIED',
        journalId,
        journalPath,
        state: 'APPLIED',
        appliedFiles,
        rolledBackFiles: [],
        conflictFiles: []
      };
    } catch (err) {
      const rollbackRes = restoreEntriesReverse({
        repoRoot: dirs.rootReal,
        blobsDir: dirs.blobsDir,
        journalPath,
        record,
        retryDelaysMs,
        hooks: opts.fsHooks
      });
      return {
        ok: false,
        outcome: rollbackRes.allClean ? 'ROLLED_BACK' : 'PARTIAL_CONFLICT',
        journalId,
        journalPath,
        state: record.state,
        appliedFiles: [],
        rolledBackFiles: rollbackRes.rolledBackFiles,
        conflictFiles: rollbackRes.conflictFiles,
        error: err instanceof Error ? err.message : String(err)
      };
    }
  } finally {
    cleanupOrphanedTemps(dirs.rootReal, targetDirs, journalId);
    releaseLock();
  }
}

export function rollbackJournalById(opts: RollbackJournalByIdOptions): RollbackByIdResult {
  if (!JOURNAL_ID_RE.test(opts.journalId) || opts.journalId === '.' || opts.journalId === '..') {
    return {
      ok: false,
      outcome: 'JOURNAL_NOT_FOUND',
      journalId: opts.journalId,
      restoredFiles: [],
      removedFiles: [],
      conflictedFiles: [],
      preRollbackSnapshotCount: 0,
      reason: `Invalid journalId: "${opts.journalId}".`
    };
  }

  const retryDelaysMs = opts.retryDelaysMs ?? DEFAULT_RETRY_DELAYS_MS;
  const staleLockMs = opts.staleLockMs ?? DEFAULT_STALE_LOCK_MS;
  const dirs = ensureSafeRollbackDirs(opts.repoRoot);
  const journalPath = path.join(dirs.rollbackDir, `${opts.journalId}.json`);
  assertNoSymlinkPath(journalPath, dirs.rollbackDir);

  if (!fs.existsSync(journalPath)) {
    return {
      ok: false,
      outcome: 'JOURNAL_NOT_FOUND',
      journalId: opts.journalId,
      restoredFiles: [],
      removedFiles: [],
      conflictedFiles: [],
      preRollbackSnapshotCount: 0,
      reason: `Rollback journal "${opts.journalId}" not found under .prodweld/rollback/.`
    };
  }

  const releaseLock = acquireLock(dirs.lockPath, opts.journalId, staleLockMs);
  const targetDirs = new Set<string>([dirs.rollbackDir, dirs.blobsDir]);

  try {
    const record = JSON.parse(fs.readFileSync(journalPath, 'utf8')) as RollbackJournalRecord;
    const conflictedFiles: RollbackDirtyConflictDetail[] = [];

    for (let i = record.entries.length - 1; i >= 0; i--) {
      const entry = record.entries[i]!;
      if (entry.status !== 'WRITTEN') continue;
      const { absPath } = assertSafeRelPathInRoot(dirs.rootReal, entry.relPath);
      targetDirs.add(path.dirname(absPath));

      const existsNow = fs.existsSync(absPath);
      const actualSha256 = existsNow ? sha256Buffer(fs.readFileSync(absPath)) : null;
      if (actualSha256 !== entry.afterSha256) {
        conflictedFiles.push({
          relPath: entry.relPath,
          expectedAfterSha256: entry.afterSha256,
          actualSha256,
          hint: existsNow
            ? `File ${entry.relPath} was modified after patch application (expected ${entry.afterSha256.slice(0, 12)}, got ${actualSha256?.slice(0, 12)}). Re-run with force=true to snapshot current content and restore.`
            : `File ${entry.relPath} is missing on disk after patch application (expected ${entry.afterSha256.slice(0, 12)}).`
        });
      }
    }

    if (conflictedFiles.length > 0 && !opts.force) {
      return {
        ok: false,
        outcome: 'REJECTED_ROLLBACK_DIRTY_CONFLICT',
        journalId: opts.journalId,
        state: record.state,
        restoredFiles: [],
        removedFiles: [],
        conflictedFiles,
        preRollbackSnapshotCount: 0,
        reason: `Refused rollback due to ${conflictedFiles.length} dirty/modified file conflict(s): ${conflictedFiles.map((c) => c.relPath).join(', ')}`
      };
    }

    let preRollbackSnapshotCount = 0;
    if (conflictedFiles.length > 0 && opts.force) {
      for (const entry of record.entries) {
        if (entry.status !== 'WRITTEN') continue;
        const { absPath } = assertSafeRelPathInRoot(dirs.rootReal, entry.relPath);
        if (fs.existsSync(absPath)) {
          const curBytes = fs.readFileSync(absPath);
          const curSha = sha256Buffer(curBytes);
          writeBlobStrict(dirs.blobsDir, curSha, curBytes, opts.journalId, retryDelaysMs, opts.fsHooks);
          entry.preRollbackBlobSha256 = curSha;
          entry.afterSha256 = curSha;
          preRollbackSnapshotCount++;
        } else {
          // File was already deleted externally before --force rollback; mark entry RESTORED if new file, else restore original
          if (!entry.existedBefore) {
            entry.status = 'RESTORED';
          } else {
            entry.preRollbackBlobSha256 = null;
          }
        }
      }
    }

    const res = restoreEntriesReverse({
      repoRoot: dirs.rootReal,
      blobsDir: dirs.blobsDir,
      journalPath,
      record,
      retryDelaysMs,
      hooks: opts.fsHooks
    });

    return {
      ok: res.allClean,
      outcome: res.allClean ? 'ROLLED_BACK' : 'PARTIAL_CONFLICT',
      journalId: opts.journalId,
      state: record.state,
      restoredFiles: res.rolledBackFiles,
      removedFiles: res.removedFiles,
      conflictedFiles: res.allClean
        ? []
        : res.conflictFiles.map((relPath) => ({
            relPath,
            expectedAfterSha256: '',
            actualSha256: null,
            hint: `Restore failed for ${relPath}`
          })),
      preRollbackSnapshotCount,
      reason: res.allClean
        ? `Rolled back journal "${opts.journalId}" (${res.rolledBackFiles.length} file(s) restored/removed).`
        : `Partial conflict rolling back "${opts.journalId}": ${res.conflictFiles.join(', ')}`
    };
  } finally {
    cleanupOrphanedTemps(dirs.rootReal, targetDirs, opts.journalId);
    releaseLock();
  }
}
