import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import type { GitCommitRecord } from './types.js';

const CONVENTIONAL_RE = /^([a-zA-Z]+)(?:\(([^)]+)\))?(!)?:\s*(.+)$/;
const RECORD_SEP = '\x1e';
const FIELD_SEP = '\x1f';

export function parseConventionalCommit(subject: string): {
  type?: string;
  scopes: string[];
} {
  const m = CONVENTIONAL_RE.exec(subject.trim());
  if (!m) return { scopes: [] };
  const type = m[1]?.toLowerCase();
  const rawScopes = m[2] ?? '';
  const scopes = rawScopes
    .split(/[,/]/g)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
  return { ...(type ? { type } : {}), scopes };
}

/**
 * Indexes first-parent commit history read-only via `execFileSync('git', ...)`.
 * Never mutates the working tree and never uses a shell.
 */
export function indexGitHistory(
  repoPath: string,
  opts: { maxCommits?: number } = {}
): GitCommitRecord[] {
  const absRepo = path.resolve(repoPath);
  if (!fs.existsSync(absRepo) || !fs.statSync(absRepo).isDirectory()) {
    throw new Error(`Repository directory does not exist: ${absRepo}`);
  }

  const format = `${RECORD_SEP}%H${FIELD_SEP}%P${FIELD_SEP}%aI${FIELD_SEP}%s`;
  const args = ['-C', absRepo, 'log', '--first-parent', '--reverse', '--numstat', `--format=${format}`];
  if (opts.maxCommits && opts.maxCommits > 0) {
    args.push(`-n`, String(Math.floor(opts.maxCommits)));
  }

  const stdout = execFileSync('git', args, {
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024
  });

  const commits: GitCommitRecord[] = [];
  const rawBlocks = stdout.split(RECORD_SEP);
  for (const block of rawBlocks) {
    if (!block.trim()) continue;
    const lines = block.split(/\r?\n/);
    const header = lines[0] ?? '';
    const parts = header.split(FIELD_SEP);
    const commitSha = (parts[0] ?? '').trim();
    if (!/^[0-9a-f]{40}$/i.test(commitSha)) continue;

    const parents = (parts[1] ?? '').trim().split(/\s+/).filter(Boolean);
    const parentSha = parents[0];
    const timestamp = (parts[2] ?? '').trim();
    const commitSubject = (parts[3] ?? '').trim();
    const parsed = parseConventionalCommit(commitSubject);

    const changedFiles: string[] = [];
    const seenFiles = new Set<string>();
    let insertions = 0;
    let deletions = 0;

    for (let i = 1; i < lines.length; i++) {
      const line = (lines[i] ?? '').trim();
      if (!line) continue;
      const cols = line.split('\t');
      if (cols.length < 3) continue;
      const ins = cols[0] === '-' ? 0 : Number.parseInt(cols[0] ?? '0', 10);
      const del = cols[1] === '-' ? 0 : Number.parseInt(cols[1] ?? '0', 10);
      const filePath = cols.slice(2).join('\t').replace(/\\/g, '/').trim();
      if (Number.isFinite(ins)) insertions += ins;
      if (Number.isFinite(del)) deletions += del;
      if (filePath && !seenFiles.has(filePath)) {
        seenFiles.add(filePath);
        changedFiles.push(filePath);
      }
    }

    commits.push({
      commitSha: commitSha.toLowerCase(),
      ...(parentSha ? { parentSha: parentSha.toLowerCase() } : {}),
      timestamp,
      commitSubject,
      ...(parsed.type ? { conventionalType: parsed.type } : {}),
      conventionalScopes: parsed.scopes,
      changedFiles,
      insertions,
      deletions,
      isMerge: parents.length > 1
    });
  }

  return commits;
}

/**
 * Pure-Node safe ZIP extractor for `git archive --format=zip` buffers.
 * Rejects path traversal and symlink escapes strictly inside `destDir`.
 */
export function extractZipBufferSafely(zipBuf: Buffer, destDir: string): number {
  const absDest = path.resolve(destDir);
  fs.mkdirSync(absDest, { recursive: true });

  let eocdOffset = -1;
  for (let i = zipBuf.length - 22; i >= Math.max(0, zipBuf.length - 65557); i--) {
    if (zipBuf.readUInt32LE(i) === 0x06054b50) {
      eocdOffset = i;
      break;
    }
  }
  if (eocdOffset === -1) {
    throw new Error('Invalid ZIP buffer from git archive: EOCD signature not found.');
  }

  const totalEntries = zipBuf.readUInt16LE(eocdOffset + 10);
  const centralDirOffset = zipBuf.readUInt32LE(eocdOffset + 16);
  let cdPos = centralDirOffset;
  let extractedCount = 0;

  for (let idx = 0; idx < totalEntries; idx++) {
    if (cdPos + 46 > zipBuf.length || zipBuf.readUInt32LE(cdPos) !== 0x02014b50) {
      throw new Error('Corrupt ZIP central directory entry.');
    }
    const method = zipBuf.readUInt16LE(cdPos + 10);
    const compSize = zipBuf.readUInt32LE(cdPos + 20);
    const nameLen = zipBuf.readUInt16LE(cdPos + 28);
    const extraLen = zipBuf.readUInt16LE(cdPos + 30);
    const commentLen = zipBuf.readUInt16LE(cdPos + 32);
    const externalAttrs = zipBuf.readUInt32LE(cdPos + 38);
    const localHeaderOffset = zipBuf.readUInt32LE(cdPos + 42);
    const rawName = zipBuf.subarray(cdPos + 46, cdPos + 46 + nameLen).toString('utf8');
    cdPos += 46 + nameLen + extraLen + commentLen;

    // Skip POSIX symlinks (mode 0120000) for safe containment
    const unixMode = (externalAttrs >>> 16) & 0o170000;
    if (unixMode === 0o120000) continue;

    if (!rawName || rawName.includes('\0')) continue;
    const normalized = rawName.replace(/\\/g, '/').replace(/^\/+/, '');
    if (!normalized || normalized.split('/').some((seg) => seg === '..')) continue;

    const targetPath = path.resolve(absDest, normalized);
    if (targetPath !== absDest && !targetPath.startsWith(absDest + path.sep)) continue;

    if (normalized.endsWith('/')) {
      fs.mkdirSync(targetPath, { recursive: true });
      continue;
    }

    if (localHeaderOffset + 30 > zipBuf.length || zipBuf.readUInt32LE(localHeaderOffset) !== 0x04034b50) {
      throw new Error(`Corrupt ZIP local file header for "${normalized}".`);
    }
    const localNameLen = zipBuf.readUInt16LE(localHeaderOffset + 26);
    const localExtraLen = zipBuf.readUInt16LE(localHeaderOffset + 28);
    const dataStart = localHeaderOffset + 30 + localNameLen + localExtraLen;
    const compData = zipBuf.subarray(dataStart, dataStart + compSize);

    let outBytes: Buffer;
    if (method === 0) {
      outBytes = Buffer.from(compData);
    } else if (method === 8) {
      outBytes = zlib.inflateRawSync(compData);
    } else {
      throw new Error(`Unsupported ZIP compression method ${method} for "${normalized}".`);
    }

    fs.mkdirSync(path.dirname(targetPath), { recursive: true });
    fs.writeFileSync(targetPath, outBytes);
    extractedCount++;
  }

  return extractedCount;
}

/**
 * Extracts a commit snapshot read-only via `git archive --format=zip` into a temporary directory.
 * Caller MUST invoke `cleanup()` in a `finally` block.
 */
export function extractCommitToTempDir(
  repoPath: string,
  commitSha: string
): { dir: string; cleanup: () => void } {
  if (!/^[0-9a-f]{7,40}$/i.test(commitSha.trim())) {
    throw new Error(`Invalid commit SHA "${commitSha}"`);
  }
  const absRepo = path.resolve(repoPath);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'prodweld-lab-'));
  try {
    const zipBuf = execFileSync('git', ['-C', absRepo, 'archive', '--format=zip', commitSha.trim()], {
      maxBuffer: 256 * 1024 * 1024
    });
    extractZipBufferSafely(zipBuf, tmpDir);
    return {
      dir: tmpDir,
      cleanup: () => {
        try {
          fs.rmSync(tmpDir, { recursive: true, force: true });
        } catch {
          // Best-effort temp cleanup
        }
      }
    };
  } catch (err) {
    try {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    } catch {
      // Ignore cleanup errors on failed extraction
    }
    throw err;
  }
}

/**
 * Reads a bounded unified diff summary between two commits for fix-pattern mining.
 */
export function getCommitDiffSummary(
  repoPath: string,
  beforeSha: string,
  afterSha: string,
  files: readonly string[] = [],
  maxChars = 1200
): string {
  if (!/^[0-9a-f]{7,40}$/i.test(beforeSha.trim()) || !/^[0-9a-f]{7,40}$/i.test(afterSha.trim())) {
    return '';
  }
  const absRepo = path.resolve(repoPath);
  const args = [
    '-C',
    absRepo,
    'diff',
    '--no-color',
    '--unified=2',
    beforeSha.trim(),
    afterSha.trim()
  ];
  const cleanFiles = files
    .map((f) => f.replace(/\\/g, '/').trim())
    .filter((f) => f.length > 0 && !f.startsWith('-') && !f.includes('\0'))
    .slice(0, 6);
  if (cleanFiles.length > 0) {
    args.push('--', ...cleanFiles);
  }
  try {
    const diffText = execFileSync('git', args, {
      encoding: 'utf8',
      maxBuffer: 8 * 1024 * 1024
    }).trim();
    if (!diffText) return '';
    return diffText.length > maxChars ? `${diffText.slice(0, maxChars)}\n... [truncated]` : diffText;
  } catch {
    return '';
  }
}
