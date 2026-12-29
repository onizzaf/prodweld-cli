import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { CachedAuditRecord, SnapshotMode } from './types.js';
import type { AuditReport } from '../types.js';

function isNonTestEngineFile(name: string, extAllow: readonly string[]): boolean {
  if (name.endsWith('.test.ts') || name.endsWith('.spec.ts')) return false;
  return extAllow.some((ext) => name.endsWith(ext));
}

function walkEngineFiles(dir: string, out: string[], extAllow: readonly string[]): void {
  if (!fs.existsSync(dir)) return;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      walkEngineFiles(full, out, extAllow);
    } else if (entry.isFile() && isNonTestEngineFile(entry.name, extAllow)) {
      out.push(full);
    }
  }
}

/**
 * Computes a deterministic full-engine SHA-256 fingerprint over ProdWeld's version +
 * all non-test `.ts`/`.json` files across `auditors/**`, `analysis/**`, `runner/**`,
 * `invariants/**`, `report/{scoring,sanitization}.ts`, `feeds/*.json`, and `autofix/autofixCatalog.ts`.
 * Any engine change automatically invalidates stale calibration & warmContext v2 caches.
 */
export function computeEngineFingerprint(prodweldRoot: string): string {
  const absRoot = path.resolve(prodweldRoot);
  const hash = crypto.createHash('sha256');

  const pkgPath = path.join(absRoot, 'package.json');
  if (fs.existsSync(pkgPath)) {
    try {
      const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8')) as { version?: string };
      hash.update(`version:${pkg.version ?? '0.0.0'}\n`);
    } catch {
      hash.update('version:unknown\n');
    }
  }

  const coreSrc = path.join(absRoot, 'packages', 'core', 'src');
  const fileSet = new Set<string>();
  const collected: string[] = [];

  for (const subDir of ['auditors', 'analysis', 'runner', 'invariants']) {
    walkEngineFiles(path.join(coreSrc, subDir), collected, ['.ts', '.json']);
  }

  const feedsDir = path.join(coreSrc, 'feeds');
  if (fs.existsSync(feedsDir)) {
    for (const entry of fs.readdirSync(feedsDir, { withFileTypes: true })) {
      if (entry.isFile() && entry.name.endsWith('.json')) {
        collected.push(path.join(feedsDir, entry.name));
      }
    }
  }

  for (const singleRel of [
    path.join('report', 'scoring.ts'),
    path.join('report', 'sanitization.ts'),
    path.join('autofix', 'autofixCatalog.ts')
  ]) {
    const absSingle = path.join(coreSrc, singleRel);
    if (fs.existsSync(absSingle)) {
      collected.push(absSingle);
    }
  }

  const uniqueNormalized = new Map<string, string>();
  for (const absPath of collected) {
    const rel = path.relative(absRoot, absPath).replace(/\\/g, '/');
    if (!fileSet.has(rel)) {
      fileSet.add(rel);
      uniqueNormalized.set(rel, absPath);
    }
  }

  const sortedRels = [...uniqueNormalized.keys()].sort((a, b) => a.localeCompare(b));
  for (const rel of sortedRels) {
    const absPath = uniqueNormalized.get(rel)!;
    const contentHash = crypto.createHash('sha256').update(fs.readFileSync(absPath)).digest('hex');
    hash.update(`${rel}:${contentHash}\n`);
  }

  return hash.digest('hex');
}

function sanitizeSegment(raw: string): string {
  return raw.replace(/[^a-zA-Z0-9._-]+/g, '-').replace(/^-+|-+$/g, '') || 'default';
}

export function buildCacheFilePath(
  cacheDir: string,
  targetId: string,
  snapshotId: string,
  mode: SnapshotMode,
  engineFingerprint: string
): string {
  const safeTarget = sanitizeSegment(targetId);
  const safeSnap = sanitizeSegment(snapshotId);
  const safeMode = sanitizeSegment(mode.replace('+', '_'));
  const shortFp = engineFingerprint.slice(0, 12);
  return path.join(path.resolve(cacheDir), safeTarget, `${safeSnap}_${safeMode}_${shortFp}.json`);
}

export function readCachedAudit(
  cacheDir: string,
  targetId: string,
  snapshotId: string,
  mode: SnapshotMode,
  engineFingerprint: string
): CachedAuditRecord | undefined {
  const filePath = buildCacheFilePath(cacheDir, targetId, snapshotId, mode, engineFingerprint);
  if (!fs.existsSync(filePath)) return undefined;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as CachedAuditRecord;
    if (
      parsed.schemaVersion !== '1.0.0' ||
      parsed.engineFingerprint !== engineFingerprint ||
      parsed.snapshotId !== snapshotId ||
      parsed.mode !== mode ||
      !parsed.report
    ) {
      return undefined;
    }
    return parsed;
  } catch {
    return undefined;
  }
}

export function writeCachedAudit(
  cacheDir: string,
  targetId: string,
  snapshotId: string,
  mode: SnapshotMode,
  engineFingerprint: string,
  report: AuditReport
): string {
  const filePath = buildCacheFilePath(cacheDir, targetId, snapshotId, mode, engineFingerprint);
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const record: CachedAuditRecord = {
    schemaVersion: '1.0.0',
    targetId,
    snapshotId,
    mode,
    engineFingerprint,
    cachedAt: new Date().toISOString(),
    report
  };
  fs.writeFileSync(filePath, JSON.stringify(record, null, 2), 'utf8');
  return filePath;
}
