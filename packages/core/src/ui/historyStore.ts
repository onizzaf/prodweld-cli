import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AuditReport } from '../types.js';
import {
  ALLOWED_ARTIFACT_FILES,
  DashboardHttpError,
  PACK_ID_RE,
  RUN_ID_RE,
  type AuditorLifetimeStats,
  type PackIndexEntry,
  type RunIndexEntry
} from './contract.js';
import { validateContainedArtifactPath } from './validation.js';

interface HistoryIndexFile {
  version: 1;
  runs: RunIndexEntry[];
  packs: PackIndexEntry[];
}

export interface HistoryStoreOptions {
  dataDir?: string;
}

function defaultDataDir(): string {
  return path.join(os.homedir(), '.prodweld', 'ui-data');
}

function formatCompactUtcDate(now: Date): string {
  const y = String(now.getUTCFullYear());
  const m = String(now.getUTCMonth() + 1).padStart(2, '0');
  const d = String(now.getUTCDate()).padStart(2, '0');
  return `${y}${m}${d}`;
}

function writeFileAtomic(filePath: string, data: string | Buffer): void {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpName = `.${path.basename(filePath)}.${crypto.randomBytes(6).toString('hex')}.tmp`;
  const tmpPath = path.join(dir, tmpName);
  try {
    if (typeof data === 'string') {
      fs.writeFileSync(tmpPath, data, 'utf8');
    } else {
      fs.writeFileSync(tmpPath, data);
    }
    fs.renameSync(tmpPath, filePath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) {
        fs.unlinkSync(tmpPath);
      }
    } catch {
      // ignore temp cleanup failure
    }
    throw err;
  }
}

export class HistoryStore {
  private readonly dataDir: string;
  private readonly indexPath: string;
  private readonly runsRoot: string;
  private readonly packsRoot: string;
  private lifetimeStatsCache: Record<string, AuditorLifetimeStats> | null = null;

  constructor(options: HistoryStoreOptions = {}) {
    this.dataDir = path.resolve(options.dataDir ?? defaultDataDir());
    this.indexPath = path.join(this.dataDir, 'index.json');
    this.runsRoot = path.join(this.dataDir, 'runs');
    this.packsRoot = path.join(this.dataDir, 'packs');
    fs.mkdirSync(this.runsRoot, { recursive: true });
    fs.mkdirSync(this.packsRoot, { recursive: true });
  }

  getDataDir(): string {
    return this.dataDir;
  }

  generateRunId(now: Date = new Date()): string {
    return `run-${formatCompactUtcDate(now)}-${crypto.randomBytes(6).toString('hex')}`;
  }

  generatePackId(now: Date = new Date()): string {
    return `pack-${formatCompactUtcDate(now)}-${crypto.randomBytes(6).toString('hex')}`;
  }

  private readIndex(): HistoryIndexFile {
    if (!fs.existsSync(this.indexPath)) {
      return { version: 1, runs: [], packs: [] };
    }
    try {
      const raw = fs.readFileSync(this.indexPath, 'utf8');
      const parsed = JSON.parse(raw) as Partial<HistoryIndexFile>;
      return {
        version: 1,
        runs: Array.isArray(parsed.runs) ? parsed.runs : [],
        packs: Array.isArray(parsed.packs) ? parsed.packs : []
      };
    } catch {
      return { version: 1, runs: [], packs: [] };
    }
  }

  private writeIndex(index: HistoryIndexFile): void {
    this.lifetimeStatsCache = null;
    writeFileAtomic(this.indexPath, JSON.stringify(index, null, 2));
  }

  private resolveContainedSubDir(subDir: 'runs' | 'packs', safeId: string): string {
    const pattern = subDir === 'runs' ? RUN_ID_RE : PACK_ID_RE;
    if (!pattern.test(safeId)) {
      throw new DashboardHttpError(400, `Invalid ${subDir === 'runs' ? 'runId' : 'packId'} format.`);
    }
    const baseRoot = fs.realpathSync(subDir === 'runs' ? this.runsRoot : this.packsRoot);
    const target = path.resolve(baseRoot, safeId);
    if (!target.startsWith(baseRoot + path.sep)) {
      throw new DashboardHttpError(403, 'Directory traversal blocked.');
    }
    return target;
  }

  ensureRunDir(runId: string): string {
    const dir = this.resolveContainedSubDir('runs', runId);
    fs.mkdirSync(dir, { recursive: true });
    return fs.realpathSync(dir);
  }

  ensurePackDir(packId: string): string {
    const dir = this.resolveContainedSubDir('packs', packId);
    fs.mkdirSync(dir, { recursive: true });
    return fs.realpathSync(dir);
  }

  getRunDir(runId: string): string {
    return this.resolveContainedSubDir('runs', runId);
  }

  getPackDir(packId: string): string {
    return this.resolveContainedSubDir('packs', packId);
  }

  listRuns(): RunIndexEntry[] {
    const index = this.readIndex();
    return [...index.runs].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getRunMeta(runId: string): RunIndexEntry | undefined {
    if (!RUN_ID_RE.test(runId)) return undefined;
    const index = this.readIndex();
    return index.runs.find((r) => r.runId === runId);
  }

  upsertRun(entry: RunIndexEntry): RunIndexEntry {
    if (!RUN_ID_RE.test(entry.runId)) {
      throw new DashboardHttpError(400, 'Invalid runId format.');
    }
    const index = this.readIndex();
    const existingIdx = index.runs.findIndex((r) => r.runId === entry.runId);
    if (existingIdx >= 0) {
      index.runs[existingIdx] = entry;
    } else {
      index.runs.unshift(entry);
    }
    this.writeIndex(index);
    return entry;
  }

  updateRun(runId: string, patch: Partial<RunIndexEntry>): RunIndexEntry | undefined {
    if (!RUN_ID_RE.test(runId)) return undefined;
    const index = this.readIndex();
    const existingIdx = index.runs.findIndex((r) => r.runId === runId);
    if (existingIdx < 0) return undefined;
    const current = index.runs[existingIdx]!;
    const updated: RunIndexEntry = { ...current, ...patch, runId: current.runId };
    index.runs[existingIdx] = updated;
    this.writeIndex(index);
    return updated;
  }

  deleteRun(runId: string): boolean {
    if (!RUN_ID_RE.test(runId)) {
      throw new DashboardHttpError(400, 'Invalid runId format.');
    }
    const index = this.readIndex();
    const existingIdx = index.runs.findIndex((r) => r.runId === runId);
    const runDir = this.resolveContainedSubDir('runs', runId);
    const hadDir = fs.existsSync(runDir);
    if (existingIdx < 0 && !hadDir) {
      return false;
    }
    if (existingIdx >= 0) {
      index.runs.splice(existingIdx, 1);
      this.writeIndex(index);
    }
    if (hadDir) {
      const realRunsRoot = fs.realpathSync(this.runsRoot);
      const realRunDir = fs.realpathSync(runDir);
      if (realRunDir.startsWith(realRunsRoot + path.sep)) {
        fs.rmSync(realRunDir, { recursive: true, force: true });
      }
    }
    return true;
  }

  saveRunArtifact(runId: string, fileName: string, content: string | Buffer): string {
    const baseName = path.basename(fileName);
    if (!baseName || baseName !== fileName || !ALLOWED_ARTIFACT_FILES.has(baseName)) {
      throw new DashboardHttpError(400, `Artifact file name "${fileName}" is not permitted.`);
    }
    const dir = this.ensureRunDir(runId);
    const target = path.resolve(dir, baseName);
    if (!target.startsWith(dir + path.sep)) {
      throw new DashboardHttpError(403, 'Artifact path traversal blocked.');
    }
    writeFileAtomic(target, content);
    return target;
  }

  saveRunReport(runId: string, report: AuditReport): string {
    this.lifetimeStatsCache = null;
    return this.saveRunArtifact(runId, 'scorecard.json', JSON.stringify(report, null, 2));
  }

  getAuditorLifetimeStats(): Record<string, AuditorLifetimeStats> {
    if (this.lifetimeStatsCache) {
      return this.lifetimeStatsCache;
    }
    const stats: Record<string, AuditorLifetimeStats> = {};
    const ensure = (auditorId: string): AuditorLifetimeStats => {
      let row = stats[auditorId];
      if (!row) {
        row = {
          scansRun: 0,
          findingsCaught: 0,
          p0Caught: 0,
          p1Caught: 0,
          p2Caught: 0,
          lastRunAt: null
        };
        stats[auditorId] = row;
      }
      return row;
    };

    const index = this.readIndex();
    for (const run of index.runs) {
      if (run.status !== 'COMPLETED') continue;
      let report: AuditReport | undefined;
      try {
        report = this.loadRunReport(run.runId);
      } catch {
        report = undefined;
      }
      if (!report) continue;
      const runTs = report.generatedAt || run.completedAt || run.createdAt || null;
      const findingsByAuditor = new Map<string, AuditReport['findings']>();
      for (const f of report.findings ?? []) {
        const list = findingsByAuditor.get(f.auditorId) ?? [];
        list.push(f);
        findingsByAuditor.set(f.auditorId, list);
      }
      const seenAuditors = new Set<string>();
      for (const r of report.results ?? []) {
        if (r.status === 'SKIP_WITH_REASON') continue;
        seenAuditors.add(r.auditorId);
        const row = ensure(r.auditorId);
        row.scansRun += 1;
        if (runTs && (!row.lastRunAt || runTs > row.lastRunAt)) {
          row.lastRunAt = runTs;
        }
        const fsList = findingsByAuditor.get(r.auditorId) ?? r.findings ?? [];
        for (const f of fsList) {
          row.findingsCaught += 1;
          if (f.severity === 'P0') row.p0Caught += 1;
          else if (f.severity === 'P1') row.p1Caught += 1;
          else if (f.severity === 'P2') row.p2Caught += 1;
        }
      }
      for (const [auditorId, fsList] of findingsByAuditor.entries()) {
        if (seenAuditors.has(auditorId)) continue;
        const row = ensure(auditorId);
        row.scansRun += 1;
        if (runTs && (!row.lastRunAt || runTs > row.lastRunAt)) {
          row.lastRunAt = runTs;
        }
        for (const f of fsList) {
          row.findingsCaught += 1;
          if (f.severity === 'P0') row.p0Caught += 1;
          else if (f.severity === 'P1') row.p1Caught += 1;
          else if (f.severity === 'P2') row.p2Caught += 1;
        }
      }
    }

    this.lifetimeStatsCache = stats;
    return stats;
  }

  loadRunReport(runId: string): AuditReport | undefined {
    try {
      const reportPath = validateContainedArtifactPath(this.dataDir, 'runs', runId, 'scorecard.json');
      const raw = fs.readFileSync(reportPath, 'utf8');
      return JSON.parse(raw) as AuditReport;
    } catch (err) {
      if (err instanceof DashboardHttpError && err.statusCode === 404) {
        return undefined;
      }
      throw err;
    }
  }

  listRunArtifacts(runId: string): string[] {
    const dir = this.resolveContainedSubDir('runs', runId);
    if (!fs.existsSync(dir)) return [];
    const realDir = fs.realpathSync(dir);
    return fs
      .readdirSync(realDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && ALLOWED_ARTIFACT_FILES.has(entry.name))
      .map((entry) => entry.name)
      .sort((a, b) => a.localeCompare(b));
  }

  listPacks(): PackIndexEntry[] {
    const index = this.readIndex();
    return [...index.packs].sort((a, b) => b.createdAt.localeCompare(a.createdAt));
  }

  getPack(packId: string): PackIndexEntry | undefined {
    if (!PACK_ID_RE.test(packId)) return undefined;
    const index = this.readIndex();
    return index.packs.find((p) => p.packId === packId);
  }

  upsertPack(entry: PackIndexEntry): PackIndexEntry {
    if (!PACK_ID_RE.test(entry.packId)) {
      throw new DashboardHttpError(400, 'Invalid packId format.');
    }
    const index = this.readIndex();
    const existingIdx = index.packs.findIndex((p) => p.packId === entry.packId);
    if (existingIdx >= 0) {
      index.packs[existingIdx] = entry;
    } else {
      index.packs.unshift(entry);
    }
    this.writeIndex(index);
    return entry;
  }

  deletePack(packId: string): boolean {
    if (!PACK_ID_RE.test(packId)) {
      throw new DashboardHttpError(400, 'Invalid packId format.');
    }
    const index = this.readIndex();
    const existingIdx = index.packs.findIndex((p) => p.packId === packId);
    const packDir = this.resolveContainedSubDir('packs', packId);
    const hadDir = fs.existsSync(packDir);
    if (existingIdx < 0 && !hadDir) {
      return false;
    }
    if (existingIdx >= 0) {
      index.packs.splice(existingIdx, 1);
      this.writeIndex(index);
    }
    if (hadDir) {
      const realPacksRoot = fs.realpathSync(this.packsRoot);
      const realPackDir = fs.realpathSync(packDir);
      if (realPackDir.startsWith(realPacksRoot + path.sep)) {
        fs.rmSync(realPackDir, { recursive: true, force: true });
      }
    }
    return true;
  }
}
