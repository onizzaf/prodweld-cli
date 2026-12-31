import path from 'node:path';
import { checkBadgeEligibility, renderVerifiedBadge } from '../report/badgeRenderer.js';
import { renderCursorClaudeFixPlan } from '../report/fixPlanRenderer.js';
import { renderScorecardHtml } from '../report/htmlRenderer.js';
import { renderHtmlToPdf } from '../report/pdfRenderer.js';
import { renderRedTeamHuntPrompt } from '../report/redTeamPromptRenderer.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';
import { renderSarif } from '../report/sarifRenderer.js';
import { renderCycloneDxSbom } from '../report/sbomRenderer.js';
import {
  buildWeldedShutProofModel,
  renderWeldedShutMarkdown,
  renderWeldedShutProofHtml
} from '../report/weldedShutProof.js';
import {
  AuditCancelledError,
  collectRepoFiles,
  DEFAULT_IGNORE_DIRS,
  loadProdWeldConfig,
  runAudit
} from '../runner/runAudit.js';
import type { AuditProgressEvent, AuditReport } from '../types.js';
import {
  DashboardHttpError,
  type CancelRunResponse,
  type RunIndexEntry,
  type StartRunRequest,
  type StartRunResponse
} from './contract.js';
import type { HistoryStore } from './historyStore.js';

export const MAX_EVENT_BUFFER_SIZE = 500;
const MAX_CACHED_RUN_BUFFERS = 20;

export interface BufferedProgressEvent {
  id: number;
  event: AuditProgressEvent;
}

export interface ScanManagerStartOptions {
  brand?: string;
  runAuditImpl?: typeof runAudit;
  renderPdfImpl?: typeof renderHtmlToPdf;
}

interface RunEventStreamState {
  nextEventId: number;
  buffer: BufferedProgressEvent[];
  listeners: Set<(entry: BufferedProgressEvent) => void>;
  doneListeners: Set<() => void>;
  finished: boolean;
}

function deriveTargetLabel(req: StartRunRequest): string {
  if (req.label && req.label.trim()) return req.label.trim();
  if (req.url && req.url.trim()) return req.url.trim();
  if (req.staticDir && req.staticDir.trim()) return path.basename(req.staticDir.trim());
  if (req.repoPath && req.repoPath.trim()) return path.basename(path.resolve(req.repoPath.trim()));
  return 'target';
}

export class ScanManager {
  private readonly store: HistoryStore;
  private activeRunId: string | null = null;
  private activeController: AbortController | null = null;
  private activePromise: Promise<void> | null = null;
  private readonly streams = new Map<string, RunEventStreamState>();

  constructor(store: HistoryStore) {
    this.store = store;
  }

  getActiveRunId(): string | null {
    return this.activeRunId;
  }

  isRunActive(runId: string): boolean {
    return this.activeRunId === runId;
  }

  private getOrCreateStream(runId: string): RunEventStreamState {
    let state = this.streams.get(runId);
    if (!state) {
      while (this.streams.size >= MAX_CACHED_RUN_BUFFERS) {
        const oldestRunId = this.streams.keys().next().value;
        if (oldestRunId === undefined || oldestRunId === this.activeRunId) break;
        this.streams.delete(oldestRunId);
      }
      state = {
        nextEventId: 1,
        buffer: [],
        listeners: new Set(),
        doneListeners: new Set(),
        finished: false
      };
      this.streams.set(runId, state);
    }
    return state;
  }

  private sanitizeProgressEvent(event: AuditProgressEvent): AuditProgressEvent {
    if (!event.topFindings || event.topFindings.length === 0) {
      return event;
    }
    return {
      ...event,
      topFindings: event.topFindings.slice(0, 3).map((f) => ({
        id: String(f.id ?? '').slice(0, 120),
        severity: f.severity,
        title: sanitizeTextForWeldShield(String(f.title ?? '')).slice(0, 180),
        bugClass: String(f.bugClass ?? '').slice(0, 80),
        ...(f.target ? { target: sanitizeTextForWeldShield(String(f.target)).slice(0, 120) } : {}),
        ...(f.recommendation
          ? { recommendation: sanitizeTextForWeldShield(String(f.recommendation)).slice(0, 240) }
          : {}),
        ...(f.isMaliciousPackage ? { isMaliciousPackage: true } : {})
      }))
    };
  }

  private pushEvent(runId: string, event: AuditProgressEvent): void {
    const state = this.getOrCreateStream(runId);
    const entry: BufferedProgressEvent = {
      id: state.nextEventId++,
      event: this.sanitizeProgressEvent(event)
    };
    state.buffer.push(entry);
    if (state.buffer.length > MAX_EVENT_BUFFER_SIZE) {
      state.buffer.splice(0, state.buffer.length - MAX_EVENT_BUFFER_SIZE);
    }
    for (const listener of state.listeners) {
      try {
        listener(entry);
      } catch {
        // SSE listener errors must not break the scan runner.
      }
    }
  }

  private finalizeStream(runId: string): void {
    const state = this.getOrCreateStream(runId);
    state.finished = true;
    const doneCopy = [...state.doneListeners];
    state.listeners.clear();
    state.doneListeners.clear();
    for (const fn of doneCopy) {
      try {
        fn();
      } catch {
        // ignore closed listener cleanup failure
      }
    }
  }

  getEventsSince(runId: string, lastEventId: number): BufferedProgressEvent[] {
    const state = this.streams.get(runId);
    if (!state) return [];
    if (!Number.isFinite(lastEventId) || lastEventId <= 0) {
      return [...state.buffer];
    }
    return state.buffer.filter((entry) => entry.id > lastEventId);
  }

  subscribe(
    runId: string,
    listener: (entry: BufferedProgressEvent) => void,
    onDone?: () => void
  ): () => void {
    const state = this.getOrCreateStream(runId);
    if (state.finished || !this.isRunActive(runId)) {
      if (onDone) {
        queueMicrotask(onDone);
      }
      return () => {};
    }
    state.listeners.add(listener);
    if (onDone) {
      state.doneListeners.add(onDone);
    }
    return () => {
      state.listeners.delete(listener);
      if (onDone) {
        state.doneListeners.delete(onDone);
      }
    };
  }

  startRun(req: StartRunRequest, opts: ScanManagerStartOptions = {}): StartRunResponse {
    if (this.activeRunId !== null) {
      throw new DashboardHttpError(409, 'A scan is already running.');
    }
    if (!req.repoPath && !req.url && !req.staticDir) {
      throw new DashboardHttpError(400, 'At least one target (repoPath, url, or staticDir) is required.');
    }

    const runId = this.store.generateRunId();
    const runDir = this.store.ensureRunDir(runId);
    const createdAt = new Date().toISOString();
    const targetLabel = deriveTargetLabel(req);

    const entry: RunIndexEntry = {
      runId,
      status: 'RUNNING',
      createdAt,
      tier: req.tier,
      target: {
        label: targetLabel,
        ...(req.repoPath ? { repoPath: req.repoPath } : {}),
        ...(req.url ? { url: req.url } : {}),
        ...(req.staticDir ? { staticDir: req.staticDir } : {})
      },
      publicMode: Boolean(req.publicMode),
      artifacts: []
    };

    this.store.upsertRun(entry);
    this.activeRunId = runId;
    const controller = new AbortController();
    this.activeController = controller;
    this.getOrCreateStream(runId);

    this.pushEvent(runId, {
      type: 'phase:start',
      timestamp: createdAt,
      message: `Starting ${req.tier} audit for ${targetLabel}`
    });

    const auditFn = opts.runAuditImpl ?? runAudit;
    const pdfFn = opts.renderPdfImpl ?? renderHtmlToPdf;

    this.activePromise = this.executeRun(runId, runDir, req, controller, opts.brand ?? 'ProdWeld', auditFn, pdfFn);

    return {
      runId,
      status: 'RUNNING'
    };
  }

  private async executeRun(
    runId: string,
    runDir: string,
    req: StartRunRequest,
    controller: AbortController,
    brand: string,
    auditFn: typeof runAudit,
    pdfFn: typeof renderHtmlToPdf
  ): Promise<void> {
    try {
      const cfg = req.repoPath
        ? await loadProdWeldConfig(req.repoPath, { trustDeclarativeJson: true, tier: req.tier })
        : {};
      const effectiveBrand = (cfg.brand && cfg.brand.trim()) ? cfg.brand.trim().slice(0, 60) : brand;
      const effectiveStorageState = req.storageStatePath ?? cfg.storageStatePath;

      const report: AuditReport = await auditFn({
        label: req.label,
        brand: effectiveBrand,
        tier: req.tier,
        repoPath: req.repoPath,
        url: req.url,
        staticDir: req.staticDir,
        routes: req.routes,
        crawl: req.crawl !== undefined ? req.crawl : cfg.crawl,
        maxPages: req.maxPages !== undefined ? req.maxPages : cfg.maxPages,
        online: req.tier === 'fast' ? false : (req.online !== undefined ? Boolean(req.online) : Boolean(cfg.online)),
        semgrep: req.tier === 'fast' ? false : (req.semgrep !== undefined ? Boolean(req.semgrep) : Boolean(cfg.semgrep)),
        storageStatePath: effectiveStorageState,
        ...(req.fuzz && req.tier === 'release' ? { fuzz: true } : {}),
        ...(req.fuzz && req.tier === 'release' && typeof req.fuzzSeed === 'string'
          ? (() => {
              const cleaned = req.fuzzSeed.replace(/[\u0000-\u001f\u007f]/g, '').trim().slice(0, 128);
              return cleaned ? { fuzzSeed: cleaned } : {};
            })()
          : {}),
        ...(typeof req.baseRef === 'string' && req.baseRef.trim()
          ? { baseRef: req.baseRef.trim().slice(0, 128) }
          : {}),
        ...(typeof req.tenantAToken === 'string' && req.tenantAToken.trim()
          ? { tenantAToken: req.tenantAToken.trim() }
          : {}),
        ...(typeof req.tenantBToken === 'string' && req.tenantBToken.trim()
          ? { tenantBToken: req.tenantBToken.trim() }
          : {}),
        ...(req.verifySecrets === true ? { verifySecrets: true } : {}),
        ...(typeof req.gitHistoryLimit === 'number' && Number.isFinite(req.gitHistoryLimit) && req.gitHistoryLimit > 0
          ? { gitHistoryLimit: Math.min(500, Math.max(1, Math.floor(req.gitHistoryLimit))) }
          : {}),
        ...(cfg.ignoreDirs ? { ignoreDirs: cfg.ignoreDirs } : {}),
        ...(cfg.ignoreFiles ? { ignoreFiles: cfg.ignoreFiles } : {}),
        ...(cfg.smokeFlows ? { smokeFlows: cfg.smokeFlows } : {}),
        outDir: runDir,
        signal: controller.signal,
        onProgress: (event) => {
          this.pushEvent(runId, event);
        }
      });

      if (controller.signal.aborted) {
        this.markCancelled(runId);
        return;
      }

      // Persist raw internal report on disk so Internal vs WeldShield Public Preview toggle works live.
      this.store.saveRunReport(runId, report);
      const html = renderScorecardHtml(report, req.publicMode ? { publicMode: true } : undefined);
      this.store.saveRunArtifact(runId, 'scorecard.html', html);
      this.store.saveRunArtifact(runId, 'scorecard.sarif', renderSarif(report));
      this.store.saveRunArtifact(runId, 'CURSOR_CLAUDE_FIX_PLAN.md', renderCursorClaudeFixPlan(report));
      this.store.saveRunArtifact(runId, 'RED_TEAM_HUNT.md', renderRedTeamHuntPrompt(report));

      const redactPaths = [
        ...(req.repoPath ? [req.repoPath] : []),
        ...(req.staticDir ? [req.staticDir] : [])
      ];
      const proofModel = buildWeldedShutProofModel({
        mode: 'single-audit',
        report,
        ...(redactPaths.length > 0 ? { redactPaths } : {})
      });
      this.store.saveRunArtifact(runId, 'welded-shut-proof.html', renderWeldedShutProofHtml(proofModel));
      this.store.saveRunArtifact(runId, 'welded-shut-proof.md', renderWeldedShutMarkdown(proofModel));

      if (req.generateSbom && req.repoPath) {
        const repoFiles = collectRepoFiles(
          req.repoPath,
          cfg.ignoreDirs ?? DEFAULT_IGNORE_DIRS,
          cfg.ignoreFiles ?? []
        );
        const sbom = renderCycloneDxSbom(repoFiles, { appName: report.target.label });
        this.store.saveRunArtifact(runId, 'sbom.cdx.json', `${JSON.stringify(sbom, null, 2)}\n`);
      }

      if (req.renderPdf) {
        const pdfPath = path.join(runDir, 'scorecard.pdf');
        await pdfFn(html, pdfPath);
      }

      const eligibility = checkBadgeEligibility(report);
      if (eligibility.eligible) {
        const bundle = renderVerifiedBadge(report, {
          label: report.target.label
        });
        this.store.saveRunArtifact(runId, 'verified-badge.svg', bundle.svg);
        this.store.saveRunArtifact(runId, 'badge-embed.md', bundle.embedMarkdown);
      }

      const artifacts = this.store.listRunArtifacts(runId);
      this.store.updateRun(runId, {
        status: 'COMPLETED',
        completedAt: new Date().toISOString(),
        summary: report.summary,
        artifacts,
        badgeEligible: eligibility.eligible
      });

      this.pushEvent(runId, {
        type: 'log',
        timestamp: new Date().toISOString(),
        message: `Scan completed: ${report.summary.score}/100 (Grade ${report.summary.grade}, ${report.summary.status})`
      });
    } catch (err) {
      if (err instanceof AuditCancelledError || controller.signal.aborted) {
        this.markCancelled(runId);
      } else {
        const message = err instanceof Error ? err.message : String(err);
        this.store.updateRun(runId, {
          status: 'ERROR',
          completedAt: new Date().toISOString(),
          errorMessage: message,
          artifacts: this.store.listRunArtifacts(runId)
        });
        this.pushEvent(runId, {
          type: 'log',
          timestamp: new Date().toISOString(),
          message: `Scan failed: ${message}`
        });
      }
    } finally {
      if (this.activeRunId === runId) {
        this.activeRunId = null;
        this.activeController = null;
        this.activePromise = null;
      }
      this.finalizeStream(runId);
    }
  }

  private markCancelled(runId: string): void {
    const existing = this.store.getRunMeta(runId);
    if (existing && existing.status !== 'CANCELLED') {
      this.store.updateRun(runId, {
        status: 'CANCELLED',
        completedAt: new Date().toISOString(),
        artifacts: this.store.listRunArtifacts(runId)
      });
    }
    const state = this.streams.get(runId);
    const alreadyEmitted = state?.buffer.some((b) => b.event.type === 'audit:cancelled');
    if (!alreadyEmitted) {
      this.pushEvent(runId, {
        type: 'audit:cancelled',
        timestamp: new Date().toISOString(),
        message: 'Scan cancelled by operator.'
      });
    }
  }

  cancelRun(runId: string): CancelRunResponse {
    const meta = this.store.getRunMeta(runId);
    if (!meta) {
      throw new DashboardHttpError(404, 'Run not found.');
    }
    if (this.activeRunId !== runId || !this.activeController) {
      throw new DashboardHttpError(409, `Run ${runId} is not currently running.`);
    }
    this.activeController.abort();
    this.markCancelled(runId);
    return {
      runId,
      status: 'CANCELLED'
    };
  }

  async waitForActiveRun(): Promise<void> {
    if (this.activePromise) {
      await this.activePromise;
    }
  }
}
