import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type { Browser } from 'playwright';
import { validatePublicWebUrl } from '../analysis/publicTargetGuard.js';
import { launchBrowserSafe, runAudit } from '../runner/runAudit.js';
import { clampMaxPages } from '../runner/routeCrawler.js';
import { renderScorecardHtml } from '../report/htmlRenderer.js';
import { renderOutreachBundle } from '../report/outreachRenderer.js';
import { renderHtmlToPdf } from '../report/pdfRenderer.js';
import { applyWeldShieldPublicTransform } from '../report/sanitization.js';

export interface ProspectEntry {
  url: string;
  clientName: string;
}

export interface ProspectTriageRow {
  rank: number;
  url: string;
  clientName: string;
  score: number;
  grade: string;
  p0Count: number;
  p1Count: number;
  p2Count: number;
  urgencyScore: number;
  topFinding: string;
  pdfPath?: string;
  outreachPath: string;
}

export interface ProspectBatchResult {
  total: number;
  rows: ProspectTriageRow[];
  boardJsonPath: string;
  boardMarkdownPath: string;
}

export function parseProspectList(content: string): ProspectEntry[] {
  const entries: ProspectEntry[] = [];
  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) continue;
    const parts = line.split(',');
    const url = (parts[0] ?? '').trim();
    if (!url) continue;
    const clientName = (parts.slice(1).join(',') || 'there').trim() || 'there';
    entries.push({ url, clientName });
  }
  return entries;
}

export function urlToSlug(rawUrl: string, idx: number): string {
  try {
    const parsed = new URL(rawUrl);
    const portSuffix = parsed.port ? `-${parsed.port}` : '';
    const pathPart =
      parsed.pathname && parsed.pathname !== '/'
        ? `-${parsed.pathname.replace(/^\/+|\/+$/g, '').replace(/[^a-z0-9-]+/gi, '-')}`
        : '';
    const hostPart = `${parsed.hostname}${portSuffix}`.replace(/[^a-z0-9-]+/gi, '-').toLowerCase();
    const base = `${hostPart}${pathPart.toLowerCase()}`.slice(0, 64).replace(/-+$/g, '');
    const normalized = `${parsed.origin}${parsed.pathname}${parsed.search}`.toLowerCase();
    const hash = crypto.createHash('sha256').update(normalized).digest('hex').slice(0, 8);
    return base ? `${base}-${hash}` : `prospect-${idx + 1}-${hash}`;
  } catch {
    const hash = crypto.createHash('sha256').update(String(rawUrl)).digest('hex').slice(0, 8);
    return `prospect-${idx + 1}-${hash}`;
  }
}

/**
 * Loop 4: Batch Prospecting & Ranked Urgency Triage Loop.
 * Audits multiple prospect URLs in parallel, saves scorecards + outreach copy, and ranks highest-urgency leads #1.
 */
export async function runProspectBatch(opts: {
  entries: readonly ProspectEntry[];
  outDir: string;
  concurrency?: number;
  renderPdf?: boolean;
  crawl?: boolean;
  maxPages?: number;
  publicMode?: boolean;
  passiveOnly?: boolean;
  online?: boolean;
  enforcePublicGuard?: boolean;
}): Promise<ProspectBatchResult> {
  const outDir = path.resolve(opts.outDir);
  fs.mkdirSync(outDir, { recursive: true });
  const maxWorkers = Math.max(1, Math.min(4, opts.concurrency ?? 2));
  const workerCount = Math.min(maxWorkers, opts.entries.length || 1);
  const publicMode = Boolean(opts.publicMode);
  const clampedMaxPages = opts.maxPages !== undefined ? clampMaxPages(opts.maxPages) : undefined;

  let sharedBrowser: Browser | undefined;
  let browserPromise: Promise<Browser | undefined> | undefined;
  const getSharedBrowser = async (): Promise<Browser | undefined> => {
    if (sharedBrowser && sharedBrowser.isConnected()) {
      return sharedBrowser;
    }
    if (!browserPromise) {
      browserPromise = (async () => {
        try {
          const b = await launchBrowserSafe('chromium');
          sharedBrowser = b;
          return b;
        } catch {
          return undefined;
        } finally {
          browserPromise = undefined;
        }
      })();
    }
    return browserPromise;
  };

  const collected: Array<Omit<ProspectTriageRow, 'rank'>> = [];
  const usedSlugs = new Set<string>();
  const allocateSlug = (rawUrl: string, idx: number): string => {
    const base = urlToSlug(rawUrl, idx);
    let candidate = base;
    let suffix = 2;
    while (usedSlugs.has(candidate)) {
      candidate = `${base}-${suffix++}`;
    }
    usedSlugs.add(candidate);
    return candidate;
  };
  let nextIdx = 0;

  try {
  const workers = Array.from({ length: workerCount }, async () => {
    while (true) {
      const i = nextIdx++;
      if (i >= opts.entries.length) break;
      const entry = opts.entries[i]!;
      const slug = allocateSlug(entry.url, i);
      const pOut = path.join(outDir, slug);
      fs.mkdirSync(pOut, { recursive: true });

      try {
        if (opts.enforcePublicGuard) {
          const guard = await validatePublicWebUrl(entry.url, { allowLoopback: false, resolveDns: true });
          if (!guard.ok) {
            throw new Error(`SSRF guard blocked target: ${guard.reason}`);
          }
        }
        const browser = await getSharedBrowser();
        const rawReport = await runAudit({
          label: entry.clientName !== 'there' ? `${entry.clientName} (${slug})` : slug,
          tier: 'release',
          url: entry.url,
          ...(browser ? { browser } : {}),
          ...(opts.passiveOnly ? { passiveOnly: true } : {}),
          ...(opts.online ? { online: true } : {}),
          ...(opts.crawl ? { crawl: true } : {}),
          ...(clampedMaxPages !== undefined ? { maxPages: clampedMaxPages } : {}),
          outDir: pOut
        });
        const report = publicMode ? applyWeldShieldPublicTransform(rawReport) : rawReport;

        fs.writeFileSync(path.join(pOut, 'scorecard.json'), JSON.stringify(report, null, 2), 'utf8');
        const html = renderScorecardHtml(report, publicMode ? { publicMode: true } : undefined);
        fs.writeFileSync(path.join(pOut, 'scorecard.html'), html, 'utf8');

        let pdfPath: string | undefined;
        if (opts.renderPdf !== false) {
          pdfPath = await renderHtmlToPdf(html, path.join(pOut, 'scorecard.pdf'));
        }

        const outreachPath = path.join(pOut, 'outreach-bundle.md');
        fs.writeFileSync(outreachPath, renderOutreachBundle(report, entry.clientName), 'utf8');

        const urgencyScore =
          report.summary.p0Count * 100 +
          report.summary.p1Count * 20 +
          (100 - report.summary.score);

        const topFinding =
          report.findings.find((f) => f.severity === 'P0')?.title ??
          report.findings.find((f) => f.severity === 'P1')?.title ??
          report.findings[0]?.title ??
          'Clean baseline';

        collected.push({
          url: entry.url,
          clientName: entry.clientName,
          score: report.summary.score,
          grade: report.summary.grade,
          p0Count: report.summary.p0Count,
          p1Count: report.summary.p1Count,
          p2Count: report.summary.p2Count,
          urgencyScore,
          topFinding,
          ...(pdfPath ? { pdfPath } : {}),
          outreachPath
        });
      } catch (err) {
        const msg = err instanceof Error ? err.message : String(err);
        const errPath = path.join(pOut, 'ERROR.txt');
        fs.writeFileSync(errPath, `Failed to audit ${entry.url}: ${msg}\n`, 'utf8');
        collected.push({
          url: entry.url,
          clientName: entry.clientName,
          score: -1,
          grade: 'ERR',
          p0Count: 0,
          p1Count: 0,
          p2Count: 0,
          urgencyScore: -1,
          topFinding: `Audit error: ${msg.slice(0, 80)}`,
          outreachPath: errPath
        });
      }
    }
  });

  await Promise.all(workers);
  } finally {
    if (sharedBrowser) {
      await sharedBrowser.close().catch(() => {});
    }
  }

  collected.sort((a, b) => b.urgencyScore - a.urgencyScore || a.score - b.score);
  const rows: ProspectTriageRow[] = collected.map((r, i) => ({ rank: i + 1, ...r }));

  const boardJsonPath = path.join(outDir, 'triage-board.json');
  fs.writeFileSync(boardJsonPath, JSON.stringify({ generatedAt: new Date().toISOString(), rows }, null, 2), 'utf8');

  const tableRows = rows
    .map(
      (r) =>
        `| #${r.rank} | ${r.clientName} | ${r.url} | **${r.score} (${r.grade})** | ${r.p0Count} P0 / ${r.p1Count} P1 | ${r.urgencyScore} | ${r.topFinding} |`
    )
    .join('\n');

  const md = `# ProdWeld Prospect Triage Board

Sorted highest-urgency first — pitch #1–#3 first for fastest replies.

| Rank | Client | URL | Score | Blockers | Urgency | Top Verified Finding |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
${tableRows}
`;

  const boardMarkdownPath = path.join(outDir, 'triage-board.md');
  fs.writeFileSync(boardMarkdownPath, md, 'utf8');

  return {
    total: rows.length,
    rows,
    boardJsonPath,
    boardMarkdownPath
  };
}
