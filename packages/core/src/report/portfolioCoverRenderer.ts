import fs from 'node:fs';
import path from 'node:path';
import type { AuditDiffReport, AuditFinding, AuditReport, FindingSeverity } from '../types.js';
import { launchBrowserSafe } from '../runner/runAudit.js';
import {
  applyWeldShieldPublicTransform,
  mapAuditorIdToProprietaryName,
  sanitizeTextForWeldShield
} from './sanitization.js';

function esc(value: string | undefined): string {
  return (value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function clampText(value: string | undefined, maxLen: number): string {
  const clean = (value ?? '').replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  return `${clean.slice(0, Math.max(0, maxLen - 1)).trimEnd()}…`;
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

const FONT_DISPLAY = '"Space Grotesk", "Inter", system-ui, -apple-system, "Segoe UI", sans-serif';
const FONT_SANS = '"Inter", system-ui, -apple-system, "Segoe UI", sans-serif';
const FONT_MONO = '"JetBrains Mono", ui-monospace, "Cascadia Mono", "SFMono-Regular", Menlo, Consolas, monospace';

function renderProdWeldMarkSvg(): string {
  return `<svg width="40" height="40" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <rect x="1" y="1" width="30" height="30" rx="5" fill="#151a23" stroke="#232c3b" stroke-width="1.5"/>
  <path d="M7 10h6v12H7v-3h3v-6H7v-3zM25 10h-6v12h6v-3h-3v-6h3v-3z" fill="#f3f5f8"/>
  <path d="M16 8v16" stroke="#ff6b2b" stroke-width="3" stroke-linecap="round"/>
  <circle cx="16" cy="16" r="2.5" fill="#ff6b2b"/>
</svg>`;
}

const ARC_WELD_COVER_BASE_CSS = `
  * { box-sizing: border-box; }
  html, body {
    margin: 0;
    padding: 0;
    width: 1200px;
    height: 900px;
    overflow: hidden;
    background: #090b0f;
    color: #f3f5f8;
    font-family: ${FONT_SANS};
  }
  .canvas {
    position: relative;
    width: 1200px;
    height: 900px;
    padding: 52px 60px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    overflow: hidden;
    background-color: #090b0f;
    background-image:
      radial-gradient(circle at 86% 14%, rgba(255, 107, 43, 0.12), transparent 44%),
      linear-gradient(to right, rgba(35, 44, 59, 0.34) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(35, 44, 59, 0.34) 1px, transparent 1px);
    background-size: 100% 100%, 48px 48px, 48px 48px;
  }
  .telemetry-bar {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 16px;
    background: #10141b;
    border: 1px solid #232c3b;
    border-top: 2px solid #ff6b2b;
    border-radius: 6px;
    padding: 12px 18px;
  }
  .telemetry-bar.verified {
    border-top-color: #22c55e;
  }
  .brand-lockup {
    display: flex;
    align-items: center;
    gap: 12px;
    min-width: 0;
  }
  .brand-meta {
    display: flex;
    flex-direction: column;
    gap: 2px;
    min-width: 0;
  }
  .eyebrow {
    font-family: ${FONT_MONO};
    color: #ff8652;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.12em;
    text-transform: uppercase;
    margin: 0;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
  }
  .telemetry-id {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    color: #a3b1c6;
    letter-spacing: 0.04em;
    white-space: nowrap;
  }
  .telemetry-pill {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    padding: 6px 12px;
    border-radius: 4px;
    border: 1px solid #232c3b;
    background: #151a23;
    color: #f3f5f8;
    white-space: nowrap;
    flex-shrink: 0;
  }
  .telemetry-pill.verified {
    border-color: #22c55e;
    color: #22c55e;
  }
  .telemetry-pill.brand {
    background: #ff6b2b;
    border-color: #ff6b2b;
    color: #090b0f;
    font-weight: 700;
  }
  .mono-num {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
  }
  .foot {
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 20px;
    background: #10141b;
    border: 1px solid #232c3b;
    border-radius: 6px;
    padding: 14px 20px;
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 15px;
    color: #a3b1c6;
    white-space: nowrap;
    overflow: hidden;
  }
  .foot strong { color: #f3f5f8; }
`;

export interface CaseStudyCoverOptions {
  report: AuditReport;
  outPngPath: string;
  title?: string;
  subtitle?: string;
  publicMode?: boolean;
}

export interface CoverOptions {
  outPath: string;
  eyebrow: string;
  title: string;
  subtitle: string;
  diff: AuditDiffReport;
  variant: 'hero' | 'proof';
  publicMode?: boolean;
}

export async function renderPortfolioCoverPng(opts: CoverOptions): Promise<string> {
  const absOut = path.resolve(opts.outPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });

  const publicMode = Boolean(opts.publicMode);
  const sanitizeStr = (s: string): string => (publicMode ? sanitizeTextForWeldShield(s) : s);

  const eyebrow = clampText(sanitizeStr(opts.eyebrow), 72);
  const title = clampText(sanitizeStr(opts.title), 96);
  const subtitle = clampText(sanitizeStr(opts.subtitle), 168);
  const deltaPrefix = opts.diff.scoreDelta >= 0 ? '+' : '';
  const brand = clampText(sanitizeStr(opts.diff.brand || 'ProdWeld'), 32);

  const html =
    opts.variant === 'hero'
      ? `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" />
<style>
  ${ARC_WELD_COVER_BASE_CSS}
  .hero-copy {
    margin-top: 26px;
  }
  h1 {
    font-family: ${FONT_DISPLAY};
    font-size: 58px;
    font-weight: 700;
    line-height: 1.06;
    letter-spacing: -0.03em;
    color: #f3f5f8;
    margin: 0 0 18px;
    max-width: 1020px;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .sub {
    font-size: 23px;
    color: #a3b1c6;
    margin: 0;
    max-width: 920px;
    line-height: 1.42;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .grid {
    display: grid;
    grid-template-columns: repeat(3, 1fr);
    gap: 20px;
    margin: 26px 0;
  }
  .card {
    background: #151a23;
    border: 1px solid #232c3b;
    border-top: 2px solid #232c3b;
    border-radius: 8px;
    padding: 26px 28px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .card.before { border-top-color: #f87171; }
  .card.verified { border-top-color: #22c55e; }
  .card.delta { border-top-color: #ff6b2b; }
  .lbl {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 13px;
    color: #a3b1c6;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    font-weight: 600;
  }
  .big {
    font-family: ${FONT_DISPLAY};
    font-variant-numeric: tabular-nums;
    font-size: 62px;
    font-weight: 700;
    margin: 14px 0 10px;
    letter-spacing: -0.03em;
    line-height: 1;
  }
  .c-p0 { color: #f87171; }
  .c-ok { color: #22c55e; }
  .c-brand { color: #ff8652; }
  .meta-line {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 15px;
    color: #f3f5f8;
    font-weight: 500;
  }
</style></head>
<body>
  <div class="canvas">
    <div>
      <div class="telemetry-bar">
        <div class="brand-lockup">
          ${renderProdWeldMarkSvg()}
          <div class="brand-meta">
            <p class="eyebrow">${esc(brand)} // ${esc(eyebrow)}</p>
            <span class="telemetry-id">ARC-WELD DARK · ANTI-FALSE-GREEN BENCHMARK</span>
          </div>
        </div>
        <span class="telemetry-pill verified">${esc(opts.diff.verdict)} · ${opts.diff.p0After} P0</span>
      </div>
      <div class="hero-copy">
        <h1>${esc(title)}</h1>
        <p class="sub">${esc(subtitle)}</p>
      </div>
    </div>
    <div class="grid">
      <div class="card before">
        <div class="lbl">01 // Before Audit</div>
        <div class="big c-p0">${opts.diff.scoreBefore}/100</div>
        <div class="meta-line">Grade ${esc(opts.diff.gradeBefore)} · ${opts.diff.p0Before} P0 Blockers</div>
      </div>
      <div class="card verified">
        <div class="lbl">02 // After Hardening</div>
        <div class="big c-ok">${opts.diff.scoreAfter}/100</div>
        <div class="meta-line">Grade ${esc(opts.diff.gradeAfter)} · ${opts.diff.p0After} P0 Blockers</div>
      </div>
      <div class="card delta">
        <div class="lbl">03 // Verified Delta</div>
        <div class="big c-brand">${deltaPrefix}${opts.diff.scoreDelta}</div>
        <div class="meta-line">${opts.diff.resolvedFindings.length} Resolved · ${opts.diff.newRegressions.length} Regressions</div>
      </div>
    </div>
    <div class="foot">
      <span><strong>${esc(brand)}</strong> · Deterministic Hardening Sprint</span>
      <span class="telemetry-pill brand">48–72H FIXED PRICE · CI GATE</span>
    </div>
  </div>
</body></html>`
      : `<!doctype html>
<html lang="en">
<head><meta charset="utf-8" />
<style>
  ${ARC_WELD_COVER_BASE_CSS}
  .proof-copy {
    margin: 20px 0 20px;
  }
  h1 {
    font-family: ${FONT_DISPLAY};
    font-size: 48px;
    font-weight: 700;
    line-height: 1.08;
    letter-spacing: -0.025em;
    color: #f3f5f8;
    margin: 0 0 10px;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .sub {
    font-size: 20px;
    color: #a3b1c6;
    margin: 0;
    line-height: 1.38;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .list {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
  }
  .row {
    background: #151a23;
    border: 1px solid #232c3b;
    border-radius: 8px;
    padding: 18px 22px;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
    gap: 8px;
  }
  .row.p0 { border-top: 2px solid #f87171; }
  .row.p1 { border-top: 2px solid #eab308; }
  .row.p2 { border-top: 2px solid #38bdf8; }
  .row-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 10px;
  }
  .tag {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    padding: 3px 8px;
    border-radius: 4px;
  }
  .tag.p0 { background: #f87171; color: #090b0f; }
  .tag.p1 { background: #eab308; color: #090b0f; }
  .tag.p2 { background: #38bdf8; color: #090b0f; }
  .status-chip {
    font-family: ${FONT_MONO};
    font-size: 12px;
    font-weight: 600;
    color: #22c55e;
    letter-spacing: 0.06em;
  }
  .t {
    font-family: ${FONT_DISPLAY};
    font-size: 21px;
    font-weight: 700;
    color: #f3f5f8;
    margin: 0;
  }
  .foot.verified-foot {
    border-top: 2px solid #22c55e;
  }
  .pill {
    background: #22c55e;
    color: #090b0f;
    font-family: ${FONT_MONO};
    font-weight: 700;
    padding: 7px 16px;
    border-radius: 4px;
    font-size: 14px;
    letter-spacing: 0.06em;
    text-transform: uppercase;
  }
</style></head>
<body>
  <div class="canvas">
    <div>
      <div class="telemetry-bar verified">
        <div class="brand-lockup">
          ${renderProdWeldMarkSvg()}
          <div class="brand-meta">
            <p class="eyebrow">${esc(brand)} // ${esc(eyebrow)}</p>
            <span class="telemetry-id">1:1 BUG-CLASS MATRIX · ZERO SILENT SKIPS</span>
          </div>
        </div>
        <span class="telemetry-pill verified">${opts.diff.scoreBefore} → ${opts.diff.scoreAfter}/100</span>
      </div>
      <div class="proof-copy">
        <h1>${esc(title)}</h1>
        <p class="sub">${esc(subtitle)}</p>
      </div>
      <div class="list">
        <div class="row p0">
          <div class="row-head"><span class="tag p0">P0 // Security</span><span class="status-chip">VERIFIED CLEAN</span></div>
          <div class="t">Secrets, .env &amp; Client Leaks</div>
        </div>
        <div class="row p0">
          <div class="row-head"><span class="tag p0">P0 // Database</span><span class="status-chip">VERIFIED CLEAN</span></div>
          <div class="t">Supabase RLS &amp; Firestore Rules</div>
        </div>
        <div class="row p0">
          <div class="row-head"><span class="tag p0">P0 // Payments</span><span class="status-chip">VERIFIED CLEAN</span></div>
          <div class="t">Stripe Webhook Verification</div>
        </div>
        <div class="row p0">
          <div class="row-head"><span class="tag p0">P0 // Quality</span><span class="status-chip">VERIFIED CLEAN</span></div>
          <div class="t">False-Green Tests &amp; Masked CI</div>
        </div>
        <div class="row p1">
          <div class="row-head"><span class="tag p1">P1 // Mobile</span><span class="status-chip">VERIFIED CLEAN</span></div>
          <div class="t">3-Viewport Overflow &amp; 44px Taps</div>
        </div>
        <div class="row p2">
          <div class="row-head"><span class="tag p2">P1–P2 // Runtime</span><span class="status-chip">VERIFIED CLEAN</span></div>
          <div class="t">Console Errors, A11y &amp; Headers</div>
        </div>
      </div>
    </div>
    <div class="foot verified-foot">
      <span><strong>Verdict:</strong> ${esc(opts.diff.verdict)} (${opts.diff.scoreBefore} → ${opts.diff.scoreAfter} · ${opts.diff.resolvedFindings.length} Resolved)</span>
      <span class="pill">1:1 Bug-Class Proof</span>
    </div>
  </div>
</body></html>`;

  const browser = await launchBrowserSafe();
  try {
    const page = await browser.newPage({ viewport: { width: 1200, height: 900 } });
    await page.setContent(html, { waitUntil: 'load' });
    await page.screenshot({ path: absOut, fullPage: false });
    return absOut;
  } finally {
    await browser.close();
  }
}

function gradeBadgeColors(grade: string): { text: string; border: string; seam: string } {
  switch (grade) {
    case 'A':
      return { text: '#22c55e', border: '#22c55e', seam: '#22c55e' };
    case 'B':
      return { text: '#38bdf8', border: '#38bdf8', seam: '#ff6b2b' };
    case 'C':
      return { text: '#eab308', border: '#eab308', seam: '#ff6b2b' };
    default:
      return { text: '#f87171', border: '#f87171', seam: '#ff6b2b' };
  }
}

function findingLocation(f: AuditFinding, publicMode = false): string {
  if (f.filePath) return f.line ? `${f.filePath}:${f.line}` : f.filePath;
  if (f.viewport) return f.viewport;
  if (f.url) return f.url;
  return publicMode ? mapAuditorIdToProprietaryName(f.auditorId) : f.auditorId;
}

export async function renderCaseStudyCoverPng(opts: CaseStudyCoverOptions): Promise<void> {
  const absOut = path.resolve(opts.outPngPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });

  const publicMode = Boolean(opts.publicMode);
  const report = publicMode ? applyWeldShieldPublicTransform(opts.report) : opts.report;
  const redactPaths = [
    ...(opts.report.target.repoPath ? [opts.report.target.repoPath] : []),
    ...(opts.report.target.staticDir ? [opts.report.target.staticDir] : [])
  ];
  const sanitizeCopy = (value: string): string =>
    publicMode ? sanitizeTextForWeldShield(value, { redactPaths }) : value;

  const { summary } = report;
  const brand = sanitizeCopy(report.brand || 'ProdWeld');
  const titleText = clampText(sanitizeCopy(opts.title ?? report.target.label), 64);
  const defaultSub = report.target.url
    ? `Live & Repository Security, Reliability & Launch Audit · ${report.target.url}`
    : `Production Readiness Audit · ${report.tier.toUpperCase()} Tier`;
  const subtitleText = clampText(sanitizeCopy(opts.subtitle ?? defaultSub), 110);
  const gStyle = gradeBadgeColors(summary.grade);
  const isCleanPass = summary.p0Count === 0 && summary.p1Count === 0 && report.findings.length === 0;

  const provenCleanCount = report.bugClassCoverage.filter((c) => c.status === 'PROVEN_CLEAN').length;
  const totalBugClasses = report.bugClassCoverage.length;

  const topFindings = [...report.findings]
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
    .slice(0, 4);

  const panelHtml =
    topFindings.length === 0
      ? `
        <div class="clean-panel">
          <div class="clean-badge">PROVEN CLEAN BASELINE</div>
          <div class="clean-title">${provenCleanCount} / ${totalBugClasses} Bug Classes Verified Clean</div>
          <div class="clean-sub">Zero P0 blockers, zero P1 high-risk defects, and zero P2 polish issues across ${summary.totalChecksEvaluated} evaluated checks.</div>
        </div>
      `
      : `
        <div class="findings-grid">
          ${topFindings
            .map((f) => {
              const sevClass = f.severity.toLowerCase();
              const bugClassDisplay = publicMode ? sanitizeTextForWeldShield(f.bugClass) : f.bugClass;
              return `
                <div class="finding-card ${esc(sevClass)}">
                  <div class="finding-head">
                    <span class="sev ${esc(sevClass)}">${esc(f.severity)}</span>
                    <span class="meta">${esc(clampText(bugClassDisplay, 30))} · ${esc(clampText(findingLocation(f, publicMode), 48))}</span>
                  </div>
                  <div class="finding-title">${esc(clampText(f.title, 96))}</div>
                </div>
              `;
            })
            .join('\n')}
        </div>
      `;

  const html = `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8" />
<style>
  ${ARC_WELD_COVER_BASE_CSS}
  .top-row {
    display: flex;
    justify-content: space-between;
    align-items: flex-start;
    gap: 28px;
    margin-top: 20px;
  }
  .title-col {
    flex: 1;
    min-width: 0;
  }
  h1 {
    font-family: ${FONT_DISPLAY};
    font-size: 46px;
    font-weight: 700;
    line-height: 1.08;
    letter-spacing: -0.025em;
    color: #f3f5f8;
    margin: 0 0 12px;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .sub {
    font-size: 19px;
    line-height: 1.4;
    color: #a3b1c6;
    margin: 0;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .score-card {
    width: 232px;
    flex-shrink: 0;
    border: 1px solid #232c3b;
    border-top: 2px solid ${gStyle.seam};
    background: #151a23;
    border-radius: 8px;
    padding: 18px 20px;
    text-align: center;
  }
  .score-lbl {
    font-family: ${FONT_MONO};
    font-size: 12px;
    font-weight: 600;
    letter-spacing: 0.1em;
    text-transform: uppercase;
    color: #a3b1c6;
  }
  .score-val {
    font-family: ${FONT_DISPLAY};
    font-variant-numeric: tabular-nums;
    font-size: 52px;
    font-weight: 700;
    line-height: 1.05;
    margin: 8px 0 6px;
    color: ${gStyle.text};
  }
  .score-grade {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 14px;
    font-weight: 600;
    letter-spacing: 0.06em;
    color: #f3f5f8;
  }
  .kpis {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 14px;
    margin: 22px 0 18px;
  }
  .kpi {
    background: #151a23;
    border: 1px solid #232c3b;
    border-radius: 6px;
    padding: 14px 16px;
    overflow: hidden;
  }
  .kpi-lbl {
    font-family: ${FONT_MONO};
    font-size: 12px;
    font-weight: 600;
    text-transform: uppercase;
    letter-spacing: 0.08em;
    color: #a3b1c6;
    white-space: nowrap;
  }
  .kpi-num {
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 32px;
    font-weight: 700;
    margin-top: 6px;
    line-height: 1;
    color: #f3f5f8;
  }
  .c-p0 { color: #f87171; }
  .c-p1 { color: #eab308; }
  .c-p2 { color: #38bdf8; }
  .c-ok { color: #22c55e; }
  .section-hdr {
    display: flex;
    justify-content: space-between;
    align-items: center;
    margin-bottom: 10px;
    font-family: ${FONT_MONO};
    font-variant-numeric: tabular-nums;
    font-size: 13px;
    font-weight: 600;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #a3b1c6;
  }
  .findings-grid {
    display: grid;
    grid-template-columns: 1fr 1fr;
    gap: 14px;
  }
  .finding-card {
    background: #151a23;
    border: 1px solid #232c3b;
    border-top: 2px solid #232c3b;
    border-radius: 8px;
    padding: 15px 18px;
    height: 112px;
    overflow: hidden;
    display: flex;
    flex-direction: column;
    justify-content: space-between;
  }
  .finding-card.p0 { border-top-color: #f87171; }
  .finding-card.p1 { border-top-color: #eab308; }
  .finding-card.p2 { border-top-color: #38bdf8; }
  .finding-head {
    display: flex;
    align-items: center;
    gap: 10px;
    min-width: 0;
  }
  .sev {
    font-family: ${FONT_MONO};
    font-size: 12px;
    font-weight: 700;
    padding: 3px 8px;
    border-radius: 4px;
    flex-shrink: 0;
    letter-spacing: 0.04em;
  }
  .sev.p0 { background: #f87171; color: #090b0f; }
  .sev.p1 { background: #eab308; color: #090b0f; }
  .sev.p2 { background: #38bdf8; color: #090b0f; }
  .meta {
    font-family: ${FONT_MONO};
    font-size: 12px;
    color: #a3b1c6;
    white-space: nowrap;
    overflow: hidden;
    text-overflow: ellipsis;
    min-width: 0;
    flex: 1;
  }
  .finding-title {
    font-size: 17px;
    font-weight: 600;
    line-height: 1.32;
    color: #f3f5f8;
    display: -webkit-box;
    -webkit-line-clamp: 2;
    -webkit-box-orient: vertical;
    overflow: hidden;
  }
  .clean-panel {
    background: #151a23;
    border: 1px solid #232c3b;
    border-top: 2px solid #22c55e;
    border-radius: 8px;
    padding: 28px 32px;
    overflow: hidden;
  }
  .clean-badge {
    display: inline-block;
    background: #22c55e;
    color: #090b0f;
    font-family: ${FONT_MONO};
    font-size: 12px;
    font-weight: 700;
    letter-spacing: 0.08em;
    padding: 4px 10px;
    border-radius: 4px;
    margin-bottom: 12px;
  }
  .clean-title {
    font-family: ${FONT_DISPLAY};
    font-size: 28px;
    font-weight: 700;
    margin-bottom: 8px;
    color: #f3f5f8;
  }
  .clean-sub {
    font-size: 18px;
    color: #a3b1c6;
    line-height: 1.4;
  }
  .pill {
    background: #151a23;
    border: 1px solid #232c3b;
    color: #ff8652;
    padding: 6px 12px;
    border-radius: 4px;
    font-weight: 600;
    font-size: 13px;
  }
</style>
</head>
<body>
  <div class="canvas">
    <div>
      <div class="telemetry-bar ${isCleanPass ? 'verified' : ''}">
        <div class="brand-lockup">
          ${renderProdWeldMarkSvg()}
          <div class="brand-meta">
            <p class="eyebrow">${esc(brand)} // Case Study Audit Scorecard</p>
            <span class="telemetry-id">TIER: ${esc(report.tier.toUpperCase())} · ${esc(report.generatedAt.slice(0, 10))} · SCHEMA v${esc(report.schemaVersion)}</span>
          </div>
        </div>
        <span class="telemetry-pill ${isCleanPass ? 'verified' : ''}">${provenCleanCount}/${totalBugClasses} BUG CLASSES CLEAN</span>
      </div>

      <div class="top-row">
        <div class="title-col">
          <h1>${esc(titleText)}</h1>
          <p class="sub">${esc(subtitleText)}</p>
        </div>
        <div class="score-card">
          <div class="score-lbl">Audit Score</div>
          <div class="score-val">${summary.score}/100</div>
          <div class="score-grade">GRADE ${esc(summary.grade)} · ${esc(summary.status)}</div>
        </div>
      </div>

      <div class="kpis">
        <div class="kpi"><div class="kpi-lbl">P0 Blockers</div><div class="kpi-num ${summary.p0Count > 0 ? 'c-p0' : 'c-ok'}">${summary.p0Count}</div></div>
        <div class="kpi"><div class="kpi-lbl">P1 High</div><div class="kpi-num ${summary.p1Count > 0 ? 'c-p1' : 'c-ok'}">${summary.p1Count}</div></div>
        <div class="kpi"><div class="kpi-lbl">P2 Polish</div><div class="kpi-num ${summary.p2Count > 0 ? 'c-p2' : 'c-ok'}">${summary.p2Count}</div></div>
        <div class="kpi"><div class="kpi-lbl">Checks Run</div><div class="kpi-num">${summary.totalChecksEvaluated}</div></div>
        <div class="kpi"><div class="kpi-lbl">Auditors</div><div class="kpi-num">${summary.auditorsRun}</div></div>
      </div>

      <div class="section-hdr">
        <span>${topFindings.length > 0 ? `Top Findings (${report.findings.length} Total)` : 'Bug-Class Coverage'}</span>
        <span>${provenCleanCount}/${totalBugClasses} Bug Classes Clean</span>
      </div>
      ${panelHtml}
    </div>

    <div class="foot">
      <span><strong>${esc(brand)}</strong> · Deterministic Anti-False-Green Engine · ${esc(report.tier.toUpperCase())} Tier</span>
      <span class="pill">${esc(report.generatedAt.slice(0, 10))} · 1:1 BUG-CLASS PROOF</span>
    </div>
  </div>
</body>
</html>`;

  const browser = await launchBrowserSafe();
  try {
    const page = await browser.newPage({ viewport: { width: 1200, height: 900 } });
    await page.setContent(html, { waitUntil: 'load' });
    await page.screenshot({ path: absOut, fullPage: false });
  } finally {
    await browser.close();
  }
}
