import type { AuditDiffReport, AuditReport } from '../types.js';
import {
  getAuditorSprite,
  getComplianceShieldSprite,
  getFusionMegaSprite,
  getGradeCrestSprite,
  getSubsystemSprite,
  getWeldFaultSprite,
  renderSpriteSvgString,
  type GradeCrestKey,
  type SpriteSpec
} from './auditorSprites.js';
import { formatComplianceTags, summarizeCompliance } from './complianceMap.js';
import { lookupExecutiveTerm, type ExecutiveLexiconEntry } from './executiveLexicon.js';
import { groupFindingsForHumanView } from './findingGrouping.js';
import {
  applyWeldShieldPublicTransform,
  mapAuditorIdToProprietaryName,
  sanitizeTextForWeldShield
} from './sanitization.js';
import { resolveWeldFaultForBugClass } from './weldFaults.js';

function esc(value: string | undefined): string {
  return (value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function scoreGradeClass(grade: string): string {
  switch (grade) {
    case 'A':
      return 'score-grade-a';
    case 'B':
      return 'score-grade-b';
    case 'C':
      return 'score-grade-c';
    case 'D':
      return 'score-grade-d';
    default:
      return 'score-grade-f';
  }
}

function normalizeGradeCrestKey(grade: string): GradeCrestKey {
  switch (grade) {
    case 'A':
    case 'B':
    case 'C':
    case 'D':
    case 'F':
      return grade;
    default:
      return 'F';
  }
}

function gradeSpriteStateClass(grade: GradeCrestKey): string {
  switch (grade) {
    case 'A':
    case 'B':
      return 'pw-spr-pass';
    case 'C':
    case 'D':
      return 'pw-spr-p1';
    default:
      return 'pw-spr-p0';
  }
}

function statusSpriteStateClass(status: string): string {
  switch (status) {
    case 'PASS':
    case 'PROVEN_CLEAN':
    case 'HARDENED':
      return 'pw-spr-pass';
    case 'FAIL':
    case 'FAILED':
    case 'ERROR':
    case 'REGRESSED':
      return 'pw-spr-p0';
    case 'SKIPPED':
    case 'UNCHANGED':
      return 'pw-spr-skip';
    case 'P0':
      return 'pw-spr-p0';
    case 'P1':
      return 'pw-spr-p1';
    case 'P2':
      return 'pw-spr-skip';
    default:
      return '';
  }
}

function diffVerdictClass(verdict: AuditDiffReport['verdict']): string {
  switch (verdict) {
    case 'HARDENED':
      return 'score-diff-hardened';
    case 'IMPROVED':
      return 'score-diff-improved';
    case 'UNCHANGED':
      return 'score-diff-unchanged';
    default:
      return 'score-diff-regressed';
  }
}

const PRODWELD_FAVICON_DATA_URI =
  "data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Crect x='1' y='1' width='30' height='30' rx='5' fill='%23151a23' stroke='%23232c3b' stroke-width='1.5'/%3E%3Cpath d='M7 10h6v12H7v-3h3v-6H7v-3zM25 10h-6v12h6v-3h-3v-6h3v-3z' fill='%23f3f5f8'/%3E%3Cpath d='M16 8v16' stroke='%23ff6b2b' stroke-width='3' stroke-linecap='round'/%3E%3Ccircle cx='16' cy='16' r='2.5' fill='%23ff6b2b'/%3E%3C/svg%3E";

function truncateMetaDescription(raw: string, maxLen = 155): string {
  const clean = raw.replace(/\s+/g, ' ').trim();
  if (clean.length <= maxLen) return clean;
  const sliced = clean.slice(0, maxLen - 1);
  const lastSpace = sliced.lastIndexOf(' ');
  return `${(lastSpace > 80 ? sliced.slice(0, lastSpace) : sliced).replace(/[.,;:—-]+$/, '')}…`;
}

function createSpriteSymbolCollector() {
  const symbols = new Map<string, { symId: string; markup: string }>();
  return {
    use(
      spec: SpriteSpec,
      opts?: { size?: number; className?: string; ariaLabel?: string }
    ): string {
      const rendered = renderSpriteSvgString(spec, opts);
      const openEnd = rendered.indexOf('>');
      const closeStart = rendered.lastIndexOf('</svg>');
      if (openEnd === -1 || closeStart <= openEnd) {
        return rendered;
      }
      const openTag = rendered.slice(0, openEnd + 1);
      let entry = symbols.get(spec.id);
      if (!entry) {
        const symId = `pw-sym-${symbols.size + 1}`;
        const inner = rendered.slice(openEnd + 1, closeStart);
        entry = {
          symId,
          markup: `<symbol id="${esc(symId)}" viewBox="${esc(spec.viewBox)}">${inner}</symbol>`
        };
        symbols.set(spec.id, entry);
      }
      return `${openTag}<use href="#${esc(entry.symId)}" /></svg>`;
    },
    renderSheet(): string {
      if (symbols.size === 0) return '';
      return `<svg class="pw-sprite-sheet" width="0" height="0" aria-hidden="true"><defs>${[...symbols.values()].map((e) => e.markup).join('')}</defs></svg>`;
    }
  };
}

function renderProdWeldHeaderMark(): string {
  return `<svg class="brand-mark" width="38" height="38" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <rect x="1" y="1" width="30" height="30" rx="5" fill="#151a23" stroke="#232c3b" stroke-width="1.5"/>
  <path d="M7 10h6v12H7v-3h3v-6H7v-3zM25 10h-6v12h6v-3h-3v-6h3v-3z" fill="#f3f5f8"/>
  <path d="M16 8v16" stroke="#ff6b2b" stroke-width="3" stroke-linecap="round"/>
  <circle cx="16" cy="16" r="2.5" fill="#ff6b2b"/>
</svg>`;
}

function createLexiconPopoverCollector() {
  const bank = new Map<string, ExecutiveLexiconEntry>();

  return {
    trigger(termKey: string, label: string, extraClass = ''): string {
      const entry = lookupExecutiveTerm(termKey) ?? lookupExecutiveTerm(label);
      if (!entry) return esc(label);
      if (!bank.has(entry.slug)) {
        bank.set(entry.slug, entry);
      }
      const popId = `lex-pop-${entry.slug}`;
      const cls = extraClass ? `lex-trigger ${extraClass}` : 'lex-trigger';
      return `<button type="button" class="${cls}" popovertarget="${esc(popId)}" aria-controls="${esc(popId)}" aria-haspopup="dialog">${esc(label)}</button>`;
    },
    renderBank(): string {
      if (bank.size === 0) return '';
      const cards = [...bank.values()]
        .map((entry) => {
          const popId = `lex-pop-${entry.slug}`;
          return `<div id="${esc(popId)}" class="lex-popover lex-cat-${esc(entry.category)}" popover="auto" role="dialog" aria-label="${esc(entry.term)} definition">
        <div class="lex-popover-head">
          <strong class="lex-popover-title">${esc(entry.term)}</strong>
          <button type="button" class="lex-close" popovertarget="${esc(popId)}" popovertargetaction="hide" aria-label="Close definition">&times;</button>
        </div>
        <div class="lex-layer"><span class="lex-layer-label">Plain Meaning</span><p>${esc(entry.plain)}</p></div>
        <div class="lex-layer"><span class="lex-layer-label">Analogy</span><p>${esc(entry.analogy)}</p></div>
        <div class="lex-layer"><span class="lex-layer-label">Business Impact</span><p>${esc(entry.businessImpact)}</p></div>
      </div>`;
        })
        .join('\n');
      return `<div class="lex-popover-bank no-print" role="region" aria-label="Term definitions">\n${cards}\n    </div>`;
    }
  };
}

const REPORT_CSS = `
  :root {
    --bg: #f8fafc;
    --surface: #ffffff;
    --ink: #0f172a;
    --muted: #475569;
    --border: #cbd5e1;
    --border-soft: #e2e8f0;
    --arc-canvas: #090b0f;
    --arc-plate: #151a23;
    --arc-border: #232c3b;
    --arc-ink: #f3f5f8;
    --arc-muted: #a3b1c6;
    --brand: #ff6b2b;
    --brand-on-dark: #ff8652;
    --brand-on-light: #c2410c;
    --verified: #22c55e;
    --p0: #b91c1c;
    --p0-bg: #fef2f2;
    --p1: #92400e;
    --p1-bg: #fffbeb;
    --p2: #1d4ed8;
    --p2-bg: #eff6ff;
    --pass: #15803d;
    --pass-bg: #f0fdf4;
    --pass-border: #86efac;
    --pass-ink: #166534;
    --radius-sm: 4px;
    --radius-md: 6px;
    --radius-lg: 8px;
    --font-display: "Space Grotesk", "Inter", system-ui, -apple-system, "Segoe UI", sans-serif;
    --font-sans: "Inter", system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
    --font-mono: "JetBrains Mono", ui-monospace, "Cascadia Mono", "SFMono-Regular", Menlo, Consolas, monospace;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    font-family: var(--font-sans);
    background: var(--bg);
    color: var(--ink);
    line-height: 1.5;
  }
  .page { max-width: 980px; margin: 0 auto; padding: 32px 24px 48px; }
  .header {
    background: var(--arc-canvas);
    color: var(--arc-ink);
    border: 1px solid var(--arc-border);
    border-top: 2px solid var(--brand);
    border-radius: var(--radius-lg);
    padding: 24px 28px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 24px;
    flex-wrap: wrap;
    background-image:
      linear-gradient(to right, rgba(35, 44, 59, 0.25) 1px, transparent 1px),
      linear-gradient(to bottom, rgba(35, 44, 59, 0.25) 1px, transparent 1px);
    background-size: 32px 32px;
  }
  .header.header-verified {
    border-top-color: var(--verified);
  }
  .header-main {
    display: flex;
    align-items: flex-start;
    gap: 14px;
    flex: 1;
    min-width: 260px;
  }
  .brand-mark { flex-shrink: 0; margin-top: 2px; }
  .brand-tag {
    font-family: var(--font-mono);
    font-size: 11px;
    letter-spacing: 0.14em;
    text-transform: uppercase;
    color: var(--brand-on-dark);
    font-weight: 600;
    margin: 0 0 6px;
  }
  h1 {
    font-family: var(--font-display);
    margin: 0 0 6px;
    font-size: 26px;
    font-weight: 700;
    letter-spacing: -0.02em;
    color: var(--arc-ink);
  }
  .sub {
    margin: 0;
    color: var(--arc-muted);
    font-size: 13px;
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
  }
  .score-box {
    text-align: center;
    background: var(--arc-plate);
    border: 1px solid var(--arc-border);
    border-top: 2px solid var(--brand);
    border-radius: var(--radius-lg);
    padding: 14px 22px;
    min-width: 164px;
  }
  .header.header-verified .score-box {
    border-top-color: var(--verified);
  }
  .score-num {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 38px;
    font-weight: 700;
    line-height: 1.05;
    color: var(--arc-ink);
  }
  .score-grade-a, .score-diff-hardened { color: var(--verified); }
  .score-grade-b, .score-diff-improved { color: #38bdf8; }
  .score-grade-c { color: #eab308; }
  .score-grade-d { color: var(--brand-on-dark); }
  .score-grade-f, .score-diff-regressed { color: #f87171; }
  .score-diff-unchanged { color: var(--arc-muted); }
  .fault-badge {
    display: inline-flex;
    align-items: center;
    gap: 5px;
    padding: 2px 7px;
    border-radius: 999px;
    border: 1px solid var(--border);
    background: var(--surface);
    color: var(--ink);
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    vertical-align: middle;
  }
  .fault-emblem { flex-shrink: 0; display: inline-block; vertical-align: middle; }
  .score-grade {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 12px;
    font-weight: 600;
    margin-top: 6px;
    letter-spacing: 0.08em;
    color: var(--arc-ink);
  }
  .pw-sprite-sheet { position: absolute; width: 0; height: 0; overflow: hidden; pointer-events: none; }
  .pw-spr-plate { fill: var(--arc-plate); stroke: var(--pw-plate-stroke, var(--arc-ink)); stroke-opacity: var(--pw-plate-opacity, 0.28); }
  .pw-spr-stroke { stroke: var(--pw-stroke, var(--arc-ink)); }
  .pw-spr-fill { fill: var(--pw-fill, var(--arc-ink)); }
  .pw-spr-spark { stroke: var(--pw-spark, var(--brand)); }
  .pw-spr-spark.pw-spr-fill { fill: var(--pw-spark, var(--brand)); stroke: none; }
  .pw-spr-pass { --pw-plate-stroke: var(--verified); --pw-plate-opacity: 0.65; --pw-spark: var(--verified); }
  .pw-spr-pass .pw-spr-plate { stroke: var(--verified); stroke-opacity: 0.65; }
  .pw-spr-pass .pw-spr-spark { stroke: var(--verified); }
  .pw-spr-pass .pw-spr-spark.pw-spr-fill { fill: var(--verified); stroke: none; }
  .pw-spr-p1 { --pw-plate-stroke: #eab308; --pw-plate-opacity: 0.7; --pw-spark: #eab308; }
  .pw-spr-p1 .pw-spr-plate { stroke: #eab308; stroke-opacity: 0.7; }
  .pw-spr-p1 .pw-spr-spark { stroke: #eab308; }
  .pw-spr-p1 .pw-spr-spark.pw-spr-fill { fill: #eab308; stroke: none; }
  .pw-spr-p0 { --pw-plate-stroke: #f87171; --pw-plate-opacity: 0.8; --pw-spark: #f87171; }
  .pw-spr-p0 .pw-spr-plate { stroke: #f87171; stroke-opacity: 0.8; }
  .pw-spr-p0 .pw-spr-spark { stroke: #f87171; }
  .pw-spr-p0 .pw-spr-spark.pw-spr-fill { fill: #f87171; stroke: none; }
  .pw-spr-skip { --pw-plate-stroke: var(--arc-muted); --pw-plate-opacity: 0.45; --pw-stroke: var(--arc-muted); --pw-fill: var(--arc-muted); --pw-spark: var(--arc-muted); }
  .pw-spr-skip .pw-spr-plate { stroke: var(--arc-muted); stroke-opacity: 0.45; }
  .pw-spr-skip .pw-spr-stroke { stroke: var(--arc-muted); }
  .pw-spr-skip .pw-spr-fill { fill: var(--arc-muted); }
  .pw-spr-skip .pw-spr-spark { stroke: var(--arc-muted); }
  .pw-spr-skip .pw-spr-spark.pw-spr-fill { fill: var(--arc-muted); stroke: none; }
  .score-crest { display: block; margin: 0 auto 6px; }
  .grade-crest-label {
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--arc-muted);
    margin-bottom: 4px;
  }
  .auditor-emblem, .shield-emblem {
    display: inline-block;
    vertical-align: middle;
    flex-shrink: 0;
  }
  .emblem-cell {
    display: inline-flex;
    align-items: center;
    gap: 8px;
  }
  .finding-title-wrap {
    display: inline-flex;
    align-items: center;
    gap: 8px;
    min-width: 0;
  }
  .kpis {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(132px, 1fr));
    gap: 12px;
    margin: 20px 0 24px;
  }
  .kpi {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-md);
    padding: 14px 16px;
  }
  .kpi-label {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--muted);
    text-transform: uppercase;
    letter-spacing: 0.07em;
    font-weight: 600;
  }
  .kpi-val {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 26px;
    font-weight: 700;
    margin-top: 4px;
    color: var(--ink);
  }
  .kpi-p0 { color: var(--p0); }
  .kpi-p1 { color: var(--p1); }
  .kpi-p2 { color: var(--p2); }
  .kpi-pass { color: var(--pass); }
  .kpi-na { color: var(--muted); }
  .subscores {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
    gap: 10px;
    margin: -12px 0 24px;
  }
  .subscore-card {
    background: var(--surface);
    border: 1px solid var(--border-soft);
    border-radius: var(--radius-md);
    padding: 10px 14px;
  }
  .subscore-val {
    font-family: var(--font-mono);
    font-variant-numeric: tabular-nums;
    font-size: 18px;
    font-weight: 700;
    margin-top: 2px;
    color: var(--ink);
  }
  .subscore-meta {
    font-family: var(--font-mono);
    font-size: 11px;
    color: var(--muted);
    margin-top: 2px;
  }
  section {
    background: var(--surface);
    border: 1px solid var(--border);
    border-radius: var(--radius-lg);
    padding: 20px 24px;
    margin-bottom: 18px;
  }
  h2 {
    font-family: var(--font-display);
    margin: 0 0 14px;
    font-size: 18px;
    font-weight: 700;
    border-bottom: 1px solid var(--border-soft);
    padding-bottom: 8px;
    color: var(--ink);
  }
  .finding {
    border: 1px solid var(--border-soft);
    border-left: 4px solid var(--muted);
    border-radius: var(--radius-md);
    padding: 12px 14px;
    margin-bottom: 12px;
    page-break-inside: avoid;
  }
  .finding.P0 { border-left-color: var(--p0); background: var(--p0-bg); }
  .finding.P1 { border-left-color: var(--p1); background: var(--p1-bg); }
  .finding.P2 { border-left-color: var(--p2); background: var(--p2-bg); }
  .finding.RESOLVED { border-left-color: var(--pass); background: var(--pass-bg); }
  .finding-top { display: flex; justify-content: space-between; align-items: baseline; gap: 12px; flex-wrap: wrap; }
  .badge {
    display: inline-block;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 700;
    padding: 2px 8px;
    border-radius: var(--radius-sm);
    letter-spacing: 0.05em;
  }
  .badge.P0 { background: var(--p0); color: #ffffff; }
  .badge.P1 { background: var(--p1); color: #ffffff; }
  .badge.P2 { background: var(--p2); color: #ffffff; }
  .badge.PROVEN_CLEAN, .badge.PASS, .badge.HARDENED { background: var(--pass); color: #ffffff; }
  .badge.FAILED, .badge.FAIL, .badge.REGRESSED { background: var(--p0); color: #ffffff; }
  .badge.SKIPPED, .badge.UNCHANGED { background: var(--muted); color: #ffffff; }
  .badge.ERROR { background: #7f1d1d; color: #ffffff; }
  .badge.IMPROVED { background: var(--p2); color: #ffffff; }
  .header .badge.HARDENED { background: var(--verified); color: var(--arc-canvas); }
  .header .badge.IMPROVED { background: #38bdf8; color: var(--arc-canvas); }
  .header .badge.UNCHANGED { background: var(--arc-border); color: var(--arc-ink); }
  .header .badge.REGRESSED { background: #f87171; color: var(--arc-canvas); }
  .finding-title { font-weight: 700; font-size: 15px; color: var(--ink); overflow-wrap: anywhere; }
  .finding-meta {
    font-size: 12px;
    color: var(--muted);
    margin: 4px 0 6px;
    font-family: var(--font-mono);
    overflow-wrap: anywhere;
  }
  .finding p { margin: 4px 0; font-size: 13px; color: var(--ink); }
  .finding-group-more {
    font-family: var(--font-mono);
    font-size: 12px;
    color: var(--ink);
    background: #f0f9ff;
    border: 1px dashed #7dd3fc;
    border-radius: var(--radius-sm);
    padding: 6px 12px;
    margin: -6px 0 12px 16px;
  }
  .finding-group-more strong { color: #0369a1; }
  .rec {
    font-size: 13px;
    background: #ffffff;
    border: 1px solid var(--border-soft);
    padding: 7px 10px;
    border-radius: var(--radius-sm);
    margin-top: 6px;
    color: var(--ink);
  }
  .rec strong { color: var(--brand-on-light); }
  table { width: 100%; border-collapse: collapse; font-size: 13px; }
  th, td { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--border-soft); vertical-align: top; }
  th {
    font-family: var(--font-mono);
    font-size: 11px;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: var(--muted);
    background: #f8fafc;
  }
  td.num { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .shots { display: grid; grid-template-columns: 1.5fr 1fr; gap: 16px; align-items: start; }
  .shot-card { border: 1px solid var(--border); border-radius: var(--radius-md); overflow: hidden; }
  .shot-card figcaption {
    padding: 8px 12px;
    background: #f1f5f9;
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 600;
    color: var(--muted);
  }
  .shot-card img { display: block; width: 100%; height: auto; max-height: 460px; object-fit: cover; object-position: top; }
  .footer { text-align: center; font-size: 12px; color: var(--muted); margin-top: 24px; }
  .footer a { display: inline-flex; align-items: center; min-width: 44px; min-height: 44px; padding: 10px 4px; color: var(--brand-on-light); font-weight: 600; text-decoration: none; }
  .footer a:hover { text-decoration: underline; }
  .home-link {
    display: inline-flex;
    align-items: center;
    min-width: 44px;
    min-height: 44px;
    padding: 10px 6px;
    margin-bottom: 10px;
    font-family: var(--font-mono);
    font-size: 12px;
    font-weight: 600;
    color: var(--brand-on-light);
    text-decoration: none;
  }
  .home-link:hover, .home-link:focus-visible { text-decoration: underline; }
  .clean-box {
    background: var(--pass-bg);
    border: 1px solid var(--pass-border);
    border-left: 4px solid var(--pass);
    color: var(--pass-ink);
    padding: 14px 16px;
    border-radius: var(--radius-md);
    font-weight: 600;
  }
  .chain-card {
    border: 1px solid #f59e0b;
    border-left: 4px solid #d97706;
    background: #fffbeb;
    border-radius: var(--radius-md);
    padding: 12px 14px;
    margin-bottom: 12px;
    page-break-inside: avoid;
  }
  .chain-top { display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap; }
  .chain-badges { display: inline-flex; flex-wrap: wrap; align-items: center; gap: 6px; max-width: 100%; }
  .shared-assets-row { display: flex; flex-wrap: wrap; align-items: center; gap: 5px; }
  .chain-auditors { display: flex; flex-wrap: wrap; align-items: center; gap: 6px; margin: 8px 0 6px; }
  .chain-chip {
    display: inline-flex;
    align-items: center;
    gap: 4px;
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    background: #ffffff;
    border: 1px solid #fcd34d;
    border-radius: var(--radius-sm);
    padding: 2px 7px;
    color: #92400e;
  }
  .chain-card p { margin: 4px 0; font-size: 13px; color: var(--ink); }
  .chain-steps { margin: 6px 0 0; padding-left: 18px; font-size: 12px; color: var(--ink); }
  .chain-steps li { margin-bottom: 2px; }
  .badge-live-confirmed { background: #991b1b; color: #fef2f2; }
  .badge-edge-mitigated { background: #075985; color: #f0f9ff; }
  .badge-forge { background: #78350f; color: #fef3c7; }
  .badge-conf-proven { background: #7f1d1d; color: #fef2f2; }
  .badge-conf-likely { background: #9a3412; color: #fff7ed; }
  .badge-conf-hypothesis { background: #334155; color: #f8fafc; }
  .badge-exploit-chain { background: #991b1b; color: #fef2f2; }
  .badge-corroborated { background: #0369a1; color: #f0f9ff; }
  .badge-na { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
  .badge-attest { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
  .badge-ai-allow { background: #dcfce7; color: #15803d; border: 1px solid #86efac; }
  .badge-ai-default-allow { background: #f0f9ff; color: #0369a1; border: 1px solid #bae6fd; }
  .badge-ai-train-optout { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
  .badge-ai-block { background: #fee2e2; color: #b91c1c; border: 1px solid #fecaca; }
  .badge-ai-unknown { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
  .honesty-strip {
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 4px solid #0369a1;
    border-radius: var(--radius-md);
    padding: 12px 16px;
    margin-bottom: 18px;
    display: flex;
    flex-direction: column;
    gap: 8px;
  }
  .honesty-strip-row {
    display: flex;
    flex-wrap: wrap;
    align-items: center;
    gap: 8px;
    font-size: 12.5px;
    color: var(--ink);
  }
  .honesty-chip {
    display: inline-flex;
    align-items: center;
    padding: 2px 8px;
    border-radius: var(--radius-sm);
    font-family: var(--font-mono);
    font-size: 11px;
    font-weight: 600;
    background: #f0f9ff;
    color: #0369a1;
    border: 1px solid #bae6fd;
  }
  .scope-reason {
    display: block;
    font-size: 11.5px;
    color: var(--muted);
    margin-top: 2px;
  }
  .badge-shared-asset { background: #1e293b; color: #f8fafc; overflow-wrap: anywhere; max-width: 100%; }
  .attack-path-strip {
    display: grid;
    grid-template-columns: repeat(4, minmax(0, 1fr));
    gap: 8px;
    margin: 10px 0 8px;
  }
  .attack-stage {
    background: #ffffff;
    border: 1px solid #e2e8f0;
    border-top: 3px solid #94a3b8;
    border-radius: var(--radius-sm);
    padding: 7px 9px;
  }
  .attack-stage.stage-exposed, .attack-stage.stage-verified { border-top-color: #b91c1c; }
  .attack-stage.stage-missing { border-top-color: #c2410c; }
  .attack-stage.stage-weak { border-top-color: #d97706; }
  .attack-stage.stage-mitigated { border-top-color: #0369a1; }
  .attack-stage-role {
    font-family: var(--font-mono);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: var(--muted);
  }
  .attack-stage-label {
    font-size: 12px;
    font-weight: 700;
    color: var(--ink);
    margin: 2px 0;
    word-break: break-word;
  }
  .attack-stage-detail {
    font-size: 11px;
    color: var(--muted);
    margin: 0;
  }
  .keystone-card {
    border: 1px solid #16a34a;
    border-left: 4px solid #15803d;
    background: #f0fdf4;
    border-radius: var(--radius-md);
    padding: 11px 14px;
    margin-bottom: 10px;
    page-break-inside: avoid;
  }
  .keystone-card p { margin: 4px 0 0; font-size: 13px; color: var(--ink); }
  .keystone-recipe {
    margin: 8px 0 0;
    padding: 8px 10px;
    background: #ffffff;
    border: 1px solid #bbf7d0;
    border-radius: var(--radius-sm);
    font-size: 12px;
    color: var(--ink);
  }
  .keystone-recipe ul { margin: 4px 0 6px; padding-left: 18px; }
  .keystone-recipe li { margin-bottom: 2px; }
  .mono { font-family: var(--font-mono); font-variant-numeric: tabular-nums; }
  .table-wrap { width: 100%; overflow-x: auto; -webkit-overflow-scrolling: touch; }
  .table-wrap:focus-visible { outline: 2px solid var(--brand-on-light); outline-offset: 2px; border-radius: var(--radius-sm); }
  .kpi-val.kpi-val-compact { font-size: 18px; line-height: 1.3; margin-top: 4px; }
  .lex-trigger {
    appearance: none;
    background: transparent;
    border: 0;
    border-bottom: 1px dotted #0369a1;
    padding: 0 1px;
    margin: 0;
    font: inherit;
    color: inherit;
    cursor: pointer;
    text-align: inherit;
  }
  .lex-trigger:hover, .lex-trigger:focus-visible {
    color: #0369a1;
    border-bottom-style: solid;
    outline: none;
  }
  .lex-trigger:focus-visible {
    outline: 2px solid #0369a1;
    outline-offset: 2px;
    border-radius: 3px;
  }
  .lex-trigger.lex-badge-btn {
    border-bottom: 0;
    padding: 0;
  }
  [popover].lex-popover {
    margin: auto;
    width: min(420px, calc(100vw - 24px));
    max-width: min(420px, calc(100vw - 24px));
    border: 1px solid #cbd5e1;
    border-top: 4px solid #0369a1;
    border-radius: var(--radius-md);
    background: #ffffff;
    color: #0f172a;
    padding: 14px 16px;
    box-shadow: 0 18px 42px rgba(15, 23, 42, 0.22);
    font-family: var(--font-body);
  }
  [popover].lex-popover.lex-cat-warning { border-top-color: #c2410c; }
  [popover].lex-popover.lex-cat-success { border-top-color: #15803d; }
  [popover].lex-popover::backdrop { background: rgba(15, 23, 42, 0.45); }
  .lex-popover-head {
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    margin-bottom: 10px;
  }
  .lex-popover-title {
    font-family: var(--font-display);
    font-size: 15px;
    font-weight: 700;
    color: #0f172a;
  }
  .lex-close {
    appearance: none;
    border: 1px solid #cbd5e1;
    background: #f8fafc;
    color: #0f172a;
    border-radius: 6px;
    min-width: 44px;
    min-height: 44px;
    font-size: 18px;
    line-height: 1;
    cursor: pointer;
  }
  .sr-only {
    position: absolute;
    width: 1px;
    height: 1px;
    padding: 0;
    margin: -1px;
    overflow: hidden;
    clip: rect(0, 0, 0, 0);
    white-space: nowrap;
    border: 0;
  }
  @media (max-width: 1024px) {
    .lex-trigger {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      min-height: 44px;
      min-width: 44px;
      padding: 8px 6px;
    }
    .lex-trigger.lex-badge-btn {
      padding: 8px 6px;
    }
  }
  @media (prefers-reduced-motion: reduce) {
    *, *::before, *::after {
      animation-duration: 0.01ms !important;
      animation-iteration-count: 1 !important;
      transition-duration: 0.01ms !important;
      scroll-behavior: auto !important;
    }
  }
  @media (forced-colors: active) {
    :focus-visible {
      outline: 2px solid Highlight !important;
      outline-offset: 2px;
    }
    .badge, .chain-chip, .honesty-chip, .lex-popover, .lex-close, .kpi, section, .finding {
      border: 1px solid ButtonText;
    }
  }
  .lex-close:focus-visible { outline: 2px solid #0369a1; outline-offset: 2px; }
  .lex-layer { margin-top: 8px; }
  .lex-layer-label {
    display: block;
    font-family: var(--font-mono);
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.08em;
    text-transform: uppercase;
    color: #0369a1;
    margin-bottom: 2px;
  }
  .lex-layer p { margin: 0; font-size: 13px; line-height: 1.45; color: #334155; }
  @media (max-width: 720px) {
    .attack-path-strip { grid-template-columns: 1fr; }
    .header { padding: 18px 16px; flex-direction: column; align-items: stretch; gap: 14px; }
    .header-main { min-width: 0; }
    .score-box { width: 100%; }
    .page { padding: 16px 12px 32px; }
  }
  @media print {
    body { background: #ffffff; }
    .page { padding: 0; max-width: 100%; }
    .header, .score-box, .badge, .clean-box, .score-crest, .auditor-emblem, .shield-emblem {
      -webkit-print-color-adjust: exact;
      print-color-adjust: exact;
    }
    .header { border-radius: var(--radius-lg); padding: 20px 24px; break-inside: avoid; }
    .kpis { grid-template-columns: repeat(6, 1fr); gap: 8px; margin: 14px 0 16px; }
    .kpi { padding: 10px 12px; }
    .kpi-val { font-size: 22px; }
    section { padding: 16px 18px; margin-bottom: 14px; break-inside: auto; }
    h2 { break-after: avoid; }
    .finding, .shot-card, tr { break-inside: avoid; }
    .shots { grid-template-columns: 1.5fr 1fr; }
    .shot-card img { max-height: 290px; }
    .no-print, [popover], .lex-popover { display: none !important; }
    .lex-trigger { min-height: 0; min-width: 0; border: 0; background: transparent; padding: 0; color: inherit; text-decoration: none; }
  }
  @media (max-width: 720px) {
    .shots { grid-template-columns: 1fr; }
  }
`;

export function renderScorecardHtml(
  report: AuditReport,
  opts?: { publicMode?: boolean; screenshotSrcs?: { desktop?: string; mobile?: string } }
): string {
  const publicMode = Boolean(opts?.publicMode);
  const activeReport = publicMode ? applyWeldShieldPublicTransform(report) : report;
  const lex = createLexiconPopoverCollector();
  const sprites = createSpriteSymbolCollector();
  const { summary } = activeReport;
  const gClass = scoreGradeClass(summary.grade);
  const gradeKey = normalizeGradeCrestKey(summary.grade);
  const gradeCrest = getGradeCrestSprite(gradeKey);
  const gradeCrestLabel = publicMode ? sanitizeTextForWeldShield(gradeCrest.label) : gradeCrest.label;
  const gradeCrestSvg = sprites.use(gradeCrest, {
    size: 42,
    className: `score-crest ${gradeSpriteStateClass(gradeKey)}`,
    ariaLabel: gradeCrestLabel
  });
  const brand = activeReport.brand || 'ProdWeld';
  const isVerifiedPass = summary.status === 'PASS' && summary.grade === 'A';
  const metaDescriptionRaw = `${brand} scorecard for ${activeReport.target.label}: ${summary.score}/100 (Grade ${summary.grade}, ${summary.status}), ${summary.totalChecksEvaluated} checks (${summary.p0Count} P0, ${summary.p1Count} P1, ${summary.p2Count} P2).`;
  const metaDescription = truncateMetaDescription(
    publicMode ? sanitizeTextForWeldShield(metaDescriptionRaw) : metaDescriptionRaw
  );
  const pageTitle = `${brand} Scorecard — ${activeReport.target.label}`;

  const auditorScopeById = new Map<string, 'repo' | 'url'>();
  for (const r of activeReport.results) {
    auditorScopeById.set(r.auditorId, r.scope);
  }
  for (const c of activeReport.bugClassCoverage) {
    if (!auditorScopeById.has(c.auditorId)) {
      auditorScopeById.set(c.auditorId, c.scope);
    }
  }

  const findingGroups = groupFindingsForHumanView(activeReport.findings, { maxPerClass: 3 });
  const findingsHtml =
    activeReport.findings.length === 0
      ? '<div class="clean-box">Zero P0, P1, or P2 findings detected across all executed checks.</div>'
      : findingGroups
          .map((g) => {
            const cardsHtml = g.shownFindings
              .map((f) => {
                const auditorLabel = publicMode
                  ? mapAuditorIdToProprietaryName(f.auditorId)
                  : f.auditorId;
                const bugClassLabel = publicMode
                  ? sanitizeTextForWeldShield(f.bugClass)
                  : f.bugClass;
                const complianceTags = formatComplianceTags(f.bugClass);
                const findingSprite = getAuditorSprite(f.auditorId, auditorScopeById.get(f.auditorId));
                const findingState = statusSpriteStateClass(f.severity);
                const findingEmblem = sprites.use(findingSprite, {
                  size: 20,
                  className: `auditor-emblem${findingState ? ` ${findingState}` : ''}`,
                  ariaLabel: ''
                });
                const weldFault = resolveWeldFaultForBugClass(f.bugClass);
                const faultEmblem = sprites.use(getWeldFaultSprite(weldFault.key), {
                  size: 15,
                  className: 'fault-emblem',
                  ariaLabel: ''
                });
                return `
          <div class="finding ${esc(f.severity)}">
            <div class="finding-top">
              <span class="finding-title-wrap">${findingEmblem}<span class="finding-title">${esc(f.title)}</span></span>
              <span class="badge ${esc(f.severity)}">${esc(f.severity)}</span>
            </div>
            <div class="finding-meta"><span class="fault-badge">${faultEmblem}<span>${lex.trigger(weldFault.code, `${weldFault.name} · ${weldFault.code}`)}</span></span> · ${lex.trigger(f.auditorId, auditorLabel)} · ${esc(bugClassLabel)}${complianceTags.length > 0 ? ` · ${esc(complianceTags.join(' · '))}` : ''}${f.filePath ? ` · ${esc(f.filePath)}${f.line ? `:${f.line}` : ''}` : ''}${f.viewport ? ` · ${esc(f.viewport)}` : ''}</div>
            <p>${esc(f.detail)}</p>
            <p><strong>Evidence:</strong> <span class="mono">${esc(f.evidence)}</span></p>
            <div class="rec"><strong>Fix:</strong> ${esc(f.recommendation)}</div>
          </div>`;
              })
              .join('\n');
            if (g.hiddenCount > 0) {
              const bugClassLabel = publicMode
                ? sanitizeTextForWeldShield(g.bugClass)
                : g.bugClass;
              return `${cardsHtml}\n          <div class="finding-group-more"><strong>${esc(g.severity)} · ${esc(bugClassLabel)}</strong> ${esc(g.summarySuffix)}</div>`;
            }
            return cardsHtml;
          })
          .join('\n');

  const auditorResultRows = activeReport.results
    .map((res) => {
      const auditorLabel = publicMode
        ? mapAuditorIdToProprietaryName(res.auditorId)
        : res.displayName || res.auditorId;
      const stateClass = statusSpriteStateClass(res.status);
      const spriteSvg = sprites.use(getAuditorSprite(res.auditorId, res.scope), {
        size: 18,
        className: `auditor-emblem${stateClass ? ` ${stateClass}` : ''}`,
        ariaLabel: ''
      });
      return `
        <tr>
          <td><span class="emblem-cell">${spriteSvg}<span>${lex.trigger(res.auditorId, auditorLabel)}</span></span></td>
          <td>${esc(res.scope)} / ${esc(res.tier)}</td>
          <td><span class="badge ${esc(res.status)}">${esc(res.status)}</span></td>
          <td class="num">${res.checksEvaluated}</td>
          <td class="num">${res.findings.length}</td>
        </tr>`;
    })
    .join('\n');

  const auditorResultsSectionHtml =
    activeReport.results.length > 0
      ? `<section>
      <h2>Auditor Results (${activeReport.results.length})</h2>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Auditor Results table">
        <table>
          <thead>
            <tr><th>Auditor</th><th>Scope / Tier</th><th>Status</th><th>Checks</th><th>Findings</th></tr>
          </thead>
          <tbody>${auditorResultRows}</tbody>
        </table>
      </div>
    </section>`
      : '';

  const coverageRows = activeReport.bugClassCoverage
    .map((c) => {
      const auditorLabel = publicMode
        ? mapAuditorIdToProprietaryName(c.auditorId)
        : c.auditorId;
      const bugClassLabel = publicMode
        ? sanitizeTextForWeldShield(c.bugClass)
        : c.bugClass;
      const stateClass = statusSpriteStateClass(c.status);
      const spriteSvg = sprites.use(getAuditorSprite(c.auditorId, c.scope), {
        size: 18,
        className: `auditor-emblem${stateClass ? ` ${stateClass}` : ''}`,
        ariaLabel: ''
      });
      return `
        <tr>
          <td class="mono">${esc(bugClassLabel)}</td>
          <td><span class="emblem-cell">${spriteSvg}<span>${lex.trigger(c.auditorId, auditorLabel)}</span></span></td>
          <td>${esc(c.scope)} / ${esc(c.tier)}</td>
          <td><span class="badge ${esc(c.status)}">${esc(c.status)}</span></td>
          <td class="num">${c.findingCount}</td>
        </tr>`;
    })
    .join('\n');

  const complianceRows = summarizeCompliance(activeReport)
    .map((c) => {
      const badgeClass =
        c.status === 'PASS'
          ? 'PROVEN_CLEAN'
          : c.status === 'GAP_DETECTED'
            ? 'FAILED'
            : c.status === 'NOT_APPLICABLE'
              ? 'badge-na'
              : c.status === 'MANUAL_ATTESTATION_REQUIRED'
                ? 'badge-attest'
                : 'SKIPPED';
      const stateClass = statusSpriteStateClass(
        c.status === 'GAP_DETECTED' ? 'FAIL' : c.status === 'PASS' ? 'PASS' : 'SKIPPED'
      );
      const shieldSvg = sprites.use(getComplianceShieldSprite(c.framework), {
        size: 18,
        className: `shield-emblem${stateClass ? ` ${stateClass}` : ''}`,
        ariaLabel: ''
      });
      const reasonHtml = c.scopeReason
        ? `<span class="scope-reason">${esc(c.scopeReason)}</span>`
        : '';
      return `
        <tr>
          <td><span class="emblem-cell">${shieldSvg}<strong>${esc(c.framework)}</strong></span>${reasonHtml}</td>
          <td class="num">${c.controlsClean} / ${c.controlsChecked}</td>
          <td class="num">${c.openFindings}</td>
          <td><span class="badge ${badgeClass}">${esc(c.status)}</span></td>
        </tr>`;
    })
    .join('\n');

  const honestyStripHtml = (() => {
    const fp = activeReport.edgeFingerprint;
    const sc = activeReport.scopeCoverage;
    if (!fp && !sc) return '';
    const rows: string[] = [];
    if (sc) {
      const scopeChip = `<span class="honesty-chip">${esc(sc.badgeScopeLabel)}</span>`;
      const bannerTitleHtml = sc.bannerTitle ? `<strong>${esc(sc.bannerTitle)}</strong> — ` : '';
      rows.push(
        `<div class="honesty-strip-row"><strong>Audit Scope:</strong> ${scopeChip} <span>${bannerTitleHtml}${esc(sc.disclosureNote)}</span></div>`
      );
    }
    if (fp) {
      const edgeLabel = fp.edgeProvider
        ? `${fp.edgeProvider}${fp.popCode ? ` (${fp.popCode})` : ''}`
        : 'No public CDN signature';
      const stackChips =
        fp.stack.length > 0
          ? fp.stack.map((s) => `<span class="honesty-chip">${esc(s.displayLabel)}</span>`).join('')
          : '<span class="honesty-chip">Stack version concealed</span>';
      rows.push(
        `<div class="honesty-strip-row"><strong>Edge / WAF:</strong> <span class="honesty-chip">${esc(edgeLabel)}</span> <span>${esc(fp.wafPassiveSummary)}</span></div>`
      );
      rows.push(`<div class="honesty-strip-row"><strong>Verified Stack:</strong> ${stackChips}</div>`);
    }
    return `<div class="honesty-strip" role="region" aria-label="Audit Scope, Passive Edge and Stack Fingerprinting">
      ${rows.join('\n      ')}
    </div>`;
  })();

  const advisoriesSectionHtml = (() => {
    const diag = activeReport.diagnosticWarnings ?? [];
    const cov = activeReport.coverageWarnings ?? [];
    if (diag.length === 0 && cov.length === 0) return '';
    const sanitize = (raw: string): string =>
      publicMode ? sanitizeTextForWeldShield(raw) : raw;
    const items: string[] = [];
    for (const w of diag) {
      items.push(
        `<div class="finding P2">
          <div class="finding-top">
            <span class="finding-title">${esc(sanitize(w.message))}</span>
            <span class="badge badge-attest">ADVISORY · ${esc(w.code)}</span>
          </div>
          <p>${esc(sanitize(w.guidance))}</p>
        </div>`
      );
    }
    for (const w of cov) {
      items.push(
        `<div class="finding P2">
          <div class="finding-top">
            <span class="finding-title">${esc(sanitize(w.message))}</span>
            <span class="badge badge-na">COVERAGE · ${esc(w.code)}</span>
          </div>
          ${w.details.length > 0 ? `<p>${esc(sanitize(w.details.join(' · ')))}</p>` : ''}
        </div>`
      );
    }
    return `<section aria-label="Self-Check and Coverage Advisories">
      <h2>Self-Check &amp; Coverage Advisories (${diag.length + cov.length})</h2>
      <p class="finding-meta">Non-blocking notes — these advisories never hide findings or alter the score, grade, or pass/fail status.</p>
      ${items.join('\n')}
    </section>`;
  })();

  const aiCrawlerSectionHtml = (() => {
    const matrix = activeReport.aiCrawlerMatrix;
    if (!matrix) return '';
    const renderBotStatusBadge = (
      status: string,
      tier: 'live-search' | 'model-training'
    ): string => {
      if (status === 'EXPLICITLY_ALLOWED') {
        return '<span class="badge badge-ai-allow">ALLOWED</span>';
      }
      if (status === 'DEFAULT_ALLOWED') {
        return '<span class="badge badge-ai-default-allow">DEFAULT ALLOWED</span>';
      }
      if (status === 'CLOUDFLARE_MANAGED_OR_UNKNOWN') {
        return '<span class="badge badge-ai-unknown">EDGE / UNKNOWN</span>';
      }
      if (tier === 'model-training') {
        return '<span class="badge badge-ai-train-optout">TRAINING OPT-OUT</span>';
      }
      return '<span class="badge badge-ai-block">BLOCKED</span>';
    };
    const renderGroupRows = (tier: 'live-search' | 'model-training') =>
      matrix.bots
        .filter((b) => b.tier === tier)
        .map(
          (b) => `<tr>
            <td class="mono">${esc(b.userAgent)}</td>
            <td>${esc(b.vendor)}</td>
            <td>${renderBotStatusBadge(b.status, b.tier)}</td>
            <td>${esc(b.matchedRule ?? b.note)}</td>
          </tr>`
        )
        .join('\n');
    const signalSummary =
      matrix.contentSignals.raw.length > 0
        ? `Content-Signal: ${matrix.contentSignals.raw.join(' ; ')}`
        : 'No Content-Signal header/directive';
    return `<section>
      <h2>18-Bot AI Crawler &amp; Search Readiness Matrix</h2>
      <p class="finding-meta">
        Live Search &amp; Citations: <strong>${matrix.summary.searchAllowed}/9 allowed</strong> ·
        Model Training Opt-Out: <strong>${matrix.summary.trainingOptOutActive ? `${matrix.summary.trainingBlocked}/9 blocked (neutral, zero penalty)` : 'Not active'}</strong> ·
        /llms.txt: <strong>${matrix.llmsTxtPresent ? 'Present' : 'Not detected'}</strong> ·
        ${esc(signalSummary)}
      </p>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Live Search and Citation AI Crawlers">
        <table>
          <thead><tr><th>Live Search / Citation Bot (9)</th><th>Vendor</th><th>Access</th><th>Matched Rule / Signal</th></tr></thead>
          <tbody>${renderGroupRows('live-search')}</tbody>
        </table>
      </div>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Model Training and Bulk Scraping AI Crawlers">
        <table>
          <thead><tr><th>Model Training / Scraping Bot (9 — opt-out neutral)</th><th>Vendor</th><th>Access</th><th>Matched Rule / Signal</th></tr></thead>
          <tbody>${renderGroupRows('model-training')}</tbody>
        </table>
      </div>
    </section>`;
  })();

  const SAFE_DATA_IMAGE_RE = /^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/i;
  const SAFE_RELATIVE_IMAGE_PATH_RE = /^\/[a-zA-Z0-9._/-]+\.(?:png|jpe?g|webp)$/i;
  const resolveSafeScreenshotSrc = (
    overridePath: string | undefined,
    dataUri: string | undefined
  ): string | undefined => {
    if (
      overridePath &&
      !overridePath.includes('..') &&
      SAFE_RELATIVE_IMAGE_PATH_RE.test(overridePath)
    ) {
      return overridePath;
    }
    if (dataUri && SAFE_DATA_IMAGE_RE.test(dataUri)) {
      return dataUri;
    }
    return undefined;
  };
  const safeDesktopUri = resolveSafeScreenshotSrc(
    opts?.screenshotSrcs?.desktop,
    activeReport.screenshots?.desktopDataUri
  );
  const safeMobileUri = resolveSafeScreenshotSrc(
    opts?.screenshotSrcs?.mobile,
    activeReport.screenshots?.mobileDataUri
  );

  const shotsHtml =
    safeDesktopUri || safeMobileUri
      ? `<section>
          <h2>Captured Browser Evidence</h2>
          <div class="shots">
            ${safeDesktopUri ? `<figure class="shot-card"><figcaption>Desktop 1440×900</figcaption><img src="${esc(safeDesktopUri)}" alt="Desktop screenshot of ${esc(activeReport.target.label)}" /></figure>` : ''}
            ${safeMobileUri ? `<figure class="shot-card"><figcaption>Mobile 390×844</figcaption><img src="${esc(safeMobileUri)}" alt="Mobile screenshot of ${esc(activeReport.target.label)}" /></figure>` : ''}
          </div>
        </section>`
      : '';

  const weldChainEmblem = sprites.use(getSubsystemSprite('weld-chain'), {
    size: 20,
    className: 'auditor-emblem',
    ariaLabel: ''
  });
  const keystoneFixesSectionHtml =
    activeReport.keystoneFixes && activeReport.keystoneFixes.length > 0
      ? `<section>
          <h2>Keystone Chain-Breaker Fixes (${activeReport.keystoneFixes.length})</h2>
          ${activeReport.keystoneFixes
            .map((kf, idx) => {
              const chainBadges = kf.chainNames
                .map((n) => `<span class="badge badge-forge">${lex.trigger(n, n, 'lex-badge-btn')}</span>`)
                .join(' ');
              const recipeHtml = kf.chainBreakerRecipe
                ? `<div class="keystone-recipe">
                    <strong>Chain-Breaker Recipe:</strong> ${esc(kf.chainBreakerRecipe.actionTitle)}
                    <ul>${kf.chainBreakerRecipe.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ul>
                    <div class="finding-meta"><strong>Regression Gate:</strong> ${esc(kf.chainBreakerRecipe.regressionAssertion)}</div>
                  </div>`
                : '';
              const countLabel =
                kf.chainsBrokenCount > 0
                  ? `${kf.chainsBrokenCount} CHAIN${kf.chainsBrokenCount === 1 ? '' : 'S'}${
                      kf.corroboratedRootCausesResolvedCount
                        ? ` · ${kf.corroboratedRootCausesResolvedCount} CORROBORATED`
                        : ''
                    }`
                  : kf.corroboratedRootCausesResolvedCount
                    ? `${kf.corroboratedRootCausesResolvedCount} CORROBORATED`
                    : `${kf.findingsResolvedCount} FINDING${kf.findingsResolvedCount === 1 ? '' : 'S'}`;
              return `<div class="keystone-card">
                <div class="chain-top">
                  <span class="finding-title">${idx + 1}. <span class="mono">${esc(kf.target)}</span></span>
                  <span class="badge ${esc(kf.highestSeverity)}">${esc(kf.highestSeverity)} · ${countLabel}${kf.leverageScore ? ` · LEV ${kf.leverageScore}` : ''}</span>
                </div>
                ${chainBadges ? `<div class="chain-auditors">${chainBadges}</div>` : ''}
                <p>${esc(kf.summary)}</p>
                ${recipeHtml}
              </div>`;
            })
            .join('\n')}
        </section>`
      : '';
  const exploitChainCount = (activeReport.compoundChains ?? []).filter(
    (c) => c.fusionKind !== 'corroborated-root-cause'
  ).length;
  const corroboratedCount = (activeReport.compoundChains?.length ?? 0) - exploitChainCount;
  const chainHeadingLabel =
    corroboratedCount > 0
      ? `Exploit Chains (${exploitChainCount}) &amp; Corroborated Root Causes (${corroboratedCount}) · Forge* Mega-Auditors (WeldChain)`
      : `Exploit Chains &amp; Forge* Mega-Auditors (WeldChain · ${exploitChainCount})`;
  const compoundChainsSectionHtml =
    activeReport.compoundChains && activeReport.compoundChains.length > 0
      ? `<section>
          <h2><span class="emblem-cell">${weldChainEmblem}<span>${chainHeadingLabel}</span></span></h2>
          ${activeReport.compoundChains
            .map((chain) => {
              const megaEmblem = sprites.use(
                getFusionMegaSprite(chain.chainType, chain.megaAuditorName),
                { size: 22, className: 'auditor-emblem', ariaLabel: `${chain.megaAuditorName} Emblem` }
              );
              const chips = chain.auditorIds
                .map((aid) => {
                  const chipSprite = sprites.use(
                    getAuditorSprite(aid, auditorScopeById.get(aid)),
                    { size: 15, className: 'auditor-emblem', ariaLabel: '' }
                  );
                  return `<span class="chain-chip">${chipSprite}<span>${esc(mapAuditorIdToProprietaryName(aid))}</span></span>`;
                })
                .join('');
              const steps = chain.remediationOrder
                .map((step) => `<li>${esc(step)}</li>`)
                .join('');
              const isCorroborated = chain.fusionKind === 'corroborated-root-cause';
              const fusionKindBadge = isCorroborated
                ? `<span class="badge badge-corroborated">${lex.trigger('CORROBORATED (1 FIX)', 'CORROBORATED (1 FIX)', 'lex-badge-btn')}</span>`
                : `<span class="badge badge-exploit-chain">${lex.trigger('EXPLOIT CHAIN', 'EXPLOIT CHAIN', 'lex-badge-btn')}</span>`;
              const sharedAssetHtml = chain.sharedAssets?.length
                ? `<div class="finding-meta shared-assets-row"><strong>Shared Assets:</strong> ${chain.sharedAssets.map((a) => `<span class="badge badge-shared-asset">${esc(a)}</span>`).join('')}</div>`
                : '';
              const proofBadge = chain.liveProof?.verified
                ? `<span class="badge badge-live-confirmed">LIVE-CONFIRMED</span>`
                : chain.liveProof?.mitigatedByEdge
                  ? `<span class="badge badge-edge-mitigated">EDGE-MITIGATED</span>`
                  : '';
              const confBadge = chain.confidence
                ? `<span class="badge badge-conf-${esc(chain.confidence.toLowerCase())}">${lex.trigger(chain.confidence, `${chain.confidence}${chain.confidenceScore ? ` ${chain.confidenceScore}%` : ''}`, 'lex-badge-btn')}</span>`
                : '';
              const attackPathHtml = chain.attackPath?.stages?.length
                ? `<div class="attack-path-strip" aria-label="Attack path stages">
                    ${chain.attackPath.stages
                      .map(
                        (st) => `<div class="attack-stage stage-${esc(st.status)}">
                          <div class="attack-stage-role">${esc(st.role)} · ${esc(st.status)}</div>
                          <div class="attack-stage-label">${esc(st.label)}</div>
                          <p class="attack-stage-detail">${esc(st.detail)}</p>
                        </div>`
                      )
                      .join('')}
                  </div>`
                : '';
              const proofNote = chain.liveProof
                ? `<p class="finding-meta"><strong>Live Proof:</strong> ${esc(chain.liveProof.summary)} (<span class="mono">${esc(chain.liveProof.probeUrl)}</span>)</p>`
                : '';
              const confidenceNote = chain.confidenceRationale
                ? `<p class="finding-meta"><strong>Confidence:</strong> ${esc(chain.confidenceRationale)}</p>`
                : '';
              // Dual-Label Contract: Plain-English Risk headline first, Forge* Mega-Auditor badge alongside
              const dualHeadlineHtml = chain.megaAuditorName
                ? `${esc(chain.title)} · ${lex.trigger(chain.megaAuditorName, chain.megaAuditorName)}`
                : esc(chain.title);
              return `<div class="chain-card">
                <div class="chain-top">
                  <span class="finding-title-wrap">${megaEmblem}<span class="finding-title">${dualHeadlineHtml}</span></span>
                  <span class="chain-badges">${fusionKindBadge}${proofBadge}${confBadge}<span class="badge badge-forge">${esc(chain.megaAuditorCode || 'PW-FORGE')}</span><span class="badge ${esc(chain.severity)}">${esc(chain.severity)} ${isCorroborated ? 'ROOT CAUSE' : 'CHAIN'}</span></span>
                </div>
                <div class="chain-auditors">${chips}</div>
                <div class="finding-meta">Target: ${esc(chain.targetScope)} · Impacted Features: ${esc(chain.impactedFeatures.join(' · '))}</div>
                ${sharedAssetHtml}
                ${attackPathHtml}
                ${confidenceNote}
                ${proofNote}
                <p>${esc(chain.appImpactSummary)}</p>
                <ol class="chain-steps">${steps}</ol>
              </div>`;
            })
            .join('\n')}
        </section>`
      : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(pageTitle)}</title>
  <meta name="description" content="${esc(metaDescription)}" />
  <meta property="og:title" content="${esc(pageTitle)}" />
  <meta property="og:description" content="${esc(metaDescription)}" />
  <meta property="og:type" content="article" />
  <link rel="icon" type="image/svg+xml" href="${PRODWELD_FAVICON_DATA_URI}" />
  <style>${REPORT_CSS}</style>
</head>
<body>
  <main class="page">
    ${publicMode ? '<nav aria-label="Back to ProdWeld"><a class="home-link" href="https://prodweld.com/">&larr; Back to prodweld.com</a></nav>' : ''}
    <header class="header${isVerifiedPass ? ' header-verified' : ''}">
      <div class="header-main">
        ${renderProdWeldHeaderMark()}
        <div>
          <p class="brand-tag">${esc(brand)} // Production Readiness Scorecard${publicMode ? ' · WeldShield Public Mode (PW-SHIELD)' : ''}</p>
          <h1>${esc(activeReport.target.label)}</h1>
          <p class="sub">TIER: ${esc(activeReport.tier.toUpperCase())} · AUDITED ${esc(activeReport.generatedAt.slice(0, 19).replace('T', ' '))} UTC · SCHEMA v${esc(activeReport.schemaVersion)}</p>
        </div>
      </div>
      <div class="score-box">
        ${gradeCrestSvg}
        <div class="score-num ${gClass}">${summary.score}</div>
        <div class="grade-crest-label">${esc(gradeCrestLabel)}</div>
        <div class="score-grade">GRADE ${esc(summary.grade)} · ${esc(summary.status)}</div>
      </div>
    </header>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">P0 Blockers</div><div class="kpi-val ${summary.p0Count > 0 ? 'kpi-p0' : 'kpi-pass'}">${summary.p0Count}</div></div>
      <div class="kpi"><div class="kpi-label">P1 High</div><div class="kpi-val ${summary.p1Count > 0 ? 'kpi-p1' : 'kpi-pass'}">${summary.p1Count}</div></div>
      <div class="kpi"><div class="kpi-label">P2 Polish</div><div class="kpi-val kpi-p2">${summary.p2Count}</div></div>
      <div class="kpi"><div class="kpi-label">Chain-Zero Gate</div><div class="kpi-val kpi-val-compact ${summary.chainZeroStatus === 'BLOCKED' ? 'kpi-p0' : (summary.compoundChainCount ?? 0) > 0 ? 'kpi-p1' : 'kpi-pass'}">${summary.compoundChainCount ?? 0} · ${summary.chainZeroStatus ?? 'PASS'}</div></div>
      <div class="kpi"><div class="kpi-label">Checks Evaluated</div><div class="kpi-val">${summary.totalChecksEvaluated}</div></div>
      <div class="kpi"><div class="kpi-label">Auditors Executed</div><div class="kpi-val">${summary.auditorsPassed + summary.auditorsFailed}/${summary.auditorsRun}</div></div>
    </div>

    ${summary.categorySubscores ? `<div class="subscores" role="region" aria-label="Category Subscores">
      ${[
        summary.categorySubscores.security,
        summary.categorySubscores.packagesReliability,
        summary.categorySubscores.accessibilityMobile,
        summary.categorySubscores.launchPerf
      ]
        .map(
          (s) =>
            `<div class="subscore-card"><div class="kpi-label">${esc(s.label)}</div><div class="subscore-val ${s.unverified || s.p0Count > 0 ? 'kpi-p0' : s.p1Count > 0 ? 'kpi-p1' : s.notRun || s.score === null ? 'kpi-na' : 'kpi-pass'}">${s.unverified ? `${s.score ?? 0}/100 · ${esc(s.grade ?? 'F')} (Unverified)` : s.notRun || s.score === null || s.grade === null ? 'N/A · Not run' : `${s.score}/100 · ${esc(s.grade)}`}</div><div class="subscore-meta">${!s.unverified && (s.notRun || s.score === null) ? esc(s.notRunReason ?? 'No auditor for this category executed in this run') : `${s.p0Count} P0 · ${s.p1Count} P1 · ${s.p2Count} P2`}</div></div>`
        )
        .join('\n      ')}
    </div>` : ''}

    ${honestyStripHtml}

    ${advisoriesSectionHtml}

    ${shotsHtml}

    ${keystoneFixesSectionHtml}

    ${compoundChainsSectionHtml}

    <section>
      <h2>Findings (${activeReport.findings.length})</h2>
      ${findingsHtml}
    </section>

    <section>
      <h2>Compliance &amp; Trust Readiness</h2>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Compliance and Trust Readiness table">
        <table>
          <thead>
            <tr><th>Framework</th><th>Controls Clean</th><th>Open Hits</th><th>Status</th></tr>
          </thead>
          <tbody>${complianceRows}</tbody>
        </table>
      </div>
      <p class="finding-meta">Automated pre-check signal mapping only — does not constitute formal SOC 2, GDPR, or WCAG legal attestation (or PCI DSS compliance certification).</p>
    </section>

    ${aiCrawlerSectionHtml}

    ${auditorResultsSectionHtml}

    <section>
      <h2>1:1 Bug-Class Coverage Matrix (Anti-False-Green Proof)</h2>
      <div class="table-wrap" tabindex="0" role="region" aria-label="Bug-Class Coverage Matrix table">
        <table>
          <thead>
            <tr><th>Bug Class</th><th>Auditor</th><th>Scope / Tier</th><th>Status</th><th>Hits</th></tr>
          </thead>
          <tbody>${coverageRows}</tbody>
        </table>
      </div>
    </section>

    <footer class="footer">
      Generated deterministically by ${publicMode ? `<a href="https://prodweld.com/"><strong>${esc(brand)}</strong></a>` : `<strong>${esc(brand)}</strong>`}${publicMode ? ' in <strong>WeldShield Public Mode (PW-SHIELD)</strong>' : ''} (local-first, zero external telemetry). Any P0 finding or active blocking exploit chain (Chain-Zero WeldGate) caps maximum grade at C (74).
    </footer>
    ${lex.renderBank()}
    ${sprites.renderSheet()}
    <div class="sr-only" role="status" aria-live="polite"></div>
  </main>
</body>
</html>`;
}

export function renderDiffHtml(diff: AuditDiffReport): string {
  const lex = createLexiconPopoverCollector();
  const sprites = createSpriteSymbolCollector();
  const deltaPrefix = diff.scoreDelta >= 0 ? '+' : '';
  const brand = diff.brand || 'ProdWeld';
  const isVerifiedHardened = diff.verdict === 'HARDENED';
  const vClass = diffVerdictClass(diff.verdict);
  const afterGradeKey = normalizeGradeCrestKey(diff.gradeAfter);
  const afterGradeCrest = getGradeCrestSprite(afterGradeKey);
  const afterGradeCrestSvg = sprites.use(afterGradeCrest, {
    size: 40,
    className: `score-crest ${gradeSpriteStateClass(afterGradeKey)}`,
    ariaLabel: afterGradeCrest.label
  });
  const diffPageTitle = `${brand} Before / After Proof — ${diff.afterLabel}`;
  const diffDescription = truncateMetaDescription(
    `${brand} diff proof for ${diff.afterLabel}: ${diff.scoreBefore} (${diff.gradeBefore}) to ${diff.scoreAfter} (${diff.gradeAfter}), ${diff.verdict}, ${diff.resolvedFindings.length} resolved, ${diff.newRegressions.length} regressions.`
  );

  const resolvedHtml =
    diff.resolvedFindings.length === 0
      ? '<p>No previously failing findings resolved.</p>'
      : diff.resolvedFindings
          .map((f) => {
            const emblem = sprites.use(getAuditorSprite(f.auditorId), {
              size: 18,
              className: 'auditor-emblem pw-spr-pass',
              ariaLabel: ''
            });
            return `
          <div class="finding RESOLVED">
            <div class="finding-top">
              <span class="finding-title-wrap">${emblem}<span class="finding-title">RESOLVED: ${esc(f.title)}</span></span>
              <span class="badge PROVEN_CLEAN">FIXED (${esc(f.severity)})</span>
            </div>
            <div class="finding-meta">${esc(f.auditorId)} · ${esc(f.bugClass)}${f.filePath ? ` · ${esc(f.filePath)}` : ''}</div>
          </div>`;
          })
          .join('\n');

  const regressionHtml =
    diff.newRegressions.length === 0
      ? '<div class="clean-box">Zero new regressions introduced during hardening.</div>'
      : diff.newRegressions
          .map((f) => {
            const stateClass = statusSpriteStateClass(f.severity);
            const emblem = sprites.use(getAuditorSprite(f.auditorId), {
              size: 18,
              className: `auditor-emblem${stateClass ? ` ${stateClass}` : ''}`,
              ariaLabel: ''
            });
            return `
          <div class="finding ${esc(f.severity)}">
            <div class="finding-top">
              <span class="finding-title-wrap">${emblem}<span class="finding-title">REGRESSION: ${esc(f.title)}</span></span>
              <span class="badge ${esc(f.severity)}">${esc(f.severity)}</span>
            </div>
            <p>${esc(f.detail)}</p>
          </div>`;
          })
          .join('\n');

  const chainDiffSectionHtml =
    (diff.resolvedCompoundChains && diff.resolvedCompoundChains.length > 0) ||
    (diff.newCompoundChains && diff.newCompoundChains.length > 0)
      ? `<section>
      <h2>Exploit Chain Collapse &amp; Tripwire Delta (WeldChain)</h2>
      ${(diff.resolvedCompoundChains ?? [])
        .map(
          (c) => `<div class="finding RESOLVED">
            <div class="finding-top">
              <span class="finding-title">COLLAPSED: ${esc(c.title)} · ${lex.trigger(c.megaAuditorName, c.megaAuditorName)}</span>
              <span class="badge PROVEN_CLEAN">CHAIN BROKEN (${esc(c.severity)})</span>
            </div>
            <div class="finding-meta">${esc(c.megaAuditorCode)} · Target: ${esc(c.targetScope)}</div>
          </div>`
        )
        .join('\n')}
      ${(diff.newCompoundChains ?? [])
        .map(
          (c) => `<div class="finding ${esc(c.severity)}">
            <div class="finding-top">
              <span class="finding-title">TRIPWIRE: ${esc(c.title)} · ${lex.trigger(c.megaAuditorName, c.megaAuditorName)}</span>
              <span class="badge ${esc(c.severity)}">NEW ${esc(c.severity)} CHAIN</span>
            </div>
            <div class="finding-meta">${esc(c.megaAuditorCode)} · Target: ${esc(c.targetScope)}${c.attackPath?.summary ? ` · Path: ${esc(c.attackPath.summary)}` : ''}</div>
          </div>`
        )
        .join('\n')}
    </section>`
      : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>${esc(diffPageTitle)}</title>
  <meta name="description" content="${esc(diffDescription)}" />
  <meta property="og:title" content="${esc(diffPageTitle)}" />
  <meta property="og:description" content="${esc(diffDescription)}" />
  <meta property="og:type" content="article" />
  <link rel="icon" type="image/svg+xml" href="${PRODWELD_FAVICON_DATA_URI}" />
  <style>${REPORT_CSS}</style>
</head>
<body>
  <main class="page">
    <header class="header${isVerifiedHardened ? ' header-verified' : ''}">
      <div class="header-main">
        ${renderProdWeldHeaderMark()}
        <div>
          <p class="brand-tag">${esc(brand)} // Verified Before → After Rescue Proof</p>
          <h1>${esc(diff.beforeLabel)} → ${esc(diff.afterLabel)}</h1>
          <p class="sub">Verdict: <span class="badge ${esc(diff.verdict)}">${esc(diff.verdict)}</span> · Generated ${esc(diff.generatedAt.slice(0, 19).replace('T', ' '))} UTC</p>
        </div>
      </div>
      <div class="score-box">
        ${afterGradeCrestSvg}
        <div class="score-num ${vClass}">${diff.scoreBefore} → ${diff.scoreAfter}</div>
        <div class="grade-crest-label">${esc(afterGradeCrest.label)}</div>
        <div class="score-grade">${deltaPrefix}${diff.scoreDelta} PTS · ${esc(diff.gradeBefore)} → ${esc(diff.gradeAfter)}</div>
      </div>
    </header>

    <div class="kpis">
      <div class="kpi"><div class="kpi-label">P0 Blockers</div><div class="kpi-val ${diff.p0After > 0 ? 'kpi-p0' : 'kpi-pass'}">${diff.p0Before} → ${diff.p0After}</div></div>
      <div class="kpi"><div class="kpi-label">P1 High Issues</div><div class="kpi-val ${diff.p1After > 0 ? 'kpi-p1' : 'kpi-pass'}">${diff.p1Before} → ${diff.p1After}</div></div>
      <div class="kpi"><div class="kpi-label">P2 Polish</div><div class="kpi-val kpi-p2">${diff.p2Before} → ${diff.p2After}</div></div>
      <div class="kpi"><div class="kpi-label">Resolved Findings</div><div class="kpi-val kpi-pass">${diff.resolvedFindings.length}</div></div>
      <div class="kpi"><div class="kpi-label">New Regressions</div><div class="kpi-val ${diff.newRegressions.length > 0 ? 'kpi-p0' : 'kpi-pass'}">${diff.newRegressions.length}</div></div>
    </div>

    ${chainDiffSectionHtml}

    <section>
      <h2>Resolved Findings (${diff.resolvedFindings.length})</h2>
      ${resolvedHtml}
    </section>

    <section>
      <h2>Regression Check</h2>
      ${regressionHtml}
    </section>

    <footer class="footer">
      Verified deterministically by <strong>${esc(brand)}</strong> diff engine (zero external telemetry).
    </footer>
    ${lex.renderBank()}
    ${sprites.renderSheet()}
    <div class="sr-only" role="status" aria-live="polite"></div>
  </main>
</body>
</html>`;
}
