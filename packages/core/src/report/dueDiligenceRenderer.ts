import type { AuditFinding, AuditReport, FindingSeverity } from '../types.js';
import { summarizeCompliance } from './complianceMap.js';
import {
  applyWeldShieldPublicTransform,
  mapAuditorIdToProprietaryName,
  sanitizeTextForWeldShield
} from './sanitization.js';

export type DueDiligenceVerdictLevel = 'PROCEED' | 'RE-PRICE' | 'WALK AWAY';

export interface DueDiligenceVerdict {
  level: DueDiligenceVerdictLevel;
  headline: string;
  rationale: string;
  escrowAction: string;
}

export interface DueDiligenceRenderOptions {
  clientName?: string;
  targetUrl?: string;
  dateIso?: string;
  redactPaths?: readonly string[];
}

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
};

function esc(value: string | undefined): string {
  return (value ?? '')
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function renderBrandMark(): string {
  return `<svg width="36" height="36" viewBox="0 0 32 32" fill="none" xmlns="http://www.w3.org/2000/svg" aria-hidden="true">
  <rect x="1" y="1" width="30" height="30" rx="5" fill="#151a23" stroke="#232c3b" stroke-width="1.5"/>
  <path d="M7 10h6v12H7v-3h3v-6H7v-3zM25 10h-6v12h6v-3h-3v-6h3v-3z" fill="#f3f5f8"/>
  <path d="M16 8v16" stroke="#ff6b2b" stroke-width="3" stroke-linecap="round"/>
  <circle cx="16" cy="16" r="2.5" fill="#ff6b2b"/>
</svg>`;
}

export function computeDueDiligenceVerdict(report: AuditReport): DueDiligenceVerdict {
  const { score, p0Count, p1Count } = report.summary;

  if (p0Count >= 2 || score < 55) {
    return {
      level: 'WALK AWAY',
      headline: 'Material P0 Risk — Pause Escrow Release',
      rationale: `Detected ${p0Count} critical P0 blocker${p0Count === 1 ? '' : 's'} and a ${score}/100 hardening score. Remediation requires structural rework before assuming customer, payment, or credential liability.`,
      escrowAction: 'Hold acquisition close or require seller to remediate all P0 blockers and pass a clean re-verification before escrow release.'
    };
  }

  if (p0Count === 1 || p1Count >= 2 || score < 80) {
    return {
      level: 'RE-PRICE',
      headline: 'Remediation Required — Adjust Valuation or Holdback',
      rationale: `Detected ${p0Count} P0 blocker${p0Count === 1 ? '' : 's'} and ${p1Count} P1 high-priority issue${p1Count === 1 ? '' : 's'} at ${score}/100. The asset is salvageable with bounded engineering hardening post-close.`,
      escrowAction: 'Negotiate a seller remediation holdback or closing price discount covering the prioritized engineering scope prior to transfer.'
    };
  }

  return {
    level: 'PROCEED',
    headline: 'Clean Engineering Baseline — Low Acquisition Risk',
    rationale: `Scored ${score}/100 with 0 P0 blockers and ${p1Count} P1 issue${p1Count === 1 ? '' : 's'}. Automated security, billing, access-control, and live-surface checks show strong launch hygiene.`,
    escrowAction: 'Proceed through standard escrow with a routine credential rotation checklist upon ownership transfer.'
  };
}

function verdictClass(level: DueDiligenceVerdictLevel): string {
  switch (level) {
    case 'PROCEED':
      return 'verdict-proceed';
    case 'RE-PRICE':
      return 'verdict-reprice';
    default:
      return 'verdict-walk';
  }
}

function formatLocation(f: AuditFinding): string {
  if (f.filePath) return f.line ? `${f.filePath}:${f.line}` : f.filePath;
  if (f.url) return f.viewport ? `${f.url} @ ${f.viewport}` : f.url;
  return 'surface-wide';
}

const VERDICT_CSS = `
  @page {
    size: letter;
    margin: 0.4in;
  }
  * { box-sizing: border-box; }
  body {
    margin: 0;
    padding: 0;
    font-family: "Inter", "Segoe UI", system-ui, -apple-system, sans-serif;
    font-size: 9.2pt;
    line-height: 1.42;
    color: #0f172a;
    background: #ffffff;
  }
  .sheet {
    max-width: 7.7in;
    margin: 0 auto;
    padding: 0 0 8px;
  }
  .page-break {
    page-break-before: always;
    break-before: page;
  }
  .hero {
    background: #090b0f;
    color: #f3f5f8;
    border: 1px solid #232c3b;
    border-top: 3px solid #ff6b2b;
    border-radius: 8px;
    padding: 16px 20px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    gap: 16px;
    margin-bottom: 14px;
  }
  .hero-left {
    display: flex;
    align-items: center;
    gap: 12px;
  }
  .eyebrow {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 7pt;
    font-weight: 700;
    text-transform: uppercase;
    letter-spacing: 0.1em;
    color: #ff8652;
    margin-bottom: 2px;
  }
  .hero-title {
    margin: 0;
    font-size: 14.5pt;
    font-weight: 700;
    letter-spacing: -0.02em;
  }
  .hero-sub {
    margin: 2px 0 0;
    font-size: 8pt;
    color: #a3b1c6;
  }
  .verdict-chip {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 11pt;
    font-weight: 800;
    letter-spacing: 0.08em;
    padding: 9px 14px;
    border-radius: 6px;
    border: 1.5px solid #232c3b;
    white-space: nowrap;
  }
  .verdict-proceed {
    background: #052e16;
    color: #4ade80;
    border-color: #22c55e;
  }
  .verdict-reprice {
    background: #451a03;
    color: #fbbf24;
    border-color: #f59e0b;
  }
  .verdict-walk {
    background: #450a0a;
    color: #f87171;
    border-color: #ef4444;
  }
  .kpi-grid {
    display: grid;
    grid-template-columns: repeat(5, 1fr);
    gap: 8px;
    margin-bottom: 14px;
  }
  .kpi {
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-radius: 6px;
    padding: 8px 10px;
  }
  .kpi-label {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 6.8pt;
    text-transform: uppercase;
    letter-spacing: 0.06em;
    color: #475569;
  }
  .kpi-val {
    font-size: 14pt;
    font-weight: 800;
    color: #0f172a;
    margin-top: 2px;
  }
  .kpi-val.p0 { color: #b91c1c; }
  .kpi-val.p1 { color: #b45309; }
  .callout {
    background: #f8fafc;
    border: 1px solid #cbd5e1;
    border-left: 4px solid #ff6b2b;
    border-radius: 6px;
    padding: 10px 14px;
    margin-bottom: 14px;
  }
  .callout h2 {
    margin: 0 0 4px;
    font-size: 10.5pt;
    color: #090b0f;
  }
  .callout p {
    margin: 3px 0;
    color: #1e293b;
  }
  h2.section-title {
    font-size: 10.5pt;
    font-weight: 700;
    color: #090b0f;
    margin: 12px 0 6px;
    padding-bottom: 3px;
    border-bottom: 2px solid #ff6b2b;
  }
  table {
    width: 100%;
    border-collapse: collapse;
    margin: 6px 0 12px;
    font-size: 8.2pt;
  }
  th, td {
    border: 1px solid #cbd5e1;
    padding: 5px 7px;
    text-align: left;
    vertical-align: top;
  }
  th {
    background: #151a23;
    color: #f3f5f8;
    font-weight: 700;
    font-size: 7.3pt;
    text-transform: uppercase;
    letter-spacing: 0.04em;
  }
  tr:nth-child(even) td { background: #f8fafc; }
  .col-sev { width: 8%; }
  .col-finding { width: 30%; }
  .col-impact { width: 32%; }
  .col-fix { width: 30%; }
  .pill {
    display: inline-block;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 6.8pt;
    font-weight: 700;
    padding: 1px 6px;
    border-radius: 4px;
    white-space: nowrap;
  }
  .pill-p0 { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
  .pill-p1 { background: #fffbeb; color: #92400e; border: 1px solid #fde68a; }
  .pill-p2 { background: #eff6ff; color: #1d4ed8; border: 1px solid #bfdbfe; }
  .pill-pass { background: #f0fdf4; color: #166534; border: 1px solid #86efac; }
  .pill-fail { background: #fef2f2; color: #b91c1c; border: 1px solid #fecaca; }
  .pill-na { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
  .pill-attest { background: #fef3c7; color: #92400e; border: 1px solid #fcd34d; }
  .pill-skip { background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1; }
  .scope-note { display: block; font-size: 7.2pt; color: #475569; margin-top: 2px; }
  code {
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 7.5pt;
    background: #f1f5f9;
    padding: 0.5px 3px;
    border-radius: 3px;
  }
  .credit-box {
    background: #090b0f;
    color: #f3f5f8;
    border: 1px solid #232c3b;
    border-left: 4px solid #22c55e;
    border-radius: 6px;
    padding: 10px 14px;
    margin: 12px 0;
  }
  .credit-box strong { color: #4ade80; }
  .disclaimer {
    margin-top: 14px;
    padding-top: 8px;
    border-top: 1px solid #cbd5e1;
    font-size: 7.4pt;
    color: #475569;
  }
  .footer-meta {
    display: flex;
    justify-content: space-between;
    font-family: ui-monospace, SFMono-Regular, Consolas, monospace;
    font-size: 7pt;
    color: #64748b;
    margin-top: 6px;
  }
`;

export function renderDueDiligenceExecutiveVerdictHtml(
  report: AuditReport,
  opts: DueDiligenceRenderOptions = {}
): string {
  const safeReport = applyWeldShieldPublicTransform(report, {
    redactPaths: opts.redactPaths
  });
  const verdict = computeDueDiligenceVerdict(safeReport);
  const clientName = sanitizeTextForWeldShield(opts.clientName ?? safeReport.target.label, {
    redactPaths: opts.redactPaths
  });
  const targetDisplay = sanitizeTextForWeldShield(
    opts.targetUrl ?? safeReport.target.url ?? safeReport.target.label,
    { redactPaths: opts.redactPaths }
  );
  const dateIso =
    opts.dateIso ??
    (/^\d{4}-\d{2}-\d{2}/.test(safeReport.generatedAt)
      ? safeReport.generatedAt.slice(0, 10)
      : new Date().toISOString().slice(0, 10));

  const sortedTopFindings = [...safeReport.findings]
    .sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity])
    .slice(0, 6);

  const dealBreakerRows =
    sortedTopFindings.length === 0
      ? `<tr><td colspan="4">No open P0, P1, or P2 findings detected across evaluated surfaces.</td></tr>`
      : sortedTopFindings
          .map((f) => {
            const pillCls = f.severity === 'P0' ? 'pill-p0' : f.severity === 'P1' ? 'pill-p1' : 'pill-p2';
            const ownerName = mapAuditorIdToProprietaryName(f.auditorId);
            return `<tr>
  <td><span class="pill ${pillCls}">${esc(f.severity)}</span></td>
  <td><strong>${esc(f.title)}</strong><br/><code>${esc(ownerName)}</code> · <code>${esc(formatLocation(f))}</code></td>
  <td>${esc(f.detail)}</td>
  <td>${esc(f.recommendation)}</td>
</tr>`;
          })
          .join('\n');

  const complianceRows = summarizeCompliance(safeReport)
    .map((row) => {
      const pillCls =
        row.status === 'PASS'
          ? 'pill-pass'
          : row.status === 'GAP_DETECTED'
            ? 'pill-fail'
            : row.status === 'NOT_APPLICABLE'
              ? 'pill-na'
              : row.status === 'MANUAL_ATTESTATION_REQUIRED'
                ? 'pill-attest'
                : 'pill-skip';
      const noteHtml = row.scopeReason ? `<span class="scope-note">${esc(row.scopeReason)}</span>` : '';
      return `<tr>
  <td><strong>${esc(row.framework)}</strong>${noteHtml}</td>
  <td>${row.controlsChecked}</td>
  <td>${row.controlsClean}</td>
  <td>${row.openFindings}</td>
  <td><span class="pill ${pillCls}">${esc(row.status)}</span></td>
</tr>`;
    })
    .join('\n');

  const skippedControls = safeReport.bugClassCoverage.filter((c) => c.status === 'SKIPPED');
  const skippedSection =
    skippedControls.length === 0
      ? `<p>All declared automated checks for this target executed without skipped controls.</p>`
      : `<p>The following <strong>${skippedControls.length}</strong> automated check${skippedControls.length === 1 ? ' was' : 's were'} not executed on this pass and should be verified manually or with credentials/online access before closing:</p>
<table>
  <thead><tr><th>Control Area</th><th>Auditor</th><th>Scope</th><th>Status</th></tr></thead>
  <tbody>
    ${skippedControls
      .slice(0, 10)
      .map(
        (c) => `<tr><td><code>${esc(c.bugClass)}</code></td><td>${esc(mapAuditorIdToProprietaryName(c.auditorId))}</td><td>${esc(c.scope)}</td><td><span class="pill pill-skip">SKIPPED</span></td></tr>`
      )
      .join('\n')}
  </tbody>
</table>`;

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>ProdWeld Technical Due Diligence — Executive Verdict (${esc(clientName)})</title>
  <style>${VERDICT_CSS}</style>
</head>
<body>
  <section class="sheet">
    <header class="hero">
      <div class="hero-left">
        ${renderBrandMark()}
        <div>
          <div class="eyebrow">ProdWeld // Technical Due Diligence</div>
          <h1 class="hero-title">Executive Verdict — ${esc(clientName)}</h1>
          <p class="hero-sub">Target: ${esc(targetDisplay)} · Date: ${esc(dateIso)} · WeldShield Redacted</p>
        </div>
      </div>
      <div class="verdict-chip ${verdictClass(verdict.level)}">${esc(verdict.level)}</div>
    </header>

    <div class="kpi-grid">
      <div class="kpi"><div class="kpi-label">Score</div><div class="kpi-val">${safeReport.summary.score}/100</div></div>
      <div class="kpi"><div class="kpi-label">Grade</div><div class="kpi-val">${esc(safeReport.summary.grade)}</div></div>
      <div class="kpi"><div class="kpi-label">P0 Critical</div><div class="kpi-val p0">${safeReport.summary.p0Count}</div></div>
      <div class="kpi"><div class="kpi-label">P1 High</div><div class="kpi-val p1">${safeReport.summary.p1Count}</div></div>
      <div class="kpi"><div class="kpi-label">Checks Run</div><div class="kpi-val">${safeReport.summary.totalChecksEvaluated}</div></div>
    </div>

    <div class="callout">
      <h2>${esc(verdict.headline)}</h2>
      <p><strong>Rationale:</strong> ${esc(verdict.rationale)}</p>
      <p><strong>Recommended Escrow Action:</strong> ${esc(verdict.escrowAction)}</p>
    </div>

    <h2 class="section-title">Top Deal-Breakers &amp; Material Findings</h2>
    <table>
      <thead>
        <tr>
          <th class="col-sev">Sev</th>
          <th class="col-finding">Finding &amp; Component</th>
          <th class="col-impact">Risk Impact</th>
          <th class="col-fix">Required Fix</th>
        </tr>
      </thead>
      <tbody>
        ${dealBreakerRows}
      </tbody>
    </table>

    <div class="footer-meta">
      <span>ProdWeld Executive Verdict · Page 1 of 2</span>
      <span>WeldShield Zero-Leak Mode (${safeReport.summary.auditorsRun} auditors evaluated)</span>
    </div>
  </section>

  <section class="sheet page-break">
    <header class="hero">
      <div class="hero-left">
        ${renderBrandMark()}
        <div>
          <div class="eyebrow">ProdWeld // Risk Posture &amp; Escrow Readiness</div>
          <h1 class="hero-title">Control Summary &amp; Post-Close Path</h1>
          <p class="hero-sub">${esc(clientName)} · Automated Engineering Signals (WeldShield Redacted)</p>
        </div>
      </div>
      <div class="verdict-chip ${verdictClass(verdict.level)}">${esc(verdict.level)}</div>
    </header>

    <h2 class="section-title">Domain &amp; Standards Pre-Check Posture</h2>
    <table>
      <thead>
        <tr>
          <th>Framework / Signal Group</th>
          <th>Controls Checked</th>
          <th>Clean</th>
          <th>Open Findings</th>
          <th>Status</th>
        </tr>
      </thead>
      <tbody>
        ${complianceRows}
      </tbody>
    </table>

    <h2 class="section-title">Unverified / Skipped Control Gaps</h2>
    ${skippedSection}

    <div class="credit-box">
      <strong>Post-Close Remediation Credit ($250):</strong> Your $750 Micro-SaaS Technical Due Diligence engagement includes a <strong>$250 credit</strong> applied toward a post-close <strong>Full Rescue + Compliance Pack ($1,250)</strong> booked within 30 days of delivery.
    </div>

    <h2 class="section-title">Buyer Ownership-Transfer Checklist</h2>
    <table>
      <thead>
        <tr><th>Step</th><th>Action Before Finalizing Transfer</th></tr>
      </thead>
      <tbody>
        <tr><td><strong>1. Credentials</strong></td><td>Rotate all API keys, payment webhook secrets, database passwords, and signing tokens upon transfer — especially any items flagged in repository or commit-history checks.</td></tr>
        <tr><td><strong>2. Billing &amp; Legal</strong></td><td>Confirm Stripe/payment account ownership, active webhook endpoints, live <code>/terms</code> &amp; <code>/privacy</code> pages, and refund disclosures.</td></tr>
        <tr><td><strong>3. Access Control</strong></td><td>Remove former collaborator accounts, verify MFA on cloud/DNS/GitHub accounts, and install continuous pre-deploy gates.</td></tr>
      </tbody>
    </table>

    <div class="disclaimer">
      <strong>Non-Attestation Disclaimer:</strong> OWASP Top 10, SOC 2, GDPR Art. 32, WCAG 2.2 AA, and Pre-Stripe Launch Readiness labels represent <strong>automated engineering pre-check signals only</strong> and do not constitute formal attestation, SOC 2/ISO certification, or legal or valuation due diligence advice. File paths and internal component names are redacted with <code>WeldShield</code> <code>PW-*</code> codes.
    </div>

    <div class="footer-meta">
      <span>ProdWeld Executive Verdict · Page 2 of 2</span>
      <span>https://prodweld.com/ · hello@prodweld.com</span>
    </div>
  </section>
</body>
</html>
`;
}
