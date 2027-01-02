import type { AuditReport } from '../types.js';
import { sanitizeTextForWeldShield } from './sanitization.js';

export const VERIFIED_BADGE_MIN_SCORE = 95;
export const DEFAULT_BADGE_TTL_DAYS = 30;
export const BADGE_EXPIRING_SOON_DAYS = 5;

export type BadgeFreshnessState = 'FRESH' | 'EXPIRING_SOON' | 'EXPIRED';

export interface BadgeFreshnessInfo {
  state: BadgeFreshnessState;
  verifiedDate: string;
  validThrough: string;
  ttlDays: number;
  daysElapsed: number;
  daysRemaining: number;
  summaryLabel: string;
}

export interface BadgeEligibilityResult {
  eligible: boolean;
  score: number;
  status: AuditReport['summary']['status'];
  reason?: string;
}

export interface VerifiedBadgeOptions {
  scorecardUrl?: string;
  label?: string;
  verifiedDate?: string;
  /** Opt-in Living Trust Badge TTL in days (default 30 when livingBadge or asOfDate is provided). */
  ttlDays?: number;
  /** Reference date for computing Living Trust Badge freshness (ISO YYYY-MM-DD or Date). */
  asOfDate?: string | Date;
  /** Explicitly opt into Living Trust Badge TTL stamping inside the static SVG (false/omitted preserves byte-identical legacy SVG). */
  livingBadge?: boolean;
}

export interface VerifiedBadgeBundle {
  svg: string;
  htmlSnippet: string;
  markdownSnippet: string;
  embedMarkdown: string;
  score: number;
  grade: AuditReport['summary']['grade'];
  verifiedDate: string;
  scorecardUrl: string;
  freshness?: BadgeFreshnessInfo;
}

const MAX_LABEL_CHARS = 28;
const DEFAULT_SCORECARD_URL = './scorecard.html';
const DEFAULT_BADGE_LABEL = 'ArcCore · WeldShield';

function escapeXml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function escapeMarkdownAlt(value: string): string {
  return value.replaceAll('[', '\\[').replaceAll(']', '\\]');
}

function truncateText(input: string, maxChars: number): string {
  if (input.length <= maxChars) return input;
  return `${input.slice(0, Math.max(1, maxChars - 1)).trimEnd()}…`;
}

function stripControlChars(input: string): string {
  let out = '';
  for (let i = 0; i < input.length; i++) {
    const code = input.charCodeAt(i);
    if ((code >= 0x00 && code <= 0x1f) || code === 0x7f) {
      out += ' ';
    } else {
      out += input[i]!;
    }
  }
  return out;
}

function normalizeScorecardUrl(rawUrl: string | undefined): string {
  const candidate = (rawUrl ?? DEFAULT_SCORECARD_URL).trim();
  if (!candidate) return DEFAULT_SCORECARD_URL;

  if (/[\u0000-\u001f\u007f\s]/.test(candidate)) {
    throw new Error(`Invalid badge scorecardUrl "${candidate}": whitespace and control characters are not allowed.`);
  }

  // Reject protocol-relative URLs (//example.com) and any unsafe scheme (javascript:, data:, vbscript:, file:, etc.)
  if (candidate.startsWith('//')) {
    throw new Error(`Invalid badge scorecardUrl "${candidate}": protocol-relative URLs are not allowed.`);
  }

  const allowedPrefix =
    candidate.startsWith('https://') ||
    candidate.startsWith('http://') ||
    candidate.startsWith('/') ||
    candidate.startsWith('./') ||
    candidate.startsWith('#');

  if (!allowedPrefix) {
    throw new Error(
      `Invalid badge scorecardUrl "${candidate}": only https://, http://, /, ./, or # URLs are permitted.`
    );
  }

  return candidate;
}

function resolveVerifiedDate(
  explicitDate: string | undefined,
  reportGeneratedAt: string | undefined,
  redactPaths: readonly string[]
): string {
  const raw = (explicitDate ?? reportGeneratedAt ?? '').trim();
  if (/^\d{4}-\d{2}-\d{2}(?:T|$)/.test(raw)) {
    return raw.slice(0, 10);
  }
  if (raw) {
    const cleaned = stripControlChars(
      sanitizeTextForWeldShield(raw, { redactPaths })
    )
      .replace(/\s+/g, ' ')
      .trim();
    if (cleaned) {
      return truncateText(cleaned, 16);
    }
  }
  return new Date().toISOString().slice(0, 10);
}

function resolveBadgeLabel(
  rawLabel: string | undefined,
  redactPaths: readonly string[]
): string {
  const base = rawLabel && rawLabel.trim().length > 0 ? rawLabel.trim() : DEFAULT_BADGE_LABEL;
  const sanitized = stripControlChars(
    sanitizeTextForWeldShield(base, { redactPaths })
  )
    .replace(/\s+/g, ' ')
    .trim();
  const safe = sanitized || DEFAULT_BADGE_LABEL;
  return truncateText(safe, MAX_LABEL_CHARS);
}

function parseIsoUtcDayMs(dateStr: string): number {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(dateStr.trim());
  if (!m) return Date.UTC(2026, 0, 1);
  return Date.UTC(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
}

function formatUtcDayIso(ms: number): string {
  return new Date(ms).toISOString().slice(0, 10);
}

/**
 * Computes deterministic Living Trust Badge freshness (`FRESH` | `EXPIRING_SOON` | `EXPIRED`)
 * for static SVG stamping (`Verified YYYY-MM-DD · Valid thru YYYY-MM-DD`) and live UI pills.
 */
export function computeBadgeFreshness(
  verifiedDate: string,
  opts?: { ttlDays?: number; asOfDate?: string | Date }
): BadgeFreshnessInfo {
  const ttlDays =
    typeof opts?.ttlDays === 'number' && Number.isFinite(opts.ttlDays) && opts.ttlDays >= 1
      ? Math.floor(opts.ttlDays)
      : DEFAULT_BADGE_TTL_DAYS;
  const verifiedDayIso = /^\d{4}-\d{2}-\d{2}/.test(verifiedDate.trim())
    ? verifiedDate.trim().slice(0, 10)
    : new Date().toISOString().slice(0, 10);
  const verifiedMs = parseIsoUtcDayMs(verifiedDayIso);
  const validThroughMs = verifiedMs + ttlDays * 86_400_000;
  const validThrough = formatUtcDayIso(validThroughMs);

  const asOfIso =
    opts?.asOfDate instanceof Date
      ? opts.asOfDate.toISOString().slice(0, 10)
      : typeof opts?.asOfDate === 'string' && /^\d{4}-\d{2}-\d{2}/.test(opts.asOfDate.trim())
        ? opts.asOfDate.trim().slice(0, 10)
        : new Date().toISOString().slice(0, 10);
  const asOfMs = parseIsoUtcDayMs(asOfIso);

  const daysElapsed = Math.max(0, Math.floor((asOfMs - verifiedMs) / 86_400_000));
  const daysRemaining = Math.floor((validThroughMs - asOfMs) / 86_400_000);

  let state: BadgeFreshnessState = 'FRESH';
  if (daysRemaining < 0) {
    state = 'EXPIRED';
  } else if (daysRemaining <= BADGE_EXPIRING_SOON_DAYS) {
    state = 'EXPIRING_SOON';
  }

  let summaryLabel: string;
  if (state === 'EXPIRED') {
    const overdue = Math.abs(daysRemaining);
    summaryLabel = `Verification expired ${overdue} day${overdue === 1 ? '' : 's'} ago · Re-run WeldGate`;
  } else if (daysElapsed === 0) {
    summaryLabel = `Verified today · ${daysRemaining} day${daysRemaining === 1 ? '' : 's'} left`;
  } else {
    summaryLabel = `Verified ${daysElapsed} day${daysElapsed === 1 ? '' : 's'} ago · ${daysRemaining} day${daysRemaining === 1 ? '' : 's'} left`;
  }

  return {
    state,
    verifiedDate: verifiedDayIso,
    validThrough,
    ttlDays,
    daysElapsed,
    daysRemaining,
    summaryLabel
  };
}

export function checkBadgeEligibility(report: AuditReport): BadgeEligibilityResult {
  const { score, status, p0Count, p1Count } = report.summary;
  const activeBlockingChains = (report.compoundChains ?? []).filter(
    (c) =>
      c.fusionKind !== 'corroborated-root-cause' &&
      (c.liveProof?.verified === true ||
        ((c.severity === 'P0' || c.severity === 'P1') && c.confidence !== 'HYPOTHESIS'))
  );
  const blockingChainCount =
    activeBlockingChains.length > 0
      ? activeBlockingChains.length
      : report.summary.chainZeroStatus === 'BLOCKED'
        ? Math.max(1, report.summary.p0ChainCount ?? 0)
        : 0;

  const scopeBlocked =
    report.scopeCoverage?.tier === 'PARTIAL_STACK_OUT_OF_LANE' ||
    report.scopeCoverage?.badgeEligibleByScope === false;
  const unverifiedSurface =
    report.summary.unverifiedSurface === true ||
    report.summary.totalChecksEvaluated <= 0 ||
    (report.coverageWarnings ?? []).some((w) => w.code === 'UNVERIFIED_SURFACE') ||
    (report.telemetrySummary !== undefined &&
      report.telemetrySummary.scannedFiles <= 0 &&
      (report.telemetrySummary.routesProbed ?? 0) <= 0);

  // A "Verified Clean" badge implies the shipped surface was exercised, not just the source tree.
  // Withhold it when no live URL / static build was targeted, or when every live auditor skipped
  // (e.g. browser automation unavailable) so a repo-only run cannot print a full-stack claim.
  const liveResults = (report.results ?? []).filter((r) => r.scope === 'url');
  const liveAuditorsExecuted = liveResults.filter(
    (r) => (r.status === 'PASS' || r.status === 'FAIL') && r.checksEvaluated > 0
  ).length;
  const hasLiveTarget = Boolean(report.target.url || report.target.staticDir);
  const liveSurfaceUnaudited = !hasLiveTarget || liveAuditorsExecuted === 0;

  const eligible =
    score >= VERIFIED_BADGE_MIN_SCORE &&
    status === 'PASS' &&
    p0Count === 0 &&
    p1Count === 0 &&
    blockingChainCount === 0 &&
    !scopeBlocked &&
    !unverifiedSurface &&
    !liveSurfaceUnaudited;

  if (eligible) {
    return { eligible: true, score, status };
  }

  const reasons: string[] = [];
  if (unverifiedSurface) {
    reasons.push(
      'scan surface is empty or unverified (0 supported files/routes/checks evaluated; Verified Clean badge withheld)'
    );
  }
  if (liveSurfaceUnaudited) {
    const skipped = report.summary.auditorsSkipped;
    const total = report.summary.auditorsRun;
    reasons.push(
      hasLiveTarget
        ? liveResults.length === 0
          ? `no live URL/static-build auditors executed with checksEvaluated > 0, so the shipped surface was not exercised (${skipped} of ${total} auditors skipped)`
          : `all ${liveResults.length} live URL/static-build auditors skipped or evaluated 0 checks, so the shipped surface was not exercised (${skipped} of ${total} auditors skipped)`
        : `no live URL or static build was audited (source-only run; ${skipped} of ${total} auditors skipped) — re-run check:release with --url <url> or --dir <build-dir>`
    );
  }
  if (scopeBlocked) {
    reasons.push(
      'repository is classified as PARTIAL_STACK_OUT_OF_LANE (Universal Checks only; unqualified full-stack Verified Clean badge withheld)'
    );
  }
  if (score < VERIFIED_BADGE_MIN_SCORE) {
    reasons.push(`score ${score}/100 is below the ${VERIFIED_BADGE_MIN_SCORE}-100/100 threshold`);
  }
  if (status !== 'PASS') {
    reasons.push(`status is ${status} (must be PASS)`);
  }
  if (p0Count > 0) {
    reasons.push(`${p0Count} P0 blocker${p0Count === 1 ? '' : 's'} remain`);
  }
  if (p1Count > 0) {
    reasons.push(`${p1Count} P1 high-severity finding${p1Count === 1 ? '' : 's'} remain`);
  }
  if (blockingChainCount > 0) {
    const names = activeBlockingChains
      .map((c) => c.megaAuditorName || c.title)
      .slice(0, 3)
      .join(', ');
    reasons.push(
      `${blockingChainCount} active compound exploit chain${blockingChainCount === 1 ? '' : 's'} remain${names ? ` (${names})` : ''}`
    );
  }

  return {
    eligible: false,
    score,
    status,
    reason: `Verified Clean badge requires ${VERIFIED_BADGE_MIN_SCORE}-100/100 PASS with 0 P0, 0 P1, Chain-Zero (0 active exploit chains), and an audited live URL or static build (actual: ${score}/100 ${status}, P0: ${p0Count}, P1: ${p1Count}, Chains: ${blockingChainCount} — ${reasons.join('; ')}).`
  };
}

export function renderVerifiedBadge(
  report: AuditReport,
  opts: VerifiedBadgeOptions = {}
): VerifiedBadgeBundle {
  const eligibility = checkBadgeEligibility(report);
  if (!eligibility.eligible) {
    throw new Error(eligibility.reason ?? 'Report is not eligible for the Verified Clean by ProdWeld badge.');
  }

  const redactPaths = [
    ...(report.target.repoPath ? [report.target.repoPath] : []),
    ...(report.target.staticDir ? [report.target.staticDir] : [])
  ];

  const scorecardUrl = normalizeScorecardUrl(opts.scorecardUrl);
  const label = resolveBadgeLabel(opts.label, redactPaths);
  const verifiedDate = resolveVerifiedDate(opts.verifiedDate, report.generatedAt, redactPaths);

  const useLivingTtl =
    opts.livingBadge === true || opts.ttlDays !== undefined || opts.asOfDate !== undefined;
  const freshness = useLivingTtl
    ? computeBadgeFreshness(verifiedDate, { ttlDays: opts.ttlDays, asOfDate: opts.asOfDate })
    : undefined;

  const score = report.summary.score;
  const grade = report.summary.grade;
  const scoreText = `${score}/100`;
  const gradeText = `GRADE ${grade}`;
  const subtitleText = freshness
    ? freshness.state === 'EXPIRED'
      ? `Expired · Valid thru ${freshness.validThrough} — Re-Run WeldGate`
      : `Verified ${freshness.verifiedDate} · Valid thru ${freshness.validThrough}`
    : `${label} · ${verifiedDate}`;
  const ariaLabel = freshness
    ? freshness.state === 'EXPIRED'
      ? `Verification Expired — Re-Run WeldGate — ${label} — Verified ${freshness.verifiedDate} — Valid thru ${freshness.validThrough}`
      : `Verified Clean by ProdWeld — ${label} — ${scoreText} ${gradeText} — Verified ${freshness.verifiedDate} · Valid thru ${freshness.validThrough} (${freshness.ttlDays}d TTL)`
    : `Verified Clean by ProdWeld — ${label} — ${scoreText} ${gradeText} — ${verifiedDate}`;

  const escAria = escapeXml(ariaLabel);
  const escSubtitle = escapeXml(subtitleText);
  const escScoreText = escapeXml(scoreText);
  const escGradeText = escapeXml(gradeText);
  const escUrl = escapeXml(scorecardUrl);
  const escAlt = escapeXml(`Verified Clean by ProdWeld (${scoreText}, Grade ${grade})`);
  const mdAlt = escapeMarkdownAlt(`Verified Clean by ProdWeld (${scoreText}, Grade ${grade})`);

  const scopeLine =
    report.scopeCoverage !== undefined
      ? `- **Verified Scope:** ${report.scopeCoverage.badgeScopeLabel}`
      : null;

  const baseTitle =
    report.scopeCoverage?.tier === 'EDGE_URL_ONLY'
      ? 'EDGE VERIFIED BY PRODWELD'
      : 'VERIFIED CLEAN BY PRODWELD';
  const badgeTitle =
    freshness?.state === 'EXPIRED' ? 'VERIFICATION EXPIRED — RE-RUN WELDGATE' : baseTitle;
  const accentStroke =
    freshness?.state === 'EXPIRED'
      ? '#a3b1c6'
      : freshness?.state === 'EXPIRING_SOON'
        ? '#eab308'
        : '#22c55e';

  const svg = [
    `<svg xmlns="http://www.w3.org/2000/svg" width="380" height="68" viewBox="0 0 380 68" role="img" aria-label="${escAria}">`,
    `  <title>${escAria}</title>`,
    `  <rect x="0" y="0" width="380" height="68" rx="10" fill="#090b0f"/>`,
    `  <rect x="3" y="3" width="374" height="62" rx="8" fill="#151a23" stroke="#232c3b" stroke-width="1"/>`,
    `  <rect x="3" y="13" width="4" height="42" rx="2" fill="#ff6b2b"/>`,
    `  <g transform="translate(18, 17)">`,
    `    <path d="M16 1L3 6.2V16.2C3 24.4 8.5 30.8 16 33.4C23.5 30.8 29 24.4 29 16.2V6.2L16 1Z" fill="#10141b" stroke="#ff6b2b" stroke-width="1.8" stroke-linejoin="round"/>`,
    `    <path d="M10.4 17.2L14.2 21L22.2 12.6" fill="none" stroke="${accentStroke}" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"/>`,
    `  </g>`,
    `  <text x="60" y="29" fill="#f3f5f8" font-family="system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif" font-size="10.5" font-weight="700" letter-spacing="0.4">${badgeTitle}</text>`,
    `  <text x="60" y="47" fill="#a3b1c6" font-family="system-ui,-apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif" font-size="9.2" font-weight="500">${escSubtitle}</text>`,
    `  <rect x="286" y="13" width="80" height="42" rx="6" fill="#10141b" stroke="${accentStroke}" stroke-width="1.2"/>`,
    `  <text x="326" y="32" text-anchor="middle" fill="${accentStroke}" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="14" font-weight="700">${escScoreText}</text>`,
    `  <text x="326" y="47" text-anchor="middle" fill="#f3f5f8" font-family="ui-monospace,SFMono-Regular,Menlo,Consolas,monospace" font-size="9" font-weight="600" letter-spacing="0.6">${escGradeText}</text>`,
    `</svg>`
  ].join('\n');

  const isHttp = scorecardUrl.startsWith('https://') || scorecardUrl.startsWith('http://');
  const linkAttrs = isHttp
    ? `href="${escUrl}" target="_blank" rel="noopener noreferrer"`
    : `href="${escUrl}"`;

  const htmlSnippet = `<a ${linkAttrs}><img src="./verified-badge.svg" alt="${escAlt}" width="380" height="68" /></a>`;
  const markdownSnippet = `[![${mdAlt}](./verified-badge.svg)](${scorecardUrl})`;

  const embedMarkdown = [
    '# Verified Clean by ProdWeld — Badge Embed Guide',
    '',
    `- **Target:** ${label}`,
    `- **Verified Score:** ${scoreText} (Grade ${grade}, PASS)`,
    ...(scopeLine ? [scopeLine] : []),
    `- **Verified Date:** ${verifiedDate}`,
    ...(freshness ? [`- **Valid Through (${freshness.ttlDays}d TTL):** ${freshness.validThrough} (${freshness.state})`] : []),
    `- **Scorecard Link:** \`${scorecardUrl}\``,
    '',
    '## HTML Snippet',
    '',
    '```html',
    htmlSnippet,
    '```',
    '',
    '## Markdown Snippet',
    '',
    '```markdown',
    markdownSnippet,
    '```',
    '',
    '## Issuance Threshold',
    '',
    `The **Verified Clean by ProdWeld** badge is strictly issued only for audits scoring **${VERIFIED_BADGE_MIN_SCORE}-100/100 PASS** with **0 P0 blockers**, **0 P1 high-severity findings**, **Chain-Zero (0 active exploit chains)**, and an **audited live URL or static build** (source-only runs never receive it).`,
    `This run: ${report.summary.auditorsRun - report.summary.auditorsSkipped} of ${report.summary.auditorsRun} auditors executed (${report.summary.auditorsSkipped} skipped as not applicable or not configured). See the scorecard for per-auditor skip reasons.`,
    'This badge reflects automated engineering pre-checks generated with ArcCore and WeldShield at the verified date above; it does not constitute formal legal or regulatory attestation.',
    ''
  ].join('\n');

  return {
    svg,
    htmlSnippet,
    markdownSnippet,
    embedMarkdown,
    score,
    grade,
    verifiedDate,
    scorecardUrl,
    ...(freshness ? { freshness } : {})
  };
}
