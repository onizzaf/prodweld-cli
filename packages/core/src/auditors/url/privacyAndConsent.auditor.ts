import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const AUDITOR_ID = 'privacy-consent';
const BUG_PRE_CONSENT = 'pre-consent-tracker-firing';
const BUG_PII_URL = 'pii-in-url-query-string';
const BUG_COOKIE_TRAP = 'uncloseable-modal-or-cookie-trap';

const TRACKER_RE =
  /(?:google-analytics\.com\/g\/collect|googletagmanager\.com\/gtag|connect\.facebook\.net|doubleclick\.net|analytics\.tiktok\.com|bat\.bing\.com|px\.ads\.linkedin\.com)/i;
const SENSITIVE_QUERY_KEY_RE =
  /(?:^|[?&])(?:email|e-mail|password|passwd|ssn|social_security|token|access_token|api_key|apikey|secret|phone)=([^&#]{3,})/i;
const RAW_EMAIL_IN_QUERY_RE = /[?&][^=]+=[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/i;

interface ConsentProbePayload {
  hasConsentBanner: boolean;
  hasUncloseableOverlay: boolean;
  overlayEvidence: string;
}

const CONSENT_PROBE_SCRIPT = `(() => {
  const bodyText = (document.body?.innerText || '').toLowerCase();
  const hasConsentBanner = /cookie\\s+(?:consent|preferences|settings|policy)|we use cookies/.test(bodyText);
  const vh = window.innerHeight || 800;
  const vw = window.innerWidth || 1280;
  const nodes = [...document.querySelectorAll('div, section, aside, dialog, [role="dialog"], [aria-modal="true"]')];
  let hasUncloseableOverlay = false;
  let overlayEvidence = '';

  for (const el of nodes) {
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') <= 0.05) continue;
    const isModalLike = st.position === 'fixed' || el.matches('dialog, [role="dialog"], [aria-modal="true"]');
    if (!isModalLike) continue;
    const z = Number.parseInt(st.zIndex || '0', 10);
    if (z < 10 && !el.matches('dialog, [role="dialog"], [aria-modal="true"]')) continue;
    const r = el.getBoundingClientRect();
    const coverage = (r.width * r.height) / Math.max(1, vw * vh);
    if (coverage < 0.35) continue;
    const hasActionBtn = Boolean(
      el.querySelector('button, [role="button"], a[href], input[type="button"], input[type="submit"]')
    );
    if (!hasActionBtn) {
      hasUncloseableOverlay = true;
      overlayEvidence = 'fixed overlay covers ' + Math.round(coverage * 100) + '% of viewport with zero dismiss/action buttons';
      break;
    }
  }

  return { hasConsentBanner, hasUncloseableOverlay, overlayEvidence };
})()`;

export const auditor: ProdWeldUrlAuditor = {
  id: AUDITOR_ID,
  scope: 'url',
  tier: 'release',
  displayName: 'WeldConsent — Privacy, Consent & PII-in-URL Auditor',
  description:
    'Detects ad/analytics trackers firing before consent, PII or secrets leaked inside URL query strings, and uncloseable modal/cookie traps.',
  bugClasses: [BUG_PRE_CONSENT, BUG_PII_URL, BUG_COOKIE_TRAP],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    const probe = await ctx.page.evaluate<ConsentProbePayload>(CONSENT_PROBE_SCRIPT);

    // 1. Pre-consent tracker firing
    const trackerHits = ctx.telemetry.networkRecords
      .map((n) => n.url)
      .filter((u) => TRACKER_RE.test(u) && !/gcs=G100\b/i.test(u));
    if (trackerHits.length > 0 && probe.hasConsentBanner) {
      findings.push({
        id: BUG_PRE_CONSENT,
        auditorId: AUDITOR_ID,
        bugClass: BUG_PRE_CONSENT,
        severity: 'P1',
        title: `Advertising/analytics tracker fired before consent (${trackerHits.length} request(s))`,
        detail:
          'Third-party tracking requests fired on initial guest load while a cookie consent banner was still awaiting user choice (GDPR Art. 6/7 risk).',
        evidence: trackerHits[0]!.slice(0, 140),
        url: ctx.url,
        recommendation:
          'Gate non-essential analytics/ad pixels strictly behind explicit opt-in consent (or enable Consent Mode default denied).'
      });
    }

    // 2. PII or secrets in URL query string
    const urlsToInspect = [ctx.url, ctx.telemetry.finalUrl, ...ctx.telemetry.networkRecords.map((n) => n.url)];
    for (const candidate of urlsToInspect) {
      const qIdx = candidate.indexOf('?');
      if (qIdx === -1) continue;
      const query = candidate.slice(qIdx);
      const keyHit = SENSITIVE_QUERY_KEY_RE.exec(query);
      const emailHit = RAW_EMAIL_IN_QUERY_RE.exec(query);
      if (keyHit || emailHit) {
        findings.push({
          id: `${BUG_PII_URL}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_PII_URL,
          severity: 'P0',
          title: 'PII or sensitive token exposed in URL query string',
          detail:
            'Passing emails, passwords, SSNs, or auth tokens in URL query parameters leaks them into browser history, logs, and Referer headers (CWE-598).',
          evidence: `${candidate.slice(0, qIdx)}?${(keyHit ? keyHit[0] : emailHit?.[0] ?? '').replace(/^[\?&]/, '').split('=')[0]}=[REDACTED]`,
          url: candidate.slice(0, qIdx),
          recommendation: 'Send PII, credentials, and tokens in POST request bodies or HttpOnly cookies/headers instead of URL query strings.'
        });
        break;
      }
    }

    // 3. Uncloseable modal or cookie trap
    if (probe.hasUncloseableOverlay) {
      findings.push({
        id: BUG_COOKIE_TRAP,
        auditorId: AUDITOR_ID,
        bugClass: BUG_COOKIE_TRAP,
        severity: 'P1',
        title: 'Uncloseable full-screen modal or cookie-consent trap detected',
        detail:
          'A large fixed/modal overlay covers >=35% of the viewport with no accessible close, reject, or dismiss button (WCAG 2.1.2 keyboard trap risk).',
        evidence: probe.overlayEvidence,
        url: ctx.url,
        recommendation: 'Include an accessible Close/Reject/Dismiss button, support Escape dismissal, and trap/restore keyboard focus safely.'
      });
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: 3,
      findings
    };
  }
};
