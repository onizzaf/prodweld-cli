import { parseCspDirectives, splitHttpCspPolicies } from '../../analysis/cspPolicyAnalyzer.js';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const AUDITOR_ID = 'privacy-consent';
const BUG_PRE_CONSENT = 'pre-consent-tracker-firing';
const BUG_PII_URL = 'pii-in-url-query-string';
const BUG_COOKIE_TRAP = 'uncloseable-modal-or-cookie-trap';
const BUG_SUBPROCESSOR_CONTRADICTION = 'claim-vs-runtime-subprocessor-contradiction';

const TRACKER_RE =
  /(?:google-analytics\.com\/g\/collect|googletagmanager\.com\/gtag|connect\.facebook\.net|doubleclick\.net|analytics\.tiktok\.com|bat\.bing\.com|px\.ads\.linkedin\.com)/i;
const SENSITIVE_QUERY_KEY_RE =
  /(?:^|[?&])(?:email|e-mail|password|passwd|ssn|social_security|token|access_token|api_key|apikey|secret|phone)=([^&#]{3,})/i;
const RAW_EMAIL_IN_QUERY_RE = /[?&][^=]+=[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/i;

const STRICT_ISOLATION_CLAIM_RE =
  /\b(?:(?:100%\s+client[- ]side|strictly\s+static|zero\s+third[- ]party(?:\s+(?:requests?|calls?|apis?|servers?|subprocessors?|network|services?|backends?|processing|sharing|data\s+(?:sharing|transfers?)|dependencies))?(?!\s+(?:analytics|tracking|trackers|ads|advertising|cookies|telemetry|audit\s+telemetry))|no\s+external\s+(?:requests?|network\s+calls?|apis?|servers?))\b|connect-src\s+'none'(?!\w))/i;

const OPTIONAL_DISCLOSURE_RE =
  /\b(?:optional\s+(?:cloud|api|ai|server|hosted)|opt[- ]in\s+(?:cloud|api|ai|server)|only\s+when\s+(?:you\s+)?(?:enable|opt[- ]in|connect)|third[- ]party\s+subprocessor)/i;

const KNOWN_PROVIDER_TOKENS: ReadonlyArray<{ hostRe: RegExp; discloseRe: RegExp; label: string }> = [
  {
    hostRe: /(?:^|\.)(?:(?:generativelanguage|aiplatform)\.)?googleapis\.com$/i,
    discloseRe: /\b(?:gemini|google\s+ai|google\s+genai|vertex\s+ai|generativelanguage\.googleapis\.com)\b/i,
    label: 'Google Gemini API'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?openai\.com$/i,
    discloseRe: /\b(?:openai|chatgpt|api\.openai\.com)\b/i,
    label: 'OpenAI API'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?anthropic\.com$/i,
    discloseRe: /\b(?:anthropic|claude|api\.anthropic\.com)\b/i,
    label: 'Anthropic API'
  },
  {
    hostRe: /(?:^|\.)posthog\.com$/i,
    discloseRe: /\bposthog\b/i,
    label: 'PostHog'
  },
  {
    hostRe: /(?:^|\.)mixpanel\.com$/i,
    discloseRe: /\bmixpanel\b/i,
    label: 'Mixpanel'
  },
  {
    hostRe: /(?:^|\.)(?:sentry\.io|ingest\.sentry\.io)$/i,
    discloseRe: /\bsentry\b/i,
    label: 'Sentry'
  },
  {
    hostRe: /(?:^|\.)(?:google-analytics\.com|googletagmanager\.com|segment\.io|api\.segment\.io|amplitude\.com)$/i,
    discloseRe: /\b(?:google\s+analytics|gtag|segment|amplitude)\b/i,
    label: 'Third-party analytics'
  }
];

const EXTERNAL_API_OR_LLM_HOST_RE =
  /(?:generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com|api\.openai\.com|api\.anthropic\.com|posthog\.com|mixpanel\.com|sentry\.io|segment\.io|amplitude\.com|google-analytics\.com|googletagmanager\.com|\.workers\.dev|\.run\.app|\.onrender\.com|\.herokuapp\.com|\.supabase\.co|^(?:api|ai|llm|backend|telemetry)\.)/i;

function getOriginSafe(rawUrl: string): { origin: string; host: string } | null {
  try {
    const parsed = new URL(rawUrl);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:' && parsed.protocol !== 'ws:' && parsed.protocol !== 'wss:') {
      return null;
    }
    return { origin: parsed.origin.toLowerCase(), host: parsed.hostname.toLowerCase() };
  } catch {
    return null;
  }
}

const MULTI_TENANT_OR_PUBLIC_SUFFIX_RE =
  /^(?:pages\.dev|vercel\.app|netlify\.app|github\.io|workers\.dev|run\.app|onrender\.com|herokuapp\.com|supabase\.co|web\.app|firebaseapp\.com|cloudfront\.net|amazonaws\.com|azurewebsites\.net|fly\.dev|railway\.app|co\.uk|org\.uk|ac\.uk|com\.au|org\.au|co\.jp|co\.nz|com\.br|com\.mx)$/i;

function getRegistrableBaseHost(host: string): string {
  const parts = host.toLowerCase().split('.').filter(Boolean);
  if (parts.length <= 2) return parts.join('.');
  const lastTwo = parts.slice(-2).join('.');
  if (MULTI_TENANT_OR_PUBLIC_SUFFIX_RE.test(lastTwo)) {
    return parts.slice(-3).join('.');
  }
  return lastTwo;
}

function isSameSiteApexOrWww(hostA?: string, hostB?: string): boolean {
  if (!hostA || !hostB) return false;
  const normA = hostA.toLowerCase().replace(/^www\./, '');
  const normB = hostB.toLowerCase().replace(/^www\./, '');
  return normA.length > 0 && normA === normB;
}

function isOriginDisclosedInText(host: string, visibleProse: string, pageHost?: string): boolean {
  const lowerProse = visibleProse.toLowerCase();
  const lowerHost = host.toLowerCase();
  if (isSameSiteApexOrWww(lowerHost, pageHost)) return true;
  if (lowerProse.includes(lowerHost)) return true;
  for (const prov of KNOWN_PROVIDER_TOKENS) {
    if (prov.hostRe.test(lowerHost)) {
      return prov.discloseRe.test(visibleProse);
    }
  }
  // Allow optional-API disclosure only for same-site subdomains (e.g. api.example.com on example.com)
  // or when the external domain's base host is explicitly named in visible copy.
  const baseHost = getRegistrableBaseHost(lowerHost);
  if (baseHost && lowerProse.includes(baseHost)) return true;
  if (pageHost && getRegistrableBaseHost(pageHost) === baseHost && OPTIONAL_DISCLOSURE_RE.test(visibleProse)) {
    return true;
  }
  return false;
}

interface ConsentProbePayload {
  hasConsentBanner: boolean;
  hasUncloseableOverlay: boolean;
  overlayEvidence: string;
  visibleProseText?: string;
  metaCspPolicies?: string[];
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

  let visibleProseText = '';
  if (document.body) {
    const chunks = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    let node = walker.nextNode();
    let totalLen = 0;
    while (node && totalLen < 60000) {
      const txt = (node.textContent || '').replace(/\\s+/g, ' ').trim();
      if (txt) {
        const parent = node.parentElement;
        if (parent && !parent.closest('script, style, noscript, code, pre, kbd, samp, template')) {
          let hidden = false;
          let cur = parent;
          while (cur && cur !== document.body) {
            if (cur.hidden) {
              hidden = true;
              break;
            }
            const cst = window.getComputedStyle(cur);
            if (cst.display === 'none' || cst.visibility === 'hidden' || parseFloat(cst.opacity || '1') <= 0.01) {
              hidden = true;
              break;
            }
            cur = cur.parentElement;
          }
          if (!hidden) {
            chunks.push(txt);
            totalLen += txt.length + 1;
          }
        }
      }
      node = walker.nextNode();
    }
    visibleProseText = chunks.join(' ').slice(0, 60000);
  }

  const metaCspPolicies = [...document.querySelectorAll('meta[http-equiv]') ]
    .filter((m) => (m.getAttribute('http-equiv') || '').trim().toLowerCase() === 'content-security-policy')
    .map((m) => (m.getAttribute('content') || '').trim())
    .filter(Boolean);

  return { hasConsentBanner, hasUncloseableOverlay, overlayEvidence, visibleProseText, metaCspPolicies };
})()`;

export const auditor: ProdWeldUrlAuditor = {
  id: AUDITOR_ID,
  scope: 'url',
  tier: 'release',
  displayName: 'WeldConsent — Privacy, Consent & PII-in-URL Auditor',
  description:
    'Detects ad/analytics trackers firing before consent, PII or secrets leaked inside URL query strings, uncloseable modal/cookie traps, and strict zero-external privacy claims contradicted by live CSP connect-src or external API/LLM network traffic.',
  bugClasses: [BUG_PRE_CONSENT, BUG_PII_URL, BUG_COOKIE_TRAP, BUG_SUBPROCESSOR_CONTRADICTION],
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

    // 4. Claim-vs-runtime subprocessor contradiction
    const visibleProse = typeof probe.visibleProseText === 'string' ? probe.visibleProseText : '';
    const claimMatch = visibleProse ? STRICT_ISOLATION_CLAIM_RE.exec(visibleProse) : null;
    if (claimMatch) {
      const pageOriginInfo = getOriginSafe(ctx.telemetry.finalUrl || ctx.url);
      const pageOrigin = pageOriginInfo?.origin ?? '';
      const undisclosedOrigins = new Set<string>();

      // 4a. Check HTTP and <meta> CSP connect-src directives for undisclosed external origins
      const cspHeader = Object.entries(ctx.telemetry.mainHeaders ?? {}).find(
        ([k]) => k.toLowerCase() === 'content-security-policy'
      )?.[1];
      const rawCspSources: string[] = [];
      if (cspHeader) rawCspSources.push(cspHeader);
      if (Array.isArray(probe.metaCspPolicies)) {
        for (const mc of probe.metaCspPolicies) {
          if (typeof mc === 'string' && mc.trim()) rawCspSources.push(mc.trim());
        }
      }
      for (const cspSource of rawCspSources) {
        for (const policy of splitHttpCspPolicies(cspSource)) {
          const directives = parseCspDirectives(policy);
          const connectTokens = directives.get('connect-src') ?? [];
          for (const rawToken of connectTokens) {
            const token = rawToken.trim();
            if (
              !token ||
              token === "'self'" ||
              token === "'none'" ||
              token === 'data:' ||
              token === 'blob:' ||
              token === 'https:' ||
              token === 'wss:'
            ) {
              continue;
            }
            if (token === '*') {
              undisclosedOrigins.add('CSP connect-src: *');
              continue;
            }
            const normalizedToken = token.includes('://')
              ? token.replace(/:\/\/\*\./, '://')
              : `https://${token.replace(/^\*\./, '')}`;
            const parsed = getOriginSafe(normalizedToken);
            if (!parsed) continue;
            if (pageOrigin && parsed.origin === pageOrigin) continue;
            if (isOriginDisclosedInText(parsed.host, visibleProse, pageOriginInfo?.host)) continue;
            undisclosedOrigins.add(`CSP connect-src: ${token}`);
          }
        }
      }

      // 4b. Check live observed network requests to undisclosed external API/LLM/third-party origins
      for (const rec of ctx.telemetry.networkRecords) {
        const parsed = getOriginSafe(rec.url);
        if (!parsed) continue;
        if (pageOrigin && parsed.origin === pageOrigin) continue;
        const rType = (rec.resourceType || '').toLowerCase();
        const isApiLike =
          rType === 'fetch' ||
          rType === 'xhr' ||
          rType === 'beacon' ||
          rType === 'websocket' ||
          EXTERNAL_API_OR_LLM_HOST_RE.test(parsed.host);
        if (!isApiLike) continue;
        if (isOriginDisclosedInText(parsed.host, visibleProse, pageOriginInfo?.host)) continue;
        undisclosedOrigins.add(`network(${rType || 'req'}): ${parsed.origin}`);
      }

      if (undisclosedOrigins.size > 0) {
        const evidenceList = [...undisclosedOrigins].slice(0, 3).join('; ');
        findings.push({
          id: BUG_SUBPROCESSOR_CONTRADICTION,
          auditorId: AUDITOR_ID,
          bugClass: BUG_SUBPROCESSOR_CONTRADICTION,
          severity: 'P1',
          title: 'Strict zero-external privacy claim contradicted by live CSP connect-src or external runtime traffic',
          detail:
            `Visible page copy asserts "${claimMatch[0]}" while live HTTP CSP connect-src or runtime network requests communicate with undisclosed external origin(s).`,
          evidence: `claim="${claimMatch[0]}" | runtime=[${evidenceList}]`.slice(0, 220),
          url: ctx.url,
          recommendation:
            'Either remove the undisclosed external API/subprocessor (enforcing connect-src \'self\'/\'none\') or accurately disclose the external service and optional data flow in your privacy copy.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: 4,
      findings
    };
  }
};
