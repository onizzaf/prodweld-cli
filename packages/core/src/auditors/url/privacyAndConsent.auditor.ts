import { parseCspDirectives, splitHttpCspPolicies } from '../../analysis/cspPolicyAnalyzer.js';
import { detectWafInterstitialSignal } from '../../analysis/wafInterstitialDetector.js';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const AUDITOR_ID = 'privacy-consent';
const BUG_PRE_CONSENT = 'pre-consent-tracker-firing';
const BUG_PII_URL = 'pii-in-url-query-string';
const BUG_COOKIE_TRAP = 'uncloseable-modal-or-cookie-trap';
const BUG_SUBPROCESSOR_CONTRADICTION = 'claim-vs-runtime-subprocessor-contradiction';
const BUG_CLAIM_HEADER_DRIFT = 'live-security-claim-header-drift';

const ZERO_COOKIE_CLAIM_RE =
  /\b(?:zero\s+cookies|cookieless|cookie[- ]free|never\s+sets?\s+cookies|do(?:es)?\s+not\s+set\s+cookies|don't\s+set\s+cookies|no\s+cookies(?:\s+(?:set|used|stored|required))?)\b/gi;
const COOKIE_CLAIM_QUALIFIER_RE = /\b(?:except|essential|session|necessary|optional)\b/i;
const STRICT_CSP_CLAIM_RE = /\bstrict\s+(?:csp|content[- ]security[- ]policy)\b/gi;
const STRICT_CSP_NEGATION_BEFORE_RE =
  /\b(?:no|without|not|never|lack|lacks|lacking|missing|does\s+not|doesn't|do\s+not|don't|cannot|can't)\b(?:\s+(?:a|an|the|using|use|have|has|enforce|enforcing|set|setting|ship|shipping|provide|providing|include|including)){0,3}\s*$/i;
const ZERO_THIRD_PARTY_SCRIPTS_CLAIM_RE = /\b(?:zero|no)\s+(?:third[- ]party|external)\s+scripts?\b/i;
const META_CSP_PROSE_MENTION_RE =
  /(?:<meta\b[^>]*content-security-policy|\bmeta\s+(?:http-equiv|tag|element)?[^.!\n]{0,80}(?:csp|content[- ]security[- ]policy)|\b(?:csp|content[- ]security[- ]policy)\s+meta\s+tag)/i;
const META_CSP_NEGATION_WARNING_RE =
  /\b(?:ignored|not\s+supported|unsupported|cannot\s+be\s+(?:enforced|delivered|set|used)|can't\s+be\s+(?:enforced|delivered|set|used)|does\s+not\s+(?:enforce|support|work)|doesn't\s+(?:enforce|support|work)|do\s+not\s+(?:enforce|support|work)|don't\s+(?:enforce|support|work)|only\s+(?:works?|supported|enforced)\s+(?:in|via)\s+http|must\s+be\s+(?:sent|delivered|set)\s+(?:in|via|as)\s+(?:an?\s+)?http\s+header|invalid\s+in\s+(?:a\s+)?(?:<meta|meta))\b/i;
const HTTP_HEADER_ONLY_CSP_DIRECTIVE_RE = /\b(frame-ancestors|require-trusted-types-for)\b/gi;

function extractCookieNamesFromHeaders(
  setCookieHeaders: readonly string[] | undefined,
  mainHeaders: Record<string, string> | undefined
): string[] {
  const rawValues: string[] = [];
  if (Array.isArray(setCookieHeaders)) {
    for (const h of setCookieHeaders) {
      if (typeof h === 'string' && h.trim()) rawValues.push(h.trim());
    }
  }
  const mainSetCookie = Object.entries(mainHeaders ?? {}).find(
    ([k]) => k.toLowerCase() === 'set-cookie'
  )?.[1];
  if (typeof mainSetCookie === 'string' && mainSetCookie.trim()) {
    for (const line of mainSetCookie.split(/\r?\n/)) {
      if (line.trim()) rawValues.push(line.trim());
    }
  }
  const names = new Set<string>();
  for (const val of rawValues) {
    const eqIdx = val.indexOf('=');
    const semiIdx = val.indexOf(';');
    const nameEnd = eqIdx !== -1 && (semiIdx === -1 || eqIdx < semiIdx) ? eqIdx : semiIdx;
    const name = (nameEnd === -1 ? val : val.slice(0, nameEnd)).trim();
    if (name) names.add(name);
  }
  return [...names];
}

function detectAntiBotWafSignal(
  mainHeaders: Record<string, string> | undefined,
  cookieNames: readonly string[],
  isInterstitialDom: boolean,
  hasAntiBotScript = false
): { fullInterstitial: boolean; detected: boolean; indicator: string } {
  const res = detectWafInterstitialSignal({
    mainHeaders,
    cookieNames,
    isInterstitialDom,
    hasAntiBotScript
  });
  return {
    fullInterstitial: res.fullInterstitial,
    detected: res.detected,
    indicator: res.indicator
  };
}

const TRACKER_RE =
  /(?:google-analytics\.com\/g\/collect|googletagmanager\.com\/gtag|connect\.facebook\.net|doubleclick\.net|analytics\.tiktok\.com|bat\.bing\.com|px\.ads\.linkedin\.com)/i;
const SENSITIVE_QUERY_KEY_RE =
  /(?:^|[?&])(?:email|e-mail|password|passwd|ssn|social_security|token|access_token|api_key|apikey|secret|phone)=([^&#]{3,})/i;
const RAW_EMAIL_IN_QUERY_RE = /[?&][^=]+=[A-Za-z0-9._%+-]+(?:@|%40)[A-Za-z0-9.-]+\.[A-Za-z]{2,}/i;

const STRICT_ISOLATION_CLAIM_RE =
  /\b(?:(?:100%\s+client[- ]side|strictly\s+static|zero\s+third[- ]party(?:\s+(?:requests?|calls?|apis?|servers?|subprocessors?|network|services?|backends?|processing|sharing|data\s+(?:sharing|transfers?)|dependencies))?(?!\s+(?:analytics|tracking|trackers|ads|advertising|cookies|telemetry|audit\s+telemetry))|no\s+external\s+(?:requests?|network\s+calls?|apis?|servers?))\b|connect-src\s+'none'(?!\w))/i;

const OPTIONAL_DISCLOSURE_RE =
  /\b(?:optional\s+(?:cloud|api|ai|server|hosted)|opt[- ]in\s+(?:cloud|api|ai|server)|only\s+when\s+(?:you\s+)?(?:enable|opt[- ]in|connect)|third[- ]party\s+subprocessor)/i;

const PRIVACY_DISCLOSURE_PATH_RE = /\/(?:privacy|subprocessors?|it[-_]?approval|data[-_]?processing)(?:\/|\.html)?(?:[?#]|$)/i;
const PRIVACY_SUBPROCESSOR_PROSE_RE =
  /\b(?:subprocessors?|third[- ]party\s+(?:service\s+providers?|processors?|services|integrations?)|service\s+providers?\s*(?:&|and)\s*data\s+flows?|data\s+processors?)\b/i;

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
    hostRe: /(?:^|\.)(?:api\.|js\.)?stripe\.com$/i,
    discloseRe: /\bstripe\b/i,
    label: 'Stripe'
  },
  {
    hostRe: /(?:^|\.)supabase\.co$/i,
    discloseRe: /\bsupabase\b/i,
    label: 'Supabase'
  },
  {
    hostRe: /(?:^|\.)(?:clerk\.com|clerk\.accounts\.dev)$/i,
    discloseRe: /\bclerk\b/i,
    label: 'Clerk'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?resend\.com$/i,
    discloseRe: /\bresend\b/i,
    label: 'Resend'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?groq\.com$/i,
    discloseRe: /\bgroq\b/i,
    label: 'Groq'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?mistral\.ai$/i,
    discloseRe: /\bmistral\b/i,
    label: 'Mistral AI'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?deepseek\.com$/i,
    discloseRe: /\bdeepseek\b/i,
    label: 'DeepSeek'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?cohere\.(?:ai|com)$/i,
    discloseRe: /\bcohere\b/i,
    label: 'Cohere'
  },
  {
    hostRe: /(?:^|\.)(?:api\.)?together\.xyz$/i,
    discloseRe: /\btogether\s*ai\b/i,
    label: 'Together AI'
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
  /(?:generativelanguage\.googleapis\.com|aiplatform\.googleapis\.com|api\.openai\.com|api\.anthropic\.com|api\.stripe\.com|api\.groq\.com|api\.mistral\.ai|api\.deepseek\.com|api\.cohere\.(?:ai|com)|api\.together\.xyz|api\.resend\.com|clerk\.accounts\.dev|posthog\.com|mixpanel\.com|sentry\.io|segment\.io|amplitude\.com|google-analytics\.com|googletagmanager\.com|\.workers\.dev|\.run\.app|\.onrender\.com|\.herokuapp\.com|\.supabase\.co|^(?:api|ai|llm|backend|telemetry)\.)/i;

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
  hasDocumentCookie?: boolean;
  documentCookieNames?: string[];
  isAntiBotInterstitialDom?: boolean;
  hasAntiBotChallengeScript?: boolean;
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

  const rawDocCookie = (document.cookie || '').trim();
  const documentCookieNames = rawDocCookie
    ? rawDocCookie.split(';').map((part) => part.split('=')[0].trim()).filter(Boolean).slice(0, 30)
    : [];
  const hasDocumentCookie = rawDocCookie.length > 0;

  const htmlSample = (document.documentElement?.outerHTML || '').slice(0, 12000);
  const titleText = (document.title || '').trim();
  const hasAntiBotChallengeScript = /\\/cdn-cgi\\/challenge-platform\\//i.test(htmlSample);
  const isAntiBotInterstitialDom =
    (/^just a moment\\.{0,3}$/i.test(titleText) && /\\bcf_chl_opt\\b/i.test(htmlSample)) ||
    (/id=["']?(?:cf-challenge-running|challenge-running|challenge-stage)["']?/i.test(htmlSample)) ||
    (/\\/_fs-ch-[A-Za-z0-9_-]+\\//i.test(htmlSample)) ||
    (/\\b(?:awswaf|aws-waf-captcha|_pxCaptcha)\\b/i.test(htmlSample)) ||
    (/(?:geo\\.)?captcha-delivery\\.com/i.test(htmlSample));

  return {
    hasConsentBanner,
    hasUncloseableOverlay,
    overlayEvidence,
    visibleProseText,
    metaCspPolicies,
    hasDocumentCookie,
    documentCookieNames,
    isAntiBotInterstitialDom,
    hasAntiBotChallengeScript
  };
})()`;

export const auditor: ProdWeldUrlAuditor = {
  id: AUDITOR_ID,
  scope: 'url',
  tier: 'release',
  displayName: 'WeldConsent — Privacy, Consent & PII-in-URL Auditor',
  description:
    'Detects ad/analytics trackers firing before consent, PII or secrets leaked inside URL query strings, uncloseable modal/cookie traps, strict zero-external privacy claim contradictions, and live security/cookie/CSP/script-isolation claim drift.',
  bugClasses: [
    BUG_PRE_CONSENT,
    BUG_PII_URL,
    BUG_COOKIE_TRAP,
    BUG_SUBPROCESSOR_CONTRADICTION,
    BUG_CLAIM_HEADER_DRIFT
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    const skippedBugClasses: string[] = [];
    let skipReason: string | undefined;
    const probe = await ctx.page.evaluate<ConsentProbePayload>(CONSENT_PROBE_SCRIPT);

    const headerCookieNames = extractCookieNamesFromHeaders(
      ctx.telemetry.setCookieHeaders,
      ctx.telemetry.mainHeaders
    );
    const domCookieNames = Array.isArray(probe.documentCookieNames)
      ? probe.documentCookieNames.filter((n): n is string => typeof n === 'string' && n.trim().length > 0)
      : [];
    const allCookieNames = [...new Set([...headerCookieNames, ...domCookieNames])];
    const antiBot = detectAntiBotWafSignal(
      ctx.telemetry.mainHeaders,
      allCookieNames,
      Boolean(probe.isAntiBotInterstitialDom),
      Boolean(probe.hasAntiBotChallengeScript)
    );
    if (antiBot.fullInterstitial) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: `INCONCLUSIVE: anti-bot/WAF interstitial detected (${antiBot.indicator})`,
        skippedBugClasses: [
          BUG_PRE_CONSENT,
          BUG_PII_URL,
          BUG_COOKIE_TRAP,
          BUG_SUBPROCESSOR_CONTRADICTION,
          BUG_CLAIM_HEADER_DRIFT
        ],
        findings: []
      };
    }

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

    // 4. Claim-vs-runtime subprocessor contradiction (strict isolation claims OR privacy/subprocessor disclosure page parity)
    const visibleProse = typeof probe.visibleProseText === 'string' ? probe.visibleProseText : '';
    const claimMatch = visibleProse ? STRICT_ISOLATION_CLAIM_RE.exec(visibleProse) : null;
    const isPrivacyDisclosurePage =
      !claimMatch &&
      PRIVACY_DISCLOSURE_PATH_RE.test(ctx.telemetry.finalUrl || ctx.url) &&
      PRIVACY_SUBPROCESSOR_PROSE_RE.test(visibleProse);
    if (claimMatch || isPrivacyDisclosurePage) {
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
              if (claimMatch) undisclosedOrigins.add('CSP connect-src: *');
              continue;
            }
            const normalizedToken = token.includes('://')
              ? token.replace(/:\/\/\*\./, '://')
              : `https://${token.replace(/^\*\./, '')}`;
            const parsed = getOriginSafe(normalizedToken);
            if (!parsed) continue;
            if (pageOrigin && parsed.origin === pageOrigin) continue;
            if (isPrivacyDisclosurePage && !KNOWN_PROVIDER_TOKENS.some((p) => p.hostRe.test(parsed.host))) {
              continue;
            }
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
        if (isPrivacyDisclosurePage && !KNOWN_PROVIDER_TOKENS.some((p) => p.hostRe.test(parsed.host))) {
          continue;
        }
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
          title: claimMatch
            ? 'Strict zero-external privacy claim contradicted by live CSP connect-src or external runtime traffic'
            : 'Public privacy/subprocessor page omits active live AI/cloud subprocessor(s)',
          detail: claimMatch
            ? `Visible page copy asserts "${claimMatch[0]}" while live HTTP CSP connect-src or runtime network requests communicate with undisclosed external origin(s).`
            : 'Privacy/subprocessor disclosure page enumerates service providers while live CSP connect-src or runtime network requests communicate with undisclosed AI/cloud/analytics subprocessor(s).',
          evidence: claimMatch
            ? `claim="${claimMatch[0]}" | runtime=[${evidenceList}]`.slice(0, 220)
            : `privacy-disclosure-parity | undisclosed=[${evidenceList}]`.slice(0, 220),
          url: ctx.url,
          recommendation:
            'Either remove the undisclosed external API/subprocessor (enforcing connect-src \'self\'/\'none\') or accurately disclose the external service and optional data flow in your privacy copy.'
        });
      }
    }

    // 5. Live security/cookie/CSP/script-isolation claim vs live HTTP headers & runtime telemetry drift
    if (antiBot.detected) {
      skippedBugClasses.push(BUG_CLAIM_HEADER_DRIFT);
      skipReason = `INCONCLUSIVE: anti-bot/WAF signal detected (${antiBot.indicator})`;
    } else if (visibleProse) {
      const pageOriginInfo = getOriginSafe(ctx.telemetry.finalUrl || ctx.url);
      const pageOrigin = pageOriginInfo?.origin ?? '';
      const driftEvidence: string[] = [];

      // 5a. Zero-cookie / cookieless claim vs live Set-Cookie or non-empty document.cookie
      const hasLiveCookies = allCookieNames.length > 0 || Boolean(probe.hasDocumentCookie);
      if (hasLiveCookies) {
        ZERO_COOKIE_CLAIM_RE.lastIndex = 0;
        let cm: RegExpExecArray | null;
        while ((cm = ZERO_COOKIE_CLAIM_RE.exec(visibleProse)) !== null) {
          const ctxStart = Math.max(0, cm.index - 120);
          const ctxEnd = Math.min(visibleProse.length, cm.index + cm[0].length + 120);
          const around = visibleProse.slice(ctxStart, ctxEnd);
          if (COOKIE_CLAIM_QUALIFIER_RE.test(around)) continue;
          const cookieSummary =
            allCookieNames.length > 0
              ? `cookies=[${allCookieNames.slice(0, 3).join(', ')}]`
              : 'document.cookie non-empty';
          driftEvidence.push(`claim="${cm[0]}" contradicted by live ${cookieSummary}`);
          break;
        }
      }

      // Parse HTTP Content-Security-Policy header once for 5b & 5d
      const httpCspHeader = Object.entries(ctx.telemetry.mainHeaders ?? {}).find(
        ([k]) => k.toLowerCase() === 'content-security-policy'
      )?.[1]?.trim();
      const httpCspDirectiveNames = new Set<string>();
      let httpCspWeakReason: string | null = null;
      if (httpCspHeader) {
        for (const policy of splitHttpCspPolicies(httpCspHeader)) {
          const directives = parseCspDirectives(policy);
          for (const dirName of directives.keys()) {
            httpCspDirectiveNames.add(dirName);
          }
          const scriptTokens = [
            ...(directives.get('script-src') ?? directives.get('default-src') ?? []),
            ...(directives.get('script-src-elem') ?? [])
          ];
          if (scriptTokens.some((t) => t.toLowerCase() === "'unsafe-eval'")) {
            httpCspWeakReason = "HTTP CSP permits 'unsafe-eval'";
          } else if (scriptTokens.some((t) => t === '*')) {
            httpCspWeakReason = 'HTTP CSP permits script-src *';
          }
        }
      }

      // 5b. "strict CSP" claim vs missing Content-Security-Policy or 'unsafe-eval' / script-src * / script-src-elem *
      let strictCspClaim: string | null = null;
      STRICT_CSP_CLAIM_RE.lastIndex = 0;
      let sm: RegExpExecArray | null;
      while ((sm = STRICT_CSP_CLAIM_RE.exec(visibleProse)) !== null) {
        const before = visibleProse.slice(Math.max(0, sm.index - 48), sm.index);
        if (STRICT_CSP_NEGATION_BEFORE_RE.test(before)) continue;
        strictCspClaim = sm[0];
        break;
      }
      if (strictCspClaim) {
        if (!httpCspHeader) {
          driftEvidence.push(`claim="${strictCspClaim}" but HTTP Content-Security-Policy header is missing`);
        } else if (httpCspWeakReason) {
          driftEvidence.push(`claim="${strictCspClaim}" contradicted by ${httpCspWeakReason}`);
        }
      }

      // 5c. "zero third-party scripts" claim vs cross-origin <script> network requests
      const zeroScriptsClaim = ZERO_THIRD_PARTY_SCRIPTS_CLAIM_RE.exec(visibleProse);
      if (zeroScriptsClaim) {
        const crossOriginScripts = new Set<string>();
        for (const rec of ctx.telemetry.networkRecords) {
          if ((rec.resourceType || '').toLowerCase() !== 'script') continue;
          const parsed = getOriginSafe(rec.url);
          if (!parsed) continue;
          if (pageOrigin && parsed.origin === pageOrigin) continue;
          if (isSameSiteApexOrWww(parsed.host, pageOriginInfo?.host)) continue;
          crossOriginScripts.add(parsed.origin);
        }
        if (crossOriginScripts.size > 0) {
          driftEvidence.push(
            `claim="${zeroScriptsClaim[0]}" contradicted by cross-origin script(s): ${[...crossOriginScripts].slice(0, 3).join(', ')}`
          );
        }
      }

      // 5d. Claim that <meta http-equiv="Content-Security-Policy"> enforces HTTP-header-only directives
      // (frame-ancestors, require-trusted-types-for) when actual HTTP header omits them
      const metaCspHeaderOnlyDirs = new Set<string>();
      if (Array.isArray(probe.metaCspPolicies)) {
        for (const mc of probe.metaCspPolicies) {
          if (typeof mc !== 'string' || !mc.trim()) continue;
          for (const policy of splitHttpCspPolicies(mc)) {
            const dirs = parseCspDirectives(policy);
            if (dirs.has('frame-ancestors')) metaCspHeaderOnlyDirs.add('frame-ancestors');
            if (dirs.has('require-trusted-types-for')) metaCspHeaderOnlyDirs.add('require-trusted-types-for');
          }
        }
      }
      const proseClaimedHeaderOnlyDirs = new Set<string>();
      HTTP_HEADER_ONLY_CSP_DIRECTIVE_RE.lastIndex = 0;
      let dm: RegExpExecArray | null;
      while ((dm = HTTP_HEADER_ONLY_CSP_DIRECTIVE_RE.exec(visibleProse)) !== null) {
        if (!dm[1]) continue;
        const winStart = Math.max(0, dm.index - 160);
        const winEnd = Math.min(visibleProse.length, dm.index + dm[0].length + 160);
        const around = visibleProse.slice(winStart, winEnd);
        if (META_CSP_NEGATION_WARNING_RE.test(around)) continue;
        proseClaimedHeaderOnlyDirs.add(dm[1].toLowerCase());
      }
      const proseMentionsMetaCsp = META_CSP_PROSE_MENTION_RE.test(visibleProse);
      const missingEnforcedDirs: string[] = [];
      for (const dir of proseClaimedHeaderOnlyDirs) {
        const claimsViaMeta = proseMentionsMetaCsp || metaCspHeaderOnlyDirs.has(dir);
        if (claimsViaMeta && !httpCspDirectiveNames.has(dir)) {
          missingEnforcedDirs.push(dir);
        }
      }
      if (missingEnforcedDirs.length > 0) {
        driftEvidence.push(
          `page claims <meta> CSP enforces HTTP-header-only directive(s) [${missingEnforcedDirs.join(', ')}] omitted from HTTP Content-Security-Policy`
        );
      }

      if (driftEvidence.length > 0) {
        findings.push({
          id: BUG_CLAIM_HEADER_DRIFT,
          auditorId: AUDITOR_ID,
          bugClass: BUG_CLAIM_HEADER_DRIFT,
          severity: 'P1',
          title: 'Live security/privacy claim contradicted by HTTP headers or runtime telemetry',
          detail:
            'Visible page copy makes explicit zero-cookie, strict CSP, zero third-party script, or <meta> CSP directive claims that are contradicted by the live HTTP response headers, cookies, or loaded cross-origin scripts.',
          evidence: driftEvidence.slice(0, 3).join(' | ').slice(0, 260),
          url: ctx.url,
          recommendation:
            'Align live HTTP security headers, cookie behavior, and third-party scripts with your published security/privacy claims (e.g., move frame-ancestors / require-trusted-types-for to the HTTP Content-Security-Policy header and remove unsafe-eval / script-src *).'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: skippedBugClasses.length > 0 ? 4 : 5,
      ...(skipReason ? { skipReason } : {}),
      ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
      findings
    };
  }
};
