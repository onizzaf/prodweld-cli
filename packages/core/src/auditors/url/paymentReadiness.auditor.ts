import { parseCspDirectives } from '../../analysis/cspPolicyAnalyzer.js';
import { getOrRunOriginProbe, parseUrlSafe } from '../../analysis/urlParseSafe.js';
import type { AuditFinding, ProdWeldUrlAuditor } from '../../types.js';

const PROBE_TIMEOUT_MS = 5_000;

export type PaymentReadinessFetch = (
  input: string | URL | Request,
  init?: RequestInit
) => Promise<Response>;

interface PageSnapshot {
  visibleText: string;
  anchors: Array<{ href: string; text: string }>;
  formActions: string[];
  scriptSrcs: string[];
  hasStripeBuyButton: boolean;
  stripePublishableKeys: string[];
  returnInputs: Array<{ name: string; value: string }>;
  ogImage: string;
  imgSrcs: string[];
}

// Plain string avoids esbuild keepNames injecting __name(...) into browser page evaluations.
const EXTRACT_PAGE_SNAPSHOT_SCRIPT = `(() => {
  const visibleText = document.body ? (document.body.innerText || document.body.textContent || '') : '';
  const anchors = Array.from(document.querySelectorAll('a[href]')).map((el) => ({
    href: el.getAttribute('href') || '',
    text: (el.textContent || '').trim()
  }));
  const formActions = Array.from(document.querySelectorAll('form[action]')).map(
    (el) => el.getAttribute('action') || ''
  );
  const scriptSrcs = Array.from(document.querySelectorAll('script[src]')).map(
    (el) => el.getAttribute('src') || ''
  );
  const buyButtons = Array.from(document.querySelectorAll('stripe-buy-button'));
  const hasStripeBuyButton = buyButtons.length > 0;
  const stripePublishableKeys = buyButtons
    .map((el) => (el.getAttribute('publishable-key') || '').trim())
    .filter(Boolean);
  const returnInputs = Array.from(document.querySelectorAll('input[name]'))
    .filter((el) => /(?:redirect|return|success_url|cancel_url|callback)/i.test(el.getAttribute('name') || ''))
    .map((el) => ({
      name: (el.getAttribute('name') || '').trim(),
      value: (el.getAttribute('value') || el.value || '').trim()
    }))
    .filter((item) => item.value.length > 0);
  const ogMeta = document.querySelector('meta[property="og:image"]');
  const ogImage = ogMeta ? (ogMeta.getAttribute('content') || '').trim() : '';
  const imgSrcs = Array.from(document.querySelectorAll('img[src]')).map(
    (el) => el.getAttribute('src') || ''
  );
  return {
    visibleText,
    anchors,
    formActions,
    scriptSrcs,
    hasStripeBuyButton,
    stripePublishableKeys,
    returnInputs,
    ogImage,
    imgSrcs
  };
})()`;

const PRICING_TOGGLE_PROBE_SCRIPT = `(() => {
  const extractPrices = () => {
    const txt = document.body ? (document.body.innerText || document.body.textContent || '') : '';
    const matches = txt.match(/\\$\\s?\\d{1,4}(?:,\\d{3})*(?:\\.\\d{2})?/g) || [];
    return matches.map((m) => m.replace(/\\s+/g, '')).join('|');
  };
  const before = extractPrices();
  if (!before) return { checked: false, dead: false, evidence: '' };

  const candidates = Array.from(document.querySelectorAll('button, [role="tab"], [role="switch"], input[type="radio"], label'))
    .filter((el) => {
      if (el.disabled || el.getAttribute('aria-disabled') === 'true') return false;
      const t = (el.textContent || el.getAttribute('aria-label') || '').trim();
      if (!/^(?:monthly|annual|annually|yearly|billed\\s+yearly|billed\\s+annually|billed\\s+monthly)$/i.test(t)) return false;
      if (el.closest('form[action*="checkout"]')) return false;
      const st = window.getComputedStyle(el);
      return st.display !== 'none' && st.visibility !== 'hidden';
    });

  if (candidates.length === 0) return { checked: false, dead: false, evidence: '' };

  // Pick a toggle that is NOT currently active/pressed/selected (prefer Annual/Yearly)
  const inactive = candidates.find((el) => {
    const pressed = el.getAttribute('aria-pressed');
    const selected = el.getAttribute('aria-selected');
    const checked = el.getAttribute('aria-checked');
    if (pressed === 'false' || selected === 'false' || checked === 'false') return true;
    if (el.tagName === 'INPUT' && !el.checked) return true;
    return /annual|yearly/i.test((el.textContent || '').trim());
  });
  if (!inactive) return { checked: false, dead: false, evidence: '' };

  const label = (inactive.textContent || inactive.getAttribute('aria-label') || 'pricing-toggle').trim();
  inactive.click();
  const after = extractPrices();
  // Restore state if a sibling active toggle exists
  const restore = candidates.find((el) => el !== inactive);
  if (restore) restore.click();

  return {
    checked: true,
    dead: after === before,
    evidence: 'Clicked "' + label + '" pricing toggle; displayed prices remained unchanged (' + before.slice(0, 80) + ')'
  };
})()`;

const EXTERNAL_CHECKOUT_URL_RE =
  /^https?:\/\/(?:buy\.stripe\.com\/|checkout\.stripe\.com\/|[^/]+\.lemonsqueezy\.com\/checkout|checkout\.paddle\.com\/|[^/]+\.gumroad\.com\/l\/)/i;
const TEST_CHECKOUT_URL_RE =
  /(?:buy\.stripe\.com\/test_|checkout\.stripe\.com\/c\/pay\/cs_test_|sandbox-checkout\.paddle\.com|\bpk_test_)/i;
const CHECKOUT_CTA_TEXT_RE = /\b(?:buy|checkout|subscribe|pay|upgrade|get started|start|purchase|order)\b/i;
const RETURN_URL_PARAM_NAMES = [
  'redirect_uri',
  'returnUrl',
  'return_url',
  'success_url',
  'cancel_url',
  'callbackUrl',
  'callback_url',
  'next',
  'continue'
] as const;

const DOLLAR_PRICE_RE = /\$\s?\d{2,4}(?:,\d{3})*(?:\s*\/\s*(?:mo|month|yr|year))?\b/i;
const COMMERCIAL_CUE_RE =
  /\b(pricing|checkout|buy|book|subscribe|sprint|plan|tier|retainer|order|pay|purchase|start now|get started|due diligence)\b/i;
const STRIPE_HOST_RE = /https?:\/\/(?:buy|checkout|js)\.stripe\.com\b/i;
const REFUND_POLICY_RE =
  /\b(refund|money[- ]back|cancel(?:lation|able)?|no refunds|final sale)\b/i;
const TERMS_KEYWORD_RE =
  /\b(terms|service|agreement|liability|warranty|governing|license|scope|conditions)\b/i;
const PRIVACY_KEYWORD_RE =
  /\b(privacy|data|personal|information|cookie|collect|policy|retention|gdpr)\b/i;
const EMPTY_SPA_ROOT_RE = /<div\s+id=["']root["']\s*>\s*<\/div>/i;

function getHeaderCaseInsensitive(headers: Record<string, string>, name: string): string {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower) return v;
  }
  return '';
}

function cspDirectiveAllowsStripeHost(
  directives: Map<string, string[]>,
  directiveName: 'script-src' | 'frame-src' | 'connect-src' | 'form-action',
  expectedHosts: readonly string[]
): boolean {
  let values = directives.get(directiveName);
  if (!values) {
    if (directiveName === 'form-action') {
      // form-action does not fall back to default-src in the CSP specification
      return true;
    }
    if (directiveName === 'frame-src') {
      values = directives.get('child-src') ?? directives.get('default-src');
    } else {
      values = directives.get('default-src');
    }
  }
  if (!values || values.length === 0) return true;
  if (values.includes("'none'")) return false;

  for (const token of values) {
    if (token === '*' || token === 'https:' || token === 'https://*.stripe.com' || token === '*.stripe.com') {
      return true;
    }
    for (const host of expectedHosts) {
      if (token === `https://${host}` || token === host || token.startsWith(`https://${host}/`)) {
        return true;
      }
    }
  }
  return false;
}

function stripHtmlTags(html: string): string {
  return html
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

function isLoopbackHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  return lower === '127.0.0.1' || lower === 'localhost' || lower === '[::1]' || lower === '::1';
}

function safeParseUrl(raw: string, base: string): URL | null {
  return parseUrlSafe(raw, base);
}

async function fetchWithTimeout(
  fetchFn: PaymentReadinessFetch,
  url: string,
  method: 'GET' | 'HEAD' = 'GET'
): Promise<Response | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  timer.unref?.();
  try {
    return await fetchFn(url, {
      method,
      redirect: 'follow',
      signal: controller.signal
    });
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

function detectCommercialStorefront(snapshot: PageSnapshot): {
  isCommercial: boolean;
  usesEmbeddedStripe: boolean;
  embedReasons: string[];
} {
  const embedReasons: string[] = [];

  if (snapshot.hasStripeBuyButton) {
    embedReasons.push('<stripe-buy-button> custom element');
  }
  for (const src of snapshot.scriptSrcs) {
    if (/js\.stripe\.com/i.test(src)) {
      embedReasons.push(`script ${src}`);
    }
  }
  for (const action of snapshot.formActions) {
    if (/checkout\.stripe\.com/i.test(action)) {
      embedReasons.push(`form action ${action}`);
    }
  }

  const hasHostedStripeLink = snapshot.anchors.some((a) => STRIPE_HOST_RE.test(a.href));
  const hasDollarPrice = DOLLAR_PRICE_RE.test(snapshot.visibleText);
  const hasCommercialCue = COMMERCIAL_CUE_RE.test(snapshot.visibleText);

  const isCommercial =
    embedReasons.length > 0 ||
    hasHostedStripeLink ||
    (hasDollarPrice && hasCommercialCue);

  return {
    isCommercial,
    usesEmbeddedStripe: embedReasons.length > 0,
    embedReasons
  };
}

function findLegalCandidateUrl(
  anchors: readonly { href: string; text: string }[],
  origin: string,
  baseUrl: string,
  kind: 'terms' | 'privacy'
): string {
  const pathRe = kind === 'terms' ? /\/terms(?:-of-service|-and-conditions)?\/?(?:$|[?#])/i : /\/privacy(?:-policy)?\/?(?:$|[?#])/i;
  const textRe = kind === 'terms' ? /\bterms\b/i : /\bprivacy\b/i;

  for (const anchor of anchors) {
    const parsed = safeParseUrl(anchor.href, baseUrl);
    if (!parsed || parsed.origin !== origin) continue;
    if (pathRe.test(parsed.pathname) || (textRe.test(anchor.text) && parsed.pathname !== '/')) {
      return `${parsed.origin}${parsed.pathname}`;
    }
  }
  return `${origin}/${kind}`;
}

async function probeLegalPage(
  fetchFn: PaymentReadinessFetch,
  url: string,
  kind: 'terms' | 'privacy'
): Promise<{ ok: boolean; bodyText: string; reason: string }> {
  const res = await fetchWithTimeout(fetchFn, url, 'GET');
  if (!res) {
    return { ok: false, bodyText: '', reason: `${url} unreachable or timed out` };
  }
  if (res.status !== 200) {
    return { ok: false, bodyText: '', reason: `${url} returned HTTP ${res.status}` };
  }
  let html = '';
  try {
    html = await res.text();
  } catch {
    return { ok: false, bodyText: '', reason: `${url} response body unreadable` };
  }
  const stripped = stripHtmlTags(html);
  const keywordRe = kind === 'terms' ? TERMS_KEYWORD_RE : PRIVACY_KEYWORD_RE;
  const isSpaShell = EMPTY_SPA_ROOT_RE.test(html) && stripped.length < 180;
  if (isSpaShell) {
    return { ok: false, bodyText: '', reason: `${url} served an empty SPA shell (soft-404)` };
  }
  if (!keywordRe.test(stripped)) {
    return {
      ok: false,
      bodyText: stripped,
      reason: `${url} returned HTTP 200 without expected ${kind} policy keywords`
    };
  }
  return { ok: true, bodyText: stripped, reason: '' };
}

function collectPublicEmbedCandidates(
  snapshot: PageSnapshot,
  baseUrl: string
): string[] {
  const baseParsed = safeParseUrl(baseUrl, baseUrl);
  if (!baseParsed) return [];
  const targetOrigin = baseParsed.origin;
  const targetIsLoopback = isLoopbackHost(baseParsed.hostname);

  const candidates = new Set<string>();

  const maybeAdd = (raw: string): void => {
    if (!raw || raw.startsWith('data:')) return;
    const parsed = safeParseUrl(raw, baseUrl);
    if (!parsed) return;
    if (parsed.origin === targetOrigin) {
      candidates.add(parsed.href);
    } else if (targetIsLoopback && (parsed.protocol === 'https:' || parsed.protocol === 'http:') && parsed.pathname && parsed.pathname !== '/') {
      // On local loopback previews, map canonical domain og:image/badge URLs to same-path local asset so _headers is accurately tested offline
      candidates.add(new URL(parsed.pathname, targetOrigin).href);
    }
  };

  if (snapshot.ogImage) {
    maybeAdd(snapshot.ogImage);
  }
  for (const src of snapshot.imgSrcs) {
    if (/verified-badge\.svg/i.test(src)) {
      maybeAdd(src);
    }
  }

  return [...candidates];
}

function detectBrokenReturnUrls(
  snapshot: PageSnapshot,
  parsedBase: URL,
  effectiveUrl: string
): string[] {
  if (isLoopbackHost(parsedBase.hostname) || parsedBase.protocol !== 'https:') {
    return [];
  }
  const issues: string[] = [];

  const inspectTargetUrl = (label: string, rawTarget: string): void => {
    const trimmed = rawTarget.trim();
    if (!trimmed) return;
    if (/^https?:\/\/(?:localhost|127\.0\.0\.1|0\.0\.0\.0)(?::\d+)?(?:\/|$)/i.test(trimmed)) {
      issues.push(`${label}=${trimmed} (points to localhost on HTTPS production site)`);
      return;
    }
    if (/^http:\/\//i.test(trimmed)) {
      issues.push(`${label}=${trimmed} (uses insecure plaintext http:// on HTTPS production site)`);
    }
  };

  for (const anchor of snapshot.anchors) {
    const parsed = safeParseUrl(anchor.href, effectiveUrl);
    if (!parsed) continue;
    for (const param of RETURN_URL_PARAM_NAMES) {
      const val = parsed.searchParams.get(param);
      if (val) inspectTargetUrl(param, val);
    }
  }
  for (const action of snapshot.formActions) {
    const parsed = safeParseUrl(action, effectiveUrl);
    if (!parsed) continue;
    for (const param of RETURN_URL_PARAM_NAMES) {
      const val = parsed.searchParams.get(param);
      if (val) inspectTargetUrl(param, val);
    }
  }
  for (const input of snapshot.returnInputs) {
    inspectTargetUrl(input.name, input.value);
  }
  return issues;
}

export function createPaymentReadinessAuditor(deps?: {
  fetchFn?: PaymentReadinessFetch;
  fetchImpl?: PaymentReadinessFetch;
}): ProdWeldUrlAuditor {
  const fetchFn: PaymentReadinessFetch =
    deps?.fetchImpl ?? deps?.fetchFn ?? ((input, init) => fetch(input, init));

  return {
    id: 'payment-readiness',
    scope: 'url',
    tier: 'release',
    displayName: 'ArcCharter — Pre-Stripe Legitimacy, Legal & Payment Readiness Auditor',
    description:
      'Verifies commercial storefronts expose real /terms & /privacy pages, refund/cancellation disclosure, CSP/Permissions-Policy checkout compatibility, non-blocking CORP headers, live checkout/pricing funnel continuity, and safe auth/checkout return URLs.',
    bugClasses: [
      'missing-legal-policy-pages',
      'missing-refund-policy',
      'csp-blocks-payment-checkout',
      'corp-blocks-public-embed',
      'live-checkout-or-pricing-funnel-broken',
      'broken-auth-or-checkout-return-url'
    ],
    async run(ctx) {
      const effectiveUrl = ctx.telemetry.finalUrl || ctx.url;
      const parsedBase = safeParseUrl(effectiveUrl, effectiveUrl) ?? safeParseUrl(ctx.url, ctx.url);
      if (!parsedBase || (parsedBase.protocol !== 'http:' && parsedBase.protocol !== 'https:')) {
        return {
          status: 'ERROR',
          checksEvaluated: 0,
          findings: [
            {
              id: 'charter-unparseable-url',
              auditorId: 'payment-readiness',
              bugClass: 'broken-auth-or-checkout-return-url',
              severity: 'P1',
              title: 'Target URL could not be parsed as HTTP(S) for payment readiness audit',
              detail:
                'The payment readiness auditor received an invalid, unparseable, or non-HTTP(S) URL and could not inspect the page.',
              evidence: `url=${effectiveUrl || ctx.url || '(empty)'}`,
              recommendation: 'Provide a valid http:// or https:// target URL and re-run the audit.'
            }
          ]
        };
      }

      const rawSnapshot = (await ctx.page.evaluate(EXTRACT_PAGE_SNAPSHOT_SCRIPT)) as Partial<PageSnapshot> | null;
      const snapshot: PageSnapshot = {
        visibleText: typeof rawSnapshot?.visibleText === 'string' ? rawSnapshot.visibleText : '',
        anchors: Array.isArray(rawSnapshot?.anchors) ? rawSnapshot.anchors : [],
        formActions: Array.isArray(rawSnapshot?.formActions) ? rawSnapshot.formActions : [],
        scriptSrcs: Array.isArray(rawSnapshot?.scriptSrcs) ? rawSnapshot.scriptSrcs : [],
        hasStripeBuyButton: Boolean(rawSnapshot?.hasStripeBuyButton),
        stripePublishableKeys: Array.isArray(rawSnapshot?.stripePublishableKeys)
          ? rawSnapshot.stripePublishableKeys
          : [],
        returnInputs: Array.isArray(rawSnapshot?.returnInputs) ? rawSnapshot.returnInputs : [],
        ogImage: typeof rawSnapshot?.ogImage === 'string' ? rawSnapshot.ogImage : '',
        imgSrcs: Array.isArray(rawSnapshot?.imgSrcs) ? rawSnapshot.imgSrcs : []
      };

      const findings: AuditFinding[] = [];
      let checksEvaluated = 0;

      // 0. Auth / Checkout Return URL check (runs on all HTTPS non-loopback sites)
      const brokenReturns = detectBrokenReturnUrls(snapshot, parsedBase, effectiveUrl);
      if (brokenReturns.length > 0) {
        checksEvaluated++;
        findings.push({
          id: 'charter-broken-auth-or-checkout-return-url',
          auditorId: 'payment-readiness',
          bugClass: 'broken-auth-or-checkout-return-url',
          severity: 'P1',
          title: 'Auth or checkout return/callback URL points to localhost or plaintext HTTP',
          detail:
            'A production HTTPS page encodes a localhost/127.0.0.1 or plaintext http:// redirect_uri/returnUrl/success_url/callbackUrl, breaking post-login or post-checkout redirects.',
          evidence: brokenReturns.slice(0, 4).join(' | '),
          url: effectiveUrl,
          recommendation:
            'Configure production https:// return/callback URLs via environment variables and validate redirect origins.'
        });
      }

      const detection = detectCommercialStorefront(snapshot);
      if (!detection.isCommercial) {
        const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
        return {
          status: hasFail ? 'FAIL' : 'PASS',
          checksEvaluated: Math.max(checksEvaluated, 1),
          findings
        };
      }

      // 1. Legal policy pages (/terms and /privacy; origin-wide cached)
      checksEvaluated++;
      const originKey = parsedBase.origin.toLowerCase();
      const termsUrl = findLegalCandidateUrl(snapshot.anchors, parsedBase.origin, effectiveUrl, 'terms');
      const privacyUrl = findLegalCandidateUrl(snapshot.anchors, parsedBase.origin, effectiveUrl, 'privacy');
      const [termsRes, privacyRes] = await Promise.all([
        getOrRunOriginProbe(ctx.originProbeCache, `${originKey}::payment-legal::terms::${termsUrl}`, () =>
          probeLegalPage(fetchFn, termsUrl, 'terms')
        ),
        getOrRunOriginProbe(ctx.originProbeCache, `${originKey}::payment-legal::privacy::${privacyUrl}`, () =>
          probeLegalPage(fetchFn, privacyUrl, 'privacy')
        )
      ]);

      const missingLegal: string[] = [];
      if (!termsRes.ok) missingLegal.push(`Terms (${termsRes.reason})`);
      if (!privacyRes.ok) missingLegal.push(`Privacy (${privacyRes.reason})`);

      if (missingLegal.length > 0) {
        findings.push({
          id: 'charter-missing-legal-policy-pages',
          auditorId: 'payment-readiness',
          bugClass: 'missing-legal-policy-pages',
          severity: 'P1',
          findingScope: 'origin',
          title: 'Commercial storefront is missing verified Terms or Privacy policy pages',
          detail:
            'Payment processors require reachable, non-empty Terms of Service and Privacy Policy pages on the same domain before approving live billing.',
          evidence: missingLegal.join(' | '),
          url: effectiveUrl,
          recommendation:
            'Publish dedicated static or SSR /terms and /privacy pages with clear business identity, service scope, and data-handling disclosures, and link both in your footer.'
        });
      }

      // 2. Refund / cancellation / revision disclosure
      checksEvaluated++;
      const combinedPolicyText = `${snapshot.visibleText}\n${termsRes.ok ? termsRes.bodyText : ''}`;
      if (!REFUND_POLICY_RE.test(combinedPolicyText)) {
        findings.push({
          id: 'charter-missing-refund-policy',
          auditorId: 'payment-readiness',
          bugClass: 'missing-refund-policy',
          severity: 'P1',
          title: 'Commercial storefront omits refund, cancellation, or final-sale disclosure',
          detail:
            'Neither the storefront page nor the /terms document states a refund, cancellation, money-back, or final-sale policy.',
          evidence: `No refund/cancellation keywords found in storefront text (${snapshot.visibleText.length} chars) or fetched /terms (${termsRes.ok ? termsRes.bodyText.length : 0} chars)`,
          url: effectiveUrl,
          recommendation:
            'Add a clear refund and cancellation policy on your pricing/checkout surface and inside /terms before activating live payments.'
        });
      }

      // 3. CSP & Permissions-Policy compatibility for embedded Stripe checkout
      checksEvaluated++;
      if (detection.usesEmbeddedStripe) {
        const cspHeader = getHeaderCaseInsensitive(ctx.telemetry.mainHeaders, 'content-security-policy');
        const permPolicy = getHeaderCaseInsensitive(ctx.telemetry.mainHeaders, 'permissions-policy');
        const blockReasons: string[] = [];

        if (cspHeader) {
          const directives = parseCspDirectives(cspHeader);
          const usesJsOrButton =
            snapshot.hasStripeBuyButton || snapshot.scriptSrcs.some((s) => /js\.stripe\.com/i.test(s));
          const usesCheckoutForm = snapshot.formActions.some((a) => /checkout\.stripe\.com/i.test(a));

          if (usesJsOrButton) {
            if (!cspDirectiveAllowsStripeHost(directives, 'script-src', ['js.stripe.com'])) {
              blockReasons.push('script-src blocks https://js.stripe.com');
            }
            if (!cspDirectiveAllowsStripeHost(directives, 'frame-src', ['js.stripe.com', 'checkout.stripe.com'])) {
              blockReasons.push('frame-src blocks https://js.stripe.com / https://checkout.stripe.com');
            }
            if (!cspDirectiveAllowsStripeHost(directives, 'connect-src', ['api.stripe.com'])) {
              blockReasons.push('connect-src blocks https://api.stripe.com');
            }
          }
          if (usesCheckoutForm && !cspDirectiveAllowsStripeHost(directives, 'form-action', ['checkout.stripe.com'])) {
            blockReasons.push('form-action blocks https://checkout.stripe.com');
          }
        }

        if (permPolicy && /\bpayment\s*=\s*\(\s*\)/i.test(permPolicy)) {
          blockReasons.push('Permissions-Policy disables payment=()');
        }

        if (blockReasons.length > 0) {
          findings.push({
            id: 'charter-csp-blocks-payment-checkout',
            auditorId: 'payment-readiness',
            bugClass: 'csp-blocks-payment-checkout',
            severity: 'P1',
            title: 'HTTP headers block embedded payment checkout',
            detail:
              'The page embeds Stripe checkout components, but Content-Security-Policy or Permissions-Policy blocks required origins or the Payment Request API.',
            evidence: `${detection.embedReasons.join(', ')} blocked by: ${blockReasons.join('; ')}`,
            url: effectiveUrl,
            recommendation:
              'Allow required Stripe origins in script-src/frame-src/connect-src/form-action and remove payment=() from Permissions-Policy, or use hosted buy.stripe.com links.'
          });
        }
      }

      // 4. Cross-Origin-Resource-Policy check on public embeds (og:image / verified-badge.svg; cached per embedUrl)
      checksEvaluated++;
      const embedUrls = collectPublicEmbedCandidates(snapshot, effectiveUrl);
      const blockedEmbeds: string[] = [];
      for (const embedUrl of embedUrls) {
        const corpValue = await getOrRunOriginProbe(
          ctx.originProbeCache,
          `${originKey}::payment-corp::${embedUrl}`,
          async () => {
            let res = await fetchWithTimeout(fetchFn, embedUrl, 'HEAD');
            if (res && res.status === 405) {
              res = await fetchWithTimeout(fetchFn, embedUrl, 'GET');
            }
            if (!res || res.status !== 200) return null;
            return (res.headers.get('cross-origin-resource-policy') ?? '').trim().toLowerCase();
          }
        );
        if (corpValue === null) continue;
        const corpTokens = corpValue.split(',').map((t) => t.trim()).filter(Boolean);
        if (corpTokens.some((t) => t === 'same-origin' || t === 'same-site')) {
          blockedEmbeds.push(`${embedUrl} (Cross-Origin-Resource-Policy: ${corpValue})`);
        }
      }

      if (blockedEmbeds.length > 0) {
        findings.push({
          id: 'charter-corp-blocks-public-embed',
          auditorId: 'payment-readiness',
          bugClass: 'corp-blocks-public-embed',
          severity: 'P1',
          findingScope: 'origin',
          title: 'Public embed asset is blocked by Cross-Origin-Resource-Policy: same-origin',
          detail:
            'Setting Cross-Origin-Resource-Policy: same-origin on public social cards (og:image) or embeddable badges (verified-badge.svg) prevents external websites, READMEs, and unfurlers from rendering them.',
          evidence: blockedEmbeds.join(' | '),
          url: effectiveUrl,
          recommendation:
            'Set Cross-Origin-Resource-Policy: cross-origin specifically on /og-image.png, /verified-badge.svg, and other intentionally shareable public assets.'
        });
      }

      // 5. Live Checkout & Pricing Funnel Continuity (offline DOM checks + online-gated HTTP checks)
      const checkoutFunnelErrors: string[] = [];
      let ranFunnelProbe = false;
      const isProdOrigin = !isLoopbackHost(parsedBase.hostname);

      if (isProdOrigin) {
        for (const pk of snapshot.stripePublishableKeys) {
          if (/^pk_test_/i.test(pk)) {
            checkoutFunnelErrors.push(`<stripe-buy-button> uses test publishable key (${pk.slice(0, 14)}...) on production origin`);
          }
        }
        for (const anchor of snapshot.anchors) {
          const href = anchor.href.trim();
          if (TEST_CHECKOUT_URL_RE.test(href)) {
            checkoutFunnelErrors.push(`Test/sandbox checkout link "${href}" shipped on production storefront`);
          } else if (
            CHECKOUT_CTA_TEXT_RE.test(anchor.text) &&
            /^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(href)
          ) {
            checkoutFunnelErrors.push(`Checkout CTA "${anchor.text.slice(0, 30)}" links to localhost (${href})`);
          }
        }
        for (const action of snapshot.formActions) {
          const trimmed = action.trim();
          if (TEST_CHECKOUT_URL_RE.test(trimmed)) {
            checkoutFunnelErrors.push(`Checkout form action points to test/sandbox endpoint (${trimmed})`);
          } else if (/^https?:\/\/(?:localhost|127\.0\.0\.1)(?::\d+)?/i.test(trimmed)) {
            checkoutFunnelErrors.push(`Checkout form action points to localhost (${trimmed})`);
          }
        }
      }

      // Offline-safe interactive pricing-tier toggle check (never submits forms; skipped in passiveOnly mode)
      if (!ctx.passiveOnly) {
      try {
        const toggleRes = (await ctx.page.evaluate(PRICING_TOGGLE_PROBE_SCRIPT)) as {
          checked?: boolean;
          dead?: boolean;
          evidence?: string;
        } | null;
        if (toggleRes?.checked) {
          ranFunnelProbe = true;
          if (toggleRes.dead && toggleRes.evidence) {
            checkoutFunnelErrors.push(toggleRes.evidence);
          }
        }
      } catch {
        // Non-fatal in mock/minimal page environments
      }
      }

      // Online-only external checkout HTTP reachability check (strictly gated on ctx.online === true and !passiveOnly)
      if (ctx.online && !ctx.passiveOnly) {
        const externalCheckoutUrls = new Set<string>();
        for (const anchor of snapshot.anchors) {
          const href = anchor.href.trim();
          if (EXTERNAL_CHECKOUT_URL_RE.test(href)) externalCheckoutUrls.add(href);
        }
        for (const action of snapshot.formActions) {
          const trimmed = action.trim();
          if (EXTERNAL_CHECKOUT_URL_RE.test(trimmed)) externalCheckoutUrls.add(trimmed);
        }
        if (externalCheckoutUrls.size > 0) ranFunnelProbe = true;
        for (const checkoutUrl of [...externalCheckoutUrls].slice(0, 6)) {
          const status = await getOrRunOriginProbe(
            ctx.originProbeCache,
            `${originKey}::payment-checkout-reach::${checkoutUrl}`,
            async () => {
              let res = await fetchWithTimeout(fetchFn, checkoutUrl, 'HEAD');
              if (res && res.status === 405) {
                res = await fetchWithTimeout(fetchFn, checkoutUrl, 'GET');
              }
              return res ? res.status : null;
            }
          );
          if (status === null) {
            checkoutFunnelErrors.push(`External checkout URL unreachable: ${checkoutUrl}`);
          } else if (status >= 400) {
            checkoutFunnelErrors.push(`External checkout URL returned HTTP ${status}: ${checkoutUrl}`);
          }
        }
      }

      if (ranFunnelProbe || checkoutFunnelErrors.length > 0) {
        checksEvaluated++;
      }

      if (checkoutFunnelErrors.length > 0) {
        findings.push({
          id: 'charter-live-checkout-or-pricing-funnel-broken',
          auditorId: 'payment-readiness',
          bugClass: 'live-checkout-or-pricing-funnel-broken',
          severity: 'P0',
          title: 'Live checkout or pricing funnel is broken',
          detail:
            'A production checkout link uses test/localhost targets, returned HTTP >= 400, or a pricing billing-cycle toggle produced zero DOM price change — directly blocking customer revenue.',
          evidence: checkoutFunnelErrors.slice(0, 4).join(' | '),
          url: effectiveUrl,
          recommendation:
            'Replace test/localhost checkout URLs with live verified Stripe/Paddle/LemonSqueezy links, fix dead pricing-tier toggle state handlers, and confirm HTTP 200 reachability.'
        });
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated,
        findings
      };
    }
  };
}

export const auditor: ProdWeldUrlAuditor = createPaymentReadinessAuditor();
