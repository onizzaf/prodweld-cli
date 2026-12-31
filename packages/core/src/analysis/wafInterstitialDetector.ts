/**
 * Shared pure-TS WAF / anti-bot interstitial detector (zero node:* imports).
 * Reused across runAudit.ts, privacyAndConsent.auditor.ts, and canaryCheck.ts.
 */

export interface WafInterstitialDetectionInput {
  mainHeaders?: Record<string, string>;
  mainStatus?: number;
  setCookieHeaders?: readonly string[];
  cookieNames?: readonly string[];
  isInterstitialDom?: boolean;
  hasAntiBotScript?: boolean;
  pageTitle?: string;
  htmlSnippet?: string;
  bodyTextLength?: number;
  hasCaptchaContainer?: boolean;
}

export interface WafInterstitialDetectionResult {
  blocked: boolean;
  fullInterstitial: boolean;
  detected: boolean;
  vendor?: string;
  indicator: string;
}

export interface WafInterstitialDomProbe {
  title: string;
  htmlSnippet: string;
  bodyTextLength: number;
  isInterstitialDom: boolean;
  hasAntiBotScript: boolean;
  hasCaptchaContainer: boolean;
}

export const ANTIBOT_COOKIE_NAME_RE =
  /^(?:__cf_bm|cf_clearance|__cf_chl_[a-z0-9_-]*|_px3|_px2|_pxvid|datadome|aws-waf-token)$/i;

/**
 * Plain string IIFE expression (avoids esbuild keepNames __name injection into page.evaluate).
 */
export const COLLECT_WAF_INTERSTITIAL_DOM_SCRIPT = `(() => {
  const title = (document.title || '').trim();
  const htmlSnippet = (document.documentElement ? (document.documentElement.outerHTML || '') : '').slice(0, 12000);
  const bodyText = document.body ? (document.body.innerText || document.body.textContent || '').trim() : '';
  const bodyTextLength = bodyText.length;
  const hasAntiBotScript = /\\/cdn-cgi\\/challenge-platform\\//i.test(htmlSnippet);
  const hasCaptchaContainer = Boolean(
    document.querySelector('.cf-turnstile, .g-recaptcha, .h-captcha, #challenge-form, #px-captcha, [data-sitekey]')
  );
  const isInterstitialDom =
    (/^just a moment\\.{0,3}$/i.test(title) && /\\bcf_chl_opt\\b/i.test(htmlSnippet)) ||
    (/^attention required!\\s*\\|\\s*cloudflare$/i.test(title)) ||
    (/id=["']?(?:cf-challenge-running|challenge-running|challenge-stage)["']?/i.test(htmlSnippet)) ||
    (/\\/_fs-ch-[A-Za-z0-9_-]+\\//i.test(htmlSnippet) || /\\b_fs_ch_st_[A-Za-z0-9_-]*/i.test(htmlSnippet)) ||
    (/\\b(?:awswaf|aws-waf-captcha|_pxCaptcha)\\b/i.test(htmlSnippet) || /\\/px-captcha\\b/i.test(htmlSnippet)) ||
    (/(?:geo\\.)?captcha-delivery\\.com/i.test(htmlSnippet)) ||
    (/akamai/i.test(title) && /access denied/i.test(title)) ||
    (bodyTextLength < 600 && hasCaptchaContainer && (hasAntiBotScript || /verify you are human|checking your browser|security check/i.test(bodyText)));
  return {
    title,
    htmlSnippet,
    bodyTextLength,
    isInterstitialDom,
    hasAntiBotScript,
    hasCaptchaContainer
  };
})()`;

function getHeaderCI(headers: Record<string, string> | undefined, name: string): string {
  if (!headers) return '';
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return '';
}

function extractCookieNames(
  setCookieHeaders: readonly string[] | undefined,
  mainHeaders: Record<string, string> | undefined,
  extraCookieNames: readonly string[] | undefined
): string[] {
  const names = new Set<string>();
  for (const n of extraCookieNames ?? []) {
    if (typeof n === 'string' && n.trim()) names.add(n.trim());
  }
  const rawValues: string[] = [];
  if (Array.isArray(setCookieHeaders)) {
    for (const h of setCookieHeaders) {
      if (typeof h === 'string' && h.trim()) rawValues.push(h.trim());
    }
  }
  const mainSetCookie = getHeaderCI(mainHeaders, 'set-cookie');
  if (mainSetCookie.trim()) {
    for (const line of mainSetCookie.split(/\r?\n/)) {
      if (line.trim()) rawValues.push(line.trim());
    }
  }
  for (const val of rawValues) {
    const eqIdx = val.indexOf('=');
    const semiIdx = val.indexOf(';');
    const nameEnd = eqIdx !== -1 && (semiIdx === -1 || eqIdx < semiIdx) ? eqIdx : semiIdx;
    const name = (nameEnd === -1 ? val : val.slice(0, nameEnd)).trim();
    if (name) names.add(name);
  }
  return [...names];
}

function inferVendorFromHtml(html: string, title: string): string | undefined {
  if (
    /\bcf_chl_opt\b/i.test(html) ||
    /\/cdn-cgi\/challenge-platform\//i.test(html) ||
    /id=["']?(?:cf-challenge-running|challenge-running|challenge-stage)["']?/i.test(html) ||
    /^just a moment\.{0,3}$/i.test(title) ||
    /^attention required!\s*\|\s*cloudflare$/i.test(title)
  ) {
    return 'Cloudflare';
  }
  if (/(?:geo\.)?captcha-delivery\.com/i.test(html)) return 'DataDome';
  if (/\b(?:awswaf|aws-waf-captcha)\b/i.test(html)) return 'AWS WAF';
  if (/\/_fs-ch-[A-Za-z0-9_-]+\//i.test(html) || /\b_fs_ch_st_[A-Za-z0-9_-]*/i.test(html)) {
    return 'Fastly';
  }
  if (/\b_pxCaptcha\b/i.test(html) || /\/px-captcha\b/i.test(html)) return 'PerimeterX';
  if (/akamai/i.test(title) || /akamai/i.test(html)) return 'Akamai';
  return undefined;
}

export function detectWafInterstitialSignal(
  input: WafInterstitialDetectionInput
): WafInterstitialDetectionResult {
  const headers = input.mainHeaders;
  const html = input.htmlSnippet ?? '';
  const title = (input.pageTitle ?? '').trim();
  const status = input.mainStatus ?? 0;

  const cfMitigated = getHeaderCI(headers, 'cf-mitigated').trim().toLowerCase();
  if (cfMitigated === 'challenge' || cfMitigated === 'managed' || cfMitigated === 'turnstile') {
    return {
      blocked: true,
      fullInterstitial: true,
      detected: true,
      vendor: 'Cloudflare',
      indicator: `cf-mitigated: ${cfMitigated}`
    };
  }

  if (getHeaderCI(headers, 'x-datadome-cid') || getHeaderCI(headers, 'x-dd-b')) {
    return {
      blocked: true,
      fullInterstitial: true,
      detected: true,
      vendor: 'DataDome',
      indicator: 'DataDome challenge header'
    };
  }

  const awsWaf = getHeaderCI(headers, 'x-amzn-waf-action').trim().toLowerCase();
  if (awsWaf === 'captcha' || awsWaf === 'challenge') {
    return {
      blocked: true,
      fullInterstitial: true,
      detected: true,
      vendor: 'AWS WAF',
      indicator: `x-amzn-waf-action: ${awsWaf}`
    };
  }

  const htmlVendor = inferVendorFromHtml(html, title);
  const htmlInterstitial =
    Boolean(input.isInterstitialDom) ||
    (/^just a moment\.{0,3}$/i.test(title) && /\bcf_chl_opt\b/i.test(html)) ||
    /^attention required!\s*\|\s*cloudflare$/i.test(title) ||
    /id=["']?(?:cf-challenge-running|challenge-running|challenge-stage)["']?/i.test(html) ||
    /\/_fs-ch-[A-Za-z0-9_-]+\//i.test(html) ||
    /\b_fs_ch_st_[A-Za-z0-9_-]*/i.test(html) ||
    /\b(?:awswaf|aws-waf-captcha|_pxCaptcha)\b/i.test(html) ||
    /\/px-captcha\b/i.test(html) ||
    /(?:geo\.)?captcha-delivery\.com/i.test(html) ||
    (/akamai/i.test(title) && /access denied/i.test(title)) ||
    (typeof input.bodyTextLength === 'number' &&
      input.bodyTextLength < 600 &&
      Boolean(input.hasCaptchaContainer) &&
      (Boolean(input.hasAntiBotScript) || /verify you are human|checking your browser|security check/i.test(html)));

  if (htmlInterstitial) {
    return {
      blocked: true,
      fullInterstitial: true,
      detected: true,
      ...(htmlVendor ? { vendor: htmlVendor } : {}),
      indicator: htmlVendor
        ? `${htmlVendor} challenge interstitial DOM`
        : 'WAF/anti-bot challenge interstitial DOM'
    };
  }

  if (status === 429) {
    return {
      blocked: true,
      fullInterstitial: true,
      detected: true,
      indicator: 'HTTP 429 rate-limit response'
    };
  }

  if ((status === 403 || status === 503) && (input.hasAntiBotScript || htmlVendor)) {
    return {
      blocked: true,
      fullInterstitial: true,
      detected: true,
      ...(htmlVendor ? { vendor: htmlVendor } : {}),
      indicator: htmlVendor
        ? `${htmlVendor} HTTP ${status} challenge response`
        : `HTTP ${status} anti-bot challenge response`
    };
  }

  const cookieNames = extractCookieNames(input.setCookieHeaders, headers, input.cookieNames);
  const botCookie = cookieNames.find((c) => ANTIBOT_COOKIE_NAME_RE.test(c));
  if (botCookie) {
    return {
      blocked: false,
      fullInterstitial: false,
      detected: true,
      indicator: `anti-bot edge cookie (${botCookie})`
    };
  }

  if (input.hasAntiBotScript) {
    return {
      blocked: false,
      fullInterstitial: false,
      detected: true,
      vendor: 'Cloudflare',
      indicator: 'anti-bot challenge-platform script'
    };
  }

  return { blocked: false, fullInterstitial: false, detected: false, indicator: '' };
}
