/**
 * Pure, zero-Node-dependency Runtime Mitigation Profile Evaluator.
 * Reuses `splitHttpCspPolicies` and `parseCspDirectives` from `cspPolicyAnalyzer.ts`
 * (zero duplicate CSP parser).
 * Safe for Node CLI, browser bundles, and Cloudflare Workers (P7 allowlist).
 */
import {
  parseCspDirectives,
  splitHttpCspPolicies
} from '../analysis/cspPolicyAnalyzer.js';
import type { RuntimeMitigationProfile } from '../types.js';

export interface RuntimeMitigationProbeResults {
  nonces?: readonly string[];
  statusCodes?: readonly number[];
  responseHeadersList?: readonly Record<string, string>[];
  botChallengeDetected?: boolean;
}

const VALID_NONCE_RE = /^'nonce-([A-Za-z0-9+/_=-]{8,})'$/i;
const VALID_HASH_RE = /^'sha(?:256|384|512)-[A-Za-z0-9+/_=-]{16,}'$/i;

function getHeaderCI(
  headers: Record<string, string> | undefined,
  name: string
): string | undefined {
  if (!headers) return undefined;
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) return v;
  }
  return undefined;
}

function extractNoncesFromCspHeader(cspRaw: string | undefined): string[] {
  if (!cspRaw) return [];
  const nonces: string[] = [];
  for (const policy of splitHttpCspPolicies(cspRaw)) {
    const dirs = parseCspDirectives(policy);
    const scriptSrc = dirs.get('script-src') ?? dirs.get('default-src') ?? [];
    for (const token of scriptSrc) {
      const m = VALID_NONCE_RE.exec(token);
      if (m?.[1]) nonces.push(m[1]);
    }
  }
  return nonces;
}

function isCookiesHardened(setCookieHeaders?: readonly string[]): boolean {
  if (!setCookieHeaders || setCookieHeaders.length === 0) return false;
  for (const raw of setCookieHeaders) {
    const lower = raw.toLowerCase();
    if (!/\bhttponly\b/.test(lower)) return false;
    if (!/\bsecure\b/.test(lower)) return false;
    if (!/\bsamesite=(?:lax|strict|none)\b/.test(lower)) return false;
  }
  return true;
}

/**
 * Evaluates HTTP CSP Level 3 headers, Set-Cookie flags, and multi-request probe
 * nonces/WAF signals into a structured `RuntimeMitigationProfile`.
 */
export function evaluateRuntimeMitigation(
  headers: Record<string, string> | undefined,
  setCookieHeaders?: readonly string[],
  probeResults?: RuntimeMitigationProbeResults
): RuntimeMitigationProfile {
  const cspHeader = getHeaderCI(headers, 'content-security-policy');
  const cfMitigated = getHeaderCI(headers, 'cf-mitigated') ?? '';

  let hasStrictDynamic = false;
  let hasUnsafeEval = false;
  let hasValidScriptGate = false;
  let hasBaseUriRestricted = false;
  let hasObjectSrcNone = false;

  if (cspHeader && cspHeader.trim().length > 0) {
    for (const rawPolicy of splitHttpCspPolicies(cspHeader)) {
      const dirs = parseCspDirectives(rawPolicy);
      const baseUri = dirs.get('base-uri');
      if (
        baseUri &&
        baseUri.length > 0 &&
        baseUri.every((t) => t === "'none'" || t === "'self'")
      ) {
        hasBaseUriRestricted = true;
      }

      const objectSrc = dirs.get('object-src') ?? dirs.get('default-src');
      if (objectSrc && objectSrc.length === 1 && objectSrc[0] === "'none'") {
        hasObjectSrcNone = true;
      }

      const scriptSrc = dirs.get('script-src') ?? dirs.get('default-src');
      if (!scriptSrc || scriptSrc.length === 0) continue;

      const policyStrictDynamic = scriptSrc.includes("'strict-dynamic'");
      const policyUnsafeEval = scriptSrc.includes("'unsafe-eval'");
      const policyUnsafeInline = scriptSrc.includes("'unsafe-inline'");
      const policyHasNonceOrHash = scriptSrc.some(
        (t) => VALID_NONCE_RE.test(t) || VALID_HASH_RE.test(t)
      );
      const policyHasWildcardOrScheme = scriptSrc.some(
        (t) => t === '*' || t === 'http:' || t === 'https:' || t === 'data:' || t === 'blob:'
      );

      if (policyStrictDynamic) hasStrictDynamic = true;
      if (policyUnsafeEval) hasUnsafeEval = true;

      // CSP3 strict script-src:
      // - Requires 'strict-dynamic' OR valid nonce/hash
      // - Rejects 'unsafe-eval'
      // - Rejects 'unsafe-inline' when nonce/hash is missing (or when 'strict-dynamic' is missing)
      // - Rejects wildcard/broad scheme URLs unless neutralized by 'strict-dynamic'
      const policyBlocksInlineAndBroad =
        !policyUnsafeEval &&
        (policyStrictDynamic || policyHasNonceOrHash) &&
        (!policyUnsafeInline || (policyHasNonceOrHash && policyStrictDynamic)) &&
        (!policyHasWildcardOrScheme || policyStrictDynamic);

      if (policyBlocksInlineAndBroad) {
        hasValidScriptGate = true;
      }
    }
  }

  // Evaluate nonce rotation across multiple requests if probe nonces/headers were supplied
  const observedNonces: string[] = [];
  if (probeResults?.nonces && probeResults.nonces.length > 0) {
    for (const n of probeResults.nonces) {
      if (n.trim()) observedNonces.push(n.trim());
    }
  } else if (probeResults?.responseHeadersList && probeResults.responseHeadersList.length > 0) {
    for (const h of probeResults.responseHeadersList) {
      const extracted = extractNoncesFromCspHeader(getHeaderCI(h, 'content-security-policy'));
      if (extracted[0]) observedNonces.push(extracted[0]);
    }
  }

  let nonceRotatedPerRequest: boolean | null = null;
  let staticNonceReused = false;
  if (observedNonces.length >= 2) {
    const uniqueCount = new Set(observedNonces).size;
    if (uniqueCount < observedNonces.length) {
      nonceRotatedPerRequest = false;
      staticNonceReused = true;
    } else {
      nonceRotatedPerRequest = true;
      staticNonceReused = false;
    }
  }

  const wafBotGateHit = Boolean(
    probeResults?.botChallengeDetected ||
      /challenge|managed|turnstile/i.test(cfMitigated) ||
      probeResults?.statusCodes?.some((code) => code === 429)
  );

  const hasBaseUriAndObjectSrcNone = hasBaseUriRestricted && hasObjectSrcNone;
  const csp3EffectiveForXss =
    hasValidScriptGate &&
    !hasUnsafeEval &&
    hasBaseUriAndObjectSrcNone &&
    !staticNonceReused;

  return {
    csp3EffectiveForXss,
    nonceRotatedPerRequest,
    staticNonceReused,
    hasStrictDynamic,
    hasUnsafeEval,
    hasBaseUriAndObjectSrcNone,
    cookiesHardened: isCookiesHardened(setCookieHeaders),
    wafBotGateHit
  };
}

export function isEffectiveXssMitigation(
  profile: RuntimeMitigationProfile | undefined
): boolean {
  return Boolean(
    profile &&
      profile.csp3EffectiveForXss &&
      !profile.staticNonceReused &&
      !profile.wafBotGateHit
  );
}
