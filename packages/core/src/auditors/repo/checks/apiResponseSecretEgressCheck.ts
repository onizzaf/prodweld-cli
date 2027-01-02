import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts)\/|\.(?:test|spec|d|stor(?:y|ies))\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const API_ROUTE_PATH_RE = /(?:^|\/)(?:api|routes|server|functions)\//i;
const OAUTH_TOKEN_ISSUANCE_PATH_RE = /(?:^|\/)(?:oauth|token|login|signin|auth\/callback|refresh)(?:\/|\.[a-z]+$)/i;

const JSON_RESPONSE_CALL_RE = /\b(?:res\.json|NextResponse\.json|Response\.json|c\.json)\s*\(/g;

const ENV_SECRET_EGRESS_RE =
  /\bprocess\.env\.(?!NEXT_PUBLIC_|VITE_|PUBLIC_)[A-Z0-9_]*(?:SECRET|API_KEY|PRIVATE_KEY|SIGNING_KEY|WEBHOOK_SECRET|PASSWORD|MASTER_KEY|SERVICE_ROLE_KEY)[A-Z0-9_]*/;

const RAW_SECRET_PROP_RE =
  /\b(?:apiKey|api_key|secretKey|secret_key|privateKey|private_key|webhookSecret|webhook_secret|clientSecret|client_secret|signingSecret|signing_secret|masterKey|passwordHash|password_hash)\b(?:\s*:\s*([^,}\n]+)|\s*[,}])/g;

const SAFE_SECRET_VALUE_RE =
  /^\s*(?:null|undefined|true|false|['"](?:\*+|redacted|\[REDACTED\]|masked|configured|missing|)['"]|Boolean\s*\(|!!|redact\w*\s*\(|mask\w*\s*\(|has[A-Z])/i;

const STRIPE_CLIENT_SECRET_CONTEXT_RE =
  /\b(?:stripe|paymentIntents?|payment_intent|setupIntents?|setup_intent|billingService|createSubscription|createPaymentIntent|createSetupIntent|ephemeralKey)\b/i;

const STRIPE_CLIENT_SECRET_PATH_RE = /(?:^|\/)(?:stripe|billing|checkout|payment|subscription)(?:[-_/]|$)/i;

function extractBalancedCallArgs(code: string, openParenIdx: number, maxLen = 600): string {
  let depth = 1;
  let quote: string | null = null;
  const limit = Math.min(code.length, openParenIdx + 1 + maxLen);
  for (let i = openParenIdx + 1; i < limit; i++) {
    const ch = code[i];
    if (quote) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === '`') {
      quote = ch;
      continue;
    }
    if (ch === '(') depth++;
    else if (ch === ')') {
      depth--;
      if (depth === 0) return code.slice(openParenIdx + 1, i);
    }
  }
  return code.slice(openParenIdx + 1, limit);
}

export const apiResponseSecretEgressChecks: ProdWeldRepoAuditor = {
  id: 'tier1-api-response-secret-egress',
  scope: 'repo',
  tier: 'fast',
  displayName: 'API Response Secret Egress Guard',
  description: 'Detects server API JSON responses echoing raw secrets, private keys, or server env credentials back to clients.',
  bugClasses: ['api-response-secret-egress'],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (!SOURCE_FILE_RE.test(normPath) || SKIP_PATH_RE.test(normPath)) continue;
      if (!API_ROUTE_PATH_RE.test(normPath)) continue;

      const text = file.readText();
      if (!text || !text.includes('.json(')) continue;

      checksEvaluated++;
      const clean = getStrippedCode(file);
      const isStripeClientSecretContext =
        STRIPE_CLIENT_SECRET_PATH_RE.test(normPath) || STRIPE_CLIENT_SECRET_CONTEXT_RE.test(clean);
      JSON_RESPONSE_CALL_RE.lastIndex = 0;
      let respMatch: RegExpExecArray | null;
      while ((respMatch = JSON_RESPONSE_CALL_RE.exec(clean)) !== null) {
        const openParenIdx = respMatch.index + respMatch[0].length - 1;
        const argStart = openParenIdx + 1;
        const argBody = extractBalancedCallArgs(clean, openParenIdx);
        // Empty .json() is fetch Response deserialization (e.g. `return res.json()`), not server egress.
        if (!argBody.trim()) continue;

        const envHit = ENV_SECRET_EGRESS_RE.exec(argBody);
        if (envHit) {
          const line = findLineNumber(text, argStart + envHit.index);
          findings.push({
            id: `api-response-secret-egress-${normPath}-${line}`,
            auditorId: 'secrets',
            bugClass: 'api-response-secret-egress',
            severity: 'P1',
            title: `API JSON response leaks server secret (${envHit[0]}) to client in ${normPath}`,
            detail:
              'Server route returns a sensitive server-side environment secret directly inside an HTTP JSON response body, exposing credentials to any client.',
            evidence: envHit[0],
            filePath: normPath,
            line,
            recommendation:
              'Never serialize server secrets into HTTP responses; return only boolean readiness flags (e.g. configured: Boolean(process.env.API_KEY)) or masked last-4 previews.'
          });
          break;
        }

        if (OAUTH_TOKEN_ISSUANCE_PATH_RE.test(normPath)) continue;

        RAW_SECRET_PROP_RE.lastIndex = 0;
        let propHit: RegExpExecArray | null;
        let reported = false;
        while ((propHit = RAW_SECRET_PROP_RE.exec(argBody)) !== null) {
          const rawVal = propHit[1];
          if (rawVal !== undefined && SAFE_SECRET_VALUE_RE.test(rawVal)) continue;
          const matchedPropName = propHit[0].match(/^[A-Za-z0-9_]+/)?.[0] ?? '';
          if (
            isStripeClientSecretContext &&
            (matchedPropName === 'clientSecret' || matchedPropName === 'client_secret')
          ) {
            continue;
          }
          const line = findLineNumber(text, argStart + propHit.index);
          findings.push({
            id: `api-response-secret-egress-${normPath}-${line}`,
            auditorId: 'secrets',
            bugClass: 'api-response-secret-egress',
            severity: 'P1',
            title: `API JSON response returns raw secret field in ${normPath}`,
            detail:
              'Server route serializes a raw API key, secret key, private key, or password hash back into the client HTTP JSON response.',
            evidence: propHit[0].replace(/\s+/g, ' ').slice(0, 120),
            filePath: normPath,
            line,
            recommendation:
              'Strip secret fields via explicit DTO projection before calling res.json()/NextResponse.json(), or return only a boolean configured flag.'
          });
          reported = true;
          break;
        }
        if (reported) break;
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
