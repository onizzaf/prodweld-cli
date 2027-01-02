import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';
import { getProductionFiles, isEphemeralVerificationScriptPath } from '../../../runner/posixPathUtils.js';

const AUDITOR_ID = 'host-header-rebinding';
const BUG_UNTRUSTED_HOST_URL = 'untrusted-host-header-url';
const BUG_DNS_REBINDING_SERVER = 'dns-rebinding-unguarded-local-server';
export const BUG_SPOOFABLE_IP_HEADER = 'spoofable-ip-header-trust';

const SPOOFABLE_IP_HEADER_RE =
  /(?:req\.headers\s*\[\s*['"](?:x-forwarded-for|x-real-ip|x-client-ip)['"]\s*\]|req\.(?:get|header)\s*\(\s*['"](?:x-forwarded-for|x-real-ip|x-client-ip)['"]\s*\)|headers\.get\s*\(\s*['"](?:x-forwarded-for|x-real-ip|x-client-ip)['"]\s*\))/i;

const IP_SECURITY_GATE_CONTEXT_RE =
  /\b(?:rateLimit|rateLimiter|ratelimit|checkRateLimit|enforceRateLimit|ipAllowlist|ipBlocklist|allowlist|blocklist|blacklist|whitelist|isAllowedIp|ipGuard|requireAdmin|too many requests)\b|\b429\b/i;

const TRUSTED_PROXY_GUARD_RE =
  /\b(?:trust\s+proxy|cf-connecting-ip|true-client-ip|x-vercel-forwarded-for|fly-client-ip|trustedProx\w*|TRUSTED_PROXY\w*|TRUSTED_PROXIES)\b/i;

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const HOST_HEADER_EXPR_SRC =
  `(?:req\\.headers(?:\\.host|\\[['"](?:host|x-forwarded-host)['"]\\])|req\\.(?:get|header)\\s*\\(\\s*['"](?:host|x-forwarded-host)['"]\\s*\\)|headers\\.get\\s*\\(\\s*['"](?:host|x-forwarded-host)['"]\\s*\\))`;

const HOST_HEADER_URL_RE = new RegExp(
  `(?:https?:\\/\\/\\$\\{\\s*${HOST_HEADER_EXPR_SRC}|['"]https?:\\/\\/['"]\\s*\\+\\s*${HOST_HEADER_EXPR_SRC})`,
  'gi'
);

const HOST_VAR_ASSIGN_RE = new RegExp(
  `\\b(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=[^;\\n]*${HOST_HEADER_EXPR_SRC}`,
  'gi'
);

// Named Host-header guard helpers are recognized by shape rather than an exact name list, so
// `isAllowedHostHeader(req.headers.host)`, `isLoopbackHost(...)`, `validateHostHeader(...)`,
// `assertTrustedHostname(...)` etc. all count. The helper must be *called* (trailing `(`).
export const HOST_GUARD_HELPER_CALL_RE =
  /\b(?:(?:is|has)(?:Allowed|Valid|Trusted|Permitted|Safe|Loopback|Local|Known|Expected)\w*|(?:validate|assert|check|verify|ensure|require|guard|enforce)(?:Allowed|Valid|Trusted|Loopback|Local|Expected)?)Host(?:Header|name)?(?:Allowed|Valid|Trusted)?\s*\(/;

const DECL_PREFIX_RE =
  /(?:\bfunction\s*\*?\s*|(?:^|[;{}\n])\s*(?:(?:export|default|public|private|protected|static|async|override|readonly|declare)\s+)*)$/;

/**
 * True only when a named Host-header guard helper is actually *invoked* somewhere in `code`.
 * A bare declaration (`function isAllowedHostHeader(h) {`, `private isAllowedHostHeader(h): boolean {`)
 * that is never called does not protect any route and must not suppress the finding.
 */
export function hasHostGuardHelperCall(code: string): boolean {
  const re = new RegExp(HOST_GUARD_HELPER_CALL_RE.source, 'g');
  let m: RegExpExecArray | null;
  while ((m = re.exec(code)) !== null) {
    const before = code.slice(Math.max(0, m.index - 80), m.index);
    if (/\bfunction\s*\*?\s*$/.test(before)) continue;
    if (DECL_PREFIX_RE.test(before)) {
      // Method/function-shaped position: a declaration is followed by `{` or a `: Type {` after the params.
      let depth = 1;
      let i = m.index + m[0].length;
      for (; i < code.length && depth > 0; i++) {
        const ch = code[i];
        if (ch === '(') depth++;
        else if (ch === ')') depth--;
      }
      const after = code.slice(i, i + 200);
      if (/^\s*(?:\{|:[^;\n=]*\{)/.test(after)) continue;
    }
    return true;
  }
  return false;
}

const HOST_ALLOWLIST_GUARD_RE =
  /\b(?:ALLOWED_HOSTS|ALLOWLIST|VALID_HOSTS|TRUSTED_HOSTS|isAllowed(?:Local)?Host|assertLocalHostHeader|validateHost|allowedHosts\.has|CANONICAL_ORIGIN|PUBLIC_BASE_URL)\b|host\s*(?:===|!==)\s*['"](?:127\.0\.0\.1|localhost)/i;

function hasHostAllowlistGuard(clean: string): boolean {
  return HOST_ALLOWLIST_GUARD_RE.test(clean) || hasHostGuardHelperCall(clean);
}

const LOOPBACK_SERVER_LISTEN_RE =
  /\.listen\s*\(\s*[^,\n)]+,\s*['"](?:127\.0\.0\.1|localhost|::1)['"]|\.listen\s*\(\s*\{[^}]*\bhost(?:name)?\s*:\s*['"](?:127\.0\.0\.1|localhost|::1)['"]|\bserve\s*\(\s*\{[^}]*\bhost(?:name)?\s*:\s*['"](?:127\.0\.0\.1|localhost|::1)['"]/;
const EPHEMERAL_SCRIPT_PATH_RE = /(?:^|\/)(?:scripts|qa|verify)\//i;
const EPHEMERAL_PORT_ZERO_RE = /\.listen\s*\(\s*0\s*,\s*['"](?:127\.0\.0\.1|localhost|::1)['"]|\.listen\s*\(\s*\{[^}]*\bport\s*:\s*0\b/;
const MUTATING_OR_API_ROUTE_RE =
  /(?:\/api\/|req\.method\s*(?:===|!==)\s*['"](?:POST|PUT|PATCH|DELETE)['"]|\.(?:post|put|patch|delete)\s*\()/i;
const STRICT_GET_ONLY_RE =
  /req\.method\s*!==\s*['"]GET['"]\s*&&\s*req\.method\s*!==\s*['"]HEAD['"]/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function findUntrustedHostUrlHit(clean: string): { index: number; evidence: string } | null {
  HOST_HEADER_URL_RE.lastIndex = 0;
  const direct = HOST_HEADER_URL_RE.exec(clean);
  if (direct) {
    return { index: direct.index, evidence: direct[0].slice(0, 120) };
  }

  HOST_VAR_ASSIGN_RE.lastIndex = 0;
  const taintedVars = new Set<string>();
  let assignMatch: RegExpExecArray | null;
  while ((assignMatch = HOST_VAR_ASSIGN_RE.exec(clean)) !== null) {
    if (assignMatch[1]) taintedVars.add(assignMatch[1]);
  }
  for (const varName of taintedVars) {
    const varRe = new RegExp(
      `(?:https?:\\/\\/\\$\\{\\s*${escapeRe(varName)}\\s*\\}|['"]https?:\\/\\/['"]\\s*\\+\\s*${escapeRe(varName)}\\b)`,
      'i'
    );
    const hit = varRe.exec(clean);
    if (hit) {
      return { index: hit.index, evidence: hit[0].slice(0, 120) };
    }
  }
  return null;
}

export const hostHeaderRebindingChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcHost — Host Header Injection & DNS Rebinding Auditor',
  description:
    'Detects untrusted Host / X-Forwarded-Host URL construction (poisoned reset/OAuth links) and DNS-rebinding-prone local servers missing Host allowlists.',
  bugClasses: [BUG_UNTRUSTED_HOST_URL, BUG_DNS_REBINDING_SERVER, BUG_SPOOFABLE_IP_HEADER],

  async run(ctx) {
    const started = Date.now();
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const norm = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(norm) || !SOURCE_FILE_RE.test(norm)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      checksEvaluated++;
      const clean = getStrippedCode(file);

      // 1. Untrusted Host / X-Forwarded-Host URL construction (CWE-644 / CWE-346)
      const hostUrlHit = findUntrustedHostUrlHit(clean);
      if (hostUrlHit && !hasHostAllowlistGuard(clean)) {
        const line = findLineNumber(raw, hostUrlHit.index);
        findings.push({
          id: `archost-untrusted-url-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_UNTRUSTED_HOST_URL,
          severity: 'P1',
          title: `Untrusted Host / X-Forwarded-Host URL construction in ${norm}`,
          detail:
            'Building absolute links (password reset, OAuth callback, webhook, or redirect URLs) directly from request Host or X-Forwarded-Host headers without an allowlist enables Host Header Poisoning.',
          evidence: hostUrlHit.evidence,
          filePath: norm,
          line,
          recommendation:
            'Construct external URLs from a configured canonical origin constant (e.g., PUBLIC_BASE_URL) or validate the Host header against a strict explicit allowlist.'
        });
      }

      // 2. DNS-rebinding-prone local/bridge HTTP server missing Host allowlist (CWE-290 / CWE-1286)
      // Skip ephemeral QA/verification/canary/sweep scripts under scripts/, qa/, or verify/.
      const isEphemeralQaScript =
        isEphemeralVerificationScriptPath(norm) ||
        (EPHEMERAL_SCRIPT_PATH_RE.test(norm) && EPHEMERAL_PORT_ZERO_RE.test(clean));
      if (
        !isEphemeralQaScript &&
        LOOPBACK_SERVER_LISTEN_RE.test(clean) &&
        MUTATING_OR_API_ROUTE_RE.test(clean) &&
        !STRICT_GET_ONLY_RE.test(clean) &&
        !hasHostAllowlistGuard(clean)
      ) {
        const listenIdx = clean.search(/\.listen\s*\(/);
        const line = listenIdx >= 0 ? findLineNumber(raw, listenIdx) : 1;
        findings.push({
          id: `archost-dns-rebind-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_DNS_REBINDING_SERVER,
          severity: 'P1',
          title: `Local server missing Host allowlist guard (DNS rebinding risk) in ${norm}`,
          detail:
            'A loopback-bound local/bridge API server without strict Host header allowlist validation is vulnerable to browser DNS rebinding attacks from malicious web origins.',
          evidence: `Loopback server exposes mutating/API handler at line ${line} without Host allowlist check`,
          filePath: norm,
          line,
          recommendation:
            'Reject any request whose Host header is not strictly in an explicit loopback allowlist (127.0.0.1:<port> / localhost:<port>) before dispatching routes.'
        });
      }

      // 3. Spoofable client IP headers (X-Forwarded-For / X-Real-IP / X-Client-IP) trusted for rate limits or IP allowlists (CWE-436 / CWE-290)
      const spoofIpHit = SPOOFABLE_IP_HEADER_RE.exec(clean);
      if (
        spoofIpHit &&
        IP_SECURITY_GATE_CONTEXT_RE.test(clean) &&
        !TRUSTED_PROXY_GUARD_RE.test(clean)
      ) {
        const line = findLineNumber(raw, spoofIpHit.index);
        findings.push({
          id: `archost-spoofable-ip-${norm}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_SPOOFABLE_IP_HEADER,
          severity: 'P1',
          title: `Spoofable proxy IP header trusted for rate limiting or access gating in ${norm}`,
          detail:
            'Client-supplied X-Forwarded-For, X-Real-IP, or X-Client-IP headers can be forged by attackers to bypass rate limits or IP allowlists unless verified against trusted proxy hops or edge-authenticated headers.',
          evidence: spoofIpHit[0].slice(0, 120),
          filePath: norm,
          line,
          recommendation:
            'Use an edge-authenticated client IP header (e.g., cf-connecting-ip behind Cloudflare) or configure strict trusted-proxy hop verification (TRUSTED_PROXIES / Express "trust proxy" hop count) before keying rate limits or allowlists.'
        });
      }
    }

    if (checksEvaluated === 0) {
      return {
        auditorId: AUDITOR_ID,
        scope: 'repo',
        status: 'SKIP_WITH_REASON',
        durationMs: Date.now() - started,
        checksEvaluated: 0,
        skipReason: 'No JS/TS source files found to inspect for Host header or DNS rebinding flaws.',
        findings: []
      };
    }

    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: findings.length > 0 ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated,
      findings
    };
  }
};
