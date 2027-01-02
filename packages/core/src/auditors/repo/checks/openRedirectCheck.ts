import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts)\/|\.(?:test|spec|d|stor(?:y|ies))\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const REDIRECT_PARAM_NAMES =
  '(?:next|redirect|redirectTo|redirect_to|returnTo|return_to|returnUrl|return_url|callbackUrl|callback_url|continue|continueUrl|dest|destination)';

const DIRECT_OPEN_REDIRECT_RE = new RegExp(
  `(?:res\\.redirect|NextResponse\\.redirect|Response\\.redirect|(?<!\\.)\\bredirect)\\s*\\(\\s*(?:30[12378]\\s*,\\s*)?(?:(?:req|request)\\.(?:query|body|params)\\.${REDIRECT_PARAM_NAMES}|(?:searchParams|url\\.searchParams)\\.get\\s*\\(\\s*['"]${REDIRECT_PARAM_NAMES}['"]\\s*\\))`,
  'g'
);

const REDIRECT_VAR_ASSIGN_RE = new RegExp(
  `\\b(?:const|let|var)\\s+([A-Za-z_$][A-Za-z0-9_$]*)\\s*=[^;\\n]{0,120}(?:(?:req|request)\\.(?:query|body|params)\\.${REDIRECT_PARAM_NAMES}|(?:searchParams|url\\.searchParams)\\.get\\s*\\(\\s*['"]${REDIRECT_PARAM_NAMES}['"]\\s*\\))`,
  'g'
);

const SAFE_REDIRECT_GUARD_RE =
  /\b(?:isSafeRedirect|sanitizeRedirect|validateRedirect|safeRedirect|getSafeRedirect|ALLOWED_REDIRECT|allowedRedirects|allowedOrigins|ALLOWED_ORIGINS)\b|\.startsWith\s*\(\s*['"]\/['"]\s*\)[\s\S]{0,120}(?:!\s*[A-Za-z0-9_$.]+\.startsWith\s*\(\s*['"]\/\/['"]\s*\)|startsWith\s*\(\s*['"]\/\/['"]\s*\)\s*\?|\/\\\/\\\/|\[\/\\\\\])|\.origin\s*(?:===|!==)/;

function escapeRe(s: string): string {
  return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

export const openRedirectChecks: ProdWeldRepoAuditor = {
  id: 'tier1-open-redirect',
  scope: 'repo',
  tier: 'fast',
  displayName: 'Open Redirect Guard',
  description: 'Detects unvalidated open redirects via request-controlled next/redirect/callback parameters.',
  bugClasses: ['unvalidated-open-redirect'],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (!SOURCE_FILE_RE.test(normPath) || SKIP_PATH_RE.test(normPath)) continue;
      const text = file.readText();
      if (!text || !text.includes('redirect')) continue;

      checksEvaluated++;
      const clean = getStrippedCode(file);
      if (SAFE_REDIRECT_GUARD_RE.test(clean)) continue;

      DIRECT_OPEN_REDIRECT_RE.lastIndex = 0;
      const directHit = DIRECT_OPEN_REDIRECT_RE.exec(clean);
      let hitIndex = directHit ? directHit.index : -1;
      let hitEvidence = directHit ? directHit[0].replace(/\s+/g, ' ').slice(0, 140) : '';

      if (hitIndex < 0) {
        REDIRECT_VAR_ASSIGN_RE.lastIndex = 0;
        let assignMatch: RegExpExecArray | null;
        while ((assignMatch = REDIRECT_VAR_ASSIGN_RE.exec(clean)) !== null) {
          const varName = assignMatch[1];
          if (!varName) continue;
          const sinkRe = new RegExp(
            `(?:res\\.redirect|NextResponse\\.redirect|Response\\.redirect|(?<!\\.)\\bredirect)\\s*\\(\\s*(?:30[12378]\\s*,\\s*)?${escapeRe(varName)}\\s*(?:\\|\\||\\?\\?|,|\\))`,
            'g'
          );
          const sinkHit = sinkRe.exec(clean);
          if (sinkHit) {
            hitIndex = sinkHit.index;
            hitEvidence = sinkHit[0].replace(/\s+/g, ' ').slice(0, 140);
            break;
          }
        }
      }

      if (hitIndex >= 0) {
        const line = findLineNumber(text, hitIndex);
        findings.push({
          id: `unvalidated-open-redirect-${normPath}-${line}`,
          auditorId: 'api-framework-security',
          bugClass: 'unvalidated-open-redirect',
          severity: 'P0',
          title: `Unvalidated open redirect from request parameter in ${normPath}`,
          detail:
            'Route redirects using a caller-controlled redirect/next/callback parameter without verifying it is a safe same-origin relative path (must start with a single "/" and reject "//" or external origins).',
          evidence: hitEvidence,
          filePath: normPath,
          line,
          recommendation:
            'Validate redirect targets with a helper requiring target.startsWith("/") && !target.startsWith("//") && !target.includes("\\\\"), or compare new URL(target, req.url).origin === canonicalOrigin.'
        });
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
