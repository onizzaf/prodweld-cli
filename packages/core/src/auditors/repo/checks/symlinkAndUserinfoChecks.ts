import { isTypeScriptAstAvailable, parseSourceFile, walkAst } from '../../../analysis/astHelper.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const AUDITOR_ID = 'symlink-and-userinfo';
export const BUG_SYMLINK_WEBROOT_ESCAPE = 'symlink-webroot-escape';
export const BUG_URL_USERINFO_CREDENTIAL_OR_BYPASS = 'url-userinfo-credential-or-bypass';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts|packages\/core\/src\/auditors)\/|\.(?:test|spec|d)\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

// Item 1: Symlink / Windows junction web-root escape after logical prefix containment
const CONTAINMENT_GUARD_RE =
  /(?:\.startsWith\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\+\s*(?:path\.sep|['"`][\\/]['"`])|`\$\{[A-Za-z_$][\w$.]*\}(?:\$\{path\.sep\}|[\\/])`)|\bpath\.relative\s*\([^)]+\)[\s\S]{0,160}(?:['"`]\.\.['"`]|startsWith\s*\(\s*['"`]\.\.['"`]\s*\)))/;

const HTTP_STATIC_SERVE_CONTEXT_RE =
  /\b(?:createServer|http\.createServer|https\.createServer|sendFile|serveStatic|staticDir|publicDir|webRoot|docRoot|app\.get|router\.get|fastify\.get|hono\.get|onRequest\w*|req\.url|request\.url|res\.setHeader|res\.writeHead)\b/;

const FS_READ_SERVE_SINK_RE =
  /\b(?:fs\.(?:readFileSync|readFile|createReadStream|openSync|open)|fs\.promises\.(?:readFile|open)|fsp\.(?:readFile|open)|readFileSync|readFile|createReadStream|res\.sendFile)\s*\(/;

const REALPATH_OR_SYMLINK_GUARD_RE =
  /\b(?:realpathSync|realpath|lstatSync|lstat|isSymbolicLink|O_NOFOLLOW)\b/;

// Item 2: URL user:pass@host credential leak & allowlist bypass
const URL_RAW_PREFIX_ALLOWLIST_RE =
  /(?<![A-Za-z0-9_$.])([A-Za-z_$][\w$.]*(?:url|href|target|redirect|endpoint|callback|returnUrl|nextUrl|upstream|proxy|origin|link|location)[A-Za-z0-9_$]*)\s*\.\s*startsWith\s*\(\s*(['"`])(https?:\/\/[^'"`\s/]+)\2\s*\)/gi;

const URL_VALIDATOR_FN_NAME_RE =
  /^(?:is|check|validate|assert|verify|sanitize|allow|ensure|guard|parse)(?:Safe|Allowed|Valid|Trusted|Outbound|External|Internal|Target|Redirect|Callback|Webhook|Upstream|Proxy|Remote)?(?:Url|Uri|Redirect|Target|Endpoint|Origin|Callback|Upstream|Proxy|Webhook)/i;

const USERINFO_CHECK_RE =
  /\.(?:username|password)\b|\buserinfo\b|includes\s*\(\s*['"`]@['"`]\s*\)|indexOf\s*\(\s*['"`]@['"`]\s*\)|\/(?:@|\[[^\]]*@[^\]]*\])\//;

const URL_CREDENTIAL_TEMPLATE_LOG_RE =
  /\b(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|warn|error|debug|trace))\s*\([^;\n]*`[^`]*(?:https?|wss?|ftps?|postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqps?):\/\/[^\s`@/]*\$\{[^}]+\}[^\s`@/]*@[^`]*`/;

const URL_ALLOWLIST_CHECK_RE =
  /\b(?:hostname|host|origin|protocol)\b[\s\S]{0,220}(?:\.includes\s*\(|\.has\s*\(|===|!==|ALLOWED|ALLOWLIST|TRUSTED|allowlist|trustedHosts|allowedHosts)|\.(?:has|includes)\s*\(\s*[A-Za-z_$][\w$.]*\.(?:hostname|host|origin)\b/i;

function isCommentLine(content: string, index: number): boolean {
  const lineStart = content.lastIndexOf('\n', index - 1) + 1;
  const prefix = content.slice(lineStart, index).trimStart();
  return prefix.startsWith('//') || prefix.startsWith('*') || prefix.startsWith('/*');
}

function detectSymlinkWebrootEscape(
  raw: string,
  stripped: string
): { line: number; evidence: string } | null {
  if (!HTTP_STATIC_SERVE_CONTEXT_RE.test(stripped)) return null;
  if (!FS_READ_SERVE_SINK_RE.test(stripped)) return null;
  if (REALPATH_OR_SYMLINK_GUARD_RE.test(stripped)) return null;

  const guardMatch = CONTAINMENT_GUARD_RE.exec(stripped);
  if (!guardMatch) return null;

  // Ensure path resolution is actually happening in this module
  if (!/\b(?:path\.(?:resolve|join|normalize)|resolve|join)\s*\(/.test(stripped)) {
    return null;
  }

  return {
    line: findLineNumber(raw, guardMatch.index),
    evidence: guardMatch[0].replace(/\s+/g, ' ').trim().slice(0, 140)
  };
}

function detectUrlUserinfoIssues(
  normPath: string,
  raw: string,
  stripped: string
): Array<{ line: number; evidence: string; reason: string; kind: string }> {
  const hits: Array<{ line: number; evidence: string; reason: string; kind: string }> = [];

  // Pattern A1: Raw string `url.startsWith('https://trusted.example.com')` without trailing `/`
  // Trivially bypassed via userinfo `https://trusted.example.com@evil.test/` or sibling domain `https://trusted.example.com.evil.test/`
  URL_RAW_PREFIX_ALLOWLIST_RE.lastIndex = 0;
  let pm: RegExpExecArray | null;
  while ((pm = URL_RAW_PREFIX_ALLOWLIST_RE.exec(raw)) !== null) {
    if (isCommentLine(raw, pm.index)) continue;
    const winStart = Math.max(0, pm.index - 80);
    const winEnd = Math.min(raw.length, pm.index + pm[0].length + 140);
    const localWin = raw.slice(winStart, winEnd);
    if (/\bnew\s+URL\s*\(/.test(localWin) && USERINFO_CHECK_RE.test(localWin)) continue;
    hits.push({
      kind: 'prefix-bypass',
      line: findLineNumber(raw, pm.index),
      evidence: pm[0].slice(0, 130),
      reason:
        'URL allowlist uses raw string startsWith("https://host") without trailing "/" or parsed hostname/userinfo validation, allowing bypass via https://trusted-host@attacker.invalid/ or https://trusted-host.attacker.invalid/.'
    });
    break;
  }

  // Pattern B: Logging a template-interpolated credential URL (`https://${user}:${pass}@...`)
  const logCredMatch = URL_CREDENTIAL_TEMPLATE_LOG_RE.exec(raw);
  if (logCredMatch && !isCommentLine(raw, logCredMatch.index)) {
    hits.push({
      kind: 'credential-log',
      line: findLineNumber(raw, logCredMatch.index),
      evidence: logCredMatch[0].replace(/\s+/g, ' ').slice(0, 130),
      reason:
        'Logs a URL containing embedded user:pass@host credentials directly without stripping username/password before emitting logs.'
    });
  }

  // Pattern A2 (AST): Dedicated URL allowlist / SSRF validator function parses `new URL(...)`,
  // checks host/hostname/origin, and returns/forwards the URL without rejecting `username`/`password`.
  if (
    stripped.includes('new URL') &&
    isTypeScriptAstAvailable()
  ) {
    const parsed = parseSourceFile(normPath, raw);
    if (parsed) {
      const { ts, sourceFile } = parsed;
      const lineOf = (n: any): number =>
        sourceFile.getLineAndCharacterOfPosition(n.getStart(sourceFile)).line + 1;
      let foundValidatorHit = false;

      walkAst(ts, sourceFile, (node) => {
        if (foundValidatorHit) return 'stop';
        let fnName = '';
        let fnBody: any = null;
        if (ts.isFunctionDeclaration(node) && node.name && node.body) {
          fnName = node.name.text;
          fnBody = node.body;
        } else if (
          ts.isVariableDeclaration(node) &&
          ts.isIdentifier(node.name) &&
          node.initializer &&
          (ts.isArrowFunction(node.initializer) || ts.isFunctionExpression(node.initializer))
        ) {
          fnName = node.name.text;
          fnBody = node.initializer.body;
        } else if (ts.isMethodDeclaration(node) && ts.isIdentifier(node.name) && node.body) {
          fnName = node.name.text;
          fnBody = node.body;
        }

        if (!fnName || !fnBody || !URL_VALIDATOR_FN_NAME_RE.test(fnName)) return;

        // Strip comments before checking for userinfo guards so `@ts-ignore` / JSDoc `@see` / emails don't bypass detection
        const bodyText = fnBody
          .getText(sourceFile)
          .replace(/\/\*[\s\S]*?\*\//g, ' ')
          .replace(/(^|[^:\\])\/\/[^\r\n]*/g, '$1 ');
        if (!/\bnew\s+URL\s*\(/.test(bodyText)) return;
        if (!URL_ALLOWLIST_CHECK_RE.test(bodyText)) return;
        if (USERINFO_CHECK_RE.test(bodyText)) return;
        // Clean if it explicitly reconstructs origin + pathname (which strips userinfo)
        if (/\b(?:origin|hostname)\s*\+\s*[^\n]*pathname\b|\$\{[^}]*\.origin\}\$\{[^}]*\.pathname\}/.test(bodyText)) {
          return;
        }

        foundValidatorHit = true;
        hits.push({
          kind: 'validator-userinfo-omitted',
          line: lineOf(node),
          evidence: `function ${fnName}() validates parsed URL host without rejecting url.username / url.password`,
          reason:
            `URL validator "${fnName}" parses new URL() and checks hostname/allowlist without rejecting embedded credentials (parsed.username || parsed.password), risking userinfo credential leakage or downstream parser confusion.`
        });
      });
    }
  }

  return hits;
}

export const symlinkAndUserinfoChecks: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcCrucible Symlink Escape & URL Userinfo Checks',
  description:
    'Detects logical-only static file containment vulnerable to symlink/junction escapes and URL allowlist/logging paths vulnerable to user:pass@host bypasses or credential leaks.',
  bugClasses: [BUG_SYMLINK_WEBROOT_ESCAPE, BUG_URL_USERINFO_CREDENTIAL_OR_BYPASS],

  async run(ctx) {
    const started = Date.now();
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const norm = file.relPath.replace(/\\/g, '/');
      if (SKIP_PATH_RE.test(norm) || !SOURCE_FILE_RE.test(norm)) continue;

      const raw = file.readText();
      if (!raw.trim()) continue;
      const stripped = getStrippedCode(file);
      checksEvaluated++;

      const symlinkHit = detectSymlinkWebrootEscape(raw, stripped);
      if (symlinkHit) {
        findings.push({
          id: `${BUG_SYMLINK_WEBROOT_ESCAPE}-${norm}-${symlinkHit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_SYMLINK_WEBROOT_ESCAPE,
          severity: 'P0',
          title: `Static/file server checks logical path prefix without realpath/symlink guard in ${norm}`,
          detail:
            'Checking path.resolve/startsWith(baseDir + path.sep) or path.relative() alone does not stop symlinks or Windows NTFS junctions inside the served root from escaping to arbitrary host files.',
          evidence: symlinkHit.evidence,
          filePath: norm,
          line: symlinkHit.line,
          recommendation:
            'Resolve both the root directory and candidate target via fs.realpathSync()/fs.promises.realpath() (or reject symlinks via lstat().isSymbolicLink()) BEFORE verifying containment within realRoot + path.sep.'
        });
      }

      const userinfoHits = detectUrlUserinfoIssues(norm, raw, stripped);
      for (const hit of userinfoHits) {
        findings.push({
          id: `${BUG_URL_USERINFO_CREDENTIAL_OR_BYPASS}-${hit.kind}-${norm}-${hit.line}`,
          auditorId: AUDITOR_ID,
          bugClass: BUG_URL_USERINFO_CREDENTIAL_OR_BYPASS,
          severity: 'P1',
          title: `URL user:pass@host credential leak or allowlist bypass risk in ${norm}`,
          detail: hit.reason,
          evidence: hit.evidence,
          filePath: norm,
          line: hit.line,
          recommendation:
            'Parse URLs with new URL(), explicitly reject embedded credentials (if (parsed.username || parsed.password) throw ...), validate parsed.protocol and parsed.hostname against an exact allowlist, and strip credentials before logging.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      auditorId: AUDITOR_ID,
      scope: 'repo',
      status: hasFail ? 'FAIL' : 'PASS',
      durationMs: Date.now() - started,
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
