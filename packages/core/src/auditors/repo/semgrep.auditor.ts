import { execFile } from 'node:child_process';
import path from 'node:path';
import type { AuditFinding, FindingSeverity, ProdWeldRepoAuditor } from '../../types.js';

const SEMGREP_TIMEOUT_MS = 30_000;
const SEMGREP_MAX_BUFFER = 10 * 1024 * 1024;

export interface SemgrepExecResult {
  exitCode: number | null;
  stdout: string;
  stderr: string;
  error?: {
    message: string;
    code?: string | number;
    killed?: boolean;
  };
}

export type SemgrepRunner = (repoRoot: string) => Promise<SemgrepExecResult>;

interface SemgrepJsonResultItem {
  check_id?: string;
  path?: string;
  start?: {
    line?: number;
    col?: number;
  };
  end?: {
    line?: number;
    col?: number;
  };
  extra?: {
    message?: string;
    severity?: string;
    lines?: string;
    metadata?: {
      cwe?: string | string[];
      owasp?: string | string[];
      [key: string]: unknown;
    };
  };
}

interface SemgrepJsonOutput {
  results?: SemgrepJsonResultItem[];
  errors?: unknown[];
}

function defaultRunSemgrep(repoRoot: string): Promise<SemgrepExecResult> {
  return new Promise((resolve) => {
    execFile(
      'semgrep',
      ['--config', 'p/owasp-top-10', '--json'],
      {
        cwd: repoRoot,
        timeout: SEMGREP_TIMEOUT_MS,
        maxBuffer: SEMGREP_MAX_BUFFER,
        windowsHide: true
      },
      (err, stdout, stderr) => {
        const execErr = err as (NodeJS.ErrnoException & { killed?: boolean; code?: string | number }) | null;
        const exitCode = execErr
          ? typeof execErr.code === 'number'
            ? execErr.code
            : null
          : 0;
        resolve({
          exitCode,
          stdout: typeof stdout === 'string' ? stdout : String(stdout ?? ''),
          stderr: typeof stderr === 'string' ? stderr : String(stderr ?? ''),
          ...(execErr
            ? {
                error: {
                  message: execErr.message,
                  ...(execErr.code !== undefined ? { code: execErr.code } : {}),
                  ...(execErr.killed !== undefined ? { killed: execErr.killed } : {})
                }
              }
            : {})
        });
      }
    );
  });
}

function toPosix(p: string): string {
  return p.replaceAll('\\', '/');
}

function isAbsoluteLike(p: string): boolean {
  return path.isAbsolute(p) || p.startsWith('/') || /^[A-Za-z]:[\\/]/.test(p);
}

function normalizeResultPath(rawPath: string, repoRoot: string): string {
  const trimmed = rawPath.trim();
  if (!trimmed) return '';

  let rel: string;
  if (isAbsoluteLike(trimmed)) {
    const posixRoot = toPosix(repoRoot).replace(/\/+$/, '');
    const posixRaw = toPosix(trimmed);
    const lowerRoot = posixRoot.toLowerCase();
    const lowerRaw = posixRaw.toLowerCase();

    if (lowerRaw === lowerRoot) {
      rel = '';
    } else if (lowerRaw.startsWith(`${lowerRoot}/`)) {
      rel = posixRaw.slice(posixRoot.length + 1);
    } else if (/^[A-Za-z]:\//.test(posixRaw) || /^[A-Za-z]:\//.test(posixRoot)) {
      rel = toPosix(path.win32.relative(repoRoot, trimmed));
    } else {
      rel = path.posix.relative(posixRoot, posixRaw);
    }
  } else {
    rel = toPosix(trimmed);
  }

  return rel.replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
}

function shouldIgnoreFindingPath(
  relPath: string,
  ignoreDirs: readonly string[],
  ignoreFiles: readonly string[]
): boolean {
  if (!relPath || relPath === '..' || relPath.startsWith('../') || isAbsoluteLike(relPath)) {
    return true;
  }

  const normalizedIgnoreFiles = new Set(
    ignoreFiles.map((f) => toPosix(f).replace(/^(?:\.\/)+/, '').replace(/^\/+/, ''))
  );
  if (normalizedIgnoreFiles.has(relPath)) {
    return true;
  }

  const relDir = path.posix.dirname(relPath);
  if (relDir === '.' || relDir === '') {
    return false;
  }

  const segments = relDir.split('/');
  for (const ig of ignoreDirs) {
    const cleanIg = toPosix(ig).replace(/^\/+|\/+$/g, '');
    if (!cleanIg) continue;
    if (cleanIg.includes('/')) {
      if (relDir === cleanIg || relDir.startsWith(`${cleanIg}/`)) {
        return true;
      }
    } else if (segments.includes(cleanIg)) {
      return true;
    }
  }

  return false;
}

function mapSemgrepSeverity(rawSeverity: string | undefined): FindingSeverity {
  switch ((rawSeverity ?? '').trim().toUpperCase()) {
    case 'ERROR':
    case 'CRITICAL':
      return 'P0';
    case 'WARNING':
    case 'HIGH':
    case 'MEDIUM':
      return 'P1';
    case 'INFO':
    case 'LOW':
      return 'P2';
    default:
      return 'P1';
  }
}

function sanitizeRuleId(ruleId: string): string {
  return ruleId.replace(/[^a-z0-9._-]+/gi, '-').replace(/^-+|-+$/g, '') || 'rule';
}

function formatCwe(cwe: string | string[] | undefined): string | undefined {
  if (typeof cwe === 'string') {
    const clean = cwe.trim();
    return clean || undefined;
  }
  if (Array.isArray(cwe)) {
    const items = cwe.map((c) => String(c).trim()).filter(Boolean);
    return items.length > 0 ? items.join(', ') : undefined;
  }
  return undefined;
}

function isSemgrepCliMissing(res: SemgrepExecResult): boolean {
  if (res.error?.code === 'ENOENT') return true;
  const combined = `${res.error?.message ?? ''} ${res.stderr}`;
  return /\bENOENT\b|command not found|not recognized as an internal or external command/i.test(
    combined
  );
}

function buildUnavailableFinding(res: SemgrepExecResult, parsedErrorsCount = 0): AuditFinding {
  const details: string[] = [];
  if (res.error?.killed) details.push('killed=true (timeout)');
  if (res.error?.code !== undefined) details.push(`execCode=${String(res.error.code)}`);
  if (res.exitCode !== null) details.push(`exitCode=${res.exitCode}`);
  if (parsedErrorsCount > 0) details.push(`semgrepErrors=${parsedErrorsCount}`);
  const stderrSnippet = res.stderr.trim().slice(0, 240);
  if (stderrSnippet) details.push(`stderr=${stderrSnippet}`);
  if (details.length === 0 && res.error?.message) {
    details.push(`error=${res.error.message}`);
  }

  return {
    id: 'semgrep-sast-unavailable',
    auditorId: 'semgrep',
    bugClass: 'semgrep-sast-finding',
    severity: 'P2',
    title: 'Local Semgrep SAST scan unavailable or timed out',
    detail:
      'Opt-in Semgrep SAST analysis could not complete cleanly because the CLI timed out, exited with a fatal error, or returned invalid JSON.',
    evidence: details.join('; ') || 'semgrep --json returned invalid or incomplete output',
    recommendation:
      'Verify Semgrep works locally ("semgrep --config p/owasp-top-10 --json") and re-run with --semgrep before release.'
  };
}

export function createSemgrepAuditor(deps?: { runSemgrep?: SemgrepRunner }): ProdWeldRepoAuditor {
  const runSemgrep = deps?.runSemgrep ?? defaultRunSemgrep;

  return {
    id: 'semgrep',
    scope: 'repo',
    tier: 'push',
    displayName: 'WeldSAST — Extended Static Security Rule Adapter (Opt-In)',
    description:
      'Opt-in local Semgrep static analysis (p/owasp-top-10) for deeper dataflow and injection checks.',
    bugClasses: ['semgrep-sast-finding'],
    async run(ctx) {
      if (ctx.semgrep !== true) {
        return {
          status: 'SKIP_WITH_REASON',
          checksEvaluated: 0,
          skipReason: 'Opt-in --semgrep flag not enabled',
          findings: []
        };
      }

      const res = await runSemgrep(ctx.repoRoot);
      const trimmedStdout = res.stdout.trim();
      let parsed: SemgrepJsonOutput | undefined;

      if (trimmedStdout.length > 0) {
        try {
          const candidate = JSON.parse(trimmedStdout) as unknown;
          if (candidate && typeof candidate === 'object' && !Array.isArray(candidate)) {
            parsed = candidate as SemgrepJsonOutput;
          }
        } catch {
          parsed = undefined;
        }
      }

      const hasValidResults = Boolean(parsed && Array.isArray(parsed.results));

      if (!hasValidResults && isSemgrepCliMissing(res)) {
        return {
          status: 'SKIP_WITH_REASON',
          checksEvaluated: 0,
          skipReason: 'semgrep CLI not installed on PATH',
          findings: []
        };
      }

      const isFatalSemgrepErrors = Boolean(
        hasValidResults &&
          res.exitCode !== 0 &&
          res.exitCode !== 1 &&
          parsed!.results!.length === 0 &&
          Array.isArray(parsed!.errors) &&
          parsed!.errors.length > 0
      );

      if (res.error?.killed || !hasValidResults || isFatalSemgrepErrors) {
        const errorsCount = Array.isArray(parsed?.errors) ? parsed.errors.length : 0;
        return {
          status: 'PASS',
          checksEvaluated: 1,
          findings: [buildUnavailableFinding(res, errorsCount)]
        };
      }

      const findings: AuditFinding[] = [];
      const results = parsed!.results!;

      for (const [idx, item] of results.entries()) {
        if (!item || typeof item !== 'object') continue;
        const relPath = normalizeResultPath(item.path ?? '', ctx.repoRoot);
        if (!relPath || shouldIgnoreFindingPath(relPath, ctx.ignoreDirs, ctx.ignoreFiles)) {
          continue;
        }

        const checkId = item.check_id?.trim() || 'semgrep-rule';
        const rawSeverity = (item.extra?.severity ?? 'WARNING').trim().toUpperCase();
        const severity = mapSemgrepSeverity(rawSeverity);
        const line =
          typeof item.start?.line === 'number' && Number.isFinite(item.start.line) && item.start.line > 0
            ? Math.floor(item.start.line)
            : undefined;
        const cweText = formatCwe(item.extra?.metadata?.cwe);
        const detail =
          item.extra?.message?.trim() ||
          `Semgrep rule "${checkId}" flagged a potential OWASP issue in "${relPath}".`;

        findings.push({
          id: `semgrep-${idx}-${sanitizeRuleId(checkId)}-${relPath}-${line ?? 0}`,
          auditorId: 'semgrep',
          bugClass: 'semgrep-sast-finding',
          severity,
          title: `Semgrep (${rawSeverity}): ${checkId}`,
          detail,
          evidence: [
            `rule=${checkId}`,
            `severity=${rawSeverity}`,
            ...(cweText ? [`cwe=${cweText}`] : [])
          ].join(' | '),
          filePath: relPath,
          ...(line !== undefined ? { line } : {}),
          recommendation: `Review "${relPath}"${line !== undefined ? `:${line}` : ''} for rule "${checkId}" and replace the unsafe pattern with validated, parameterized server-side handling.`
        });
      }

      const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
      return {
        status: hasFail ? 'FAIL' : 'PASS',
        checksEvaluated: Math.max(ctx.files.length, 1),
        findings
      };
    }
  };
}

export const auditor: ProdWeldRepoAuditor = createSemgrepAuditor();
