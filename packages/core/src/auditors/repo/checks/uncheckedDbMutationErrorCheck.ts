import type { AuditFinding, ProdWeldRepoAuditor } from '../../../types.js';
import { getProductionFiles } from '../../../runner/posixPathUtils.js';
import { findLineNumber, getStrippedCode } from '../lexingHelpers.js';

const SOURCE_FILE_RE = /\.(?:[cm]?[jt]sx?)$/i;
const SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|dist|build|out|\.next|coverage|fixtures|__tests__|tests?|docs|launch-kit|scripts)\/|\.(?:test|spec|d|stor(?:y|ies))\.[cm]?[jt]sx?$|\.auditor\.[cm]?[jt]sx?$/i;

const UNCHECKED_SUPABASE_MUTATION_RE =
  /(?:^|[;{\n])[ \t]*await[ \t]+(?:supabase|supabaseAdmin|adminClient|serviceClient)\s*\.from\s*\(\s*['"][^'"]+['"]\s*\)\s*\.(?:insert|update|upsert|delete)\s*\(/gm;

export const uncheckedDbMutationErrorChecks: ProdWeldRepoAuditor = {
  id: 'tier1-unchecked-db-mutation-error',
  scope: 'repo',
  tier: 'fast',
  displayName: 'Unchecked DB Mutation Error Guard',
  description: 'Detects discarded Supabase insert/update/upsert/delete awaits whose { error } return value is never checked.',
  bugClasses: ['unchecked-db-mutation-error'],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (!SOURCE_FILE_RE.test(normPath) || SKIP_PATH_RE.test(normPath)) continue;
      const text = file.readText();
      if (!text || !text.includes('.from(')) continue;

      checksEvaluated++;
      const clean = getStrippedCode(file);
      UNCHECKED_SUPABASE_MUTATION_RE.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = UNCHECKED_SUPABASE_MUTATION_RE.exec(clean)) !== null) {
        const stmtWindow = clean.slice(match.index, Math.min(clean.length, match.index + 360));
        const semiIdx = stmtWindow.indexOf(';');
        const statement = semiIdx >= 0 ? stmtWindow.slice(0, semiIdx) : stmtWindow;
        if (/\.throwOnError\s*\(\s*\)/.test(statement)) continue;

        const line = findLineNumber(text, match.index + match[0].indexOf('await'));
        findings.push({
          id: `unchecked-db-mutation-error-${normPath}-${line}`,
          auditorId: 'vibe-code-structural',
          bugClass: 'unchecked-db-mutation-error',
          severity: 'P1',
          title: `Unchecked database mutation error return in ${normPath}`,
          detail:
            'Supabase mutations resolve to { data, error } and do not throw on database failure unless .throwOnError() is chained. Discarding the awaited result silently ignores failed writes.',
          evidence: match[0].trim().slice(0, 120),
          filePath: normPath,
          line,
          recommendation:
            'Capture `const { error } = await supabase.from(...).insert(...)` and handle `if (error) throw error;` (or chain `.throwOnError()`).'
        });
        break;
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
