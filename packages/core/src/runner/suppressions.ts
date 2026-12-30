import fs from 'node:fs';
import path from 'node:path';
import type { AuditFinding, RepoFileEntry, SuppressedFindingRecord } from '../types.js';

export const SUPPRESSIONS_FILENAME = '.prodweld-suppressions.json';

export interface SuppressionEntry {
  bugClass: string;
  filePath?: string;
  /** Optional 1-indexed line target for inline suppressions (matches directiveLine or directiveLine + 1). */
  line?: number;
  source?: 'file' | 'inline';
  reason: string;
  owner: string;
  expiresAt: string;
}

export interface SuppressionFileSchema {
  suppressions: SuppressionEntry[];
}

export interface ApplySuppressionsResult {
  activeFindings: AuditFinding[];
  suppressedFindings: SuppressedFindingRecord[];
  invalidFindings: AuditFinding[];
}

const INLINE_DIRECTIVE_SCAN_EXTS = new Set([
  '.ts', '.tsx', '.js', '.jsx', '.mjs', '.cjs',
  '.py', '.yml', '.yaml', '.sh', '.bash', '.dockerfile',
  '.html', '.css', '.scss', '.sql', '.toml'
]);

const INLINE_DIRECTIVE_MARKER_RE = /(?:\/\/|#|<!--)\s*prodweld-ignore\b([^\r\n]*)/i;
const INLINE_DIRECTIVE_PARSE_RE =
  /^\s*([A-Za-z0-9_.*-]+)\s+--\s+(.+?)\s*\(\s*expires:\s*([0-9]{4}-[0-9]{2}-[0-9]{2})(?:\s*,\s*owner:\s*([^)]+))?\s*\)\s*(?:-->)?\s*$/i;

export function extractInlineSuppressions(files: readonly RepoFileEntry[]): SuppressionEntry[] {
  const entries: SuppressionEntry[] = [];
  for (const file of files) {
    const ext = path.posix.extname(file.relPath).toLowerCase();
    const base = path.posix.basename(file.relPath).toLowerCase();
    if (!INLINE_DIRECTIVE_SCAN_EXTS.has(ext) && base !== 'dockerfile') continue;
    if (/(?:^|\/)(?:__tests__|fixtures)\//.test(file.relPath) || /\.(?:test|spec)\.[a-z]+$/i.test(file.relPath)) {
      continue;
    }
    const text = file.readText();
    if (!text || !text.includes('prodweld-ignore')) continue;

    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i]!;
      const markerMatch = INLINE_DIRECTIVE_MARKER_RE.exec(lineText);
      if (!markerMatch) continue;
      // Avoid triggering on string literals describing the directive in docs/parsers
      const prefixBeforeMarker = lineText.slice(0, markerMatch.index);
      const singleQuotes = (prefixBeforeMarker.match(/'/g) ?? []).length;
      const doubleQuotes = (prefixBeforeMarker.match(/"/g) ?? []).length;
      const backticks = (prefixBeforeMarker.match(/`/g) ?? []).length;
      if (singleQuotes % 2 === 1 || doubleQuotes % 2 === 1 || backticks % 2 === 1) continue;

      const tail = (markerMatch[1] ?? '').trim();
      const parsed = INLINE_DIRECTIVE_PARSE_RE.exec(tail);
      const lineNum = i + 1;

      if (parsed) {
        entries.push({
          bugClass: parsed[1]!.trim(),
          filePath: file.relPath,
          line: lineNum,
          source: 'inline',
          reason: parsed[2]!.trim(),
          owner: parsed[4]?.trim() || 'inline-directive',
          expiresAt: parsed[3]!.trim()
        });
      } else {
        // Malformed inline directive — pass through with empty fields so zero-silent-ignore flags it visibly!
        const firstToken = tail.split(/\s+/)[0] ?? '';
        entries.push({
          bugClass: firstToken === '--' ? '' : firstToken,
          filePath: file.relPath,
          line: lineNum,
          source: 'inline',
          reason: '',
          owner: 'inline-directive',
          expiresAt: ''
        });
      }
    }
  }
  return entries;
}

export function addSuppressionToFile(
  repoRoot: string,
  entry: Omit<SuppressionEntry, 'line' | 'source'>
): { filePath: string; totalEntries: number } {
  const bugClass = entry.bugClass.trim();
  const reason = entry.reason.trim();
  const owner = entry.owner.trim();
  const expiresAt = entry.expiresAt.trim();
  if (!bugClass || bugClass.includes('*')) {
    throw new Error('Suppression requires an explicit non-wildcard bugClass.');
  }
  if (!reason) throw new Error('Suppression requires a non-empty --reason.');
  if (!owner) throw new Error('Suppression requires a non-empty --owner.');
  const ts = Date.parse(expiresAt);
  if (!expiresAt || Number.isNaN(ts) || ts <= Date.now()) {
    throw new Error('Suppression requires a future ISO date for --expires (e.g. 2027-06-01).');
  }

  const loaded = loadSuppressionsFile(repoRoot);
  if (loaded.loadError) {
    throw new Error(loaded.loadError);
  }
  const nextEntry: SuppressionEntry = {
    bugClass,
    ...(entry.filePath?.trim() ? { filePath: entry.filePath.trim().replaceAll('\\', '/') } : {}),
    reason,
    owner,
    expiresAt
  };
  const updated = [...loaded.entries, nextEntry];
  const targetPath = path.join(path.resolve(repoRoot), SUPPRESSIONS_FILENAME);
  fs.writeFileSync(targetPath, `${JSON.stringify({ suppressions: updated }, null, 2)}\n`, 'utf8');
  return { filePath: targetPath, totalEntries: updated.length };
}

function normRelPath(p: string): string {
  return p.replaceAll('\\', '/').replace(/^\.\//, '').toLowerCase();
}

export function loadSuppressionsFile(repoRoot: string): {
  entries: SuppressionEntry[];
  loadError?: string;
} {
  const filePath = path.join(path.resolve(repoRoot), SUPPRESSIONS_FILENAME);
  if (!fs.existsSync(filePath)) {
    return { entries: [] };
  }
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
    if (!parsed || typeof parsed !== 'object' || !Array.isArray((parsed as SuppressionFileSchema).suppressions)) {
      return {
        entries: [],
        loadError: `${SUPPRESSIONS_FILENAME} must contain a JSON object with a "suppressions" array.`
      };
    }
    return { entries: (parsed as SuppressionFileSchema).suppressions };
  } catch (err) {
    return {
      entries: [],
      loadError: `Failed to parse ${SUPPRESSIONS_FILENAME}: ${err instanceof Error ? err.message : String(err)}`
    };
  }
}

/**
 * Applies governed, expiring suppressions from `.prodweld-suppressions.json`.
 * Zero silent ignores: malformed, reasonless, wildcard (`*`), or expired entries
 * emit a visible P1 `expired-or-invalid-suppression` finding.
 */
export function applyGovernedSuppressions(
  findings: readonly AuditFinding[],
  entries: readonly SuppressionEntry[],
  opts: { nowMs?: number; loadError?: string } = {}
): ApplySuppressionsResult {
  const nowMs = opts.nowMs ?? Date.now();
  const invalidFindings: AuditFinding[] = [];
  const validEntries: SuppressionEntry[] = [];

  if (opts.loadError) {
    invalidFindings.push({
      id: 'suppression-file-malformed',
      auditorId: 'governed-suppressions',
      bugClass: 'expired-or-invalid-suppression',
      severity: 'P1',
      title: `Invalid ${SUPPRESSIONS_FILENAME} configuration`,
      detail: opts.loadError,
      evidence: SUPPRESSIONS_FILENAME,
      filePath: SUPPRESSIONS_FILENAME,
      recommendation: `Fix ${SUPPRESSIONS_FILENAME} JSON syntax or remove it; each entry requires bugClass, reason, owner, and future ISO expiresAt.`
    });
  }

  entries.forEach((raw, idx) => {
    const problems: string[] = [];
    const bugClass = typeof raw?.bugClass === 'string' ? raw.bugClass.trim() : '';
    const reason = typeof raw?.reason === 'string' ? raw.reason.trim() : '';
    const owner = typeof raw?.owner === 'string' ? raw.owner.trim() : '';
    const expiresAt = typeof raw?.expiresAt === 'string' ? raw.expiresAt.trim() : '';

    if (!bugClass) problems.push('missing bugClass');
    else if (bugClass.includes('*')) problems.push('wildcard bugClass is forbidden');
    if (!reason) problems.push('missing reason');
    if (!owner) problems.push('missing owner');
    if (!expiresAt) {
      problems.push('missing expiresAt');
    } else {
      const parsedTs = Date.parse(expiresAt);
      if (Number.isNaN(parsedTs)) {
        problems.push(`invalid expiresAt date "${expiresAt}"`);
      } else if (parsedTs <= nowMs) {
        problems.push(`suppression expired on ${expiresAt}`);
      }
    }

    if (problems.length > 0) {
      const isInline = raw?.source === 'inline';
      const targetFile = isInline && raw?.filePath ? raw.filePath : SUPPRESSIONS_FILENAME;
      const targetLine = isInline && raw?.line ? raw.line : undefined;
      invalidFindings.push({
        id: `suppression-invalid-${idx}-${bugClass || 'unknown'}${targetLine ? `-L${targetLine}` : ''}`,
        auditorId: 'governed-suppressions',
        bugClass: 'expired-or-invalid-suppression',
        severity: 'P1',
        title: isInline
          ? `Expired or invalid inline prodweld-ignore (${bugClass || 'unspecified'})`
          : `Expired or invalid suppression #${idx + 1} (${bugClass || 'unspecified'})`,
        detail: isInline
          ? `Inline prodweld-ignore directive in ${targetFile}${targetLine ? `:${targetLine}` : ''} failed governance checks: ${problems.join('; ')}.`
          : `Suppression entry in ${SUPPRESSIONS_FILENAME} failed governance checks: ${problems.join('; ')}.`,
        evidence: isInline
          ? `${targetFile}${targetLine ? `:${targetLine}` : ''}: ${problems.join(', ')}`
          : `${SUPPRESSIONS_FILENAME}[${idx}]: ${problems.join(', ')}`,
        filePath: targetFile,
        ...(targetLine ? { line: targetLine } : {}),
        recommendation: isInline
          ? 'Use governed format: // prodweld-ignore <bugClass> -- <reason> (expires: YYYY-MM-DD), or fix the underlying finding and delete the comment.'
          : 'Fix the underlying finding and delete the entry, or renew with a specific bugClass, justification reason, owner, and future ISO expiresAt date.'
      });
    } else {
      validEntries.push({
        bugClass,
        ...(typeof raw.filePath === 'string' && raw.filePath.trim() ? { filePath: raw.filePath.trim() } : {}),
        ...(typeof raw.line === 'number' && raw.line > 0 ? { line: raw.line } : {}),
        ...(raw.source ? { source: raw.source } : {}),
        reason,
        owner,
        expiresAt
      });
    }
  });

  const activeFindings: AuditFinding[] = [];
  const suppressedFindings: SuppressedFindingRecord[] = [];

  for (const finding of findings) {
    const match = validEntries.find((entry) => {
      if (entry.bugClass !== finding.bugClass) return false;
      if (!entry.filePath) return true;
      if (!finding.filePath) return false;
      if (normRelPath(entry.filePath) !== normRelPath(finding.filePath)) return false;
      if (entry.line !== undefined) {
        if (!finding.line) return false;
        return finding.line === entry.line || finding.line === entry.line + 1;
      }
      return true;
    });
    if (match) {
      suppressedFindings.push({
        findingId: finding.id,
        bugClass: finding.bugClass,
        severity: finding.severity,
        ...(finding.filePath ? { filePath: finding.filePath } : {}),
        reason: match.reason,
        owner: match.owner,
        expiresAt: match.expiresAt
      });
    } else {
      activeFindings.push(finding);
    }
  }

  return {
    activeFindings: [...activeFindings, ...invalidFindings],
    suppressedFindings,
    invalidFindings
  };
}
