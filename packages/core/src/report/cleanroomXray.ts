import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { AuditReport } from '../types.js';
import { extractZipBufferSafely } from '../calibration/gitHistoryIndexer.js';
import { verifyPdfBuffer } from './pdfQualityVerifier.js';
import { computeGrade } from './scoring.js';

export interface CleanroomXrayOptions {
  zipBuffer?: Buffer;
  packDir?: string;
  report?: AuditReport;
  publicMode?: boolean;
}

export interface CleanroomXrayResult {
  ok: boolean;
  filesChecked: number;
  pdfsChecked: number;
  errors: string[];
}

const INTERNAL_TOOL_LEAKS_RE = /\b(?:antigravity|playwright|axe-core|semgrep|vitest|chromium)\b/i;
const PRIVATE_PATH_OR_CONFIG_LEAKS: ReadonlyArray<{ label: string; re: RegExp }> = [
  { label: 'Windows user path', re: new RegExp('[A-Za-z]:(?:\\\\\\\\|[\\\\/])[Uu]sers(?:\\\\\\\\|[\\\\/])[^\\\\/\\s"]+') },
  { label: 'POSIX home path', re: new RegExp('/(?:Users|home)/[^/\\s"]+') },
  { label: 'cloud-drive path', re: new RegExp('\\bOne' + 'Drive\\b', 'i') },
  {
    label: 'hidden agent config dir',
    re: new RegExp(
      '(?:^|[\\\\/\\s"\'\\x60(\\[])\\.(?:' +
        'gem' +
        'ini|' +
        'clau' +
        'de|' +
        'co' +
        'dex|' +
        'cur' +
        'sor)(?=$|[\\\\/\\s"\'\\x60),:;\\]])',
      'i'
    )
  },
  {
    label: 'agent scratch UUID path',
    re: new RegExp('\\bbr' + 'ain(?:\\\\\\\\|[\\\\/])[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\\b', 'i')
  }
];
const PLACEHOLDER_LEAK_RE = /\b(?:TODO|TBD)\s*:|\{\{[A-Z0-9_]{3,}\}\}/;
const RELATIVE_LINK_RE = /(?:href|src)=["'](\.\/[^"'#?]+|[^"'#?:/]+\.(?:html|pdf|svg|png|json|md))["']/gi;

export function verifyReportVerdictConsistency(report: AuditReport): string[] {
  const errors: string[] = [];
  const { summary } = report;
  const expectedGrade = computeGrade(summary.score);
  if (summary.grade !== expectedGrade) {
    errors.push(
      `Verdict contradiction: summary.grade="${summary.grade}" does not match score=${summary.score} (expected "${expectedGrade}").`
    );
  }
  if (summary.p0Count > 0 && summary.score > 74) {
    errors.push(
      `Verdict contradiction: score=${summary.score} exceeds P0 cap (74) while p0Count=${summary.p0Count}.`
    );
  }
  if ((summary.p0Count > 0 || summary.p1Count > 0) && summary.status === 'PASS') {
    errors.push(
      `Verdict contradiction: status="PASS" while p0Count=${summary.p0Count} and p1Count=${summary.p1Count}.`
    );
  }
  const actualP0 = report.findings.filter((f) => f.severity === 'P0').length;
  const actualP1 = report.findings.filter((f) => f.severity === 'P1').length;
  if (actualP0 !== summary.p0Count || actualP1 !== summary.p1Count) {
    errors.push(
      `Verdict contradiction: summary counts (${summary.p0Count} P0 / ${summary.p1Count} P1) do not match findings array (${actualP0} P0 / ${actualP1} P1).`
    );
  }
  return errors;
}

/**
 * Cleanroom Deliverable X-Ray.
 * Extracts a client pack ZIP (or inspects a pack directory) in an isolated temp folder and
 * validates archive integrity, relative links, zero leaks/placeholders, PDF quality, and zero
 * contradiction between headline verdict/grade and underlying P0/P1 counts.
 */
export function verifyCleanroomPack(options: CleanroomXrayOptions): CleanroomXrayResult {
  const errors: string[] = [];
  let tempExtractDir: string | undefined;
  let targetDir = options.packDir;
  let filesChecked = 0;
  let pdfsChecked = 0;

  if (options.report) {
    errors.push(...verifyReportVerdictConsistency(options.report));
  }

  try {
    if (options.zipBuffer) {
      tempExtractDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pw-cleanroom-'));
      try {
        extractZipBufferSafely(options.zipBuffer, tempExtractDir);
      } catch (err) {
        errors.push(`ZIP integrity check failed: ${err instanceof Error ? err.message : String(err)}`);
        return { ok: false, filesChecked: 0, pdfsChecked: 0, errors };
      }
      targetDir = tempExtractDir;
    }

    if (!targetDir || !fs.existsSync(targetDir)) {
      errors.push('Cleanroom target directory does not exist.');
      return { ok: false, filesChecked: 0, pdfsChecked: 0, errors };
    }

    const entries: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
        const full = path.join(dir, entry.name);
        if (entry.isDirectory()) walk(full);
        else if (entry.isFile()) entries.push(full);
      }
    };
    walk(targetDir);

    if (entries.length === 0) {
      errors.push('Deliverable pack is empty (0 files).');
    }

    const allRelPaths = new Set(entries.map((e) => path.relative(targetDir!, e).replace(/\\/g, '/')));

    for (const full of entries) {
      const rel = path.relative(targetDir, full).replace(/\\/g, '/');
      const ext = path.extname(rel).toLowerCase();
      filesChecked++;

      if (ext === '.pdf') {
        pdfsChecked++;
        const buf = fs.readFileSync(full);
        const pdfCheck = verifyPdfBuffer(buf);
        if (!pdfCheck.ok) {
          errors.push(`PDF quality defect in ${rel}: ${pdfCheck.issues.join('; ')}`);
        }
        continue;
      }

      if (ext === '.html' || ext === '.md' || ext === '.json' || ext === '.svg' || ext === '.txt') {
        const text = fs.readFileSync(full, 'utf8');
        if (PLACEHOLDER_LEAK_RE.test(text)) {
          errors.push(`Unresolved placeholder (TODO:/TBD:/{{TOKEN}}) found in ${rel}.`);
        }
        if (options.publicMode && INTERNAL_TOOL_LEAKS_RE.test(text)) {
          const hit = INTERNAL_TOOL_LEAKS_RE.exec(text)?.[0];
          errors.push(`Internal tool-name leak ("${hit}") found in public pack file ${rel}.`);
        }
        if (options.publicMode) {
          for (const check of PRIVATE_PATH_OR_CONFIG_LEAKS) {
            const hit = check.re.exec(text)?.[0];
            if (hit) {
              errors.push(
                `Private path/config leak (${check.label}: "${hit.trim()}") found in public pack file ${rel}.`
              );
            }
          }
        }
        if (ext === '.html') {
          RELATIVE_LINK_RE.lastIndex = 0;
          let m: RegExpExecArray | null;
          while ((m = RELATIVE_LINK_RE.exec(text)) !== null) {
            const rawTarget = (m[1] ?? '').replace(/^\.\//, '');
            if (!rawTarget || rawTarget.startsWith('http') || rawTarget.startsWith('data:')) continue;
            const resolvedRel = path.posix.normalize(path.posix.join(path.posix.dirname(rel), rawTarget));
            if (!allRelPaths.has(resolvedRel) && !allRelPaths.has(rawTarget)) {
              errors.push(`Broken relative link "${m[1]}" inside ${rel}.`);
            }
          }
        }
      }
    }
  } finally {
    if (tempExtractDir) {
      fs.rmSync(tempExtractDir, { recursive: true, force: true });
    }
  }

  return {
    ok: errors.length === 0,
    filesChecked,
    pdfsChecked,
    errors
  };
}
