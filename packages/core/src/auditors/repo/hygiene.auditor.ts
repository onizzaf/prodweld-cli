import fs from 'node:fs';
import path from 'node:path';
import { findUnsafeDomHtmlAssignments } from '../../analysis/astHelper.js';
import { getImportedSanitizersForFile } from '../../runner/appContextGraph.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const XSS_SINK_RE = new RegExp(`(?:${'dangerouslySetInnerHTML'}|(?<!\\.)\\beval\\s*\\(|\\b(?:window|globalThis|self)\\.eval\\s*\\(|new\\s+Function\\s*\\()`);
const CANONICAL_JSON_LD_JSX_RE =
  /<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*JSON\.stringify\s*\(/gi;
const SKIP_HYGIENE_FILE_RE =
  /\.(?:md|test\.[a-z]+|spec\.[a-z]+|stor(?:y|ies)\.[a-z]+|auditor\.[a-z]+|min\.js|bundle\.js)$/i;
const BLANK_LINK_RE = /<a\b[^>]*target=["']_blank["'][^>]*>/gi;
const PLACEHOLDER_RE = new RegExp(`(?:${'lorem ipsum'}|${'YOUR_API_KEY_HERE'}|${'REPLACE_WITH_REAL_KEY'})`, 'i');

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

/**
 * Masks comments with spaces while preserving line breaks (`\r`/`\n`) and string literals
 * so commented-out mentions (e.g. `// avoid eval\n(`) never trigger `XSS_SINK_RE` or mask
 * real executable sinks later in the file.
 */
function stripCommentsPreserveLines(content: string, isHtml: boolean): string {
  if (isHtml) {
    return content.replace(/<!--[\s\S]*?(?:-->|$)/g, (m) => m.replace(/[^\r\n]/g, ' '));
  }

  let out = '';
  let i = 0;
  const len = content.length;
  let state: 'code' | 'single' | 'double' | 'template' | 'lineComment' | 'blockComment' = 'code';

  while (i < len) {
    const ch = content[i]!;
    const next = content[i + 1];

    if (state === 'code') {
      if (ch === '/' && next === '/') {
        state = 'lineComment';
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === '/' && next === '*') {
        state = 'blockComment';
        out += '  ';
        i += 2;
        continue;
      }
      if (ch === "'") state = 'single';
      else if (ch === '"') state = 'double';
      else if (ch === '`') state = 'template';
      out += ch;
      i++;
      continue;
    }

    if (state === 'lineComment') {
      if (ch === '\r' || ch === '\n') {
        state = 'code';
        out += ch;
      } else {
        out += ' ';
      }
      i++;
      continue;
    }

    if (state === 'blockComment') {
      if (ch === '*' && next === '/') {
        state = 'code';
        out += '  ';
        i += 2;
        continue;
      }
      out += ch === '\r' || ch === '\n' ? ch : ' ';
      i++;
      continue;
    }

    // Inside single, double, or template string literal
    if (ch === '\\' && next !== undefined) {
      out += ch + next;
      i += 2;
      continue;
    }
    if (
      (state === 'single' && ch === "'") ||
      (state === 'double' && ch === '"') ||
      (state === 'template' && ch === '`')
    ) {
      state = 'code';
    }
    out += ch;
    i++;
  }

  return out;
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'hygiene',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSlag — Code Hygiene & XSS Sink Auditor',
  description: 'Flags XSS sinks, unsafe target="_blank" links, leftover AI placeholders, and missing .gitignore protection.',
  bugClasses: ['xss-sink', 'unsafe-external-link', 'ai-scaffold-leftover', 'missing-gitignore'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const hasRootGit = (() => {
      try {
        return fs.existsSync(path.join(ctx.repoRoot, '.git'));
      } catch {
        return false;
      }
    })();
    const hasRootPackageJson = ctx.files.some((f) => f.relPath === 'package.json');
    const isStandaloneNonGitFolder = !hasRootGit && !hasRootPackageJson;
    const skippedBugClasses: string[] = [];

    // .gitignore check (skipped on standalone non-git local folders without package.json)
    if (!isStandaloneNonGitFolder) {
      checksEvaluated++;
      const gitignoreFile = ctx.files.find((f) => f.relPath === '.gitignore');
      if (!gitignoreFile) {
        findings.push({
          id: 'hygiene-missing-gitignore',
          auditorId: 'hygiene',
          bugClass: 'missing-gitignore',
          severity: 'P1',
          title: 'Missing .gitignore file',
          detail: 'Without a .gitignore file, node_modules, build artifacts, and .env secrets are easily committed.',
          evidence: 'No .gitignore found at repository root',
          recommendation: 'Add a .gitignore excluding node_modules/, dist/, out/, and .env* files.'
        });
      } else {
        const gi = gitignoreFile.readText();
        if (!/\.env/.test(gi) || !/node_modules/.test(gi)) {
          findings.push({
            id: 'hygiene-incomplete-gitignore',
            auditorId: 'hygiene',
            bugClass: 'missing-gitignore',
            severity: 'P1',
            title: 'Incomplete .gitignore rules',
            detail: '.gitignore should explicitly exclude both node_modules and .env files.',
            evidence: '.gitignore missing .env or node_modules entry',
            filePath: '.gitignore',
            recommendation: 'Add "node_modules/" and ".env" entries to .gitignore.'
          });
        }
      }
    } else {
      skippedBugClasses.push('missing-gitignore');
    }

    for (const file of ctx.files) {
      const lower = file.relPath.toLowerCase();
      if (SKIP_HYGIENE_FILE_RE.test(lower)) {
        continue;
      }
      if (!/\.(?:ts|tsx|js|jsx|mjs|html)$/.test(lower)) continue;

      checksEvaluated++;
      const text = file.readText();
      if (!text) continue;

      // Exempt canonical JSON-LD `<script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify(...) }}>`
      const textWithoutJsonLd = text.replace(CANONICAL_JSON_LD_JSX_RE, (m) =>
        m.replace(/[^\r\n]/g, ' ')
      );
      const isHtml = lower.endsWith('.html');
      const textWithoutComments = stripCommentsPreserveLines(textWithoutJsonLd, isHtml);
      const xssMatch = XSS_SINK_RE.exec(textWithoutComments);
      const importedSanitizers = getImportedSanitizersForFile(file.relPath, ctx.appContext);
      const domSinkHits = !isHtml && /\.(?:ts|tsx|js|jsx|mjs)$/.test(lower)
        ? findUnsafeDomHtmlAssignments(text, file.relPath, importedSanitizers)
        : [];
      if (xssMatch || domSinkHits.length > 0) {
        const domHit = domSinkHits[0];
        const line = xssMatch ? findLineNumber(text, xssMatch.index) : domHit!.line;
        findings.push({
          id: `hygiene-xss-${file.relPath}`,
          auditorId: 'hygiene',
          bugClass: 'xss-sink',
          severity: 'P1',
          title: `Potential XSS / code-injection sink in ${file.relPath}`,
          detail: 'Raw HTML injection or dynamic eval/Function execution creates XSS and CSP-breakage risks.',
          evidence: xssMatch ? xssMatch[0] : domHit!.text,
          filePath: file.relPath,
          line,
          recommendation: 'Render escaped text nodes or sanitize HTML with a strict allowlist library.'
        });
      }

      for (const linkMatch of text.matchAll(BLANK_LINK_RE)) {
        if (!/noopener/i.test(linkMatch[0])) {
          const idx = linkMatch.index ?? 0;
          findings.push({
            id: `hygiene-blank-${file.relPath}-${idx}`,
            auditorId: 'hygiene',
            bugClass: 'unsafe-external-link',
            severity: 'P2',
            title: `External link missing rel="noopener noreferrer" in ${file.relPath}`,
            detail: 'Links with target="_blank" should include rel="noopener noreferrer" to protect opener context.',
            evidence: linkMatch[0].slice(0, 90),
            filePath: file.relPath,
            line: findLineNumber(text, idx),
            recommendation: 'Add rel="noopener noreferrer" to the anchor element.'
          });
        }
      }

      const phMatch = PLACEHOLDER_RE.exec(text);
      if (phMatch) {
        findings.push({
          id: `hygiene-placeholder-${file.relPath}`,
          auditorId: 'hygiene',
          bugClass: 'ai-scaffold-leftover',
          severity: 'P2',
          title: `Leftover AI/template placeholder in ${file.relPath}`,
          detail: 'Placeholder copy or key templates should be replaced before launching to real users.',
          evidence: phMatch[0],
          filePath: file.relPath,
          line: findLineNumber(text, phMatch.index),
          recommendation: 'Replace placeholder content with verified production copy or environment bindings.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
      findings
    };
  }
};
