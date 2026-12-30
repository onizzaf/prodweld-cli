import fs from 'node:fs';
import path from 'node:path';
import { findUnsafeDomHtmlAssignments } from '../../analysis/astHelper.js';
import { stripHtmlCommentsPreserveLines } from '../../analysis/cspPolicyAnalyzer.js';
import { getImportedSanitizersForFile } from '../../runner/appContextGraph.js';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { postmessageOriginChecks } from './checks/postmessageOriginChecks.js';
import { findLineNumber, getStrippedCode } from './lexingHelpers.js';
import { isProdWeldInternalCheckModule, mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const XSS_SINK_RE = new RegExp(`(?:${'dangerouslySetInnerHTML'}|(?<!\\.)\\beval\\s*\\(|\\b(?:window|globalThis|self)\\.eval\\s*\\(|new\\s+Function\\s*\\()`);
const CANONICAL_JSON_LD_JSX_RE =
  /<script\b[^>]*\btype\s*=\s*["']application\/ld\+json["'][^>]*dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*JSON\.stringify\s*\(/gi;
// Canonical shadcn/ui <ChartStyle> component generating scoped CSS custom properties (--color-*) from static THEMES map.
// Never exempts DB/user-driven CSS (<style dangerouslySetInnerHTML={{ __html: page.custom_css }} />) or HTML sinks.
const CANONICAL_SHADCN_CHART_STYLE_RE =
  /<style\b[^>]*dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*Object\.entries\s*\(\s*THEMES\s*\)[\s\S]{0,600}?\[data-chart=[\s\S]{0,400}?--color-[\s\S]{0,300}?\}\}\s*\/>/gi;
const SKIP_HYGIENE_FILE_RE =
  /\.(?:md|test\.[a-z]+|spec\.[a-z]+|stor(?:y|ies)\.[a-z]+|auditor\.[a-z]+|min\.js|bundle\.js)$/i;
const BLANK_LINK_RE = /<a\b[^>]*target=["']_blank["'][^>]*>/gi;
const PLACEHOLDER_RE = new RegExp(`(?:${'lorem ipsum'}|${'YOUR_API_KEY_HERE'}|${'REPLACE_WITH_REAL_KEY'})`, 'i');

export const auditor: ProdWeldRepoAuditor = {
  id: 'hygiene',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcSlag — Code Hygiene & XSS Sink Auditor',
  description: 'Flags XSS sinks, unsafe target="_blank" links, leftover AI placeholders, and missing .gitignore protection.',
  bugClasses: [
    'xss-sink',
    'unsafe-external-link',
    'ai-scaffold-leftover',
    'missing-gitignore',
    ...postmessageOriginChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const hasRootGit = (() => {
      try {
        return fs.existsSync(path.join(ctx.repoRoot, '.git'));
      } catch {
        return false;
      }
    })();
    const hasRootPackageJson = getProductionFiles(ctx).some((f) => f.relPath === 'package.json');
    const isStandaloneNonGitFolder = !hasRootGit && !hasRootPackageJson;
    const skippedBugClasses: string[] = [];

    // .gitignore check (skipped on standalone non-git local folders without package.json)
    if (!isStandaloneNonGitFolder) {
      checksEvaluated++;
      const gitignoreFile = getProductionFiles(ctx).find((f) => f.relPath === '.gitignore');
      if (!gitignoreFile) {
        findings.push({
          id: 'hygiene-missing-gitignore',
          auditorId: 'hygiene',
          bugClass: 'missing-gitignore',
          severity: 'P2',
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
            severity: 'P2',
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

    for (const file of getProductionFiles(ctx)) {
      const lower = file.relPath.toLowerCase();
      if (SKIP_HYGIENE_FILE_RE.test(lower)) {
        continue;
      }
      if (!/\.(?:ts|tsx|js|jsx|mjs|html)$/.test(lower)) continue;

      checksEvaluated++;
      const text = file.readText();
      if (!text) continue;
      if (isProdWeldInternalCheckModule(file.relPath.replace(/\\/g, '/'), text)) continue;

      const isHtml = lower.endsWith('.html');
      const hasDangerously = text.includes('dangerouslySetInnerHTML');
      const hasPotentialXssSink =
        hasDangerously || text.includes('eval') || text.includes('Function');
      let xssMatch: RegExpExecArray | null = null;
      if (hasPotentialXssSink) {
        const stripped = isHtml ? stripHtmlCommentsPreserveLines(text) : getStrippedCode(file);
        const textWithoutSafeInline = hasDangerously
          ? stripped
              .replace(CANONICAL_JSON_LD_JSX_RE, (m) => m.replace(/[^\r\n]/g, ' '))
              .replace(CANONICAL_SHADCN_CHART_STYLE_RE, (m) => m.replace(/[^\r\n]/g, ' '))
          : stripped;
        xssMatch = XSS_SINK_RE.exec(textWithoutSafeInline);
      }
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

      if (/_blank/i.test(text)) {
        for (const linkMatch of text.matchAll(BLANK_LINK_RE)) {
          // Per HTML Living Standard, rel="noreferrer" implies rel="noopener".
          if (!/\b(?:noopener|noreferrer)\b/i.test(linkMatch[0])) {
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
    const hostOut = {
      status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      ...(skippedBugClasses.length > 0 ? { skippedBugClasses } : {}),
      findings
    };
    const pmOut = await postmessageOriginChecks.run(ctx);
    return mergeRepoAuditorOutputs('hygiene', [
      {
        output: hostOut,
        bugClasses: ['xss-sink', 'unsafe-external-link', 'ai-scaffold-leftover', 'missing-gitignore']
      },
      { output: pmOut, bugClasses: postmessageOriginChecks.bugClasses }
    ]);
  }
};
