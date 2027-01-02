import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const WORKFLOW_PATH_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const TEMPLATE_GEN_EXT_RE = /\.(?:ts|tsx|js|mjs|cjs|mts|py|tmpl|hbs|ejs)$/i;
const TEMPLATE_SKIP_PATH_RE =
  /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|\.next|__tests__|docs|packages\/core\/src\/auditors)\/|\.(?:test|spec)\.[a-z]+$|\.auditor\.[a-z]+$|\.d\.ts$/i;
const TEMPLATE_USES_TAG_RE =
  /uses\s*:\s*['"]?([A-Za-z0-9_.-]+\/[A-Za-z0-9_./-]+)@(v\d[\w.-]*|main|master|latest)\b/g;
const WORKFLOW_STRUCTURE_PRIMARY_RE = /\b(?:runs-on|steps)\s*:/;
const WORKFLOW_STRUCTURE_SECONDARY_RE = /\b(?:jobs|on)\s*:/;
const SHA_PIN_RE = /^[0-9a-f]{40}$/i;
const OFFICIAL_ACTION_OWNER_RE = /^(?:actions|github)\//i;
const VERSION_TAG_PIN_RE = /^v\d+(?:\.\d+){0,2}$/i;

// High-risk untrusted GitHub event contexts that allow shell script injection when interpolated directly in `run:`.
const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|review_comment\.body|discussion\.title|discussion\.body|pages\[\d+\]\.page_name|commits\[[^\]]+\]\.message|head_commit\.message|head_commit\.author\.name|workflow_run\.head_branch|workflow_run\.head_commit\.message)|\$\{\{\s*github\.head_ref\s*\}\}/i;

const WRITE_ALL_PERMS_RE = /^[ \t]*permissions\s*:\s*(?:write-all|\{\s*\}\s*#.*write-all)/m;
const HAS_PERMISSIONS_RE = /^[ \t]*permissions\s*:/m;
const DEPLOY_OR_PUBLISH_WORKFLOW_RE = /(?:^|[-_.])(?:deploy|publish|release|cd)(?:$|[-_.])/i;
const HAS_TIMEOUT_MINUTES_RE = /^[ \t]*timeout-minutes\s*:\s*\d+/m;
const BLOCK_SCALAR_HEADER_RE = /^[|>](?:[+-][1-9]?|[1-9][+-]?)?(?:[ \t]+#.*)?$/;
const CHECKOUT_STEP_RE =
  /^[ \t]*-[ \t]*(?:(?:#[^\r\n]*|(?:name|id|if)\s*:[^\r\n]*)\r?\n[ \t]*){0,8}uses\s*:\s*['"]?actions\/checkout@[^\s'"]+/gm;
const PERSIST_CREDS_FALSE_RE = /\bpersist-credentials\s*:\s*false\b/i;
const GIT_PUSH_RE = /\bgit\s+push\b/;

/**
 * Finds the index of the closing quote in a single line starting at `startCol`,
 * honoring YAML double-quote (`\"`, `\\`) or single-quote (`''`) escapes.
 * Returns -1 when the quoted scalar continues onto the next line.
 */
function findClosingYamlQuote(line: string, quote: '"' | "'", startCol: number): number {
  for (let k = startCol; k < line.length; k++) {
    const ch = line[k];
    if (quote === '"') {
      if (ch === '\\') {
        k += 1;
        continue;
      }
      if (ch === '"') return k;
    } else {
      if (ch === "'") {
        if (line[k + 1] === "'") {
          k += 1;
          continue;
        }
        return k;
      }
    }
  }
  return -1;
}

/**
 * Replaces lines inside YAML `run: |` / `run: >` block scalars (including YAML 1.2
 * explicit indentation indicators such as `|2`, `|-2`, `|+2`, `>2`) and multiline
 * quoted `run:` strings with spaces (preserving line numbers and CRLF/LF newlines)
 * so shell script contents mentioning `uses:`, `permissions:`, `timeout-minutes:`,
 * or `persist-credentials:` are never treated as workflow YAML keys.
 */
function maskRunBlockScalarLines(yaml: string): string {
  const lines = yaml.split(/\r?\n/);
  const out = [...lines];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const inlineMatch = /^(\s*(?:-\s*)?run\s*:\s*)(.+)$/.exec(line);
    if (!inlineMatch) continue;
    const prefixLen = inlineMatch[1]!.length;
    const rest = inlineMatch[2]!.trim();
    if (BLOCK_SCALAR_HEADER_RE.test(rest)) {
      const baseIndent = line.match(/^(\s*)/)?.[1]?.length ?? 0;
      for (let j = i + 1; j < lines.length; j++) {
        const nextLine = lines[j]!;
        if (nextLine.trim() === '') continue;
        const nextIndent = nextLine.match(/^(\s*)/)?.[1]?.length ?? 0;
        if (nextIndent <= baseIndent) break;
        out[j] = ' '.repeat(nextLine.length);
      }
      continue;
    }
    const firstNonSpaceOffset = inlineMatch[2]!.search(/\S/);
    const quote = rest[0];
    if ((quote === '"' || quote === "'") && firstNonSpaceOffset >= 0) {
      const quoteStartCol = prefixLen + firstNonSpaceOffset + 1;
      if (findClosingYamlQuote(line, quote, quoteStartCol) !== -1) continue;
      for (let j = i + 1; j < lines.length; j++) {
        const nextLine = lines[j]!;
        const closeCol = findClosingYamlQuote(nextLine, quote, 0);
        if (closeCol === -1) {
          out[j] = ' '.repeat(nextLine.length);
        } else {
          out[j] = ' '.repeat(closeCol + 1) + nextLine.slice(closeCol + 1);
          i = j;
          break;
        }
      }
    }
  }
  return out.join(yaml.includes('\r\n') ? '\r\n' : '\n');
}

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
}

function findFirstYamlKeyLine(yaml: string): number {
  const lines = yaml.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i]!.trim();
    if (!trimmed || trimmed.startsWith('#') || trimmed === '---') continue;
    return i + 1;
  }
  return 1;
}

function extractRunBlockSpans(yaml: string): Array<{ startLine: number; text: string }> {
  const lines = yaml.split(/\r?\n/);
  const spans: Array<{ startLine: number; text: string }> = [];

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    // Inline single-line `run: echo "${{ ... }}"`
    const inlineMatch = /^(\s*(?:-\s*)?run\s*:\s*)(.+)$/.exec(line);
    if (inlineMatch) {
      const rest = inlineMatch[2]!.trim();
      if (!BLOCK_SCALAR_HEADER_RE.test(rest)) {
        spans.push({ startLine: i + 1, text: rest });
        continue;
      }
      const baseIndent = line.match(/^(\s*)/)?.[1]?.length ?? 0;
      const bodyLines: string[] = [];
      for (let j = i + 1; j < lines.length; j++) {
        const nextLine = lines[j]!;
        if (nextLine.trim() === '') {
          bodyLines.push('');
          continue;
        }
        const nextIndent = nextLine.match(/^(\s*)/)?.[1]?.length ?? 0;
        if (nextIndent <= baseIndent) break;
        bodyLines.push(nextLine);
      }
      spans.push({ startLine: i + 2, text: bodyLines.join('\n') });
    }
  }

  return spans;
}

export const auditor: ProdWeldRepoAuditor = {
  id: 'github-actions-security',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcPipeline — GitHub Actions CI/CD Security Auditor',
  description:
    'Detects unpinned third-party GitHub Actions (mutable tags instead of 40-char commit SHAs), missing or write-all permissions blocks, and untrusted ${{ github.event.* }} script injection inside run: blocks.',
  bugClasses: [
    'github-actions-unpinned-sha',
    'github-actions-missing-permissions',
    'github-actions-script-injection',
    'ci-checkout-timeout-and-dockerfile-digest',
    'unpinned-action-in-exported-template'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    const prodFiles = getProductionFiles(ctx);
    const workflowFiles = prodFiles.filter((f) => WORKFLOW_PATH_RE.test(f.relPath.replaceAll('\\', '/')));
    const templateFiles = prodFiles.filter((f) => {
      const np = f.relPath.replaceAll('\\', '/');
      return !WORKFLOW_PATH_RE.test(np) && TEMPLATE_GEN_EXT_RE.test(np) && !TEMPLATE_SKIP_PATH_RE.test(np);
    });

    if (workflowFiles.length === 0 && templateFiles.length === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No .github/workflows/*.yml files or workflow template generators detected in repository.',
        skippedBugClasses: [
          'github-actions-unpinned-sha',
          'github-actions-missing-permissions',
          'github-actions-script-injection',
          'unpinned-action-in-exported-template'
        ],
        findings: []
      };
    }

    let checksEvaluated = 0;

    for (const file of workflowFiles) {
      const text = file.readText();
      if (!text) continue;
      const yamlKeysText = maskRunBlockScalarLines(text);
      checksEvaluated += 3;

      // 1. Missing least-privilege `permissions:` or dangerous `permissions: write-all`
      const firstKeyLine = findFirstYamlKeyLine(text);
      const writeAllMatch = WRITE_ALL_PERMS_RE.exec(yamlKeysText);
      if (!HAS_PERMISSIONS_RE.test(yamlKeysText) || writeAllMatch) {
        const isWriteAll = Boolean(writeAllMatch);
        findings.push({
          id: `gha-perms-${file.relPath}`,
          auditorId: 'github-actions-security',
          bugClass: 'github-actions-missing-permissions',
          severity: 'P1',
          title: isWriteAll
            ? `GitHub Actions workflow grants write-all permissions in ${file.relPath}`
            : `GitHub Actions workflow missing top-level permissions block in ${file.relPath}`,
          detail:
            'Workflows without explicit least-privilege permissions inherit broad default GITHUB_TOKEN write scopes, magnifying supply-chain compromise blast radius.',
          evidence: isWriteAll ? 'permissions: write-all' : 'Missing top-level permissions: declaration',
          filePath: file.relPath,
          line: writeAllMatch ? findLineNumber(text, writeAllMatch.index) : firstKeyLine,
          recommendation:
            'Add a top-level `permissions:\\n  contents: read` block and grant additional scopes strictly per job where needed.'
        });
      }

      // 2. Unpinned `uses:` references (uses horizontal whitespace `[ \t]*` so CRLF `\r\n` never
      //    shifts line numbers off by -1):
      //    - Third-party actions and floating branch refs (@main, @master, @HEAD, etc.) -> P1 blocking per unique ref.
      //    - Official first-party actions/* & github/* pinned to semver/major tags (@vN, @vN.M, @vN.M.P) -> P2 advisory rolled up once per workflow file.
      const usesRe = /^[ \t]*(?:-\s*)?uses\s*:\s*['"]?([^\s#'"]+)['"]?/gm;
      const blockingUnpinnedByRef = new Map<string, { firstLine: number; count: number; isBranchRef: boolean }>();
      const officialTagByRef = new Map<string, { firstLine: number; count: number }>();
      let um: RegExpExecArray | null;
      while ((um = usesRe.exec(yamlKeysText)) !== null) {
        const refRaw = um[1]!.trim();
        if (refRaw.startsWith('./') || refRaw.startsWith('docker://')) continue;
        const atIdx = refRaw.lastIndexOf('@');
        const actionName = atIdx >= 0 ? refRaw.slice(0, atIdx) : refRaw;
        const ref = atIdx >= 0 ? refRaw.slice(atIdx + 1) : '';
        if (!SHA_PIN_RE.test(ref)) {
          const usesOffset = um[0].indexOf('uses');
          const line = findLineNumber(yamlKeysText, um.index + (usesOffset >= 0 ? usesOffset : 0));
          const isOfficialVersionTag =
            OFFICIAL_ACTION_OWNER_RE.test(actionName) && VERSION_TAG_PIN_RE.test(ref);
          if (isOfficialVersionTag) {
            const existing = officialTagByRef.get(refRaw);
            if (existing) {
              existing.count += 1;
            } else {
              officialTagByRef.set(refRaw, { firstLine: line, count: 1 });
            }
          } else {
            const existing = blockingUnpinnedByRef.get(refRaw);
            if (existing) {
              existing.count += 1;
            } else {
              blockingUnpinnedByRef.set(refRaw, {
                firstLine: line,
                count: 1,
                isBranchRef: OFFICIAL_ACTION_OWNER_RE.test(actionName) && !VERSION_TAG_PIN_RE.test(ref)
              });
            }
          }
        }
      }
      for (const [refRaw, info] of blockingUnpinnedByRef.entries()) {
        const countSuffix = info.count > 1 ? `; ${info.count} occurrences in workflow` : '';
        findings.push({
          id: `gha-unpinned-${file.relPath}-${info.firstLine}`,
          auditorId: 'github-actions-security',
          bugClass: 'github-actions-unpinned-sha',
          severity: 'P1',
          title: info.isBranchRef
            ? `Unpinned GitHub Action on mutable branch ref "${refRaw}" in ${file.relPath}`
            : `Unpinned third-party GitHub Action "${refRaw}" in ${file.relPath}`,
          detail:
            'Referencing a third-party GitHub Action or a mutable branch ref (e.g. @main, @master, @HEAD) instead of an immutable 40-character commit SHA exposes CI runners to silent supply-chain hijack attacks.',
          evidence: `uses: ${refRaw} (line ${info.firstLine}${countSuffix})`,
          filePath: file.relPath,
          line: info.firstLine,
          recommendation:
            'Pin third-party GitHub Actions and branch refs to a full 40-character commit SHA with an inline version comment (e.g. uses: owner/action@<40-char-sha> # v4).'
        });
      }
      if (officialTagByRef.size > 0) {
        const entries = [...officialTagByRef.entries()];
        const firstLine = Math.min(...entries.map(([, info]) => info.firstLine));
        const totalOccurrences = entries.reduce((sum, [, info]) => sum + info.count, 0);
        const sampleRefs = entries.slice(0, 4).map(([refRaw]) => refRaw);
        const extraRefs = entries.length > 4 ? ` (+${entries.length - 4} more)` : '';
        const occSuffix = totalOccurrences > 1 ? `; ${totalOccurrences} occurrences in workflow` : '';
        findings.push({
          id: `gha-unpinned-official-${file.relPath}`,
          auditorId: 'github-actions-security',
          bugClass: 'github-actions-unpinned-sha',
          severity: 'P2',
          title:
            entries.length === 1
              ? `Official GitHub Action "${entries[0]![0]}" uses version tag instead of commit SHA in ${file.relPath}`
              : `${entries.length} official GitHub Actions use version tags instead of commit SHAs in ${file.relPath}`,
          detail:
            'Official actions/* and github/* version tags (e.g. @v4) are lower risk than third-party actions or floating branch refs, but pinning them to immutable 40-character commit SHAs provides defense-in-depth against tag-repoint supply-chain attacks.',
          evidence: `uses: ${sampleRefs.join(', ')}${extraRefs} (line ${firstLine}${occSuffix})`,
          filePath: file.relPath,
          line: firstLine,
          recommendation:
            'Optionally pin official GitHub Actions to full 40-character commit SHAs with inline version comments (e.g. uses: actions/checkout@<40-char-sha> # v4).'
        });
      }

      // 3. Untrusted ${{ github.event.* }} / ${{ github.head_ref }} expression injection in run: blocks
      for (const span of extractRunBlockSpans(text)) {
        const inj = UNTRUSTED_EXPR_RE.exec(span.text);
        if (inj) {
          const offsetLines = span.text.slice(0, inj.index).split('\n').length - 1;
          const line = span.startLine + offsetLines;
          findings.push({
            id: `gha-script-inj-${file.relPath}-${line}`,
            auditorId: 'github-actions-security',
            bugClass: 'github-actions-script-injection',
            severity: 'P0',
            title: `GitHub Actions script injection via untrusted expression in ${file.relPath}`,
            detail:
              'Interpolating untrusted attacker-controlled event metadata (PR/issue title, body, comment, or branch name) directly into a shell `run:` script enables arbitrary command execution in CI.',
            evidence: `${inj[0]} inside run: block (line ${line})`,
            filePath: file.relPath,
            line,
            recommendation:
              'Pass the untrusted expression through an explicit `env:` variable (e.g. `UNTRUSTED_VAL: ${{ github.event.pull_request.title }}`) and reference `"$UNTRUSTED_VAL"` quoted in the shell script.'
          });
        }
      }

      // 4. Deploy / publish / release workflow timeout-minutes & checkout persist-credentials hardening (P2)
      const workflowBase = file.relPath.replace(/\\/g, '/').split('/').pop() ?? file.relPath;
      const isDeployOrPublish =
        DEPLOY_OR_PUBLISH_WORKFLOW_RE.test(workflowBase) ||
        /^\s*(?:contents|packages|id-token)\s*:\s*write\b/m.test(yamlKeysText);
      if (isDeployOrPublish) {
        const missingTimeout = !HAS_TIMEOUT_MINUTES_RE.test(yamlKeysText);
        CHECKOUT_STEP_RE.lastIndex = 0;
        const checkoutMatch = CHECKOUT_STEP_RE.exec(yamlKeysText);
        const missingPersistFalse =
          Boolean(checkoutMatch) &&
          !GIT_PUSH_RE.test(text) &&
          !PERSIST_CREDS_FALSE_RE.test(yamlKeysText);
        if (missingTimeout || missingPersistFalse) {
          const line = checkoutMatch ? findLineNumber(yamlKeysText, checkoutMatch.index) : firstKeyLine;
          const reasons: string[] = [];
          if (missingTimeout) reasons.push('job omits timeout-minutes');
          if (missingPersistFalse) reasons.push('actions/checkout omits persist-credentials: false');
          findings.push({
            id: `gha-timeout-persist-${file.relPath}-${line}`,
            auditorId: 'github-actions-security',
            bugClass: 'ci-checkout-timeout-and-dockerfile-digest',
            severity: 'P2',
            title: `Deploy/release workflow hardening gap (${reasons.join('; ')}) in ${file.relPath}`,
            detail:
              'Deploy and publish GitHub Actions jobs without explicit timeout-minutes can hang for up to 6 hours burning runner quota, and actions/checkout persists GITHUB_TOKEN in .git/config unless persist-credentials: false is set.',
            evidence: reasons.join(', '),
            filePath: file.relPath,
            line,
            recommendation:
              'Add explicit `timeout-minutes: 15` (or 30) on deploy/publish jobs and `with: { persist-credentials: false }` on `actions/checkout` steps that do not run `git push`.'
          });
        }
      }
    }

    // 5. Exported/generated GitHub Actions workflow templates referencing mutable tags instead of 40-hex SHAs
    for (const file of templateFiles) {
      const text = file.readText();
      if (!text) continue;
      if (!WORKFLOW_STRUCTURE_PRIMARY_RE.test(text) || !WORKFLOW_STRUCTURE_SECONDARY_RE.test(text)) {
        continue;
      }
      checksEvaluated++;
      const lines = text.split(/\r?\n/);
      for (let i = 0; i < lines.length; i++) {
        const lineText = lines[i]!;
        if (/^\s*(?:\/\/|#|\*)/.test(lineText)) continue;
        TEMPLATE_USES_TAG_RE.lastIndex = 0;
        const m = TEMPLATE_USES_TAG_RE.exec(lineText);
        if (!m) continue;
        const actionName = m[1]!;
        const ref = m[2]!;
        if (actionName.startsWith('./') || SHA_PIN_RE.test(ref)) continue;
        const line = i + 1;
        findings.push({
          id: `gha-template-unpinned-${file.relPath}-${line}`,
          auditorId: 'github-actions-security',
          bugClass: 'unpinned-action-in-exported-template',
          severity: 'P1',
          title: `Exported workflow template uses mutable action tag ${actionName}@${ref} in ${file.relPath}`,
          detail:
            'Generated or shipped GitHub Actions templates that reference mutable @vN/@main/@latest tags expose downstream users to supply-chain tag hijacking if the upstream action tag is moved.',
          evidence: `uses: ${actionName}@${ref} (line ${line})`,
          filePath: file.relPath,
          line,
          recommendation: `Pin ${actionName} to an immutable 40-character commit SHA in the exported template (e.g., \`uses: ${actionName}@<40-hex-sha> # ${ref}\`).`
        });
      }
    }

    if (checksEvaluated === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No .github/workflows/*.yml files or workflow template generators detected in repository.',
        skippedBugClasses: [
          'github-actions-unpinned-sha',
          'github-actions-missing-permissions',
          'github-actions-script-injection',
          'unpinned-action-in-exported-template'
        ],
        findings: []
      };
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
