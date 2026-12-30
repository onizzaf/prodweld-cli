import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const WORKFLOW_PATH_RE = /(?:^|\/)\.github\/workflows\/[^/]+\.ya?ml$/i;
const SHA_PIN_RE = /^[0-9a-f]{40}$/i;

// High-risk untrusted GitHub event contexts that allow shell script injection when interpolated directly in `run:`.
const UNTRUSTED_EXPR_RE =
  /\$\{\{\s*github\.event\.(?:issue\.title|issue\.body|pull_request\.title|pull_request\.body|pull_request\.head\.ref|pull_request\.head\.label|comment\.body|review\.body|review_comment\.body|discussion\.title|discussion\.body|pages\[\d+\]\.page_name|commits\[[^\]]+\]\.message|head_commit\.message|head_commit\.author\.name|workflow_run\.head_branch|workflow_run\.head_commit\.message)|\$\{\{\s*github\.head_ref\s*\}\}/i;

const WRITE_ALL_PERMS_RE = /^\s*permissions\s*:\s*(?:write-all|\{\s*\}\s*#.*write-all)/m;
const HAS_PERMISSIONS_RE = /^\s*permissions\s*:/m;
const DEPLOY_OR_PUBLISH_WORKFLOW_RE = /(?:deploy|publish|release|cd)/i;
const HAS_TIMEOUT_MINUTES_RE = /^\s*timeout-minutes\s*:\s*\d+/m;
const CHECKOUT_STEP_RE = /^\s*-\s*(?:name\s*:.*\r?\n\s*)?uses\s*:\s*['"]?actions\/checkout@[^\s'"]+/gm;
const PERSIST_CREDS_FALSE_RE = /\bpersist-credentials\s*:\s*false\b/i;
const GIT_PUSH_RE = /\bgit\s+push\b/;

function findLineNumber(content: string, index: number): number {
  let line = 1;
  for (let i = 0; i < index; i++) {
    if (content.charCodeAt(i) === 10) line++;
  }
  return line;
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
      if (!/^[|>][-+]?$/.test(rest)) {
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
    'ci-checkout-timeout-and-dockerfile-digest'
  ],
  run(ctx) {
    const findings: AuditFinding[] = [];
    const workflowFiles = ctx.files.filter((f) => WORKFLOW_PATH_RE.test(f.relPath.replaceAll('\\', '/')));

    if (workflowFiles.length === 0) {
      return {
        status: 'SKIP_WITH_REASON',
        checksEvaluated: 0,
        skipReason: 'No .github/workflows/*.yml files detected in repository.',
        skippedBugClasses: [
          'github-actions-unpinned-sha',
          'github-actions-missing-permissions',
          'github-actions-script-injection'
        ],
        findings: []
      };
    }

    let checksEvaluated = 0;

    for (const file of workflowFiles) {
      const text = file.readText();
      if (!text) continue;
      checksEvaluated += 3;

      // 1. Missing least-privilege `permissions:` or dangerous `permissions: write-all`
      if (!HAS_PERMISSIONS_RE.test(text) || WRITE_ALL_PERMS_RE.test(text)) {
        const isWriteAll = WRITE_ALL_PERMS_RE.test(text);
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
          line: 1,
          recommendation:
            'Add a top-level `permissions:\\n  contents: read` block and grant additional scopes strictly per job where needed.'
        });
      }

      // 2. Unpinned third-party `uses:` references (grouped per unique action per workflow file;
      //    uses horizontal whitespace `[ \t]*` so CRLF `\r\n` never shifts line numbers off by -1)
      const usesRe = /^[ \t]*(?:-\s*)?uses\s*:\s*['"]?([^\s#'"]+)['"]?/gm;
      const unpinnedByRef = new Map<string, { firstLine: number; count: number }>();
      let um: RegExpExecArray | null;
      while ((um = usesRe.exec(text)) !== null) {
        const refRaw = um[1]!.trim();
        if (refRaw.startsWith('./') || refRaw.startsWith('docker://')) continue;
        const atIdx = refRaw.lastIndexOf('@');
        const ref = atIdx >= 0 ? refRaw.slice(atIdx + 1) : '';
        if (!SHA_PIN_RE.test(ref)) {
          const usesOffset = um[0].indexOf('uses');
          const line = findLineNumber(text, um.index + (usesOffset >= 0 ? usesOffset : 0));
          const existing = unpinnedByRef.get(refRaw);
          if (existing) {
            existing.count += 1;
          } else {
            unpinnedByRef.set(refRaw, { firstLine: line, count: 1 });
          }
        }
      }
      for (const [refRaw, info] of unpinnedByRef.entries()) {
        const countSuffix = info.count > 1 ? `; ${info.count} occurrences in workflow` : '';
        findings.push({
          id: `gha-unpinned-${file.relPath}-${info.firstLine}`,
          auditorId: 'github-actions-security',
          bugClass: 'github-actions-unpinned-sha',
          severity: 'P1',
          title: `Unpinned GitHub Action "${refRaw}" in ${file.relPath}`,
          detail:
            'Referencing a GitHub Action by mutable tag (e.g. @v4 or @main) instead of an immutable 40-character commit SHA exposes CI runners to silent tag-hijack supply-chain attacks.',
          evidence: `uses: ${refRaw} (line ${info.firstLine}${countSuffix})`,
          filePath: file.relPath,
          line: info.firstLine,
          recommendation:
            'Pin third-party GitHub Actions to a full 40-character commit SHA with an inline version comment (e.g. uses: actions/checkout@<40-char-sha> # v4).'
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
        /^\s*(?:contents|packages|id-token)\s*:\s*write\b/m.test(text);
      if (isDeployOrPublish) {
        const missingTimeout = !HAS_TIMEOUT_MINUTES_RE.test(text);
        CHECKOUT_STEP_RE.lastIndex = 0;
        const checkoutMatch = CHECKOUT_STEP_RE.exec(text);
        const missingPersistFalse =
          Boolean(checkoutMatch) &&
          !GIT_PUSH_RE.test(text) &&
          !PERSIST_CREDS_FALSE_RE.test(text);
        if (missingTimeout || missingPersistFalse) {
          const line = checkoutMatch ? findLineNumber(text, checkoutMatch.index) : 1;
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

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    return {
      status: hasFail ? 'FAIL' : 'PASS',
      checksEvaluated: Math.max(checksEvaluated, 1),
      findings
    };
  }
};
