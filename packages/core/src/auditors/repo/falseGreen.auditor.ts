import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';

const SKIP_RE = new RegExp(`\\b(?:it|test|describe)\\.(?:${'skip'}|${'only'}|${'todo'})\\s*\\(`);
const TRIVIAL_EXPECT_RE = new RegExp(`expect\\(\\s*(?:true|false|1|0)\\s*\\)\\.to(?:Be|Equal)\\(\\s*(?:true|false|1|0)\\s*\\)`);
const EMPTY_TEST_RE = new RegExp(`\\b(?:it|test)\\s*\\([^,]+,\\s*(?:async\\s*)?\\([^)]*\\)\\s*=>\\s*\\{\\s*\\}\\s*\\)`);
const CI_MASK_RE = new RegExp(`(?:\\|\\|\\s*true\\b|continue-on-error\\s*:\\s*true)`);

export const auditor: ProdWeldRepoAuditor = {
  id: 'false-green',
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcPlumb — False-Green Test & CI Gate Hunter',
  description: 'Detects skipped/focused/empty tests, trivial expect(true).toBe(true) assertions, and CI workflows that swallow failures.',
  bugClasses: ['false-green-test', 'skipped-test-suite', 'masked-ci-failure'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    for (const file of ctx.files) {
      checksEvaluated++;
      const lower = file.relPath.toLowerCase();

      // Test files (never inspect falseGreen.auditor.ts itself)
      if (/\.(?:test|spec)\.(?:ts|tsx|js|jsx|mjs)$/.test(lower)) {
        const text = file.readText();
        const skipMatch = SKIP_RE.exec(text);
        if (skipMatch) {
          findings.push({
            id: `false-green-skip-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'skipped-test-suite',
            severity: 'P1',
            title: `Skipped/focused/todo test in ${file.relPath}`,
            detail: 'Skipped or focused tests silently hide broken coverage while reporting a green suite.',
            evidence: skipMatch[0],
            filePath: file.relPath,
            recommendation: 'Re-enable and fix the test or remove dead tests with clear rationale.'
          });
        }

        const trivialMatch = TRIVIAL_EXPECT_RE.exec(text);
        if (trivialMatch) {
          findings.push({
            id: `false-green-trivial-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'false-green-test',
            severity: 'P0',
            title: `Trivial fake-green assertion in ${file.relPath}`,
            detail: 'Constant-value assertions pass even when application logic is completely broken.',
            evidence: trivialMatch[0],
            filePath: file.relPath,
            recommendation: 'Replace constant assertions with real behavioral assertions against production code.'
          });
        }

        const emptyMatch = EMPTY_TEST_RE.exec(text);
        if (emptyMatch) {
          findings.push({
            id: `false-green-empty-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'false-green-test',
            severity: 'P1',
            title: `Empty test body in ${file.relPath}`,
            detail: 'A test block with no body or assertions passes trivially without verifying anything.',
            evidence: emptyMatch[0].slice(0, 80),
            filePath: file.relPath,
            recommendation: 'Implement real assertions for the behavior described by the test.'
          });
        }
      }

      // GitHub Actions CI workflows
      if (lower.startsWith('.github/workflows/') && (lower.endsWith('.yml') || lower.endsWith('.yaml'))) {
        const text = file.readText();
        const maskMatch = CI_MASK_RE.exec(text);
        if (maskMatch) {
          findings.push({
            id: `false-green-ci-${file.relPath}`,
            auditorId: 'false-green',
            bugClass: 'masked-ci-failure',
            severity: 'P0',
            title: `CI workflow swallows failures in ${file.relPath}`,
            detail: 'Using "|| true" or "continue-on-error: true" allows broken builds, failing tests, or security issues to merge green.',
            evidence: maskMatch[0],
            filePath: file.relPath,
            recommendation: 'Remove error masking so CI gates fail loudly on real regressions.'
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
