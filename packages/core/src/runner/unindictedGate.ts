import type { ScopeCoverageReport } from '../analysis/scopeCoverage.js';
import type { CoverageWarning } from '../types.js';
import type { StackCoverageGap } from '../exchange/stackRadar.js';

export interface UnindictedGateInput {
  findingsCount: number;
  hasRepoTarget: boolean;
  hasUrlTarget: boolean;
  scannedFiles: number;
  routesProbed: number;
  totalChecksEvaluated: number;
  coverageGaps?: readonly StackCoverageGap[];
  scopeCoverage?: ScopeCoverageReport;
}

/**
 * Unindicted Coverage Sanity Gate.
 * Prevents 0-finding runs from silently reporting clean 100/100 when primary surfaces were unexercised
 * or when a repository is predominantly outside ProdWeld's owned modern web/AI lane.
 */
export function evaluateUnindictedGate(input: UnindictedGateInput): CoverageWarning | undefined {
  if (input.findingsCount > 0) {
    return undefined;
  }

  const details: string[] = [];

  if (input.totalChecksEvaluated <= 0) {
    details.push('totalChecksEvaluated is 0 (no checks executed).');
  }
  if (input.hasRepoTarget && input.scannedFiles <= 0) {
    details.push('Repository target was configured, but scannedFiles is 0.');
  }
  if (
    input.hasRepoTarget &&
    !input.hasUrlTarget &&
    input.scopeCoverage &&
    input.scopeCoverage.inLaneAppFileCount === 0 &&
    input.scopeCoverage.universalSchemaIacFileCount === 0 &&
    input.scopeCoverage.outOfLaneAppFileCount === 0
  ) {
    details.push('Repository contains 0 supported application, schema, IaC, or source files.');
  }
  if (input.hasUrlTarget && input.routesProbed <= 0) {
    details.push('URL/static target was configured, but routesProbed is 0.');
  }
  const uncoveredStacks = (input.coverageGaps ?? []).filter((g) => g.status === 'uncovered');
  if (uncoveredStacks.length > 0) {
    details.push(
      `Uncovered ArcRadar stack(s) reported zero findings: ${uncoveredStacks.map((g) => g.stack).join(', ')}.`
    );
  }

  if (details.length > 0) {
    return {
      code: 'UNVERIFIED_SURFACE',
      message:
        'Audit reported 0 findings, but one or more target surfaces were unexercised or uncovered — treat this clean score as unverified.',
      details
    };
  }

  if (input.scopeCoverage?.tier === 'PARTIAL_STACK_OUT_OF_LANE') {
    const langs = input.scopeCoverage.outOfLaneLanguages
      .map((l) => `${l.language} (${l.fileCount})`)
      .join(', ');
    return {
      code: 'PARTIAL_STACK_SCOPE',
      message:
        input.scopeCoverage.bannerTitle ??
        'PARTIAL STACK COVERAGE (Universal Checks Only: Secrets, Supply Chain, IaC, CI, Live URL)',
      details: [
        `Primary application code is outside ProdWeld's owned web/AI lane${langs ? `: ${langs}` : ''}.`,
        'Universal checks (Secrets, Supply Chain, IaC, CI, Live URL) reported 0 findings, but deep language-specific semantic analysis did not run on out-of-lane files.'
      ]
    };
  }

  return undefined;
}
