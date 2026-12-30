import type { AuditFinding, AuditorRunOutput } from '../../types.js';

const INTERNAL_CHECK_MODULE_PATH_RE = /^packages\/core\/src\/auditors\/repo\/checks\/[^/]+Checks\.ts$/;

/**
 * Returns true ONLY for ProdWeld's own internal consolidated check modules so dogfooding
 * never flags detector regexes while external repos cannot evade scanning by naming
 * vulnerable files `auditors/repo/checks/*Checks.ts`.
 */
export function isProdWeldInternalCheckModule(normPath: string, sourceText: string): boolean {
  return (
    INTERNAL_CHECK_MODULE_PATH_RE.test(normPath) &&
    sourceText.includes('ProdWeldRepoAuditor') &&
    sourceText.includes('bugClasses')
  );
}

export interface MergedAuditorPart {
  output: AuditorRunOutput;
  bugClasses: readonly string[];
}

/**
 * Combines outputs from a host repo auditor and its consolidated check modules while
 * preserving exact anti-false-green status semantics, host `auditorId` ownership, and
 * accurate `skippedBugClasses` coverage accounting.
 */
export function mergeRepoAuditorOutputs(
  hostAuditorId: string,
  parts: readonly MergedAuditorPart[]
): AuditorRunOutput {
  const findings: AuditFinding[] = [];
  const seenFindingIds = new Set<string>();
  const emittedBugClasses = new Set<string>();
  const skippedBugClasses = new Set<string>();
  const skipReasons: string[] = [];

  let totalChecks = 0;
  let hasError = false;
  let hasFail = false;

  for (const part of parts) {
    const { output, bugClasses } = part;
    totalChecks += output.checksEvaluated;

    if (output.status === 'ERROR') {
      hasError = true;
    } else if (output.status === 'FAIL') {
      hasFail = true;
    } else if (output.status === 'SKIP_WITH_REASON') {
      if (output.skipReason) {
        skipReasons.push(output.skipReason);
      }
      for (const bc of bugClasses) {
        skippedBugClasses.add(bc);
      }
    }

    if (output.skippedBugClasses) {
      for (const bc of output.skippedBugClasses) {
        skippedBugClasses.add(bc);
      }
    }

    for (const f of output.findings) {
      if (seenFindingIds.has(f.id)) continue;
      seenFindingIds.add(f.id);
      emittedBugClasses.add(f.bugClass);
      if (f.severity === 'P0' || f.severity === 'P1') {
        hasFail = true;
      }
      findings.push(f.auditorId === hostAuditorId ? f : { ...f, auditorId: hostAuditorId });
    }
  }

  for (const bc of emittedBugClasses) {
    skippedBugClasses.delete(bc);
  }

  if (hasError) {
    return {
      status: 'ERROR',
      checksEvaluated: totalChecks,
      ...(skippedBugClasses.size > 0 ? { skippedBugClasses: [...skippedBugClasses] } : {}),
      findings
    };
  }

  if (hasFail) {
    return {
      status: 'FAIL',
      checksEvaluated: Math.max(totalChecks, 1),
      ...(skippedBugClasses.size > 0 ? { skippedBugClasses: [...skippedBugClasses] } : {}),
      findings
    };
  }

  if (totalChecks === 0) {
    return {
      status: 'SKIP_WITH_REASON',
      checksEvaluated: 0,
      skipReason: skipReasons.join(' ') || 'No applicable files found in repository.',
      ...(skippedBugClasses.size > 0 ? { skippedBugClasses: [...skippedBugClasses] } : {}),
      findings
    };
  }

  return {
    status: 'PASS',
    checksEvaluated: totalChecks,
    ...(skippedBugClasses.size > 0 ? { skippedBugClasses: [...skippedBugClasses] } : {}),
    findings
  };
}
