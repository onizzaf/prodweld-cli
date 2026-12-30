import type { AuditFinding } from '../types.js';
import { buildDeterministicFpId } from '../exchange/fpQueue.js';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type FalsePositiveProposal
} from '../exchange/schema.js';
import { mapPathToProprietaryComponent, sanitizeTextForWeldShield } from '../report/sanitization.js';

export {
  adjudicateReportFindings,
  COMMENT_EXEMPT_BUG_CLASSES,
  DEV_GUARD_BUG_CLASSES,
  GLOBAL_EDGE_CSP_BUG_CLASSES,
  GLOBAL_EDGE_HSTS_BUG_CLASSES,
  GLOBAL_HELMET_BUG_CLASSES,
  GLOBAL_RATELIMIT_BUG_CLASSES,
  ROUTE_MISSING_AUTH_BUG_CLASSES,
  type AdjudicationInput,
  type AdjudicationOutput
} from './findingAdjudicatorCore.js';

export function buildFpProposalsFromOverturned(
  overturned: readonly AuditFinding[],
  sourceTool = 'weld-arbiter'
): FalsePositiveProposal[] {
  const now = new Date().toISOString();
  return overturned.map((f) => {
    const reason = sanitizeTextForWeldShield(
      f.adjudicationReason ?? 'Overturned by WeldArbiter mitigation check.'
    ).slice(0, 300);
    const sanitizedSnippet = sanitizeTextForWeldShield(f.evidence || f.title).slice(0, 200);
    return {
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      fpId: buildDeterministicFpId({
        auditorId: f.auditorId,
        ruleId: f.bugClass,
        reason,
        sanitizedSnippet
      }),
      sourceTool,
      reportedAt: now,
      auditorId: f.auditorId,
      ruleId: f.bugClass,
      ruleFamily: f.bugClass,
      severity: f.severity,
      reason,
      sanitizedSnippet,
      target: mapPathToProprietaryComponent(f.filePath ?? 'src/app.ts').code,
      status: 'open',
      seenCount: 1
    };
  });
}
