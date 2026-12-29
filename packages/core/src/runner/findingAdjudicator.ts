import path from 'node:path';
import type { AuditFinding } from '../types.js';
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
  return overturned.map((f, idx) => ({
    schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
    fpId: `arbiter-fp-${path.basename(f.filePath ?? 'surface').replace(/[^a-z0-9]/gi, '')}-${f.bugClass}-${idx}`
      .toLowerCase()
      .slice(0, 120),
    sourceTool,
    reportedAt: now,
    auditorId: f.auditorId,
    ruleId: f.bugClass,
    ruleFamily: f.bugClass,
    severity: f.severity,
    reason: sanitizeTextForWeldShield(
      f.adjudicationReason ?? 'Overturned by WeldArbiter mitigation check.'
    ).slice(0, 300),
    sanitizedSnippet: sanitizeTextForWeldShield(f.evidence || f.title).slice(0, 200),
    target: mapPathToProprietaryComponent(f.filePath ?? 'src/app.ts').code,
    status: 'open',
    seenCount: 1
  }));
}
