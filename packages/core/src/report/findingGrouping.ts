import type { AuditFinding, FindingSeverity } from '../types.js';

export const DEFAULT_GROUP_VISIBLE_LIMIT = 3;

const SEVERITY_ORDER: Readonly<Record<FindingSeverity, number>> = {
  P0: 0,
  P1: 1,
  P2: 2
};

export interface FindingDisplayGroup {
  kind: 'single' | 'group';
  key: string;
  auditorId: string;
  bugClass: string;
  severity: FindingSeverity;
  representative: AuditFinding;
  shownFindings: AuditFinding[];
  hiddenFindings: AuditFinding[];
  totalCount: number;
  hiddenCount: number;
  uniqueFileCount: number;
  summarySuffix: string;
}

export interface GroupFindingsOptions {
  /** Maximum representative findings displayed per P1/P2 (auditorId, bugClass, severity) group. */
  maxPerClass?: number;
  /** When true, every finding is returned individually without grouping. */
  verbose?: boolean;
}

function resolveLocationBucket(finding: AuditFinding): string | null {
  if (finding.filePath && finding.filePath.trim()) {
    const normalized = finding.filePath
      .trim()
      .replace(/\\/g, '/')
      .replace(/\/{2,}/g, '/')
      .replace(/^(?:\.\/)+/, '')
      .replace(/\/(?:\.\/)+/g, '/');
    return `file:${normalized}`;
  }
  if (finding.url && finding.url.trim()) {
    return `url:${finding.url.trim()}`;
  }
  return null;
}

export function formatGroupedSummaryBadge(
  hiddenCount: number,
  uniqueFileCount: number
): string {
  if (hiddenCount <= 0) return '';
  if (uniqueFileCount > 1) {
    return `(+${hiddenCount} more across ${uniqueFileCount} files)`;
  }
  if (uniqueFileCount === 1) {
    return `(+${hiddenCount} more in 1 file)`;
  }
  return `(+${hiddenCount} more)`;
}

/**
 * Groups repeated P1 and P2 findings sharing `(auditorId, bugClass, severity)` for human views
 * while keeping P0 blockers always ungrouped and leaving raw report structures untouched.
 * Strictly zero `node:*`, browser/Worker safe (P7).
 */
export function groupFindingsForHumanView(
  findings: readonly AuditFinding[],
  opts: GroupFindingsOptions = {}
): FindingDisplayGroup[] {
  if (findings.length === 0) return [];
  const maxPerClass = Math.max(1, Math.floor(opts.maxPerClass ?? DEFAULT_GROUP_VISIBLE_LIMIT));
  const sorted = [...findings].sort(
    (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
  );

  if (opts.verbose) {
    return sorted.map((f, idx) => {
      const loc = resolveLocationBucket(f);
      return {
        kind: 'single',
        key: `${f.severity}::${f.auditorId}::${f.bugClass}::${f.id || idx}`,
        auditorId: f.auditorId,
        bugClass: f.bugClass,
        severity: f.severity,
        representative: f,
        shownFindings: [f],
        hiddenFindings: [],
        totalCount: 1,
        hiddenCount: 0,
        uniqueFileCount: loc ? 1 : 0,
        summarySuffix: ''
      };
    });
  }

  const out: FindingDisplayGroup[] = [];
  const groupIndexByKey = new Map<string, number>();
  const rawBuckets = new Map<string, AuditFinding[]>();

  for (let i = 0; i < sorted.length; i++) {
    const f = sorted[i]!;
    // P0 findings are ALWAYS rendered individually, NEVER grouped.
    if (f.severity === 'P0') {
      const loc = resolveLocationBucket(f);
      out.push({
        kind: 'single',
        key: `P0::${f.auditorId}::${f.bugClass}::${f.id || i}`,
        auditorId: f.auditorId,
        bugClass: f.bugClass,
        severity: 'P0',
        representative: f,
        shownFindings: [f],
        hiddenFindings: [],
        totalCount: 1,
        hiddenCount: 0,
        uniqueFileCount: loc ? 1 : 0,
        summarySuffix: ''
      });
      continue;
    }

    const groupKey = `${f.auditorId}::${f.bugClass}::${f.severity}`;
    const existingIdx = groupIndexByKey.get(groupKey);
    if (existingIdx === undefined) {
      const bucket: AuditFinding[] = [f];
      rawBuckets.set(groupKey, bucket);
      groupIndexByKey.set(groupKey, out.length);
      out.push({
        kind: 'group',
        key: groupKey,
        auditorId: f.auditorId,
        bugClass: f.bugClass,
        severity: f.severity,
        representative: f,
        shownFindings: bucket,
        hiddenFindings: [],
        totalCount: 1,
        hiddenCount: 0,
        uniqueFileCount: 0,
        summarySuffix: ''
      });
    } else {
      rawBuckets.get(groupKey)!.push(f);
    }
  }

  // Finalize shown/hidden splits, unique file counts, and summary badges
  for (const item of out) {
    if (item.kind === 'single') continue;
    const all = rawBuckets.get(item.key)!;
    const locSet = new Set<string>();
    for (const f of all) {
      const loc = resolveLocationBucket(f);
      if (loc) locSet.add(loc);
    }
    item.shownFindings = all.slice(0, maxPerClass);
    item.hiddenFindings = all.slice(maxPerClass);
    item.totalCount = all.length;
    item.hiddenCount = item.hiddenFindings.length;
    item.uniqueFileCount = locSet.size;
    item.summarySuffix = formatGroupedSummaryBadge(item.hiddenCount, item.uniqueFileCount);
    if (all.length === 1) {
      item.kind = 'single';
    }
  }

  return out;
}
