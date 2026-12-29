import type {
  AuditFinding,
  SemanticDomRegression,
  SemanticDomSnapshot,
  SemanticTagName
} from '../types.js';

export const SEMANTIC_TAGS: readonly SemanticTagName[] = [
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'nav',
  'main',
  'section',
  'article',
  'button',
  'a',
  'img'
];

export const SEMANTIC_DOM_SNAPSHOT_SCRIPT = `(() => {
  const tags = ${JSON.stringify(SEMANTIC_TAGS)};
  const tagCounts = {};
  const isVisible = (el) => {
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') <= 0.01) {
      return false;
    }
    const r = el.getBoundingClientRect();
    return r.width > 0 && r.height > 0;
  };
  for (const t of tags) {
    const nodes = document.querySelectorAll(t);
    let visible = 0;
    for (const n of nodes) {
      if (isVisible(n)) visible++;
    }
    tagCounts[t] = visible;
  }
  const hiddenInteractive = document.querySelectorAll('button, a[href], [role="button"]');
  let hiddenInteractiveCount = 0;
  for (const el of hiddenInteractive) {
    const st = window.getComputedStyle(el);
    if (st.display === 'none' || st.visibility === 'hidden' || parseFloat(st.opacity || '1') <= 0.01) {
      hiddenInteractiveCount++;
    }
  }
  const visibleText = (document.body?.innerText || '').trim();
  return {
    tagCounts,
    visibleTextLength: visibleText.length,
    hiddenInteractiveCount
  };
})()`;

export interface SemanticDomDiffResult {
  regressions: SemanticDomRegression[];
  findings: AuditFinding[];
}

export function compareSemanticDomSnapshots(
  beforeSnapshots: readonly SemanticDomSnapshot[] | undefined,
  afterSnapshots: readonly SemanticDomSnapshot[] | undefined
): SemanticDomDiffResult {
  const regressions: SemanticDomRegression[] = [];
  const findings: AuditFinding[] = [];

  if (!beforeSnapshots?.length || !afterSnapshots?.length) {
    return { regressions, findings };
  }

  for (const before of beforeSnapshots) {
    const after = afterSnapshots.find((s) => s.viewport === before.viewport);
    if (!after) continue;

    // 1. > 20% visible text drop
    if (before.visibleTextLength >= 80) {
      const dropRatio = (before.visibleTextLength - after.visibleTextLength) / before.visibleTextLength;
      if (dropRatio > 0.2) {
        regressions.push({
          viewport: before.viewport,
          reason: `Visible text length dropped by ${Math.round(dropRatio * 100)}% (${before.visibleTextLength} → ${after.visibleTextLength} chars).`,
          beforeValue: before.visibleTextLength,
          afterValue: after.visibleTextLength
        });
      }
    }

    // 2. Semantic headings/landmarks/interactive drops
    const totalHeadingsBefore = (['h1', 'h2', 'h3', 'h4', 'h5', 'h6'] as const).reduce(
      (sum, t) => sum + (before.tagCounts[t] ?? 0),
      0
    );
    const totalHeadingsAfter = (['h1', 'h2', 'h3', 'h4', 'h5', 'h6'] as const).reduce(
      (sum, t) => sum + (after.tagCounts[t] ?? 0),
      0
    );
    if (totalHeadingsBefore >= 2 && totalHeadingsAfter < totalHeadingsBefore * 0.7) {
      regressions.push({
        viewport: before.viewport,
        reason: `Visible heading count dropped from ${totalHeadingsBefore} to ${totalHeadingsAfter}.`,
        beforeValue: totalHeadingsBefore,
        afterValue: totalHeadingsAfter
      });
    }

    for (const tag of ['nav', 'main', 'section', 'article', 'button'] as const) {
      const b = before.tagCounts[tag] ?? 0;
      const a = after.tagCounts[tag] ?? 0;
      if (b >= 1 && a < b * 0.6) {
        regressions.push({
          viewport: before.viewport,
          reason: `Visible <${tag}> elements dropped from ${b} to ${a}.`,
          beforeValue: b,
          afterValue: a
        });
      }
    }

    // 3. Spike in hidden interactive controls (display:none / opacity:0 cheating fix)
    if (after.hiddenInteractiveCount - before.hiddenInteractiveCount >= 3) {
      regressions.push({
        viewport: before.viewport,
        reason: `Hidden interactive elements jumped from ${before.hiddenInteractiveCount} to ${after.hiddenInteractiveCount}.`,
        beforeValue: before.hiddenInteractiveCount,
        afterValue: after.hiddenInteractiveCount
      });
    }
  }

  if (regressions.length > 0) {
    findings.push({
      id: 'semantic-dom-regression',
      auditorId: 'responsive',
      bugClass: 'semantic-dom-regression',
      severity: 'P1',
      title: `Semantic DOM preservation regression (${regressions.length} drop${regressions.length === 1 ? '' : 's'} detected)`,
      detail:
        'Visible content, semantic headings/sections, or interactive controls decreased sharply compared to the baseline snapshot — verify layout/score gains were not achieved by hiding or deleting real UI.',
      evidence: regressions.map((r) => `[${r.viewport}] ${r.reason}`).join(' | '),
      recommendation:
        'Restore removed or hidden semantic elements and fix overflow/layout/a11y defects without concealing user-facing UI.'
    });
  }

  return { regressions, findings };
}
