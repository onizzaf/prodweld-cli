import type { AuditFinding, AuditReport, FindingSeverity } from '../types.js';
import { formatComplianceTags } from './complianceMap.js';
import { groupFindingsForHumanView } from './findingGrouping.js';
import { buildVirtualPatchPlan, renderVirtualPatchMarkdownSection } from '../loops/virtualPatchPlanner.js';

const SEVERITY_SECTION_TITLES: Record<FindingSeverity, string> = {
  P0: 'P0 Blockers (Fix Immediately Before Deploy)',
  P1: 'P1 High Priority (Fix Before Release Sign-Off)',
  P2: 'P2 Polish & Hardening'
};

function formatLocation(f: AuditFinding): string {
  if (f.filePath) {
    return f.line ? `${f.filePath}:${f.line}` : f.filePath;
  }
  if (f.url) {
    return f.viewport ? `${f.url} @ ${f.viewport}` : f.url;
  }
  if (f.viewport) {
    return f.viewport;
  }
  return 'project-wide';
}

function buildAgentPrompt(f: AuditFinding): string {
  const location = formatLocation(f);
  return [
    `Fix the ${f.severity} "${f.bugClass}" finding (${f.auditorId}) at ${location}.`,
    `Issue: ${f.title}.`,
    `Observed evidence: ${f.evidence}.`,
    `Required change: ${f.recommendation}`,
    `Constraints: make the minimal targeted change, do not weaken or skip tests, and re-run the verification gate afterward.`
  ].join(' ');
}

function renderTaskBlock(f: AuditFinding, index: number): string {
  const tags = formatComplianceTags(f.bugClass);
  const location = formatLocation(f);
  const lines = [
    `#### ${index}. [${f.severity}] ${f.title}`,
    `- **Auditor:** \`${f.auditorId}\` | **Bug Class:** \`${f.bugClass}\``,
    `- **Location:** \`${location}\``,
    ...(tags.length > 0 ? [`- **Compliance:** ${tags.join(' · ')}`] : []),
    `- **Detail:** ${f.detail}`,
    `- **Evidence:** \`${f.evidence}\``,
    `- **Recommendation:** ${f.recommendation}`,
    '',
    '**Copy-Paste Prompt (Cursor / Claude Code):**',
    '```text',
    buildAgentPrompt(f),
    '```',
    ''
  ];
  return lines.join('\n');
}

function buildVerificationBlock(report: AuditReport): string {
  const targetFlags: string[] = [];
  if (report.target.repoPath) {
    const repoArg = report.target.repoPath.startsWith('repo://') ? '.' : report.target.repoPath;
    targetFlags.push(`--repo "${repoArg}"`);
  }
  if (report.target.url) {
    targetFlags.push(`--url "${report.target.url}"`);
  } else if (report.target.staticDir) {
    const dirArg = report.target.staticDir.startsWith('repo://') ? '.' : report.target.staticDir;
    targetFlags.push(`--dir "${dirArg}"`);
  }
  const args = targetFlags.length > 0 ? ` ${targetFlags.join(' ')}` : ' --repo "."';

  return [
    '## Verification Commands',
    '',
    'Run these checks after applying each remediation batch:',
    '',
    '```bash',
    `npx -y prodweld check:release${args} --fix-plan`,
    `npx -y prodweld check:fast${args}`,
    `# Or with a local bundle: node dist/prodweld.mjs check:release${args} --fix-plan`,
    '```',
    ''
  ].join('\n');
}

export function renderCursorClaudeFixPlan(report: AuditReport): string {
  const brand = report.brand || 'ProdWeld';
  const { summary } = report;
  const timestamp = report.generatedAt.slice(0, 19).replace('T', ' ');

  const targetMeta: string[] = [`**Target:** ${report.target.label}`];
  if (report.target.url) {
    targetMeta.push(`**URL:** ${report.target.url}`);
  }
  if (report.target.repoPath) {
    targetMeta.push(`**Repo:** \`${report.target.repoPath}\``);
  }

  const subscoresLine = summary.categorySubscores
    ? `- **Category Subscores:** ${[
        summary.categorySubscores.security,
        summary.categorySubscores.packagesReliability,
        summary.categorySubscores.accessibilityMobile,
        summary.categorySubscores.launchPerf
      ]
        .map((s) =>
          !s.unverified && (s.notRun || s.score === null || s.grade === null)
            ? `${s.label}: N/A (not run — ${s.notRunReason ?? 'no auditor for this category executed'})`
            : `${s.label}: ${s.score ?? 0}/100 (${s.grade ?? 'F'}${s.unverified ? ' · Unverified' : ''})`
        )
        .join(' · ')}`
    : null;

  const header = [
    `# ${brand} Remediation Plan (Cursor & Claude Code)`,
    '',
    `- ${targetMeta.join(' | ')}`,
    `- **Score:** ${summary.score}/100 (Grade ${summary.grade}) | **Status:** ${summary.status} | **Tier:** ${report.tier.toUpperCase()}`,
    ...(subscoresLine ? [subscoresLine] : []),
    `- **Findings:** ${summary.p0Count} P0 · ${summary.p1Count} P1 · ${summary.p2Count} P2 | **Checks Evaluated:** ${summary.totalChecksEvaluated} | **Auditors Executed:** ${summary.auditorsPassed + summary.auditorsFailed} of ${summary.auditorsRun} (${summary.auditorsSkipped} skipped)`,
    `- **Generated:** ${timestamp} UTC`,
    ''
  ].join('\n');

  const guardrails = [
    '## Execution Guardrails for Cursor / Claude Code',
    '',
    '1. Resolve all **P0** blockers before touching **P1** or **P2** items.',
    '2. Never suppress tests (`.skip`, `xit`, `xdescribe`), mask CI exit codes (`|| true`, `continue-on-error: true`), or relax security checks to pass.',
    '3. Keep edits minimal and scoped to the affected module; preserve existing contracts and public interfaces.',
    '4. Re-run the full verification command after each severity batch to confirm zero regressions.',
    ''
  ].join('\n');

  let body: string;
  if (report.findings.length === 0) {
    body = [
      '## Maintenance & Monitoring Checklist',
      '',
      'All executed checks returned zero P0, P1, or P2 findings. Keep this baseline green with the following cadence:',
      '',
      '- [ ] Keep `prodweld check:fast` / `check:push` wired into pre-merge CI.',
      '- [ ] Re-run `prodweld check:release` before every production deploy or dependency upgrade.',
      '- [ ] Monitor live URL regressions with `prodweld watch` on your primary production routes.',
      '- [ ] Keep lockfiles, security headers (CSP/HSTS), and `llms.txt` / SEO metadata up to date as routes evolve.',
      ''
    ].join('\n');
  } else {
    const grouped = groupFindingsForHumanView(report.findings, { maxPerClass: 3 });
    const sections: string[] = ['## Prioritized Remediation Tasks', ''];
    let taskNumber = 1;

    for (const severity of ['P0', 'P1', 'P2'] as const) {
      const sevGroups = grouped.filter((g) => g.severity === severity);
      if (sevGroups.length === 0) continue;
      const totalInSev = sevGroups.reduce((sum, g) => sum + g.totalCount, 0);
      sections.push(`### ${SEVERITY_SECTION_TITLES[severity]} (${totalInSev})`, '');
      for (const g of sevGroups) {
        for (const finding of g.shownFindings) {
          sections.push(renderTaskBlock(finding, taskNumber));
          taskNumber += 1;
        }
        if (g.hiddenCount > 0) {
          sections.push(
            `> **Grouped summary (${g.severity} · \`${g.bugClass}\`):** ${g.summarySuffix} — re-run with \`--verbose\` to expand all locations.`,
            ''
          );
        }
      }
    }

    body = sections.join('\n');
  }

  let keystoneSection = '';
  if (report.keystoneFixes && report.keystoneFixes.length > 0) {
    const kfLines: string[] = [
      `## Keystone Chain-Breaker Fixes (Highest Leverage First) (${report.keystoneFixes.length})`,
      '',
      'Fix these files/routes first — each remediation breaks the maximum number of `Forge*` chains and findings at once:',
      ''
    ];
    report.keystoneFixes.forEach((kf, idx) => {
      const chainTag = kf.chainNames.length > 0 ? ` | **Chains Broken:** ${kf.chainNames.join(', ')}` : '';
      const levTag = kf.leverageScore ? ` | **Leverage:** ${kf.leverageScore}` : '';
      kfLines.push(
        `### ${idx + 1}. [${kf.highestSeverity}] \`${kf.target}\`${levTag}`,
        `- ${kf.summary}${chainTag}`
      );
      if (kf.chainBreakerRecipe) {
        kfLines.push(`- **Chain-Breaker Recipe:** ${kf.chainBreakerRecipe.actionTitle}`);
        for (const step of kf.chainBreakerRecipe.steps) {
          kfLines.push(`  - ${step}`);
        }
        kfLines.push(
          `- **Regression Assertion:** ${kf.chainBreakerRecipe.regressionAssertion}`,
          '',
          '**Keystone Copy-Paste Prompt (Cursor / Claude Code):**',
          '```text',
          kf.chainBreakerRecipe.agentPrompt,
          '```'
        );
      }
      kfLines.push('');
    });
    keystoneSection = `${kfLines.join('\n')}\n`;
  }

  let compoundChainSection = '';
  if (report.compoundChains && report.compoundChains.length > 0) {
    const chainLines: string[] = [
      `## Compound Exploit Chains & Forge* Mega-Auditors (WeldChain) (${report.compoundChains.length})`,
      '',
      'Fix these multi-auditor chains together — isolated findings combine into higher real-world blast radius:',
      ''
    ];
    for (const chain of report.compoundChains) {
      const proofTag = chain.liveProof?.verified
        ? ' `[LIVE-CONFIRMED]`'
        : chain.liveProof?.mitigatedByEdge
          ? ' `[EDGE-MITIGATED]`'
          : '';
      const confTag = chain.confidence
        ? ` \`[${chain.confidence}${chain.confidenceScore ? ` ${chain.confidenceScore}%` : ''}]\``
        : '';
      const kindTag =
        chain.fusionKind === 'corroborated-root-cause'
          ? ' `[CORROBORATED · 1 FIX]`'
          : ' `[EXPLOIT CHAIN]`';
      const heading = chain.megaAuditorName
        ? `${chain.title} · ${chain.megaAuditorName} (${chain.proprietaryNames.join(' + ')})`
        : chain.title;
      chainLines.push(
        `### [${chain.severity}] ${heading}${kindTag}${confTag}${proofTag}`,
        `- **Mega-Auditor:** \`${chain.megaAuditorCode || 'PW-FORGE'}\` | **Auditors:** ${chain.proprietaryNames.join(' + ')} | **Target Scope:** \`${chain.targetScope}\``,
        `- **Impacted Features:** ${chain.impactedFeatures.join(' · ')}`,
        ...(chain.sharedAssets?.length ? [`- **Shared Assets:** ${chain.sharedAssets.map((a) => `\`${a}\``).join(', ')}`] : []),
        ...(chain.attackPath?.summary ? [`- **Attack Path:** \`${chain.attackPath.summary}\``] : []),
        ...(chain.confidenceRationale ? [`- **Confidence:** ${chain.confidenceRationale}`] : []),
        ...(chain.liveProof ? [`- **Live Proof:** ${chain.liveProof.summary} (\`${chain.liveProof.probeUrl}\`)`] : []),
        `- **Impact Summary:** ${chain.appImpactSummary}`,
        '- **Recommended Chain-Breaker Order:**',
        ...chain.remediationOrder.map((step) => `  - ${step}`),
        ''
      );
    }
    compoundChainSection = `${chainLines.join('\n')}\n`;
  }

  const diagWarnings = report.diagnosticWarnings ?? [];
  const covWarnings = report.coverageWarnings ?? [];
  let advisoriesSection = '';
  if (diagWarnings.length > 0 || covWarnings.length > 0) {
    const advLines: string[] = [
      `## Self-Check & Coverage Advisories (Non-Blocking) (${diagWarnings.length + covWarnings.length})`,
      '',
      'Review these advisories before editing — they flag potential surface contradictions, high-volume rule noise, or partial stack scope without hiding any finding:',
      ''
    ];
    for (const w of diagWarnings) {
      advLines.push(`- **[\`${w.code}\`]** ${w.message} — _${w.guidance}_`);
    }
    for (const w of covWarnings) {
      advLines.push(
        `- **[\`${w.code}\`]** ${w.message}${w.details.length > 0 ? ` (${w.details.join('; ')})` : ''}`
      );
    }
    advLines.push('');
    advisoriesSection = `${advLines.join('\n')}\n`;
  }

  const virtualPatchSection = renderVirtualPatchMarkdownSection(buildVirtualPatchPlan(report));
  const virtualPatchSuffix = virtualPatchSection ? `\n${virtualPatchSection}\n` : '';
  return `${header}\n${guardrails}\n${advisoriesSection}${keystoneSection}${compoundChainSection}${body}\n${virtualPatchSuffix}${buildVerificationBlock(report)}`;
}
