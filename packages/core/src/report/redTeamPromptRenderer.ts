import type {
  AuditFinding,
  AuditReport,
  AuditorResult,
  BugClassCoverageEntry,
  FindingSeverity
} from '../types.js';
import { formatComplianceTags } from './complianceMap.js';
import { buildVirtualPatchPlan, renderVirtualPatchMarkdownSection } from '../loops/virtualPatchPlanner.js';

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  P0: 0,
  P1: 1,
  P2: 2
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

interface ErroredBugClassEntry {
  bugClass: string;
  auditorId: string;
  scope: string;
  tier: string;
  errorDetails: string[];
}

interface SkippedBugClassEntry {
  bugClass: string;
  auditorId: string;
  scope: string;
  tier: string;
  skipReason: string;
}

interface FailedBugClassGroup {
  bugClass: string;
  worstSeverity: FindingSeverity;
  findings: AuditFinding[];
}

function collectAuditorErrorMessages(result: AuditorResult | undefined): string[] {
  if (!result) {
    return ['Auditor execution errored without explicit findings (treat this bug class as unverified).'];
  }
  const messages: string[] = [];
  for (const f of result.findings) {
    const loc = formatLocation(f);
    const detailText = f.evidence && f.evidence !== f.detail ? `${f.detail} (${f.evidence})` : (f.evidence || f.detail);
    messages.push(`[${f.severity}] ${f.title} @ ${loc}${detailText ? ` — ${detailText}` : ''}`);
  }
  if (result.skipReason?.trim()) {
    messages.push(result.skipReason.trim());
  }
  if (messages.length === 0) {
    messages.push(
      `Auditor "${result.auditorId}" finished with status ERROR and 0 findings (treat this bug class as unverified).`
    );
  }
  return messages;
}

function partitionCoverage(report: AuditReport): {
  clean: BugClassCoverageEntry[];
  failedGroups: FailedBugClassGroup[];
  errored: ErroredBugClassEntry[];
  skipped: SkippedBugClassEntry[];
} {
  const resultByAuditorId = new Map<string, AuditorResult>(
    report.results.map((r) => [r.auditorId, r])
  );

  const clean: BugClassCoverageEntry[] = [];
  const errored: ErroredBugClassEntry[] = [];
  const skipped: SkippedBugClassEntry[] = [];
  const seenClean = new Set<string>();
  const seenErrored = new Set<string>();
  const seenSkipped = new Set<string>();

  for (const cov of report.bugClassCoverage) {
    if (cov.status === 'PROVEN_CLEAN') {
      if (!seenClean.has(cov.bugClass)) {
        seenClean.add(cov.bugClass);
        clean.push(cov);
      }
      continue;
    }

    if (cov.status === 'ERROR') {
      if (!seenErrored.has(cov.bugClass)) {
        seenErrored.add(cov.bugClass);
        const res = resultByAuditorId.get(cov.auditorId);
        errored.push({
          bugClass: cov.bugClass,
          auditorId: cov.auditorId,
          scope: cov.scope,
          tier: cov.tier,
          errorDetails: collectAuditorErrorMessages(res)
        });
      }
      continue;
    }

    if (cov.status === 'SKIPPED') {
      if (!seenSkipped.has(cov.bugClass)) {
        seenSkipped.add(cov.bugClass);
        const res = resultByAuditorId.get(cov.auditorId);
        skipped.push({
          bugClass: cov.bugClass,
          auditorId: cov.auditorId,
          scope: cov.scope,
          tier: cov.tier,
          skipReason:
            res?.skipReason?.trim() ||
            (res?.skippedBugClasses?.includes(cov.bugClass)
              ? 'Opt-in --online check not enabled'
              : 'No skipReason recorded')
        });
      }
    }
  }

  // Fallback: if bugClassCoverage omitted a SKIP_WITH_REASON / ERROR result, surface its declared bug classes
  for (const res of report.results) {
    if (res.status === 'SKIP_WITH_REASON') {
      for (const bugClass of res.bugClassesDeclared) {
        if (!seenSkipped.has(bugClass)) {
          seenSkipped.add(bugClass);
          skipped.push({
            bugClass,
            auditorId: res.auditorId,
            scope: res.scope,
            tier: res.tier,
            skipReason: res.skipReason?.trim() || 'No skipReason recorded'
          });
        }
      }
    } else if (res.status === 'ERROR') {
      for (const bugClass of res.bugClassesDeclared) {
        if (!seenErrored.has(bugClass)) {
          seenErrored.add(bugClass);
          errored.push({
            bugClass,
            auditorId: res.auditorId,
            scope: res.scope,
            tier: res.tier,
            errorDetails: collectAuditorErrorMessages(res)
          });
        }
      }
    }
  }

  const findingsByClass = new Map<string, AuditFinding[]>();
  for (const f of report.findings) {
    const arr = findingsByClass.get(f.bugClass) ?? [];
    arr.push(f);
    findingsByClass.set(f.bugClass, arr);
  }

  const failedGroups: FailedBugClassGroup[] = [];
  for (const [bugClass, list] of findingsByClass.entries()) {
    const sorted = [...list].sort(
      (a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]
    );
    failedGroups.push({
      bugClass,
      worstSeverity: sorted[0]!.severity,
      findings: sorted
    });
  }

  failedGroups.sort((a, b) => {
    const sevDiff = SEVERITY_ORDER[a.worstSeverity] - SEVERITY_ORDER[b.worstSeverity];
    return sevDiff !== 0 ? sevDiff : a.bugClass.localeCompare(b.bugClass);
  });

  return { clean, failedGroups, errored, skipped };
}

function buildTargetSummary(report: AuditReport): string[] {
  const meta: string[] = [`**Target:** ${report.target.label}`];
  if (report.target.url) {
    meta.push(`**URL:** ${report.target.url}`);
  }
  if (report.target.repoPath) {
    meta.push(`**Repo:** \`${report.target.repoPath}\``);
  }
  if (report.target.staticDir) {
    meta.push(`**Static Dir:** \`${report.target.staticDir}\``);
  }
  return meta;
}

function buildCopyPastePrompt(
  report: AuditReport,
  clean: readonly BugClassCoverageEntry[],
  failedGroups: readonly FailedBugClassGroup[],
  errored: readonly ErroredBugClassEntry[],
  skipped: readonly SkippedBugClassEntry[],
  includeInternalCommands: boolean
): string {
  const { summary } = report;
  const targetParts = [report.target.label];
  if (report.target.url) targetParts.push(`URL=${report.target.url}`);
  if (report.target.repoPath) targetParts.push(`Repo=${report.target.repoPath}`);
  if (report.target.staticDir) targetParts.push(`StaticDir=${report.target.staticDir}`);

  const cleanList =
    clean.length > 0
      ? clean.map((c) => `${c.bugClass} (${c.auditorId})`).join(', ')
      : 'none recorded';

  const openLines: string[] = [];
  for (const g of failedGroups) {
    const locs = g.findings.map((f) => `[${f.severity}] ${f.title} @ ${formatLocation(f)}`).join('; ');
    openLines.push(`- ${g.bugClass} (${g.findings.length}): ${locs}`);
  }
  for (const e of errored) {
    openLines.push(`- ${e.bugClass} (ERROR in ${e.auditorId}): ${e.errorDetails.join(' | ')}`);
  }

  const skippedLines =
    skipped.length > 0
      ? skipped.map((s) => `- ${s.bugClass} (${s.auditorId}): ${s.skipReason}`)
      : ['- none'];

  return [
    `You are performing a Red-Team Second-Pass Adversarial Code & Architecture Review for "${report.target.label}".`,
    `Target context: ${targetParts.join(' | ')} | Tier: ${report.tier.toUpperCase()} | Deterministic Baseline: ${summary.score}/100 (Grade ${summary.grade}, ${summary.status}; ${summary.p0Count} P0, ${summary.p1Count} P1, ${summary.p2Count} P2).`,
    '',
    `1. DO NOT waste time re-checking bug classes already proven clean by deterministic auditors (${clean.length}):`,
    `   ${cleanList}`,
    '',
    '2. EXPLOIT-CHAIN & ROOT-CAUSE REVIEW — Inspect existing failed/errored findings to see if they enable chained attacks or reveal systemic siblings:',
    ...(openLines.length > 0 ? openLines : ['- none (0 open deterministic findings or auditor errors)']),
    '',
    '3. UNVERIFIED COVERAGE GAPS — Manually verify any skipped bug classes below:',
    ...skippedLines,
    '',
    '4. HUNT THESE 5 HIGH-LEVERAGE BUSINESS-LOGIC & UNKNOWN-UNKNOWN DOMAINS:',
    '   (A) Price, quantity, discount & workflow state tampering: client-trusted amounts/totals/currencies, negative/fractional quantities, stacked or expired promo codes, step-skipping payment/approval endpoints.',
    '   (B) Checkout race conditions, replay attacks & missing Stripe idempotency keys: TOCTOU double-spend on credits/coupons/inventory, webhook replay without persistent event.id deduplication, missing Idempotency-Key on PaymentIntent/Checkout/Transfer calls.',
    '   (C) Multi-tenant read-IDOR & privilege escalation: unscoped GET/export/signed-URL routes by record ID without tenant/owner check, mass-assignment of role/plan/credits/tenantId, stale JWT/session permissions after role/org removal.',
    '   (D) AI/LLM prompt injection, tool-call abuse & cross-user data exfiltration: indirect prompt injection in user docs/web fetches, unvalidated LLM tool-call arguments, RAG/vector queries missing mandatory tenantId/userId filter, unbounded token/streaming spend.',
    '   (E) Unbounded file uploads, SSRF, open redirects & resource exhaustion: active SVG/HTML uploads served inline, missing file size/magic-byte validation, fetch(userUrl) reaching 169.254.169.254 or private IPs, open ?next=/?redirect= URLs, unbounded pagination/ReDoS.',
    '',
    '5. OUTPUT FORMAT:',
    includeInternalCommands
      ? '   For each confirmed issue report: Severity (P0/P1/P2), Exact File:Line or Route, Attack Scenario / Proof-of-Concept, Server-Side Fix, and a ready-to-run `npm.cmd run blindspot:add -- ...` command to lock the new defect class into permanent regression coverage.'
      : '   For each confirmed issue report: Severity (P0/P1/P2), Exact File:Line or Route, Attack Scenario / Proof-of-Concept, Server-Side Fix, and a targeted regression test recommendation.'
  ].join('\n');
}

export interface RedTeamPromptOptions {
  /** Include internal ProdWeld author scaffolding commands (`blindspot:add`). Default false for client-facing exports. */
  includeInternalCommands?: boolean;
}

export function renderRedTeamHuntPrompt(
  report: AuditReport,
  options: RedTeamPromptOptions = {}
): string {
  const includeInternalCommands = options.includeInternalCommands === true;
  const brand = report.brand || 'ProdWeld';
  const { summary } = report;
  const timestamp = report.generatedAt.slice(0, 19).replace('T', ' ');
  const { clean, failedGroups, errored, skipped } = partitionCoverage(report);

  const lines: string[] = [
    `# ${brand} Red-Team Second-Pass Hunt — ${report.target.label}`,
    '',
    `- ${buildTargetSummary(report).join(' | ')}`,
    `- **Score:** ${summary.score}/100 (Grade ${summary.grade}) | **Status:** ${summary.status} | **Tier:** ${report.tier.toUpperCase()}`,
    `- **Deterministic Baseline:** ${summary.p0Count} P0 · ${summary.p1Count} P1 · ${summary.p2Count} P2 | **Checks:** ${summary.totalChecksEvaluated} | **Auditors:** ${summary.auditorsRun}`,
    `- **Coverage Partition:** ${clean.length} Verified Clean · ${failedGroups.length} Failed Classes (${report.findings.length} findings) · ${errored.length} Errored Classes · ${skipped.length} Skipped Gaps`,
    `- **Generated:** ${timestamp} UTC`,
    ''
  ];

  // Section 1: Verified Clean
  lines.push(
    `## 1. Verified Clean by Deterministic Auditors (${clean.length})`,
    '',
    'Do **not** spend manual red-team time re-auditing these controls — ProdWeld already verified them clean on this target:',
    ''
  );
  if (clean.length === 0) {
    lines.push('- _No bug classes were marked `PROVEN_CLEAN` in `bugClassCoverage` for this run._', '');
  } else {
    for (const entry of clean) {
      const tags = formatComplianceTags(entry.bugClass);
      const tagSuffix = tags.length > 0 ? ` — ${tags.join(' · ')}` : '';
      lines.push(`- \`${entry.bugClass}\` (\`${entry.auditorId}\` · ${entry.scope}/${entry.tier})${tagSuffix}`);
    }
    lines.push('');
  }

  // Section 2: Failed & Errored
  lines.push(
    `## 2. Failed & Errored Controls (${failedGroups.length} failed classes · ${errored.length} errored classes)`,
    '',
    'Review these open findings and auditor execution errors first — attackers routinely chain known weaknesses with business-logic bugs:',
    ''
  );
  if (failedGroups.length === 0 && errored.length === 0) {
    lines.push('- _Zero failed or errored bug classes in this run._', '');
  } else {
    for (const group of failedGroups) {
      const tags = formatComplianceTags(group.bugClass);
      const tagSuffix = tags.length > 0 ? ` | ${tags.join(' · ')}` : '';
      lines.push(
        `### \`${group.bugClass}\` — ${group.worstSeverity} (${group.findings.length} finding${group.findings.length === 1 ? '' : 's'}${tagSuffix})`,
        ''
      );
      for (const f of group.findings) {
        const location = formatLocation(f);
        lines.push(`- **[${f.severity}] ${f.title}** (\`${location}\`) — ${f.detail} _Evidence:_ \`${f.evidence}\``);
      }
      lines.push('');
    }

    if (errored.length > 0) {
      lines.push('### Auditor Execution Errors (`ERROR` — Unverified Controls)', '');
      for (const errItem of errored) {
        lines.push(`- **\`${errItem.bugClass}\`** (\`${errItem.auditorId}\` · ${errItem.scope}/${errItem.tier} · status=\`ERROR\`):`);
        for (const msg of errItem.errorDetails) {
          lines.push(`  - ${msg}`);
        }
      }
      lines.push('');
    }
  }

  // Section 3: Skipped / Unverified Gaps
  lines.push(
    `## 3. Skipped & Unverified Coverage Gaps (${skipped.length})`,
    '',
    'These bug classes were skipped during automated scanning and must be verified manually or re-run with the required flags/config:',
    ''
  );
  if (skipped.length === 0) {
    lines.push('- _Zero skipped bug classes in this run._', '');
  } else {
    for (const s of skipped) {
      lines.push(`- **\`${s.bugClass}\`** (\`${s.auditorId}\` · ${s.scope}/${s.tier}) — **Skip Reason:** ${s.skipReason}`);
    }
    lines.push('');
  }

  // Section 4: 5 Adversarial Review Domains
  lines.push(
    '## 4. Five Adversarial Business-Logic & Unknown-Unknown Domains to Hunt',
    '',
    '### Domain 1 — Price, Quantity, Discount & Workflow State Tampering (Missing Server-Side Validation)',
    '- Verify checkout, invoice, and credit endpoints recompute line-item prices, taxes, and currencies from authoritative server records rather than trusting client JSON totals.',
    '- Test negative or fractional quantities (`qty: -1`, `qty: 0.001`), integer/float rounding edge cases, and stacked, expired, or single-use promo codes.',
    '- Attempt workflow state-skipping (invoking fulfillment, download, or activation endpoints before server-verified payment settlement).',
    '',
    '### Domain 2 — Checkout Race Conditions, Replay Attacks & Missing Stripe Idempotency Keys',
    '- Fire concurrent parallel requests against coupon redemption, credit balances, seat limits, and inventory reservations to detect TOCTOU double-spend races lacking atomic DB transactions/locks.',
    '- Check Stripe/payment webhook handlers for persistent `event.id` deduplication so replayed or out-of-order events cannot double-credit accounts.',
    '- Confirm server-side Stripe API mutations (`paymentIntents.create`, `checkout.sessions.create`, `transfers.create`, `refunds.create`) pass deterministic `Idempotency-Key` values.',
    '',
    '### Domain 3 — Multi-Tenant Read-IDOR & Privilege Escalation',
    '- Probe every `GET`, search, PDF/CSV export, and presigned-URL endpoint with another tenant/user ID to confirm strict server-side `tenantId`/`ownerId` scoping (not just `request.auth != null`).',
    '- Inspect request body handling for mass-assignment (`...req.body` into ORM `create`/`update`) that allows setting `role`, `isAdmin`, `plan`, `credits`, or `organizationId`.',
    '- Verify admin/support routes enforce server-side role checks and invalidate/re-check stale JWTs or sessions after demotion or org removal.',
    '',
    '### Domain 4 — AI/LLM Prompt Injection, Tool-Call Abuse & Cross-User Data Exfiltration',
    '- Test indirect prompt injection inside user-supplied documents, support tickets, or fetched web pages to see if untrusted text can hijack system instructions or tool calls.',
    '- Audit every LLM tool/function handler to ensure arguments (`userId`, `tenantId`, file paths, SQL filters, outbound URLs) are authorized server-side rather than trusted from model output.',
    '- Confirm RAG, vector-search, and memory lookups enforce mandatory `tenantId`/`userId` metadata filters so embeddings from one tenant never leak into another user’s prompt.',
    '- Check streaming/completion endpoints for missing per-user token/cost caps and unauthenticated abuse.',
    '',
    '### Domain 5 — Unbounded File Uploads, SSRF, Open Redirects & Resource Exhaustion',
    '- Check file upload endpoints for missing byte-size limits, magic-byte content validation, filename path traversal (`../`), or inline serving of active content (`SVG` scripts, `HTML`) on the app origin.',
    '- Trace any server-side `fetch`/`axios`/webhook-preview/PDF-renderer accepting a URL for SSRF into cloud metadata (`169.254.169.254`), `localhost`, or private VPC CIDRs.',
    '- Test auth/callback redirect parameters (`?next=`, `?redirect=`, `?returnTo=`, `?callbackUrl=`) against external origins (`https://evil.example`, `//evil.example`).',
    '- Probe list/export/search endpoints for unbounded pagination (`?limit=1000000`), ReDoS-prone regexes on user input, or missing upstream timeouts.',
    ''
  );

  const virtualPatchSection = renderVirtualPatchMarkdownSection(buildVirtualPatchPlan(report));
  if (virtualPatchSection) {
    lines.push(virtualPatchSection, '');
  }

  if (report.keystoneFixes && report.keystoneFixes.length > 0) {
    lines.push(
      `## Keystone Chain-Breaker Targets (${report.keystoneFixes.length})`,
      '',
      'Prioritize adversarial review on these highest-leverage files/routes whose remediation breaks multiple `Forge*` chains:',
      ''
    );
    for (const kf of report.keystoneFixes) {
      lines.push(`- **[${kf.highestSeverity}] \`${kf.target}\`** — ${kf.summary}`);
    }
    lines.push('');
  }

  if (report.compoundChains && report.compoundChains.length > 0) {
    lines.push(
      `## Compound Exploit Chains & Forge* Mega-Auditors (${report.compoundChains.length})`,
      '',
      'Trace whether these multi-auditor exploit chains can be extended with business-logic bypasses:',
      ''
    );
    for (const chain of report.compoundChains) {
      const proofTag = chain.liveProof?.verified
        ? ' `[LIVE-CONFIRMED]`'
        : chain.liveProof?.mitigatedByEdge
          ? ' `[EDGE-MITIGATED]`'
          : '';
      const kindTag =
        chain.fusionKind === 'corroborated-root-cause'
          ? ' `[CORROBORATED · 1 FIX]`'
          : ' `[EXPLOIT CHAIN]`';
      const confTag = chain.confidence ? ` \`[${chain.confidence}]\`` : '';
      const assetNote = chain.sharedAssets?.length
        ? ` | Assets: \`${chain.sharedAssets.join(', ')}\``
        : '';
      const pathNote = chain.attackPath?.summary ? ` | Path: \`${chain.attackPath.summary}\`` : '';
      const label = chain.megaAuditorName
        ? `${chain.title} · ${chain.megaAuditorName} (${chain.megaAuditorCode})`
        : chain.title;
      lines.push(
        `- **[${chain.severity}] ${label}**${kindTag}${confTag}${proofTag} (${chain.proprietaryNames.join(' + ')})${assetNote}${pathNote} — ${chain.appImpactSummary}`
      );
    }
    lines.push('');
  }

  // Section 5: Copy-Paste Prompt
  const promptText = buildCopyPastePrompt(
    report,
    clean,
    failedGroups,
    errored,
    skipped,
    includeInternalCommands
  );
  lines.push(
    '## 5. Copy-Paste Adversarial Review Prompt',
    '',
    'Paste this target-specific prompt into Claude / Cursor / security review alongside the codebase:',
    '',
    '```text',
    promptText,
    '```',
    ''
  );

  // Section 6: Optional internal author lock-in template
  if (includeInternalCommands) {
    lines.push(
      '## 6. Lock New Discoveries Into Permanent Auditors (`blindspot:add`)',
      '',
      'Every real bug class uncovered during the Red-Team Second Pass should be permanently locked into ProdWeld so future runs and client CI gates catch it automatically:',
      '',
      '```powershell',
      'npm.cmd run blindspot:add -- --id <kebab-id> --scope repo|url --tier fast|push|release --bug-class <kebab-bug-class> --title "<Title>"',
      '```',
      '',
      'This scaffolds the paired `.auditor.ts` + `.auditor.test.ts` (auto-discovered by `discoverAuditors()`), adds a `COMPLIANCE_MAP` stub, and logs the guardrail in `docs/AUDIT_BLIND_SPOT_LEDGER.md`.',
      ''
    );
  }

  return lines.join('\n');
}
