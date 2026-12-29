import type { AuditReport } from '../types.js';

export function renderOutreachBundle(report: AuditReport, clientName = 'there'): string {
  const topFindings = [...report.findings]
    .sort((a, b) => {
      const rank = { P0: 0, P1: 1, P2: 2 };
      return rank[a.severity] - rank[b.severity];
    })
    .slice(0, 3);

  const bulletList =
    topFindings.length > 0
      ? topFindings.map((f) => `- **${f.severity}:** ${f.title}`).join('\n')
      : '- Baseline passed clean (pitch ongoing Drift Guard CI monitoring & deeper authenticated flow QA).';

  const shortFindings =
    topFindings.length > 0
      ? topFindings.map((f) => `${f.severity}: ${f.title}`).join('; ')
      : 'deeper post-login flow hardening';

  const { score, grade, p0Count, p1Count } = report.summary;
  const target = report.target.url ?? report.target.label;

  return `# ProdWeld Outreach Bundle — ${report.target.label}

- **Score:** ${score}/100 (Grade ${grade})
- **Blockers:** ${p0Count} P0 · ${p1Count} P1
- **Top Verified Findings:**
${bulletList}

---

## 1. Upwork 5-Sentence Teaser Proposal (Paste & Send)

Hi ${clientName},

I ran a quick read-only production check on ${target} before applying — it scored **${score}/100 (Grade ${grade})** with **${p0Count} P0** and **${p1Count} P1** issues (top hits: ${shortFindings}). I attached/can share the 1-page scorecard with exact evidence and screenshots. I specialize in hardening AI-built (Lovable/Bolt/Cursor/Next.js) apps without a rewrite, fixing every blocker and installing an automated PR CI gate so future prompts stop breaking production. Happy to start with a **$199 Express Deep Audit** (100% credited toward the **$499 Hardening Sprint** within 14 days) or jump straight into the fixed-price Sprint (48–72h) to finish with a verified Before/After proof report and **Verified Clean by ProdWeld** badge (95–100/100 PASS). Want me to send over the full PDF scorecard?

---

## 2. Contra Fixed-Price Service Pitch

Hey ${clientName} — ran a quick non-destructive scan on ${target} and spotted **${p0Count} P0 blocker(s)** and **${p1Count} P1 issue(s)** (Score: **${score}/100, Grade ${grade}**):

${bulletList}

I offer fixed-price tiers with zero hourly surprises:
- **Express Deep Audit — $199:** Full verified scorecard, prioritized P0/P1/P2 remediation plan, and screenshots (100% credited toward a **$499 Hardening Sprint** booked within 14 days).
- **ProdWeld Hardening Sprint — $499 (48–72h):** Fix every P0/P1 above, re-run verification, install an automated CI gate, and deliver a Before/After PDF proof report + **Verified Clean by ProdWeld** badge (95–100/100 PASS).
- **Micro-SaaS Technical Due Diligence — $750:** Deep pre-acquisition or investor-ready security, reliability, and release-readiness dossier with executive verdict.
- **Full Rescue + Launch Ready — $1,250 (5 days):** Everything in the Sprint plus Stripe/auth/database rule hardening, performance tuning, and 14-day regression warranty.

Let me know if you'd like the full PDF scorecard!

---

## 3. White-Label Agency Partner DM ($399 Wholesale Trial → $999/mo Retainer)

Hey ${clientName} — quick idea for your client launches. I run **ProdWeld**, an automated anti-false-green audit + hardening pass for AI-built & React/Next.js apps. I ran a quick check on ${target} (**${score}/100, ${p0Count} P0 / ${p1Count} P1**: ${shortFindings}). If your team wants a reliable behind-the-scenes engineer to catch and fix launch blockers before handoff, start with a **$399 White-Label Agency Trial** (most agencies resell it for $1,000–$1,500) with a branded Before/After PDF proof and **Verified Clean by ProdWeld** badge (95–100/100 PASS) — then move to our **$999/mo Agency Retainer** for ongoing launches. Open to a quick sample scorecard?

---

## 4. 48-Hour Follow-Up

Quick bump, ${clientName} — I still have your ${score}/100 scorecard for ${target} handy if you want to review those ${p0Count} P0 / ${p1Count} P1 fixes before your next deploy (or kick off with the $199 Express Deep Audit, 100% credited toward the $499 Hardening Sprint within 14 days). No pressure either way!
`;
}
