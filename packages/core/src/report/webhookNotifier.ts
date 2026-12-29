import type { AuditDiffReport, AuditReport } from '../types.js';

export type WebhookKind = 'discord' | 'slack';

export function detectWebhookKind(webhookUrl: string): WebhookKind {
  return /discord(?:app)?\.com\/api\/webhooks/i.test(webhookUrl) ? 'discord' : 'slack';
}

export function buildWebhookPayload(
  webhookUrl: string,
  report: AuditReport,
  diff?: AuditDiffReport
): Record<string, unknown> {
  const kind = detectWebhookKind(webhookUrl);
  const statusLine = diff
    ? `DRIFT ALERT: ${report.target.label} (${diff.scoreBefore} → ${diff.scoreAfter}, +${diff.newRegressions.length} regressions)`
    : `ProdWeld ${report.summary.status}: ${report.target.label} — ${report.summary.score}/100 (Grade ${report.summary.grade})`;
  const detailLine = `P0: ${report.summary.p0Count} | P1: ${report.summary.p1Count} | P2: ${report.summary.p2Count} | Checks: ${report.summary.totalChecksEvaluated}`;

  if (kind === 'discord') {
    return {
      content: `**${statusLine}**\n${detailLine}`,
      embeds: [
        {
          title: statusLine,
          description: detailLine,
          color: report.summary.status === 'PASS' ? 0x22c55e : 0xb91c1c
        }
      ]
    };
  }

  return {
    text: `${statusLine} — ${detailLine}`,
    blocks: [
      {
        type: 'section',
        text: {
          type: 'mrkdwn',
          text: `*${statusLine}*\n${detailLine}`
        }
      }
    ]
  };
}

export async function sendWebhookAlert(
  webhookUrl: string,
  report: AuditReport,
  diff?: AuditDiffReport,
  fetchImpl: typeof fetch = fetch
): Promise<{ ok: boolean; status: number; kind: WebhookKind }> {
  const kind = detectWebhookKind(webhookUrl);
  const payload = buildWebhookPayload(webhookUrl, report, diff);
  const res = await fetchImpl(webhookUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(payload)
  });
  return { ok: res.ok, status: res.status, kind };
}
