/**
 * Shared, strictly zero-node:*, zero-React browser-native 1200x630 OpenGraph
 * "Welded Shut" Proof PNG renderer (Arc-Weld Dark palette, $0 Worker compute).
 * Safe to import downward from apps/web, apps/dashboard, and apps/cloud-app
 * (registered explicitly in BROWSER_WORKER_SAFE_MODULES).
 */

import type { ComplianceStatus } from './complianceMap.js';
import type { WeldedShutProofModel } from './weldedShutProof.js';

export const WELDED_SHUT_WIDTH = 1200;
export const WELDED_SHUT_HEIGHT = 630;

function drawRoundedRect(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  w: number,
  h: number,
  r: number
): void {
  const radius = Math.min(r, w / 2, h / 2);
  ctx.beginPath();
  ctx.moveTo(x + radius, y);
  ctx.lineTo(x + w - radius, y);
  ctx.quadraticCurveTo(x + w, y, x + w, y + radius);
  ctx.lineTo(x + w, y + h - radius);
  ctx.quadraticCurveTo(x + w, y + h, x + w - radius, y + h);
  ctx.lineTo(x + radius, y + h);
  ctx.quadraticCurveTo(x, y + h, x, y + h - radius);
  ctx.lineTo(x, y + radius);
  ctx.quadraticCurveTo(x, y, x + radius, y);
  ctx.closePath();
}

function truncateLine(ctx: CanvasRenderingContext2D, text: string, maxWidth: number): string {
  if (ctx.measureText(text).width <= maxWidth) return text;
  let out = text;
  while (out.length > 3 && ctx.measureText(`${out}…`).width > maxWidth) {
    out = out.slice(0, -1);
  }
  return `${out.trimEnd()}…`;
}

function statusPillPalette(status: ComplianceStatus): { fill: string; stroke: string; text: string; short: string } {
  if (status === 'PASS') {
    return { fill: 'rgba(34, 197, 94, 0.16)', stroke: '#22c55e', text: '#4ade80', short: 'PASS' };
  }
  if (status === 'NOT_APPLICABLE') {
    return { fill: 'rgba(163, 177, 198, 0.14)', stroke: '#64748b', text: '#cbd5e1', short: 'N/A' };
  }
  if (status === 'MANUAL_ATTESTATION_REQUIRED') {
    return { fill: 'rgba(234, 179, 8, 0.16)', stroke: '#eab308', text: '#fde047', short: 'ATTEST' };
  }
  return { fill: 'rgba(248, 113, 113, 0.16)', stroke: '#f87171', text: '#fca5a5', short: 'GAP' };
}

export function drawWeldedShutProofCard(
  ctx: CanvasRenderingContext2D,
  model: WeldedShutProofModel
): void {
  const W = WELDED_SHUT_WIDTH;
  const H = WELDED_SHUT_HEIGHT;

  // 1. Arc-Weld Dark Canvas + subtle engineering grid
  ctx.fillStyle = '#090b0f';
  ctx.fillRect(0, 0, W, H);

  ctx.strokeStyle = 'rgba(35, 44, 59, 0.35)';
  ctx.lineWidth = 1;
  for (let gx = 40; gx < W; gx += 40) {
    ctx.beginPath();
    ctx.moveTo(gx, 0);
    ctx.lineTo(gx, H);
    ctx.stroke();
  }
  for (let gy = 40; gy < H; gy += 40) {
    ctx.beginPath();
    ctx.moveTo(0, gy);
    ctx.lineTo(W, gy);
    ctx.stroke();
  }

  // 2. Outer forged steel plate
  drawRoundedRect(ctx, 28, 24, W - 56, H - 48, 16);
  ctx.fillStyle = '#151a23';
  ctx.fill();
  ctx.strokeStyle = '#232c3b';
  ctx.lineWidth = 2;
  ctx.stroke();

  // Top accent weld bar (green when Chain-Zero verified & in-lane, orange otherwise)
  ctx.fillStyle = model.chainZeroProven && !model.isPartialOutOfLane ? '#22c55e' : '#ff6b2b';
  drawRoundedRect(ctx, 28, 24, W - 56, 6, 3);
  ctx.fill();

  // 3. Brand mark + Eyebrow + Target Title
  drawRoundedRect(ctx, 56, 56, 54, 54, 10);
  ctx.fillStyle = '#090b0f';
  ctx.fill();
  ctx.strokeStyle = '#ff6b2b';
  ctx.lineWidth = 2;
  ctx.stroke();
  // Weld joint emblem inside mark
  ctx.fillStyle = '#f3f5f8';
  ctx.fillRect(67, 69, 10, 28);
  ctx.fillRect(89, 69, 10, 28);
  ctx.strokeStyle = '#ff6b2b';
  ctx.lineWidth = 4;
  ctx.beginPath();
  ctx.moveTo(83, 66);
  ctx.lineTo(83, 100);
  ctx.stroke();
  ctx.fillStyle = '#22c55e';
  ctx.beginPath();
  ctx.arc(83, 83, 4.5, 0, Math.PI * 2);
  ctx.fill();

  // Scope badge top-right (measure first so header text never collides with it)
  const scopeText = model.scopeLabel.toUpperCase();
  ctx.font = '700 13px ui-monospace, SFMono-Regular, Consolas, monospace';
  const scopeW = Math.min(320, Math.max(170, ctx.measureText(scopeText).width + 32));
  const scopeX = W - 56 - scopeW;
  const headerMaxW = Math.max(260, scopeX - 126 - 24);

  ctx.fillStyle = '#ff8652';
  ctx.font = '700 14px ui-monospace, SFMono-Regular, Consolas, monospace';
  ctx.fillText(
    truncateLine(ctx, `${model.brand.toUpperCase()} // ${model.headline}`, headerMaxW),
    126,
    74
  );

  ctx.fillStyle = '#f3f5f8';
  ctx.font = '800 32px Inter, system-ui, -apple-system, Segoe UI, sans-serif';
  ctx.fillText(truncateLine(ctx, model.targetLabel, headerMaxW), 126, 108);

  drawRoundedRect(ctx, scopeX, 58, scopeW, 38, 19);
  ctx.fillStyle = model.isPartialOutOfLane
    ? 'rgba(234, 179, 8, 0.16)'
    : 'rgba(56, 189, 248, 0.16)';
  ctx.fill();
  ctx.strokeStyle = model.isPartialOutOfLane ? '#eab308' : '#38bdf8';
  ctx.lineWidth = 1.5;
  ctx.stroke();
  ctx.fillStyle = model.isPartialOutOfLane ? '#fde047' : '#7dd3fc';
  ctx.font = '700 13px ui-monospace, SFMono-Regular, Consolas, monospace';
  ctx.textAlign = 'center';
  ctx.fillText(truncateLine(ctx, scopeText, scopeW - 20), scopeX + scopeW / 2, 82);
  ctx.textAlign = 'left';

  // 4. Three primary KPI plates
  const kpiY = 138;
  const kpiH = 148;
  const kpiGap = 20;
  const kpiW = (W - 112 - kpiGap * 2) / 3;

  const scoreValue =
    model.scoreBefore !== undefined
      ? `${model.scoreBefore} → ${model.scoreAfter}`
      : `${model.scoreAfter}/100`;
  const scoreSub =
    model.scoreBefore !== undefined
      ? `Grade ${model.gradeBefore} → ${model.gradeAfter} (${(model.scoreDelta ?? 0) >= 0 ? '+' : ''}${model.scoreDelta ?? 0} pts)`
      : `Grade ${model.gradeAfter} · ${model.verdictBadge}`;

  const chainValue =
    model.chainsBefore !== undefined
      ? `${model.chainsBefore} → ${model.chainsAfter}`
      : `${model.chainsAfter}`;
  const chainSub = model.isPartialOutOfLane
    ? 'Universal Checks Only'
    : model.chainZeroProven
      ? 'Chain-Zero Proven'
      : 'Active exploit chains';

  const p0Value =
    model.p0Before !== undefined
      ? `${model.p0Before} → ${model.p0After}`
      : `${model.p0After}`;
  const p0Sub =
    model.resolvedCount !== undefined
      ? `${model.resolvedCount} findings resolved`
      : `P1 High: ${model.p1After}`;

  const kpis = [
    { label: 'HARDENING SCORE', value: scoreValue, sub: scoreSub, color: model.scoreAfter >= 90 ? '#22c55e' : '#f3f5f8' },
    { label: 'EXPLOIT CHAINS', value: chainValue, sub: chainSub, color: model.chainZeroProven ? '#22c55e' : '#ff6b2b' },
    { label: 'P0 BLOCKERS', value: p0Value, sub: p0Sub, color: model.p0After === 0 ? '#22c55e' : '#f87171' }
  ];

  kpis.forEach((k, idx) => {
    const x = 56 + idx * (kpiW + kpiGap);
    drawRoundedRect(ctx, x, kpiY, kpiW, kpiH, 12);
    ctx.fillStyle = '#1a212d';
    ctx.fill();
    ctx.strokeStyle = '#232c3b';
    ctx.lineWidth = 1.5;
    ctx.stroke();

    ctx.fillStyle = '#a3b1c6';
    ctx.font = '700 13px ui-monospace, SFMono-Regular, Consolas, monospace';
    ctx.fillText(k.label, x + 20, kpiY + 32);

    ctx.fillStyle = k.color;
    ctx.font = '800 44px ui-monospace, SFMono-Regular, Consolas, monospace';
    ctx.fillText(truncateLine(ctx, k.value, kpiW - 40), x + 20, kpiY + 94);

    ctx.fillStyle = '#cbd5e1';
    ctx.font = '500 15px Inter, system-ui, -apple-system, Segoe UI, sans-serif';
    ctx.fillText(truncateLine(ctx, k.sub, kpiW - 40), x + 20, kpiY + 126);
  });

  // 5. Lower Telemetry & Compliance Panel
  const lowY = 308;
  const lowH = 216;
  drawRoundedRect(ctx, 56, lowY, W - 112, lowH, 12);
  ctx.fillStyle = '#0f131a';
  ctx.fill();
  ctx.strokeStyle = '#232c3b';
  ctx.lineWidth = 1.5;
  ctx.stroke();

  // Compliance Pills row
  ctx.fillStyle = '#38bdf8';
  ctx.font = '700 13px ui-monospace, SFMono-Regular, Consolas, monospace';
  ctx.fillText('SURFACE-SCOPED COMPLIANCE PRE-CHECKS', 78, lowY + 32);

  let pillX = 78;
  const pillY = lowY + 46;
  const pills = model.compliancePills.slice(0, 6);
  ctx.font = '700 13px ui-monospace, SFMono-Regular, Consolas, monospace';
  if (pills.length === 0) {
    const fallbackLabel = model.isPartialOutOfLane
      ? 'Universal Checks Only (Out-of-Lane Source)'
      : 'Pre-Check Posture: Ready';
    const pw = Math.min(W - 156, ctx.measureText(fallbackLabel).width + 24);
    drawRoundedRect(ctx, pillX, pillY, pw, 30, 15);
    ctx.fillStyle = 'rgba(163, 177, 198, 0.14)';
    ctx.fill();
    ctx.strokeStyle = '#64748b';
    ctx.lineWidth = 1.2;
    ctx.stroke();
    ctx.fillStyle = '#cbd5e1';
    ctx.fillText(truncateLine(ctx, fallbackLabel, pw - 20), pillX + 12, pillY + 20);
  } else {
    for (const p of pills) {
      const pal = statusPillPalette(p.status);
      const label = `${p.shortLabel}: ${pal.short}`;
      const pw = ctx.measureText(label).width + 24;
      if (pillX + pw > W - 78) break;
      drawRoundedRect(ctx, pillX, pillY, pw, 30, 15);
      ctx.fillStyle = pal.fill;
      ctx.fill();
      ctx.strokeStyle = pal.stroke;
      ctx.lineWidth = 1.2;
      ctx.stroke();
      ctx.fillStyle = pal.text;
      ctx.fillText(label, pillX + 12, pillY + 20);
      pillX += pw + 10;
    }
  }

  // Edge/WAF + AI Search + Keystone PW-* codes
  ctx.fillStyle = '#a3b1c6';
  ctx.font = '600 15px Inter, system-ui, -apple-system, Segoe UI, sans-serif';
  ctx.fillText(
    truncateLine(ctx, `Edge / WAF: ${model.edgeLabel}`, W - 156),
    78,
    lowY + 112
  );
  ctx.fillText(
    truncateLine(ctx, `AI Search: ${model.aiSearchSummary}`, W - 156),
    78,
    lowY + 142
  );

  const keystoneLine =
    model.keystoneCodesFixed.length > 0
      ? `Keystone Components: ${model.keystoneCodesFixed.join(' · ')}`
      : `Scope Disclosure: ${model.scopeNote}`;
  ctx.fillStyle = '#7dd3fc';
  ctx.font = '600 14px ui-monospace, SFMono-Regular, Consolas, monospace';
  ctx.fillText(truncateLine(ctx, keystoneLine, W - 156), 78, lowY + 180);

  // 6. Transparent non-attestation footer (measure right stamp first so text NEVER overlaps)
  const footerStamp = `prodweld.com · ${model.verifiedDate}`;
  ctx.font = '700 14px ui-monospace, SFMono-Regular, Consolas, monospace';
  const footerStampW = Math.max(180, ctx.measureText(footerStamp).width);
  const footerLeftMaxW = Math.max(240, W - 112 - footerStampW - 24);

  ctx.fillStyle = '#94a3b8';
  ctx.font = '500 12.5px Inter, system-ui, -apple-system, Segoe UI, sans-serif';
  ctx.fillText(truncateLine(ctx, model.nonAttestationFooter, footerLeftMaxW), 56, H - 44);

  ctx.fillStyle = '#ff8652';
  ctx.font = '700 14px ui-monospace, SFMono-Regular, Consolas, monospace';
  ctx.textAlign = 'right';
  ctx.fillText(footerStamp, W - 56, H - 44);
  ctx.textAlign = 'left';
}

export async function renderWeldedShutProofBlob(model: WeldedShutProofModel): Promise<Blob> {
  const canvas = document.createElement('canvas');
  canvas.width = WELDED_SHUT_WIDTH;
  canvas.height = WELDED_SHUT_HEIGHT;
  const ctx = canvas.getContext('2d');
  if (!ctx) {
    throw new Error('2D Canvas context unavailable for Welded Shut Proof PNG export.');
  }
  drawWeldedShutProofCard(ctx, model);
  return new Promise<Blob>((resolve, reject) => {
    canvas.toBlob((blob) => {
      if (blob) resolve(blob);
      else reject(new Error('Failed to encode 1200x630 Welded Shut Proof PNG blob.'));
    }, 'image/png');
  });
}

export async function downloadWeldedShutProofPng(
  model: WeldedShutProofModel,
  fileName = 'welded-shut-proof.png'
): Promise<void> {
  const blob = await renderWeldedShutProofBlob(model);
  const url = URL.createObjectURL(blob);
  try {
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
  } finally {
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
}
