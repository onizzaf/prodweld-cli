import fs from 'node:fs';
import path from 'node:path';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type ExchangeSeverity,
  type ExchangeValidationResult
} from './schema.js';

export type FusionProposalStatus = 'proposed' | 'accepted' | 'implemented' | 'wont-fix';

export interface FusionChainProposal {
  schemaVersion: typeof AUDIT_EXCHANGE_SCHEMA_VERSION;
  proposalId: string;
  suggestedMegaAuditorName: string;
  suggestedMegaAuditorCode: string;
  auditorIds: [string, string];
  families: [string, string];
  severity: ExchangeSeverity;
  coOccurrenceCount: number;
  discoveredAt: string;
  rationale: string;
  status: FusionProposalStatus;
}

const VALID_SEVERITIES = new Set<ExchangeSeverity>(['P0', 'P1', 'P2']);
const VALID_STATUSES = new Set<FusionProposalStatus>([
  'proposed',
  'accepted',
  'implemented',
  'wont-fix'
]);

export function validateFusionProposal(
  input: unknown
): ExchangeValidationResult<FusionChainProposal> {
  const errors: string[] = [];
  if (!input || typeof input !== 'object' || Array.isArray(input)) {
    return { ok: false, errors: ['Expected FusionChainProposal to be an object.'] };
  }
  const obj = input as Record<string, unknown>;
  if (obj.schemaVersion !== AUDIT_EXCHANGE_SCHEMA_VERSION) {
    errors.push(`schemaVersion must equal "${AUDIT_EXCHANGE_SCHEMA_VERSION}".`);
  }
  for (const key of ['proposalId', 'suggestedMegaAuditorName', 'suggestedMegaAuditorCode', 'rationale'] as const) {
    if (typeof obj[key] !== 'string' || (obj[key] as string).trim().length === 0) {
      errors.push(`${key} must be a non-empty string.`);
    }
  }
  if (!Array.isArray(obj.auditorIds) || obj.auditorIds.length !== 2 || obj.auditorIds.some((x) => typeof x !== 'string' || !x.trim())) {
    errors.push('auditorIds must be a 2-element string tuple.');
  }
  if (!Array.isArray(obj.families) || obj.families.length !== 2 || obj.families.some((x) => typeof x !== 'string' || !x.trim())) {
    errors.push('families must be a 2-element string tuple.');
  }
  if (typeof obj.severity !== 'string' || !VALID_SEVERITIES.has(obj.severity as ExchangeSeverity)) {
    errors.push('severity must be P0, P1, or P2.');
  }
  if (typeof obj.coOccurrenceCount !== 'number' || !Number.isInteger(obj.coOccurrenceCount) || obj.coOccurrenceCount < 1) {
    errors.push('coOccurrenceCount must be an integer >= 1.');
  }
  if (typeof obj.discoveredAt !== 'string' || Number.isNaN(Date.parse(obj.discoveredAt))) {
    errors.push('discoveredAt must be a valid ISO timestamp.');
  }
  if (typeof obj.status !== 'string' || !VALID_STATUSES.has(obj.status as FusionProposalStatus)) {
    errors.push('status must be proposed, accepted, implemented, or wont-fix.');
  }

  return errors.length === 0
    ? { ok: true, value: input as FusionChainProposal, errors: [] }
    : { ok: false, errors };
}

export function loadFusionProposals(exchangeDir: string): FusionChainProposal[] {
  const filePath = path.join(exchangeDir, 'fusion-proposals.json');
  if (!fs.existsSync(filePath)) return [];
  try {
    const raw = JSON.parse(fs.readFileSync(filePath, 'utf8')) as unknown;
    if (!Array.isArray(raw)) return [];
    const valid: FusionChainProposal[] = [];
    for (const item of raw) {
      const res = validateFusionProposal(item);
      if (res.ok && res.value) valid.push(res.value);
    }
    return valid;
  } catch {
    return [];
  }
}

export function renderFusionBacklogMarkdown(proposals: readonly FusionChainProposal[]): string {
  const lines = [
    '# Forge* Fusion Chain Proposals Backlog',
    '',
    `Schema: \`${AUDIT_EXCHANGE_SCHEMA_VERSION}\``,
    '',
    'Candidate multi-auditor `Forge*` fusion rules mined automatically from co-occurring findings not yet covered by a bespoke semantic chain:',
    ''
  ];
  if (proposals.length === 0) {
    lines.push('_No candidate fusion proposals queued._', '');
    return lines.join('\n');
  }
  lines.push(
    '| Proposal ID | Suggested Mega-Auditor | Pair | Families | Severity | Seen | Status |',
    '| :--- | :--- | :--- | :--- | :--- | :---: | :--- |'
  );
  for (const p of proposals) {
    lines.push(
      `| \`${p.proposalId}\` | **${p.suggestedMegaAuditorName}** (\`${p.suggestedMegaAuditorCode}\`) | \`${p.auditorIds[0]}\` + \`${p.auditorIds[1]}\` | \`${p.families[0]}\` + \`${p.families[1]}\` | ${p.severity} | ${p.coOccurrenceCount} | ${p.status} |`
    );
  }
  lines.push('');
  return lines.join('\n');
}

export function ingestFusionProposals(
  exchangeDir: string,
  incoming: readonly FusionChainProposal[]
): { added: number; updated: number; total: number; jsonPath: string; mdPath: string } {
  fs.mkdirSync(exchangeDir, { recursive: true });
  const existing = loadFusionProposals(exchangeDir);
  const byId = new Map<string, FusionChainProposal>();
  for (const p of existing) byId.set(p.proposalId, p);

  let added = 0;
  let updated = 0;
  for (const raw of incoming) {
    const check = validateFusionProposal(raw);
    if (!check.ok || !check.value) continue;
    const item = check.value;
    const prev = byId.get(item.proposalId);
    if (!prev) {
      byId.set(item.proposalId, item);
      added += 1;
    } else {
      byId.set(item.proposalId, {
        ...prev,
        coOccurrenceCount: Math.max(prev.coOccurrenceCount, item.coOccurrenceCount),
        discoveredAt: item.discoveredAt > prev.discoveredAt ? item.discoveredAt : prev.discoveredAt
      });
      updated += 1;
    }
  }

  const merged = [...byId.values()].sort(
    (a, b) =>
      b.coOccurrenceCount - a.coOccurrenceCount ||
      a.proposalId.localeCompare(b.proposalId)
  );
  const jsonPath = path.join(exchangeDir, 'fusion-proposals.json');
  const mdPath = path.join(exchangeDir, 'FUSION_BACKLOG.md');
  fs.writeFileSync(jsonPath, `${JSON.stringify(merged, null, 2)}\n`, 'utf8');
  fs.writeFileSync(mdPath, renderFusionBacklogMarkdown(merged), 'utf8');

  return { added, updated, total: merged.length, jsonPath, mdPath };
}

export function updateFusionProposalStatus(
  exchangeDir: string,
  proposalId: string,
  status: FusionProposalStatus
): { proposal: FusionChainProposal; proposals: FusionChainProposal[]; jsonPath: string; mdPath: string } | null {
  if (!VALID_STATUSES.has(status)) {
    throw new Error(`Invalid fusion proposal status "${status}".`);
  }
  const existing = loadFusionProposals(exchangeDir);
  const idx = existing.findIndex((p) => p.proposalId === proposalId);
  if (idx === -1) return null;

  const updatedProposal: FusionChainProposal = {
    ...existing[idx]!,
    status
  };
  const next = existing.map((p, i) => (i === idx ? updatedProposal : p));
  fs.mkdirSync(exchangeDir, { recursive: true });
  const jsonPath = path.join(exchangeDir, 'fusion-proposals.json');
  const mdPath = path.join(exchangeDir, 'FUSION_BACKLOG.md');
  fs.writeFileSync(jsonPath, `${JSON.stringify(next, null, 2)}\n`, 'utf8');
  fs.writeFileSync(mdPath, renderFusionBacklogMarkdown(next), 'utf8');

  return { proposal: updatedProposal, proposals: next, jsonPath, mdPath };
}
