import fs from 'node:fs';
import path from 'node:path';
import {
  AUDIT_EXCHANGE_SCHEMA_VERSION,
  type RuleGapProposal
} from '../exchange/schema.js';
import { sanitizeTextForWeldShield } from '../report/sanitization.js';
import type { OsvAdvisory } from './osvAdvisoryClient.js';

export const CISA_KEV_FEED_URL =
  'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json';

const DEFAULT_TIMEOUT_MS = 8_000;
const CVE_ID_RE = /^CVE-\d{4}-\d{4,}$/i;

export interface CisaKevEntry {
  cveId: string;
  vendorProject: string;
  product: string;
  vulnerabilityName: string;
  shortDescription: string;
  dateAdded?: string;
  cwes: string[];
}

export interface CisaKevCatalogResult {
  ok: boolean;
  cveIds: Set<string>;
  entries?: CisaKevEntry[];
  catalogVersion?: string;
  dateReleased?: string;
  count?: number;
  unavailableReason?: string;
}

export interface CisaKevClientOptions {
  fetchFn?: typeof fetch;
  timeoutMs?: number;
  feedUrl?: string;
}

export type EscalatedOsvAdvisory = OsvAdvisory & { activelyExploited?: boolean };

export interface CisaKevEscalationResult {
  advisories: EscalatedOsvAdvisory[];
  escalatedCount: number;
  escalatedCveIds: string[];
}

export function parseCisaKevCatalog(json: unknown): CisaKevCatalogResult {
  if (!json || typeof json !== 'object' || Array.isArray(json)) {
    return {
      ok: false,
      cveIds: new Set<string>(),
      unavailableReason: 'CISA KEV payload is not a JSON object'
    };
  }

  const obj = json as Record<string, unknown>;
  if (!Array.isArray(obj.vulnerabilities)) {
    return {
      ok: false,
      cveIds: new Set<string>(),
      unavailableReason: 'CISA KEV payload missing vulnerabilities array'
    };
  }

  const cveIds = new Set<string>();
  const entries: CisaKevEntry[] = [];
  for (const entry of obj.vulnerabilities) {
    if (!entry || typeof entry !== 'object' || Array.isArray(entry)) continue;
    const rec = entry as Record<string, unknown>;
    const rawId = rec.cveID;
    if (typeof rawId !== 'string') continue;
    const trimmed = rawId.trim().toUpperCase();
    if (CVE_ID_RE.test(trimmed)) {
      cveIds.add(trimmed);
      const rawCwes = Array.isArray(rec.cwes) ? rec.cwes : [];
      const cwes = rawCwes
        .filter((c): c is string => typeof c === 'string' && /^CWE-\d+$/i.test(c.trim()))
        .map((c) => c.trim().toUpperCase());
      entries.push({
        cveId: trimmed,
        vendorProject: typeof rec.vendorProject === 'string' ? rec.vendorProject.trim() : '',
        product: typeof rec.product === 'string' ? rec.product.trim() : '',
        vulnerabilityName: typeof rec.vulnerabilityName === 'string' ? rec.vulnerabilityName.trim() : trimmed,
        shortDescription: typeof rec.shortDescription === 'string' ? rec.shortDescription.trim() : '',
        ...(typeof rec.dateAdded === 'string' && rec.dateAdded.trim() ? { dateAdded: rec.dateAdded.trim() } : {}),
        cwes
      });
    }
  }

  return {
    ok: true,
    cveIds,
    entries,
    count: cveIds.size,
    ...(typeof obj.catalogVersion === 'string' && obj.catalogVersion.trim()
      ? { catalogVersion: obj.catalogVersion.trim() }
      : {}),
    ...(typeof obj.dateReleased === 'string' && obj.dateReleased.trim()
      ? { dateReleased: obj.dateReleased.trim() }
      : {})
  };
}

export async function fetchCisaKevCatalog(
  opts: CisaKevClientOptions = {}
): Promise<CisaKevCatalogResult> {
  const fetchFn = opts.fetchFn ?? fetch;
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const feedUrl = opts.feedUrl ?? CISA_KEV_FEED_URL;

  try {
    const res = await fetchFn(feedUrl, {
      method: 'GET',
      headers: { Accept: 'application/json' },
      signal: AbortSignal.timeout(timeoutMs)
    });

    if (!res.ok) {
      return {
        ok: false,
        cveIds: new Set<string>(),
        unavailableReason: `CISA KEV feed returned HTTP ${res.status}`
      };
    }

    let json: unknown;
    try {
      json = await res.json();
    } catch {
      return {
        ok: false,
        cveIds: new Set<string>(),
        unavailableReason: 'CISA KEV feed returned invalid JSON'
      };
    }

    return parseCisaKevCatalog(json);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    return {
      ok: false,
      cveIds: new Set<string>(),
      unavailableReason: message || 'CISA KEV feed request failed'
    };
  }
}

export function applyCisaKevEscalation(
  advisories: readonly OsvAdvisory[],
  kevCveIds: ReadonlySet<string>
): CisaKevEscalationResult {
  if (advisories.length === 0 || kevCveIds.size === 0) {
    return {
      advisories: advisories.map((adv) => ({ ...adv })),
      escalatedCount: 0,
      escalatedCveIds: []
    };
  }

  const normalizedKev = new Set<string>();
  for (const id of kevCveIds) {
    const upper = id.trim().toUpperCase();
    if (upper) normalizedKev.add(upper);
  }

  let escalatedCount = 0;
  const escalatedCveSet = new Set<string>();

  const out: EscalatedOsvAdvisory[] = advisories.map((adv) => {
    const candidates: string[] = [];
    if (adv.cveId) {
      candidates.push(adv.cveId.trim().toUpperCase());
    }
    if (CVE_ID_RE.test(adv.id.trim())) {
      candidates.push(adv.id.trim().toUpperCase());
    }
    for (const alias of adv.aliases) {
      const upper = alias.trim().toUpperCase();
      if (upper) candidates.push(upper);
    }

    const matchedCves = candidates.filter((c) => normalizedKev.has(c));
    if (matchedCves.length === 0) {
      return { ...adv };
    }

    escalatedCount += 1;
    for (const cve of matchedCves) {
      escalatedCveSet.add(cve);
    }

    return {
      ...adv,
      severity: 'P0',
      activelyExploited: true
    };
  });

  return {
    advisories: out,
    escalatedCount,
    escalatedCveIds: [...escalatedCveSet].sort((a, b) => a.localeCompare(b))
  };
}

export interface CisaKevSnapshot {
  catalogVersion?: string;
  dateReleased?: string;
  updatedAt: string;
  cveIds: string[];
}

export interface CisaKevDeltaResult {
  addedCveIds: string[];
  addedEntries: CisaKevEntry[];
  removedCveIds: string[];
  totalCurrent: number;
  catalogVersion?: string;
}

const WEB_JS_API_KEV_RE =
  /\b(?:node\.?js|javascript|typescript|next\.?js|react|express|fastify|hono|webpack|vite|graphql|oauth|jwt|webhook|cors|csrf|ssrf|xss|sql\s+injection|path\s+traversal|open\s+redirect|deserialization|template\s+injection|web\s+application|http\s+server|api\s+gateway|nginx|caddy|cloudflare|vercel|supabase|firebase|postgres|prisma|drizzle|fastapi|django|flask|python\s+web|electron|chromium|browser\s+extension|strapi|ghost|cms|rest\s+api)\b/i;

const OUT_OF_SCOPE_NATIVE_KEV_RE =
  /\b(?:linux\s+kernel|windows\s+kernel|android\s+kernel|ios\s+|macos\s+|firmware|bios|uefi|cisco|fortinet|fortios|fortigate|fortimanager|fortianalyzer|palo\s+alto|pan-os|ivanti|pulse\s+secure|sonicwall|sma\s*1000|citrix|netscaler|juniper|mikrotik|f5\s+big-ip|big-ip|check\s*point|watchguard|barracuda|sophos|zyxel|d-link|tp-link|netgear|ubiquiti|qnap|synology|hikvision|dahua|vmware|esxi|vcenter|mitel|micollab|papercut|print\s+management|ssl\s+vpn|vpn\s+appliance|network\s+appliance|security\s+appliance|hardware\s+appliance|router|switch\s+firmware|printer\s+driver|bluetooth|baseband|scada|use[- ]after[- ]free\s+in\s+(?:kernel|driver)|buffer\s+overflow\s+in\s+(?:firmware|driver)|wordpress|drupal|joomla|magento|sharepoint|microsoft\s+exchange|confluence|jira|coldfusion|weblogic|sap\s+netweaver|oracle\s+e-business|solarwinds|moveit|connectwise)\b/i;

export function buildWebJsApiKevGapProposals(
  entries: readonly CisaKevEntry[],
  nowIso = new Date().toISOString()
): RuleGapProposal[] {
  const proposals: RuleGapProposal[] = [];
  for (const entry of entries) {
    const corpus = `${entry.vendorProject} ${entry.product} ${entry.vulnerabilityName} ${entry.shortDescription} ${entry.cwes.join(' ')}`;
    if (!WEB_JS_API_KEV_RE.test(corpus)) continue;
    if (OUT_OF_SCOPE_NATIVE_KEV_RE.test(corpus)) continue;
    const cweTag = entry.cwes[0] ?? '';
    const slug = entry.cveId.toLowerCase().replace(/[^a-z0-9-]+/g, '-');
    proposals.push({
      schemaVersion: AUDIT_EXCHANGE_SCHEMA_VERSION,
      gapId: `kev-${slug}`,
      sourceTool: 'cisa-kev-watcher',
      discoveredAt: nowIso,
      title: sanitizeTextForWeldShield(
        `CISA KEV (${entry.cveId}${cweTag ? ` / ${cweTag}` : ''}): ${entry.vulnerabilityName || entry.product}`
      ).slice(0, 140),
      ruleFamily: cweTag ? `kev-${cweTag.toLowerCase()}` : `kev-${slug}`,
      severity: 'P0',
      genericPattern: sanitizeTextForWeldShield(
        `${entry.vendorProject} ${entry.product}: ${entry.shortDescription || entry.vulnerabilityName}`
      ).slice(0, 300),
      whyMissed: `Newly added CISA KEV actively exploited web/JS/API vulnerability (${entry.cveId}) detected by delta watcher.`,
      sanitizedExample: `${entry.cveId}${cweTag ? ` (${cweTag})` : ''}`,
      suggestedRuleId: `kev-${slug}-guard`,
      generalizable: true,
      status: 'proposed',
      seenCount: 1
    });
  }
  return proposals;
}

export function loadCisaKevSnapshot(filePath: string): CisaKevSnapshot | null {
  if (!fs.existsSync(filePath)) return null;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, 'utf8')) as Partial<CisaKevSnapshot>;
    if (!parsed || !Array.isArray(parsed.cveIds)) return null;
    return {
      ...(parsed.catalogVersion ? { catalogVersion: parsed.catalogVersion } : {}),
      ...(parsed.dateReleased ? { dateReleased: parsed.dateReleased } : {}),
      updatedAt: typeof parsed.updatedAt === 'string' ? parsed.updatedAt : new Date().toISOString(),
      cveIds: parsed.cveIds.filter((c): c is string => typeof c === 'string')
    };
  } catch {
    return null;
  }
}

export function saveCisaKevSnapshot(filePath: string, catalog: CisaKevCatalogResult): CisaKevSnapshot {
  const snapshot: CisaKevSnapshot = {
    ...(catalog.catalogVersion ? { catalogVersion: catalog.catalogVersion } : {}),
    ...(catalog.dateReleased ? { dateReleased: catalog.dateReleased } : {}),
    updatedAt: new Date().toISOString(),
    cveIds: [...catalog.cveIds].sort()
  };
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  fs.writeFileSync(filePath, `${JSON.stringify(snapshot, null, 2)}\n`, 'utf8');
  return snapshot;
}

export function computeCisaKevDelta(
  previousCveIds: Iterable<string>,
  current: CisaKevCatalogResult
): CisaKevDeltaResult {
  const prev = new Set<string>();
  for (const id of previousCveIds) {
    const clean = id.trim().toUpperCase();
    if (clean) prev.add(clean);
  }
  const addedCveIds: string[] = [];
  for (const id of current.cveIds) {
    if (!prev.has(id)) addedCveIds.push(id);
  }
  const removedCveIds: string[] = [];
  for (const id of prev) {
    if (!current.cveIds.has(id)) removedCveIds.push(id);
  }
  const addedSet = new Set(addedCveIds);
  const addedEntries = (current.entries ?? []).filter((e) => addedSet.has(e.cveId));
  return {
    addedCveIds: addedCveIds.sort(),
    addedEntries,
    removedCveIds: removedCveIds.sort(),
    totalCurrent: current.cveIds.size,
    ...(current.catalogVersion ? { catalogVersion: current.catalogVersion } : {})
  };
}
