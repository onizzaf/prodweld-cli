import { createHash } from 'node:crypto';
import type { AuditFinding, AuditReport } from '../types.js';
import { formatComplianceTags } from './complianceMap.js';
import { getPlainAuditorLabel } from './sanitization.js';

function mapLevel(severity: AuditFinding['severity']): 'error' | 'warning' | 'note' {
  if (severity === 'P0') return 'error';
  if (severity === 'P1') return 'warning';
  return 'note';
}

function mapSecuritySeverity(severity: AuditFinding['severity']): '9.0' | '7.0' | '4.0' {
  if (severity === 'P0') return '9.0';
  if (severity === 'P1') return '7.0';
  return '4.0';
}

function sanitizeSarifUri(filePath: string | undefined): string | undefined {
  if (!filePath) return undefined;
  const trimmed = filePath.trim().replaceAll('\\', '/');
  if (!trimmed || trimmed === 'live-url' || /^[a-z]+:\/\//i.test(trimmed)) {
    return undefined;
  }
  // Strip leading ./ or / so GitHub Code Scanning resolves repo-relative URIs cleanly
  const clean = trimmed.replace(/^(?:\.\/)+/, '').replace(/^\/+/, '');
  return clean.length > 0 ? clean : undefined;
}

function computePartialFingerprint(f: AuditFinding, uri: string | undefined): string {
  const normalizedTitle = f.title.replace(/\b\d+(?:\.\d+)?\s*(?:ms|kb|mb|px)\b/gi, '<N>');
  const payload = [
    f.bugClass,
    uri ?? f.url ?? 'global',
    String(f.line ?? 0),
    normalizedTitle
  ].join('::');
  return createHash('sha256').update(payload).digest('hex').slice(0, 32);
}

export function renderSarif(report: AuditReport): string {
  const ruleMap = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      help: { text: string };
      properties: { category: string; tags: string[]; 'security-severity': string };
    }
  >();

  for (const f of report.findings) {
    const existing = ruleMap.get(f.bugClass);
    const sevScore = mapSecuritySeverity(f.severity);
    const plainCategory = getPlainAuditorLabel(f.auditorId);
    if (!existing) {
      ruleMap.set(f.bugClass, {
        id: f.bugClass,
        name: f.bugClass,
        shortDescription: { text: f.title },
        help: { text: f.recommendation },
        properties: {
          category: plainCategory,
          tags: ['prodweld', plainCategory, f.auditorId, f.severity, ...formatComplianceTags(f.bugClass)],
          'security-severity': sevScore
        }
      });
    } else if (Number(sevScore) > Number(existing.properties['security-severity'])) {
      existing.properties['security-severity'] = sevScore;
    }
  }

  const results = report.findings.map((f) => {
    const uri = sanitizeSarifUri(f.filePath);
    const fingerprint = computePartialFingerprint(f, uri);
    return {
      ruleId: f.bugClass,
      level: mapLevel(f.severity),
      message: { text: `${f.title} — ${f.detail} (Fix: ${f.recommendation})` },
      partialFingerprints: {
        primaryLocationLineHash: `${fingerprint}:1`
      },
      locations: uri
        ? [
            {
              physicalLocation: {
                artifactLocation: { uri },
                ...(f.line && f.line > 0 ? { region: { startLine: f.line } } : {})
              }
            }
          ]
        : [],
      ...(f.url && !uri ? { properties: { url: f.url } } : {})
    };
  });

  const sarif = {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: {
          driver: {
            name: 'ProdWeld',
            version: report.schemaVersion,
            informationUri: 'https://prodweld.com/',
            rules: [...ruleMap.values()]
          }
        },
        results
      }
    ]
  };

  return JSON.stringify(sarif, null, 2);
}
