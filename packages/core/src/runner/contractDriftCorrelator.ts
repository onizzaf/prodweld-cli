import { resolveChainConfidence } from '../report/scoring.js';
import type {
  ArcContextGraphV2,
  AuditFinding,
  CompoundChainLink,
  CompoundExploitChainV4
} from '../types.js';

/**
 * Pure P7-safe cross-layer contract-drift correlator.
 * Correlates DbSchemaGraph (PII/secret/privileged/tenant columns), RscBoundaryGraph
 * (unprojected ORM rows crossing server -> client boundaries), and route input schemas
 * (zod-passthrough / zod-any / none) without static PROVEN inflation.
 */
const EMPTY_TABLES: Readonly<Record<string, NonNullable<ArcContextGraphV2['dbSchema']>['tables'][string]>> = {};

export function correlateContractDriftChains(
  appContext: ArcContextGraphV2,
  findings: readonly AuditFinding[]
): CompoundExploitChainV4[] {
  const dbTables = appContext.dbSchema?.tables ?? EMPTY_TABLES;
  const routes = appContext.routes;
  const propEdges = appContext.rscBoundaries?.serverToClientPropEdges;

  // Lazy-init lookup structures only when a finding/chain is actually constructed.
  let seen: Set<string> | null = null;
  let chains: CompoundExploitChainV4[] | null = null;
  let findingsByFile: Map<string, AuditFinding[]> | null = null;

  const getFindingsForFile = (filePath: string): readonly AuditFinding[] => {
    if (!findingsByFile) {
      findingsByFile = new Map<string, AuditFinding[]>();
      for (let i = 0; i < findings.length; i++) {
        const f = findings[i]!;
        if (!f.filePath) continue;
        const norm = f.filePath.includes('\\') ? f.filePath.replace(/\\/g, '/') : f.filePath;
        let arr = findingsByFile.get(norm);
        if (!arr) {
          arr = [];
          findingsByFile.set(norm, arr);
        }
        arr.push(f);
      }
    }
    return findingsByFile.get(filePath) ?? [];
  };

  const buildLinks = (filePath: string, megaName: string, featureDomain: string): CompoundChainLink[] =>
    getFindingsForFile(filePath).slice(0, 5).map((f) => ({
      findingId: f.id,
      auditorId: f.auditorId,
      proprietaryName: megaName,
      bugClass: f.bugClass,
      severity: f.severity,
      target: f.filePath ?? filePath,
      featureDomain
    }));

  const markSigIfNew = (sig: string): boolean => {
    if (!seen) seen = new Set<string>();
    if (seen.has(sig)) return false;
    seen.add(sig);
    if (!chains) chains = [];
    return true;
  };

  // 1. Permissive/unvalidated mutation route touching table with privileged columns
  for (let ri = 0; ri < routes.length; ri++) {
    const route = routes[ri]!;
    if (
      !route.isMutation ||
      (route.inputSchemaKind !== 'zod-passthrough' &&
        route.inputSchemaKind !== 'zod-any' &&
        route.inputSchemaKind !== 'none')
    ) {
      continue;
    }

    const touchedNames = route.tablesTouched;
    if (!touchedNames || touchedNames.length === 0) continue;
    for (let ti = 0; ti < touchedNames.length; ti++) {
      const rawTbl = touchedNames[ti]!;
      const tbl = dbTables[rawTbl.toLowerCase()];
      if (!tbl) continue;
      const privCols = tbl.columns.filter((c) => c.isPrivileged);
      if (privCols.length === 0) continue;

      const sig = `contract-drift-mass-assign::${route.routeKey}::${tbl.name}`;
      if (!markSigIfNew(sig)) continue;

      const conf = resolveChainConfidence(79, 'STATIC_IMPORT_REACHABLE', {
        fusionKind: 'exploit-chain'
      });
      const fileFindings = getFindingsForFile(route.filePath);

      chains!.push({
        id: `contract-drift-${chains!.length + 1}`,
        chainType: 'contract-drift-mass-assignment-fusion',
        title: `Permissive input schema (${route.inputSchemaKind}) reaches privileged columns on ${tbl.name}`,
        megaAuditorName: 'ForgeCrucible',
        megaAuditorCode: 'PW-FORGE-CRUCIBLE',
        severity: 'P0',
        fusionKind: 'exploit-chain',
        sharedAssets: [`table:${tbl.name}`, `route:${route.path}`],
        confidence: conf.confidence,
        confidenceScore: conf.confidenceScore,
        verificationBasis: conf.verificationBasis,
        confidenceRationale: `${conf.confidence} (${conf.confidenceScore}/100, ${conf.verificationBasis}): Route ${route.method} ${route.path} accepts ${route.inputSchemaKind} input and writes to ${tbl.name} which holds privileged columns (${privCols.map((c) => c.name).slice(0, 4).join(', ')}).`,
        graphPath: {
          nodeIds: [`route:${route.routeKey}`, `table:${tbl.name}`],
          edgeIds: [`write:${route.routeKey}->${tbl.name}`],
          depth: 2,
          structuralSignature: sig
        },
        attackPath: {
          summary: `${route.filePath} -> ${tbl.name} (${privCols.map((c) => c.name).slice(0, 3).join(', ')})`,
          stages: [
            {
              role: 'entry',
              label: `${route.method} ${route.path}`,
              detail: `Route parses input with ${route.inputSchemaKind}.`,
              target: route.filePath,
              status: 'exposed'
            },
            {
              role: 'guard',
              label: 'Strict Field Allowlist Missing',
              detail: 'Input schema does not strip unknown privileged fields.',
              status: 'missing'
            },
            {
              role: 'sink',
              label: `Privileged columns on ${tbl.name}`,
              detail: `Columns [${privCols.map((c) => c.name).join(', ')}] exposed to overwrite.`,
              target: tbl.filePath,
              status: 'exposed'
            }
          ]
        },
        auditorIds: [...new Set(fileFindings.map((f) => f.auditorId).concat('injection-and-upload'))],
        proprietaryNames: ['ForgeCrucible'],
        findingIds: fileFindings.map((f) => f.id),
        links: buildLinks(route.filePath, 'ForgeCrucible', 'Database & API Data Perimeter'),
        impactedFeatures: ['Database & API Data Perimeter'],
        appImpactSummary: `Route ${route.method} ${route.path} passes ${route.inputSchemaKind} data toward ${tbl.name}, risking privilege escalation via ${privCols.map((c) => c.name).slice(0, 3).join(', ')}.`,
        remediationOrder: [
          `Enforce a strict Zod .object({...}) allowlist without .passthrough() and explicitly pick allowed columns before writing to ${tbl.name}.`
        ],
        targetScope: `${route.filePath} -> ${tbl.name}`
      });
    }
  }

  // 2. Unprojected ORM rows with PII/Secret columns crossing RSC server -> client boundary
  if (propEdges && propEdges.length > 0) {
    for (let ei = 0; ei < propEdges.length; ei++) {
      const edge = propEdges[ei]!;
      if (!edge.isUnprojectedOrmRow) continue;
      const tbl = edge.tableHint ? dbTables[edge.tableHint.toLowerCase()] : undefined;
      const sensitiveCols = tbl
        ? tbl.columns.filter((c) => c.isPii || c.isSecret)
        : [];
      if (tbl && sensitiveCols.length === 0) continue;

      const sig = `contract-drift-rsc-overfetch::${edge.serverFile}::${edge.clientFile}::${edge.propName}`;
      if (!markSigIfNew(sig)) continue;

      const conf = resolveChainConfidence(78, 'STATIC_IMPORT_REACHABLE', {
        fusionKind: 'exploit-chain'
      });
      const fileFindings = [
        ...getFindingsForFile(edge.serverFile),
        ...getFindingsForFile(edge.clientFile)
      ];

      chains!.push({
        id: `contract-drift-${chains!.length + 1}`,
        chainType: 'contract-drift-rsc-pii-fusion',
        title: `Unprojected ORM row "${edge.propName}" serialized across RSC server->client boundary`,
        megaAuditorName: 'ForgeSiphon',
        megaAuditorCode: 'PW-FORGE-SIPHON',
        severity: sensitiveCols.some((c) => c.isSecret) ? 'P0' : 'P1',
        fusionKind: 'exploit-chain',
        sharedAssets: [
          `file:${edge.serverFile}`,
          `file:${edge.clientFile}`,
          ...(tbl ? [`table:${tbl.name}`] : [])
        ],
        confidence: conf.confidence,
        confidenceScore: conf.confidenceScore,
        verificationBasis: conf.verificationBasis,
        confidenceRationale: `${conf.confidence} (${conf.confidenceScore}/100, ${conf.verificationBasis}): Server component ${edge.serverFile} passes unprojected ORM row prop "${edge.propName}" to client component ${edge.clientFile}.`,
        graphPath: {
          nodeIds: [`file:${edge.serverFile}`, `file:${edge.clientFile}`],
          edgeIds: [`rsc:${edge.serverFile}->${edge.clientFile}`],
          depth: 2,
          structuralSignature: sig
        },
        attackPath: {
          summary: `${edge.serverFile} -> ${edge.clientFile}`,
          stages: [
            {
              role: 'entry',
              label: `Server query in ${edge.serverFile}`,
              detail: `Unprojected row passed via prop "${edge.propName}".`,
              target: edge.serverFile,
              status: 'exposed'
            },
            {
              role: 'sink',
              label: `Client hydration in ${edge.clientFile}`,
              detail:
                sensitiveCols.length > 0
                  ? `Serializes sensitive columns (${sensitiveCols.map((c) => c.name).slice(0, 4).join(', ')}).`
                  : 'Serializes full ORM entity into RSC Flight stream.',
              target: edge.clientFile,
              status: 'exposed'
            }
          ]
        },
        auditorIds: [...new Set(fileFindings.map((f) => f.auditorId).concat('vibe-code-structural'))],
        proprietaryNames: ['ForgeSiphon'],
        findingIds: fileFindings.map((f) => f.id),
        links: buildLinks(edge.serverFile, 'ForgeSiphon', 'Database & API Data Perimeter'),
        impactedFeatures: ['Database & API Data Perimeter'],
        appImpactSummary: `RSC boundary passes unprojected ORM record "${edge.propName}" from ${edge.serverFile} to ${edge.clientFile}, risking silent PII/credential exposure in Flight payloads.`,
        remediationOrder: [
          'Use explicit Prisma select / omit or a dedicated public DTO mapper before passing props to "use client" components.'
        ],
        targetScope: `${edge.serverFile} -> ${edge.clientFile}`
      });
    }
  }

  // 3. Inline Server Action closure leaks (env-secret -> ForgeBreach, db-row/auth-obj -> ForgeSiphon)
  for (let ri = 0; ri < routes.length; ri++) {
    const route = routes[ri]!;
    if (!route.isInlineUseServer || !route.capturedClosureVars?.length) continue;
    const risky = route.capturedClosureVars.filter(
      (v) => v.originKind === 'env-secret' || v.originKind === 'db-row' || v.originKind === 'auth-obj'
    );
    if (risky.length === 0) continue;

    const hasSecret = risky.some((v) => v.originKind === 'env-secret');
    const megaName = hasSecret ? 'ForgeBreach' : 'ForgeSiphon';
    const megaCode = hasSecret ? 'PW-FORGE-BREACH' : 'PW-FORGE-SIPHON';
    const sig = `contract-drift-closure::${route.routeKey}`;
    if (!markSigIfNew(sig)) continue;

    const conf = resolveChainConfidence(76, 'STATIC_PATTERN', {
      fusionKind: 'exploit-chain'
    });
    const fileFindings = getFindingsForFile(route.filePath);

    chains!.push({
      id: `contract-drift-${chains!.length + 1}`,
      chainType: 'contract-drift-rsc-closure-fusion',
      title: `Inline Server Action closure captures ${risky.map((r) => r.originKind).join('/')} in ${route.filePath}`,
      megaAuditorName: megaName,
      megaAuditorCode: megaCode,
      severity: hasSecret ? 'P0' : 'P1',
      fusionKind: 'exploit-chain',
      sharedAssets: [`file:${route.filePath}`, ...risky.map((r) => `closure:${r.name}`)],
      confidence: conf.confidence,
      confidenceScore: conf.confidenceScore,
      verificationBasis: conf.verificationBasis,
      confidenceRationale: `${conf.confidence} (${conf.confidenceScore}/100, ${conf.verificationBasis}): Inline "use server" closure captures outer sensitive binding(s) [${risky.map((r) => r.name).join(', ')}].`,
      auditorIds: [...new Set(fileFindings.map((f) => f.auditorId).concat('supabase-firebase-rules'))],
      proprietaryNames: [megaName],
      findingIds: fileFindings.map((f) => f.id),
      links: buildLinks(route.filePath, megaName, 'Database & API Data Perimeter'),
      impactedFeatures: [hasSecret ? 'Secrets & Environment Security' : 'Database & API Data Perimeter'],
      appImpactSummary: `Inline Server Action in ${route.filePath} captures sensitive outer closure variables that are serialized across the RSC boundary.`,
      remediationOrder: [
        'Move Server Actions to top-level "use server" modules and read secrets/DB rows inside the server action body rather than capturing outer closures.'
      ],
      targetScope: route.filePath
    });
  }

  return chains ?? [];
}
