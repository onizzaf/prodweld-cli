import type {
  AppContextSummary,
  AppContextSummaryV2,
  AuditFinding,
  AuditReport,
  CompoundExploitChainV4,
  CounterfactualFixDiff,
  KeystoneFixRecommendationV2,
  SymbolReachabilityProof,
  SynthesizedAttackPathV4
} from '../types.js';

function sanitizeArrowDelimitedValue(
  raw: string,
  transformSegment: (seg: string, index: number, total: number) => string
): string {
  const trimmed = raw.trim();
  if (!trimmed) return raw;
  const moreMatch = /\s+(\+\s+\d+\s+more)$/i.exec(trimmed);
  const core = moreMatch ? trimmed.slice(0, moreMatch.index).trim() : trimmed;
  const moreSuffix = moreMatch ? ` ${moreMatch[1]}` : '';
  if (!core.includes(' -> ')) {
    const transformed = transformSegment(core, 0, 1);
    return `${transformed}${moreSuffix}`;
  }
  const parts = core.split(' -> ');
  const transformed = parts
    .map((seg, idx) => transformSegment(seg, idx, parts.length))
    .join(' -> ');
  return `${transformed}${moreSuffix}`;
}

function sanitizeSymbolProofWith(
  proof: SymbolReachabilityProof,
  transformSegment: (seg: string) => string,
  transformText: (text: string) => string
): SymbolReachabilityProof {
  return {
    ...proof,
    entryRoutes: proof.entryRoutes.map((r) => sanitizeArrowDelimitedValue(r, (seg) => transformSegment(seg))),
    hopFiles: proof.hopFiles.map((h) => sanitizeArrowDelimitedValue(h, (seg) => transformSegment(seg))),
    rationale: transformText(proof.rationale)
  };
}

function sanitizeGraphPathWith(
  graphPath: SynthesizedAttackPathV4,
  transformSegment: (seg: string) => string,
  transformText: (text: string) => string
): SynthesizedAttackPathV4 {
  return {
    ...graphPath,
    nodeIds: graphPath.nodeIds.map((n) => sanitizeArrowDelimitedValue(n, (seg) => transformSegment(seg))),
    edgeIds: graphPath.edgeIds.map((e) => sanitizeArrowDelimitedValue(e, (seg) => transformSegment(seg))),
    structuralSignature: sanitizeArrowDelimitedValue(graphPath.structuralSignature, (seg) =>
      transformSegment(seg)
    ),
    ...(graphPath.symbolProof
      ? {
          symbolProof: sanitizeSymbolProofWith(graphPath.symbolProof, transformSegment, transformText)
        }
      : {})
  };
}

function sanitizeCounterfactualWith(
  diff: CounterfactualFixDiff,
  transformSegment: (seg: string) => string,
  transformText: (text: string) => string
): CounterfactualFixDiff {
  return {
    ...diff,
    appliedTargets: diff.appliedTargets.map((t) =>
      sanitizeArrowDelimitedValue(t, (seg) => transformSegment(seg))
    ),
    residualEdgeIds: diff.residualEdgeIds.map((e) =>
      sanitizeArrowDelimitedValue(e, (seg) => transformSegment(seg))
    ),
    partiallySeveredChains: diff.partiallySeveredChains.map((c) => ({
      ...c,
      chainTitle: transformText(c.chainTitle),
      megaAuditorName: transformText(c.megaAuditorName),
      residualEdgeIds: c.residualEdgeIds.map((e) =>
        sanitizeArrowDelimitedValue(e, (seg) => transformSegment(seg))
      ),
      ...(c.blockingReason ? { blockingReason: transformText(c.blockingReason) } : {})
    })),
    confidenceNote: transformText(diff.confidenceNote)
  };
}

export interface SanitizePublicReportOptions {
  repoAlias?: string;
  redactPaths?: readonly string[];
  stripScreenshotPaths?: boolean;
}

const WIN_BACKSLASH_USER_HOME_SRC =
  '[A-Za-z]:\\\\[Uu]sers\\\\(?:[^\\\\/\\s"\'`)]+(?:[ \\t]+[^\\\\/\\s"\'`:;,()]+){0,5}(?=\\\\)|[^\\\\/\\s"\'`)]+)';
const WIN_SLASH_USER_HOME_SRC =
  '[A-Za-z]:\\/[Uu]sers\\/(?:[^\\\\/\\s"\'`)]+(?:[ \\t]+[^\\\\/\\s"\'`:;,()]+){0,5}(?=\\/)|[^\\\\/\\s"\'`)]+)';
const POSIX_USER_HOME_SRC =
  '\\/(?:Users|home)\\/(?:[^/\\s"\'`)]+(?:[ \\t]+[^/\\s"\'`:;,()]+){0,5}(?=\\/)|[^/\\s"\'`)]+)';

const GENERIC_USER_HOME_RE = new RegExp(
  `${WIN_BACKSLASH_USER_HOME_SRC}(?:[\\\\/][^\\s"'\\x60)]+)?|${WIN_SLASH_USER_HOME_SRC}(?:\\/[^\\s"'\\x60)]+)?|${POSIX_USER_HOME_SRC}(?:\\/[^\\s"'\\x60)]+)?`,
  'g'
);
const WINDOWS_USER_HOME_PREFIX_RE = new RegExp(
  `^(${WIN_BACKSLASH_USER_HOME_SRC}|${WIN_SLASH_USER_HOME_SRC})`,
  'i'
);
const POSIX_USER_HOME_PREFIX_RE = new RegExp(`^(${POSIX_USER_HOME_SRC})`);

// Dynamically constructed so source files do not embed raw operator/agent config directory tokens.
const HIDDEN_AGENT_DIR_GROUP = '(?:' + 'gem' + 'ini|' + 'clau' + 'de|' + 'co' + 'dex|' + 'cur' + 'sor)';
const ONEDRIVE_TOKEN = 'One' + 'Drive';
const BRAIN_UUID_CORE = 'br' + 'ain[\\\\/][0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}';
const PRIVATE_OPERATOR_SEGMENT_TEST_RE = new RegExp(
  `(?:\\b${ONEDRIVE_TOKEN}\\b|(?:^|[\\\\/])\\.${HIDDEN_AGENT_DIR_GROUP}(?:$|[\\\\/])|\\b${BRAIN_UUID_CORE}\\b)`,
  'i'
);
const STANDALONE_ONEDRIVE_PATH_RE = new RegExp(
  `(^|[\\s"'\\x60(\\[,:;=])(?:[A-Za-z0-9._~:/\\\\-]*[\\\\/])?${ONEDRIVE_TOKEN}(?:(?:[ \\t]+-[ \\t]+[^\\\\/\\s"'\\x60),;\\]]+)?[\\\\/][^\\s"'\\x60),;\\]]*|\\b)`,
  'gi'
);
const STANDALONE_AGENT_CONFIG_DIR_RE = new RegExp(
  `(^|[\\s"'\\x60(\\[,:;=])(?:[A-Za-z0-9._~:/\\\\-]*[\\\\/])?\\.${HIDDEN_AGENT_DIR_GROUP}(?:[\\\\/][^\\s"'\\x60),;\\]]*)?(?=$|[\\s"'\\x60),:;\\]])`,
  'gi'
);
const STANDALONE_BRAIN_UUID_PATH_RE = new RegExp(
  `(^|[\\s"'\\x60(\\[,:;=])(?:[A-Za-z0-9._~:/\\\\-]*[\\\\/])?${BRAIN_UUID_CORE}(?:[\\\\/][^\\s"'\\x60),;\\]]*)?`,
  'gi'
);

// Assemble sensitive token prefixes and PEM markers dynamically so repository secret scans do not self-flag.
const PUBLIC_SECRET_SCRUB_PATTERNS: ReadonlyArray<readonly [RegExp, string]> = [
  [
    new RegExp(
      '-----BEGIN\\s+(?:[A-Z0-9 ]+\\s+)?' +
        'PRIVATE' +
        '\\s+' +
        'KEY-----[\\s\\S]*?(?:-----END\\s+(?:[A-Z0-9 ]+\\s+)?' +
        'PRIVATE' +
        '\\s+' +
        'KEY-----|$)',
      'g'
    ),
    '[REDACTED_KEY]'
  ],
  [
    new RegExp(
      '\\b(?:' +
        'sk' +
        '_live_|' +
        'rk' +
        '_live_|' +
        'whsec' +
        '_|' +
        'sk' +
        '-ant-|' +
        'sk' +
        '-proj-)[0-9A-Za-z._-]{8,}',
      'g'
    ),
    '[REDACTED_SECRET]'
  ],
  [new RegExp('\\b' + 'AI' + 'za[0-9A-Za-z_-]{35}\\b', 'g'), '[REDACTED_SECRET]'],
  [
    new RegExp(
      '\\b(?:' + 'ghp' + '_[0-9A-Za-z]{36}|' + 'github' + '_pat_[0-9A-Za-z_]{20,})\\b',
      'g'
    ),
    '[REDACTED_SECRET]'
  ],
  [new RegExp('\\b' + 'xox' + '[baprs]-[0-9A-Za-z-]{10,}\\b', 'g'), '[REDACTED_SECRET]'],
  [new RegExp('\\b' + 'AK' + 'IA[0-9A-Z]{16}\\b', 'g'), '[REDACTED_SECRET]'],
  [
    new RegExp(
      '\\b' + 'ey' + 'J[0-9A-Za-z_-]{10,}\\.' + 'ey' + 'J[0-9A-Za-z_-]{10,}\\.[0-9A-Za-z_-]{10,}\\b',
      'g'
    ),
    '[REDACTED_JWT]'
  ],
  // Redact URL credentials BEFORE email addresses so user:pass@host never becomes user:[REDACTED_EMAIL]/...
  [/([a-z][a-z0-9+.-]*:\/\/)[^:\s"'`/@]+:[^@\s"'`]+@/gi, '$1[REDACTED_CREDENTIALS]@'],
  [/(?<![A-Za-z0-9._%+-])(?:mailto:)?[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, '[REDACTED_EMAIL]'],
  // Scrub SQL string literals in SQL DDL/DML clauses without disturbing CSP tokens like 'self'
  [
    /(\bVALUES\s*\([^)]*?)'(?:[^'\\]|\\.|'')*'/gi,
    "$1'[REDACTED_SQL_LITERAL]'"
  ],
  [
    /(\bWHERE\s+[A-Za-z0-9_."]+\s*(?:=|!=|<>|LIKE|ILIKE)\s*)'(?:[^'\\]|\\.|'')*'/gi,
    "$1'[REDACTED_SQL_LITERAL]'"
  ]
];

function sanitizeAppContextSummaryValue<T extends AppContextSummary | AppContextSummaryV2>(
  summary: T,
  transformText: (value: string) => string
): T {
  const base: AppContextSummary = {
    authGuards: summary.authGuards.map((g) => ({
      name: transformText(g.name),
      fileCount: g.fileCount
    })),
    globalSecurity: { ...summary.globalSecurity },
    totalRoutes: summary.totalRoutes,
    paymentRoutes: summary.paymentRoutes.map((r) => ({
      method: r.method,
      path: transformText(r.path),
      hasAuthGuard: r.hasAuthGuard
    })),
    dbLayers: summary.dbLayers.map((d) => transformText(d)),
    unguardedSiblingRoutes: summary.unguardedSiblingRoutes.map((r) => ({
      method: r.method,
      path: transformText(r.path),
      isAdminOrSensitive: r.isAdminOrSensitive
    })),
    ...(summary.importEdgeCount !== undefined ? { importEdgeCount: summary.importEdgeCount } : {}),
    ...(summary.importedPackageCount !== undefined
      ? { importedPackageCount: summary.importedPackageCount }
      : {})
  };

  const maybeV2 = summary as Partial<AppContextSummaryV2>;
  if (maybeV2.schemaVersion !== '2.0.0') {
    return base as T;
  }

  const v2: AppContextSummaryV2 = {
    ...base,
    schemaVersion: '2.0.0',
    aliasRuleCount: maybeV2.aliasRuleCount ?? 0,
    middlewareCount: maybeV2.middlewareCount ?? 0,
    matcherBypassCount: maybeV2.matcherBypassCount ?? 0,
    securityTheaterStubCount: maybeV2.securityTheaterStubCount ?? 0,
    schemaTableCount: maybeV2.schemaTableCount ?? 0,
    rlsGapTableCount: maybeV2.rlsGapTableCount ?? 0,
    rscClosureLeakCount: maybeV2.rscClosureLeakCount ?? 0,
    mcpToolCount: maybeV2.mcpToolCount ?? 0,
    toxicAgenticChainCount: maybeV2.toxicAgenticChainCount ?? 0,
    authVerdictCounts: { ...(maybeV2.authVerdictCounts ?? {}) },
    symbolProofCounts: { ...(maybeV2.symbolProofCounts ?? {}) },
    ...(maybeV2.graphStats
      ? {
          graphStats: {
            ...maybeV2.graphStats,
            ...(maybeV2.graphStats.truncationReason !== undefined
              ? { truncationReason: transformText(maybeV2.graphStats.truncationReason) }
              : {})
          }
        }
      : {})
  };
  return v2 as T;
}

function normalizeSlashes(value: string): string {
  return value.replaceAll('\\', '/');
}

function escapeRegExp(literal: string): string {
  return literal.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function buildPrefixRegex(prefix: string): RegExp {
  const clean = prefix.replace(/[\\/]+$/, '');
  const parts = clean.split(/[\\/]+/).map(escapeRegExp);
  return new RegExp(`${parts.join('[\\\\/]+')}(?=$|[\\\\/\\s"'\\x60,:;)]|\\.(?=$|\\s))`, 'gi');
}

function sanitizeString(
  input: string,
  repoAlias: string,
  prefixMatchers: readonly RegExp[]
): string {
  let out = input;

  for (const matcher of prefixMatchers) {
    matcher.lastIndex = 0;
    out = out.replace(matcher, repoAlias);
  }

  // Normalize any trailing backslashes immediately following repoAlias (e.g. repo://target\src\a.ts -> repo://target/src/a.ts)
  const aliasEscaped = escapeRegExp(repoAlias);
  out = out.replace(new RegExp(`${aliasEscaped}([\\\\/][^\\s"'\\x60,:;)]*)`, 'g'), (_m, suffix: string) => {
    const normSuffix = normalizeSlashes(suffix);
    if (PRIVATE_OPERATOR_SEGMENT_TEST_RE.test(normSuffix)) {
      return repoAlias;
    }
    return `${repoAlias}${normSuffix}`;
  });

  // Redact any remaining generic user-home paths while preserving clean relative suffixes where sensible
  GENERIC_USER_HOME_RE.lastIndex = 0;
  out = out.replace(GENERIC_USER_HOME_RE, (matched) => {
    const winMatch = matched.match(WINDOWS_USER_HOME_PREFIX_RE);
    if (winMatch?.[1]) {
      const rest = normalizeSlashes(matched.slice(winMatch[1].length));
      if (!rest || PRIVATE_OPERATOR_SEGMENT_TEST_RE.test(rest)) return repoAlias;
      return `${repoAlias}${rest}`;
    }
    const posixMatch = matched.match(POSIX_USER_HOME_PREFIX_RE);
    if (posixMatch?.[1]) {
      const rest = matched.slice(posixMatch[1].length);
      if (!rest || PRIVATE_OPERATOR_SEGMENT_TEST_RE.test(rest)) return repoAlias;
      return `${repoAlias}${rest}`;
    }
    return repoAlias;
  });

  // Scrub standalone OneDrive, hidden agent config dirs, and brain/<uuid> segments
  STANDALONE_AGENT_CONFIG_DIR_RE.lastIndex = 0;
  out = out.replace(STANDALONE_AGENT_CONFIG_DIR_RE, '$1[REDACTED_PATH]');
  STANDALONE_BRAIN_UUID_PATH_RE.lastIndex = 0;
  out = out.replace(STANDALONE_BRAIN_UUID_PATH_RE, '$1[REDACTED_PATH]');
  STANDALONE_ONEDRIVE_PATH_RE.lastIndex = 0;
  out = out.replace(STANDALONE_ONEDRIVE_PATH_RE, '$1[REDACTED_PATH]');

  // Scrub raw secret prefixes, signed JWTs, and private email addresses
  for (const [pattern, replacement] of PUBLIC_SECRET_SCRUB_PATTERNS) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, replacement);
  }

  return out;
}

function sanitizeFinding(
  finding: AuditFinding,
  repoAlias: string,
  prefixMatchers: readonly RegExp[]
): AuditFinding {
  return {
    ...finding,
    title: sanitizeString(finding.title, repoAlias, prefixMatchers),
    detail: sanitizeString(finding.detail, repoAlias, prefixMatchers),
    evidence: sanitizeString(finding.evidence, repoAlias, prefixMatchers),
    recommendation: sanitizeString(finding.recommendation, repoAlias, prefixMatchers),
    ...(finding.filePath !== undefined
      ? { filePath: sanitizeString(finding.filePath, repoAlias, prefixMatchers) }
      : {}),
    ...(finding.url !== undefined
      ? { url: sanitizeString(finding.url, repoAlias, prefixMatchers) }
      : {}),
    ...(finding.proofBasis !== undefined
      ? { proofBasis: sanitizeString(finding.proofBasis, repoAlias, prefixMatchers) }
      : {}),
    ...(finding.siblingCluster !== undefined
      ? {
          siblingCluster: {
            ...finding.siblingCluster,
            rootCauseKey: sanitizeString(
              finding.siblingCluster.rootCauseKey,
              repoAlias,
              prefixMatchers
            ),
            siblingFiles: finding.siblingCluster.siblingFiles.map((sf) =>
              sanitizeString(sf, repoAlias, prefixMatchers)
            )
          }
        }
      : {})
  };
}

export function sanitizeAuditReportForPublic(
  report: AuditReport,
  opts: SanitizePublicReportOptions = {}
): AuditReport {
  const repoAlias = opts.repoAlias ?? 'repo://target';
  const stripScreenshotPaths = opts.stripScreenshotPaths ?? true;

  const rawPrefixes = [
    ...(opts.redactPaths ?? []),
    ...(report.target.repoPath ? [report.target.repoPath] : [])
  ]
    .map((p) => p.trim())
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);

  const uniquePrefixes = [...new Set(rawPrefixes)];
  const prefixMatchers = uniquePrefixes.map(buildPrefixRegex);

  const sanitizedFindings = report.findings.map((f) =>
    sanitizeFinding(f, repoAlias, prefixMatchers)
  );

  const sanitizedResults = report.results.map((r) => ({
    ...r,
    ...(r.skipReason !== undefined
      ? { skipReason: sanitizeString(r.skipReason, repoAlias, prefixMatchers) }
      : {}),
    findings: r.findings.map((f) => sanitizeFinding(f, repoAlias, prefixMatchers))
  }));

  let sanitizedScreenshots = report.screenshots ? { ...report.screenshots } : undefined;
  if (sanitizedScreenshots && stripScreenshotPaths) {
    delete sanitizedScreenshots.desktopPath;
    delete sanitizedScreenshots.mobilePath;
    if (!sanitizedScreenshots.desktopDataUri && !sanitizedScreenshots.mobileDataUri) {
      sanitizedScreenshots = undefined;
    }
  } else if (sanitizedScreenshots) {
    if (sanitizedScreenshots.desktopPath !== undefined) {
      sanitizedScreenshots.desktopPath = sanitizeString(
        sanitizedScreenshots.desktopPath,
        repoAlias,
        prefixMatchers
      );
    }
    if (sanitizedScreenshots.mobilePath !== undefined) {
      sanitizedScreenshots.mobilePath = sanitizeString(
        sanitizedScreenshots.mobilePath,
        repoAlias,
        prefixMatchers
      );
    }
  }

  const {
    screenshots: _rawScreenshots,
    ephemeralScanHints: _rawEphemeral,
    overturnedFindings: _rawOverturned,
    suppressedFindings: _rawSuppressed,
    adaptiveCalibration: _rawAdaptiveCalibration,
    baseline: _rawBaseline,
    ...reportWithoutScreenshots
  } = report as AuditReport & { ephemeralScanHints?: unknown };

  const sanitizedCompoundChains = report.compoundChains?.map((rawChain) => {
    const chain = rawChain as CompoundExploitChainV4;
    const sanitizeSeg = (s: string) => sanitizeString(s, repoAlias, prefixMatchers);
    return {
      ...chain,
      title: sanitizeSeg(chain.title),
      megaAuditorName: sanitizeSeg(chain.megaAuditorName),
      megaAuditorCode: sanitizeSeg(chain.megaAuditorCode),
      targetScope: sanitizeArrowDelimitedValue(chain.targetScope, (seg) => sanitizeSeg(seg)),
      appImpactSummary: sanitizeSeg(chain.appImpactSummary),
      ...(chain.sharedAssets
        ? {
            sharedAssets: chain.sharedAssets.map((asset) => sanitizeSeg(asset))
          }
        : {}),
      ...(chain.confidenceRationale
        ? { confidenceRationale: sanitizeSeg(chain.confidenceRationale) }
        : {}),
      ...(chain.attackPath
        ? {
            attackPath: {
              summary: sanitizeArrowDelimitedValue(chain.attackPath.summary, (seg) => sanitizeSeg(seg)),
              stages: chain.attackPath.stages.map((st) => ({
                ...st,
                label: sanitizeSeg(st.label),
                detail: sanitizeSeg(st.detail),
                ...(st.target
                  ? { target: sanitizeArrowDelimitedValue(st.target, (seg) => sanitizeSeg(seg)) }
                  : {})
              }))
            }
          }
        : {}),
      ...(chain.graphPath
        ? { graphPath: sanitizeGraphPathWith(chain.graphPath, sanitizeSeg, sanitizeSeg) }
        : {}),
      ...(chain.symbolReachability
        ? {
            symbolReachability: sanitizeSymbolProofWith(
              chain.symbolReachability,
              sanitizeSeg,
              sanitizeSeg
            )
          }
        : {}),
      ...(chain.cuttableNodeIds
        ? {
            cuttableNodeIds: chain.cuttableNodeIds.map((id) =>
              sanitizeArrowDelimitedValue(id, (seg) => sanitizeSeg(seg))
            )
          }
        : {}),
      remediationOrder: chain.remediationOrder.map((step) => sanitizeSeg(step)),
      links: chain.links.map((link) => ({
        ...link,
        target: sanitizeArrowDelimitedValue(link.target, (seg) => sanitizeSeg(seg))
      })),
      ...(chain.liveProof
        ? {
            liveProof: {
              ...chain.liveProof,
              probeUrl: sanitizeSeg(chain.liveProof.probeUrl),
              summary: sanitizeSeg(chain.liveProof.summary)
            }
          }
        : {})
    };
  });

  const sanitizedKeystoneFixes = report.keystoneFixes?.map((rawFix) => {
    const fix = rawFix as Partial<KeystoneFixRecommendationV2> & typeof rawFix;
    const sanitizeSeg = (s: string) => sanitizeString(s, repoAlias, prefixMatchers);
    return {
      ...fix,
      target: sanitizeArrowDelimitedValue(fix.target, (seg) => sanitizeSeg(seg)),
      ...(typeof fix.nodeId === 'string'
        ? { nodeId: sanitizeArrowDelimitedValue(fix.nodeId, (seg) => sanitizeSeg(seg)) }
        : {}),
      chainNames: fix.chainNames.map((n) => sanitizeSeg(n)),
      summary: sanitizeSeg(fix.summary),
      ...(fix.chainBreakerRecipe
        ? {
            chainBreakerRecipe: {
              actionTitle: sanitizeSeg(fix.chainBreakerRecipe.actionTitle),
              steps: fix.chainBreakerRecipe.steps.map((s) => sanitizeSeg(s)),
              agentPrompt: sanitizeSeg(fix.chainBreakerRecipe.agentPrompt),
              regressionAssertion: sanitizeSeg(fix.chainBreakerRecipe.regressionAssertion)
            }
          }
        : {})
    };
  });

  const sanitizedCounterfactualSummary = (
    report as AuditReport & { counterfactualSummary?: CounterfactualFixDiff }
  ).counterfactualSummary
    ? sanitizeCounterfactualWith(
        (report as AuditReport & { counterfactualSummary?: CounterfactualFixDiff })
          .counterfactualSummary!,
        (s) => sanitizeString(s, repoAlias, prefixMatchers),
        (s) => sanitizeString(s, repoAlias, prefixMatchers)
      )
    : undefined;

  const sanitizedFeatureImpacts = report.featureImpacts?.map((impact) => ({
    ...impact,
    impactNote: sanitizeString(impact.impactNote, repoAlias, prefixMatchers)
  }));

  const sanitizedAppContextSummary = report.appContextSummary
    ? sanitizeAppContextSummaryValue(report.appContextSummary, (s) =>
        sanitizeString(s, repoAlias, prefixMatchers)
      )
    : undefined;

  const sanitizedArcContextV2Summary = report.arccontextV2Summary
    ? sanitizeAppContextSummaryValue(report.arccontextV2Summary, (s) =>
        sanitizeString(s, repoAlias, prefixMatchers)
      )
    : undefined;

  const sanitizedSurfaceProfile = report.surfaceProfile
    ? {
        ...report.surfaceProfile,
        paymentEvidence: report.surfaceProfile.paymentEvidence.map((e) =>
          sanitizeString(e, repoAlias, prefixMatchers)
        ),
        authEvidence: report.surfaceProfile.authEvidence.map((e) =>
          sanitizeString(e, repoAlias, prefixMatchers)
        ),
        cookiesTrackingEvidence: report.surfaceProfile.cookiesTrackingEvidence.map((e) =>
          sanitizeString(e, repoAlias, prefixMatchers)
        ),
        piiEvidence: report.surfaceProfile.piiEvidence.map((e) =>
          sanitizeString(e, repoAlias, prefixMatchers)
        )
      }
    : undefined;

  const sanitizedEdgeFingerprint = report.edgeFingerprint
    ? {
        ...report.edgeFingerprint,
        evidenceHeaders: report.edgeFingerprint.evidenceHeaders.map((h) =>
          sanitizeString(h, repoAlias, prefixMatchers)
        ),
        wafPassiveSummary: sanitizeString(
          report.edgeFingerprint.wafPassiveSummary,
          repoAlias,
          prefixMatchers
        ),
        stack: report.edgeFingerprint.stack.map((item) => ({
          ...item,
          displayLabel: sanitizeString(item.displayLabel, repoAlias, prefixMatchers)
        }))
      }
    : undefined;

  const sanitizedAiCrawlerMatrix = report.aiCrawlerMatrix
    ? {
        ...report.aiCrawlerMatrix,
        ...(report.aiCrawlerMatrix.robotsUrl !== undefined
          ? { robotsUrl: sanitizeString(report.aiCrawlerMatrix.robotsUrl, repoAlias, prefixMatchers) }
          : {}),
        contentSignals: {
          ...report.aiCrawlerMatrix.contentSignals,
          raw: report.aiCrawlerMatrix.contentSignals.raw.map((r) =>
            sanitizeString(r, repoAlias, prefixMatchers)
          )
        },
        bots: report.aiCrawlerMatrix.bots.map((b) => ({
          ...b,
          note: sanitizeString(b.note, repoAlias, prefixMatchers),
          ...(b.matchedRule !== null
            ? { matchedRule: sanitizeString(b.matchedRule, repoAlias, prefixMatchers) }
            : { matchedRule: null })
        }))
      }
    : undefined;

  const sanitizedScopeCoverage = report.scopeCoverage
    ? {
        ...report.scopeCoverage,
        ...(report.scopeCoverage.bannerTitle !== undefined
          ? { bannerTitle: sanitizeString(report.scopeCoverage.bannerTitle, repoAlias, prefixMatchers) }
          : {}),
        disclosureNote: sanitizeString(report.scopeCoverage.disclosureNote, repoAlias, prefixMatchers)
      }
    : undefined;

  const sanitizedDiagnosticWarnings = Array.isArray(report.diagnosticWarnings)
    ? report.diagnosticWarnings
        .filter((w): w is NonNullable<typeof w> => Boolean(w && typeof w === 'object'))
        .map((w) => ({
          ...w,
          ruleId: typeof w.ruleId === 'string' ? sanitizeString(w.ruleId, repoAlias, prefixMatchers) : '',
          ...(typeof w.surfaceSignal === 'string'
            ? { surfaceSignal: sanitizeString(w.surfaceSignal, repoAlias, prefixMatchers) }
            : {}),
          message: typeof w.message === 'string' ? sanitizeString(w.message, repoAlias, prefixMatchers) : '',
          guidance: typeof w.guidance === 'string' ? sanitizeString(w.guidance, repoAlias, prefixMatchers) : ''
        }))
    : undefined;

  const sanitizedCoverageWarnings = Array.isArray(report.coverageWarnings)
    ? report.coverageWarnings
        .filter((w): w is NonNullable<typeof w> => Boolean(w && typeof w === 'object'))
        .map((w) => ({
          ...w,
          message: typeof w.message === 'string' ? sanitizeString(w.message, repoAlias, prefixMatchers) : '',
          details: Array.isArray(w.details)
            ? w.details
                .filter((d): d is string => typeof d === 'string')
                .map((d) => sanitizeString(d, repoAlias, prefixMatchers))
            : []
        }))
    : undefined;

  const sanitizedCoverageGaps = Array.isArray(report.coverageGaps)
    ? report.coverageGaps
        .filter((g): g is NonNullable<typeof g> => Boolean(g && typeof g === 'object'))
        .map((g) => ({
          ...g,
          stack: typeof g.stack === 'string' ? sanitizeString(g.stack, repoAlias, prefixMatchers) : '',
          evidence:
            typeof g.evidence === 'string'
              ? sanitizeString(g.evidence, repoAlias, prefixMatchers)
              : '',
          recommendation:
            typeof g.recommendation === 'string'
              ? sanitizeString(g.recommendation, repoAlias, prefixMatchers)
              : '',
          matchedAuditors: Array.isArray(g.matchedAuditors)
            ? g.matchedAuditors
                .filter((id): id is string => typeof id === 'string')
                .map((id) => sanitizeString(id, repoAlias, prefixMatchers))
            : []
        }))
    : undefined;

  const sanitizeUnknownRecord = (value: unknown): unknown => {
    if (typeof value === 'string') return sanitizeString(value, repoAlias, prefixMatchers);
    if (Array.isArray(value)) return value.map(sanitizeUnknownRecord);
    if (value && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = sanitizeUnknownRecord(v);
      }
      return out;
    }
    return value;
  };

  const sanitizedRuntimeMitigation =
    report.runtimeMitigation && typeof report.runtimeMitigation === 'object'
      ? (sanitizeUnknownRecord(report.runtimeMitigation) as typeof report.runtimeMitigation)
      : undefined;

  return {
    ...reportWithoutScreenshots,
    target: {
      ...report.target,
      label: sanitizeString(report.target.label, repoAlias, prefixMatchers),
      ...(report.target.repoPath !== undefined
        ? { repoPath: sanitizeString(report.target.repoPath, repoAlias, prefixMatchers) }
        : {}),
      ...(report.target.staticDir !== undefined
        ? { staticDir: sanitizeString(report.target.staticDir, repoAlias, prefixMatchers) }
        : {}),
      ...(report.target.url !== undefined
        ? { url: sanitizeString(report.target.url, repoAlias, prefixMatchers) }
        : {})
    },
    bugClassCoverage: report.bugClassCoverage.map((entry) => ({ ...entry })),
    results: sanitizedResults,
    findings: sanitizedFindings,
    ...(sanitizedCompoundChains ? { compoundChains: sanitizedCompoundChains } : {}),
    ...(sanitizedFeatureImpacts ? { featureImpacts: sanitizedFeatureImpacts } : {}),
    ...(sanitizedKeystoneFixes ? { keystoneFixes: sanitizedKeystoneFixes } : {}),
    ...(sanitizedCounterfactualSummary ? { counterfactualSummary: sanitizedCounterfactualSummary } : {}),
    ...(sanitizedAppContextSummary ? { appContextSummary: sanitizedAppContextSummary } : {}),
    ...(sanitizedArcContextV2Summary ? { arccontextV2Summary: sanitizedArcContextV2Summary } : {}),
    ...(sanitizedSurfaceProfile ? { surfaceProfile: sanitizedSurfaceProfile } : {}),
    ...(sanitizedEdgeFingerprint ? { edgeFingerprint: sanitizedEdgeFingerprint } : {}),
    ...(sanitizedAiCrawlerMatrix ? { aiCrawlerMatrix: sanitizedAiCrawlerMatrix } : {}),
    ...(sanitizedScopeCoverage ? { scopeCoverage: sanitizedScopeCoverage } : {}),
    ...(sanitizedCoverageGaps ? { coverageGaps: sanitizedCoverageGaps } : {}),
    ...(sanitizedRuntimeMitigation ? { runtimeMitigation: sanitizedRuntimeMitigation } : {}),
    ...(sanitizedDiagnosticWarnings ? { diagnosticWarnings: sanitizedDiagnosticWarnings } : {}),
    ...(sanitizedCoverageWarnings ? { coverageWarnings: sanitizedCoverageWarnings } : {}),
    ...(sanitizedScreenshots ? { screenshots: sanitizedScreenshots } : {})
  };
}

export const sanitizeReportForPublic = sanitizeAuditReportForPublic;

export interface ProprietaryComponentRef {
  code: string;
  label: string;
}

export const PRODWELD_TOOL_NAMES = {
  core: { name: 'ArcCore', code: 'PW-CORE' },
  gate: { name: 'WeldGate', code: 'PW-GATE' },
  zeroSkipGuard: { name: 'Zero-Skip Guard', code: 'PW-ZSG' },
  diff: { name: 'WeldDiff', code: 'PW-DIFF' },
  loop: { name: 'WeldLoop', code: 'PW-LOOP' },
  sweep: { name: 'WeldSweep', code: 'PW-LOOP-SWEEP' },
  fix: { name: 'WeldFix', code: 'PW-LOOP-FIX' },
  patch: { name: 'WeldPatch', code: 'PW-LOOP-PATCH' },
  scout: { name: 'WeldScout', code: 'PW-LOOP-SCOUT' },
  watch: { name: 'WeldWatch', code: 'PW-LOOP-WATCH' },
  ratchet: { name: 'WeldRatchet', code: 'PW-LOOP-RATCHET' },
  hunt: { name: 'WeldHunt', code: 'PW-HUNT' },
  shield: { name: 'WeldShield', code: 'PW-SHIELD' },
  bench: { name: 'WeldBench', code: 'PW-BENCH' },
  a11y: { name: 'WeldA11y', code: 'PW-A11Y' },
  supply: { name: 'WeldSupply', code: 'PW-SUPPLY' },
  sast: { name: 'WeldSAST', code: 'PW-SAST' },
  flow: { name: 'WeldFlow', code: 'PW-FLOW' },
  edge: { name: 'WeldEdge', code: 'PW-EDGE' },
  crawl: { name: 'WeldCrawl', code: 'PW-CRAWL' },
  domain: { name: 'WeldDomain', code: 'PW-DOMAIN' },
  xray: { name: 'WeldXRay', code: 'PW-XRAY' },
  mcp: { name: 'WeldMCP', code: 'PW-MCP' },
  history: { name: 'WeldHistory', code: 'PW-HISTORY' },
  interact: { name: 'WeldInteract', code: 'PW-INTERACT' },
  manifest: { name: 'WeldManifest', code: 'PW-MANIFEST' },
  canary: { name: 'WeldCanary', code: 'PW-CANARY' },
  chaos: { name: 'WeldChaos', code: 'PW-CHAOS' },
  chain: { name: 'WeldChain', code: 'PW-CHAIN' }
} as const;

export const PRODWELD_COMPONENT_TAXONOMY: Record<string, ProprietaryComponentRef> = {
  aiService: { code: 'PW-AI-SVC', label: 'Server-Side AI Generation Service' },
  apiEdge: { code: 'PW-API-EDGE', label: 'Server / API Route Handler' },
  authGateway: { code: 'PW-AUTH-GW', label: 'Auth & Session Gateway' },
  paymentHook: { code: 'PW-PAY-HOOK', label: 'Payment & Webhook Handler' },
  dbRules: { code: 'PW-DB-RULES', label: 'Database Access & Rule Policy' },
  vcsHygiene: { code: 'PW-VCS-HYGIENE', label: 'Repository Secret-Boundary Config' },
  qaHarness: { code: 'PW-QA-HARNESS', label: 'Internal Browser / Visual QA Harness' },
  webShell: { code: 'PW-WEB-SHELL', label: 'Public Web Entry Shell' },
  geoManifest: { code: 'PW-GEO-MANIFEST', label: 'Public AI-Discovery Manifest' },
  ciGate: { code: 'PW-CI-GATE', label: 'Automated CI Workflow Gate' },
  envVault: { code: 'PW-ENV-VAULT', label: 'Environment & Secret Config' },
  appModule: { code: 'PW-APP-MOD', label: 'Application Module' }
};

/**
 * WeldShield (PW-SHIELD): Maps an internal repository file path to a standardized
 * proprietary PW-* component code and public-safe label without leaking filenames.
 */
export function mapPathToProprietaryComponent(filePath: string): ProprietaryComponentRef {
  const norm = normalizeSlashes(filePath).trim().toLowerCase();
  const base = norm.split('/').pop() ?? norm;

  if (base === '.gitignore') {
    return PRODWELD_COMPONENT_TAXONOMY.vcsHygiene!;
  }
  if (base === '.env' || base.startsWith('.env.')) {
    return PRODWELD_COMPONENT_TAXONOMY.envVault!;
  }
  if (norm.includes('.github/workflows/') && (base.endsWith('.yml') || base.endsWith('.yaml'))) {
    return PRODWELD_COMPONENT_TAXONOMY.ciGate!;
  }
  if (base === 'llms.txt' || base === 'robots.txt' || base === 'sitemap.xml') {
    return PRODWELD_COMPONENT_TAXONOMY.geoManifest!;
  }
  if (base === 'index.html') {
    return PRODWELD_COMPONENT_TAXONOMY.webShell!;
  }
  if (/(?:firestore\.rules|storage\.rules|\.sql$)/.test(norm)) {
    return PRODWELD_COMPONENT_TAXONOMY.dbRules!;
  }
  if (/(?:stripe|webhook|billing|checkout|payment)/.test(norm)) {
    return PRODWELD_COMPONENT_TAXONOMY.paymentHook!;
  }
  if (/(?:auth|session|login|signup|oauth|jwt)/.test(norm)) {
    return PRODWELD_COMPONENT_TAXONOMY.authGateway!;
  }
  if (/(?:^|\/)(?:scripts|__tests__|tests?)\//.test(norm) || /(?:audit|visual|browser|e2e|playwright|spec|harness)/.test(base)) {
    return PRODWELD_COMPONENT_TAXONOMY.qaHarness!;
  }
  if (/(?:openai|anthropic|gemini|llm|prompt|ai|model|gen(?:erator)?)/.test(norm) && /(?:server|api|services?|functions?|backend)/.test(norm)) {
    return PRODWELD_COMPONENT_TAXONOMY.aiService!;
  }
  if (/(?:^|\/)(?:server|api|routes?|functions?|middleware|controllers?)\//.test(norm)) {
    return PRODWELD_COMPONENT_TAXONOMY.apiEdge!;
  }
  return PRODWELD_COMPONENT_TAXONOMY.appModule!;
}

export interface WeldShieldTextSanitizeOptions {
  repoAlias?: string;
  redactPaths?: readonly string[];
  rewriteToolNames?: boolean;
}

export interface WeldShieldPublicTransformOptions extends SanitizePublicReportOptions {
  /** Replace raw filePath values with deterministic PW-* component codes. Default true. */
  anonymizeFilePaths?: boolean;
  /** Rewrite underlying tool/library/flag mentions into ProdWeld proprietary names. Default true. */
  rewriteToolNames?: boolean;
}

const TOOL_NAME_REWRITES: ReadonlyArray<readonly [RegExp, string]> = [
  [/(?<![A-Za-z0-9_])--online\b/gi, PRODWELD_TOOL_NAMES.supply.name],
  [/(?<![A-Za-z0-9_])--semgrep\b/gi, PRODWELD_TOOL_NAMES.sast.name],
  [/\baxe-core\b|\baxe\.run\b/gi, PRODWELD_TOOL_NAMES.a11y.name],
  [/\bnpm\s+audit\b/gi, PRODWELD_TOOL_NAMES.supply.name],
  [/\bsemgrep\b/gi, PRODWELD_TOOL_NAMES.sast.name],
  [/\bplaywright\b/gi, PRODWELD_TOOL_NAMES.flow.name],
  [/\bchromium\b/gi, PRODWELD_TOOL_NAMES.core.name],
  [/\bantigravity\b/gi, PRODWELD_TOOL_NAMES.core.name],
  [/\bvitest\b/gi, PRODWELD_TOOL_NAMES.bench.name],
  [/\bsmokeFlows\b/gi, PRODWELD_TOOL_NAMES.flow.name],
  [/\bauth-flows\b/gi, PRODWELD_TOOL_NAMES.flow.name]
];

export interface AuditorProprietaryMeta {
  name: string;
  plainLabel: string;
  code: string;
  scope: 'repo' | 'url';
  rationale: string;
}

export const RETIRED_AUDITOR_ALIASES: Readonly<Record<string, string>> = {
  'billing-webhook-replay': 'stripe-auth',
  'oauth-session-security': 'auth-crypto',
  'graphql-trpc-security': 'api-framework-security',
  'host-header-rebinding': 'api-abuse-cors',
  'js-sandbox-template': 'injection-and-upload',
  'file-parsing-prototype': 'injection-and-upload',
  'iac-cloud-exposure': 'infra-config',
  'supply-chain-hygiene': 'dependencies',
  'deprecated-permissions-policy': 'deprecated-web-features',
  'postmessage-origin': 'hygiene',
  'test-env-isolation': 'false-green',
  'auditor-mutation-guard': 'false-green',
  'hash-router-query': 'vibe-code-structural',
  'disabled-button-a11y': 'vibe-code-structural',
  'crlf-hash-drift': 'edge-cache-and-resilience'
};

export function resolveCanonicalAuditorId(auditorId: string): string {
  return RETIRED_AUDITOR_ALIASES[auditorId] ?? auditorId;
}

export const AUDITOR_PROPRIETARY_REGISTRY: Record<string, AuditorProprietaryMeta> = {
  secrets: {
    name: 'ArcVault',
    plainLabel: 'Secrets',
    code: 'PW-VAULT',
    scope: 'repo',
    rationale: 'Guards the credential vault — catches leaked secrets, .env files, client-bundled keys, and git-history exposures.'
  },
  'supabase-firebase-rules': {
    name: 'ArcFence',
    plainLabel: 'Supabase RLS',
    code: 'PW-FENCE',
    scope: 'repo',
    rationale: 'Enforces tenant perimeter fences across Supabase RLS, public storage buckets, Firestore rules, and Server Actions.'
  },
  'stripe-auth': {
    name: 'ArcMint',
    plainLabel: 'Stripe Billing',
    code: 'PW-MINT',
    scope: 'repo',
    rationale: 'Protects where revenue is minted — verifies Stripe checkout pricing, webhook signatures, raw-body verification, replay tolerance, payment_status, subscription lifecycle sync, portal IDOR, and idempotency.'
  },
  'auth-crypto': {
    name: 'ArcCipher',
    plainLabel: 'Auth & Sessions',
    code: 'PW-CIPHER',
    scope: 'repo',
    rationale: 'Checks authentication and cryptographic primitives — flags unverified JWT decoding, weak password hashing, Web Storage tokens, non-constant-time comparisons, OAuth state/PKCE gaps, and insecure session cookies.'
  },
  'api-abuse-cors': {
    name: 'ArcThrottle',
    plainLabel: 'API Abuse & CORS',
    code: 'PW-THROTTLE',
    scope: 'repo',
    rationale: 'Controls abuse, host integrity, and runaway spend — catches wildcard CORS, browser LLM calls, missing rate limits, IDOR-prone mutations, untrusted Host headers, and DNS-rebinding-prone local servers.'
  },
  'api-framework-security': {
    name: 'ArcConduit',
    plainLabel: 'API & GraphQL',
    code: 'PW-CONDUIT',
    scope: 'repo',
    rationale: 'Guards backend request conduits — detects shell command injection, path traversal, GraphQL CSRF/batching/introspection/auth gaps, and unprotected tRPC/cron routes.'
  },
  'injection-and-upload': {
    name: 'ArcCrucible',
    plainLabel: 'Injection & Uploads',
    code: 'PW-CRUCIBLE',
    scope: 'repo',
    rationale: 'Tests untrusted input under heat — detects raw SQL interpolation, SSRF, open redirects, ORM mass assignment, unsafe uploads, vm2/SSTI sandbox escapes, Zip-Slip, prototype pollution, XXE, and ReDoS.'
  },
  'llm-agent-security': {
    name: 'ArcGovernor',
    plainLabel: 'AI Agent Security',
    code: 'PW-GOVERNOR',
    scope: 'repo',
    rationale: 'Governs AI agent execution — enforces token caps, RAG tenant isolation, and safe tool-call execution.'
  },
  'python-backend': {
    name: 'ArcPyre',
    plainLabel: 'Python Backend',
    code: 'PW-PYRE',
    scope: 'repo',
    rationale: 'Forge-inspired nod to Python (Py-) AI backends — checks FastAPI/Flask/Django CORS, debug mode, code-injection sinks, and unpinned deps.'
  },
  hygiene: {
    name: 'ArcSlag',
    plainLabel: 'Code Hygiene & XSS',
    code: 'PW-SLAG',
    scope: 'repo',
    rationale: 'Catches XSS sinks, unsafe external links, AI scaffold leftovers, missing .gitignore, and unvalidated postMessage/BroadcastChannel origin handlers.'
  },
  'false-green': {
    name: 'ArcPlumb',
    plainLabel: 'Test & CI Integrity',
    code: 'PW-PLUMB',
    scope: 'repo',
    rationale: 'A plumb line proves work is truly straight — exposes fake-green assertions, skipped test suites, masked CI failures, build-env test leakage, and unverified auditor mutation suites.'
  },
  dependencies: {
    name: 'WeldSupply',
    plainLabel: 'Dependencies & Supply Chain',
    code: 'PW-SUPPLY',
    scope: 'repo',
    rationale: 'Guards supply-chain materials — lockfiles, pinned versions, CI gates, live CVE advisories, risky install lifecycle scripts, unpinned git/URL deps, and hallucinated packages.'
  },
  semgrep: {
    name: 'WeldSAST',
    plainLabel: 'Static Security Rules',
    code: 'PW-SAST',
    scope: 'repo',
    rationale: 'Retains the established opt-in static security rule adapter brand without exposing underlying third-party CLI names.'
  },
  'infra-config': {
    name: 'ArcChassis',
    plainLabel: 'Infra & Cloud IaC',
    code: 'PW-CHASSIS',
    scope: 'repo',
    rationale: 'Inspects the runtime and cloud chassis — Dockerfiles, Next.js/Vite/Edge configs, destructive SQL files, and Terraform/Kubernetes/CloudFormation public exposure or wildcard IAM.'
  },
  'db-migration-safety': {
    name: 'ArcSeam',
    plainLabel: 'DB Migrations',
    code: 'PW-SEAM',
    scope: 'repo',
    rationale: 'Checks database migration seams under pressure — catches lock-heavy DDL, destructive column/schema drops, CI resets, and backup/TLS gaps.'
  },
  'runtime-errors': {
    name: 'WeldPulse',
    plainLabel: 'Runtime Errors',
    code: 'PW-PULSE',
    scope: 'url',
    rationale: 'Monitors the live app pulse — catches console errors, uncaught runtime exceptions, failed network requests, and broken images.'
  },
  responsive: {
    name: 'WeldGauge',
    plainLabel: 'Responsive Layout',
    code: 'PW-GAUGE',
    scope: 'url',
    rationale: 'A weld gauge verifies physical tolerances — checks Desktop/Tablet/Mobile overflow and 44px mobile tap-target floors.'
  },
  a11y: {
    name: 'WeldA11y',
    plainLabel: 'Accessibility',
    code: 'PW-A11Y',
    scope: 'url',
    rationale: 'Retains the established live WCAG 2.2 AA accessibility and color-contrast verification brand.'
  },
  'security-perf': {
    name: 'WeldEdge',
    plainLabel: 'Security Headers & Performance',
    code: 'PW-EDGE',
    scope: 'url',
    rationale: 'Retains the established live HTTP edge brand — CSP strength, HSTS, cookie flags, SEO meta, oversized assets, and Core Web Vitals.'
  },
  'launch-exposure': {
    name: 'WeldSeal',
    plainLabel: 'Launch Exposure',
    code: 'PW-SEAL',
    scope: 'url',
    rationale: 'Verifies the production hull is sealed — catches exposed .env/.git/source maps, robots blocks, missing OG tags, and missing llms.txt.'
  },
  'auth-flows': {
    name: 'WeldFlow',
    plainLabel: 'Auth & User Flows',
    code: 'PW-FLOW',
    scope: 'url',
    rationale: 'Retains the established brand for live authenticated multi-step user journeys and smoke flows.'
  },
  'domain-email-auth': {
    name: 'WeldDomain',
    plainLabel: 'Domain & Email Auth',
    code: 'PW-DOMAIN',
    scope: 'url',
    rationale: 'Retains the established brand for live mixed-content, SPF/DMARC email auth, and TLS certificate expiry inspection.'
  },
  'live-bundle-api-probe': {
    name: 'WeldXRay',
    plainLabel: 'Live Bundle & API Probe',
    code: 'PW-XRAY',
    scope: 'url',
    rationale: 'Retains the established weld-inspection metaphor — sees inside live shipped JS bundles, CORS origin reflection, and open API/admin routes.'
  },
  'payment-readiness': {
    name: 'ArcCharter',
    plainLabel: 'Payment Readiness',
    code: 'PW-CHARTER',
    scope: 'url',
    rationale: 'Verifies the commercial charter before live payments — checks /terms & /privacy pages, refund disclosure, checkout CSP/Permissions-Policy, and public embed CORP headers.'
  },
  'interaction-resilience': {
    name: 'WeldInteract',
    plainLabel: 'Interaction & Resilience',
    code: 'PW-INTERACT',
    scope: 'url',
    rationale: 'Tests live interactions under load — catches dead or cosmetic-only controls, guest DOM secret/PII leaks, keyboard/live-region gaps, double-click/history crashes, and opt-in CPU/heap regressions.'
  },
  'artifact-sync': {
    name: 'WeldManifest',
    plainLabel: 'Public Manifests',
    code: 'PW-MANIFEST',
    scope: 'repo',
    rationale: 'Keeps public discovery manifests synchronized — flags robots.txt/sitemap.xml mismatches, unlisted or dead public HTML routes, and expired or broken RFC 9116 security.txt directives.'
  },
  'deprecated-web-features': {
    name: 'ArcLegacy',
    plainLabel: 'Deprecated Web Features',
    code: 'PW-LEGACY',
    scope: 'repo',
    rationale: 'Maintains web-platform currency — catches deprecated HTTP headers, obsolete CSP/Permissions-Policy directives, and removed browser APIs against the shared deprecation registry.'
  },
  'invariant-fuzzer': {
    name: 'WeldChaos',
    plainLabel: 'Invariant Fuzzing',
    code: 'PW-CHAOS',
    scope: 'url',
    rationale: 'Opt-in seeded live-browser invariant fuzzer — exercises malformed params, prototype/redirect probes, history churn, transient fault injection, and CPU throttling to expose crashes, CSP violations, unexpected 3rd-party requests, and resource leaks.'
  },
  'pwa-service-worker': {
    name: 'WeldPWA',
    plainLabel: 'PWA & Service Workers',
    code: 'PW-PWA',
    scope: 'repo',
    rationale: 'Guards offline shell boundaries — catches Service Workers caching sensitive /api/ or tokenized URLs, incomplete Web App Manifests, and missing mobile viewport meta tags.'
  },
  'desktop-companion-security': {
    name: 'ArcDesktop',
    plainLabel: 'Desktop Security',
    code: 'PW-DESKTOP',
    scope: 'repo',
    rationale: 'Hardens local desktop companions — flags insecure Electron webPreferences, unvalidated IPC/shell handlers, Tauri CSP disables, non-loopback binds, and unguarded local HTTP API servers.'
  },
  'websocket-security': {
    name: 'ArcSocket',
    plainLabel: 'WebSocket Security',
    code: 'PW-SOCKET',
    scope: 'repo',
    rationale: 'Secures realtime WebSocket and Socket.IO servers — resolves aliased imports to enforce origin validation, connection authentication, and payload size limits.'
  },
  'edge-cache-and-resilience': {
    name: 'ArcBuffer',
    plainLabel: 'Edge Cache & Resilience',
    code: 'PW-BUFFER',
    scope: 'repo',
    rationale: 'Protects edge caching, cross-OS hash determinism, and resilience boundaries — flags public Cache-Control headers on auth-aware routes, server/edge fetch() calls lacking timeouts, CSV formula injection, and CRLF manifest hash drift.'
  },
  'media-export-pipeline': {
    name: 'WeldMedia',
    plainLabel: 'Media & PDF Export',
    code: 'PW-MEDIA',
    scope: 'repo',
    rationale: 'Hardens media and PDF document-export pipelines against command interpolation, unbounded subprocess spawns, unclosed browser/stream handles, and unverified PDF exports.'
  },
  'browser-extension-security': {
    name: 'ArcChrome',
    plainLabel: 'Browser Extensions',
    code: 'PW-EXT',
    scope: 'repo',
    rationale: 'Audits Chrome/WebExtension manifests (MV2/MV3) and content scripts for overbroad host permissions, wildcard externally_connectable rules, weak CSP, and unsafe DOM sinks.'
  },
  'rich-media-canvas': {
    name: 'WeldCanvas',
    plainLabel: 'Rich Media & Canvas',
    code: 'PW-CANVAS',
    scope: 'url',
    rationale: 'Verifies live video captions, muted autoplay, prefers-reduced-motion guards, and accessible names on non-decorative canvas and SVG graphics.'
  },
  'privacy-consent': {
    name: 'WeldConsent',
    plainLabel: 'Privacy & Consent',
    code: 'PW-CONSENT',
    scope: 'url',
    rationale: 'Catches pre-consent third-party trackers, PII or credentials leaked in URL query strings, and uncloseable full-screen modal/cookie traps.'
  },
  'github-actions-security': {
    name: 'ArcPipeline',
    plainLabel: 'GitHub Actions CI',
    code: 'PW-PIPE',
    scope: 'repo',
    rationale: 'Audits .github/workflows YAML pipelines for unpinned third-party action tags, missing/write-all permissions blocks, and untrusted ${{ github.event.* }} script injection.'
  },
  'vibe-code-structural': {
    name: 'ArcFrame',
    plainLabel: 'App Architecture & UI',
    code: 'PW-FRAME',
    scope: 'repo',
    rationale: 'Detects structural and UI failures — ORM N+1 query loops, non-atomic balance races, missing financial idempotency, React SSR/useEffect races, hash-router query drops, unstyled disabled buttons, and modern framework footguns.'
  }
};

const AUDITOR_ID_PROPRIETARY_MAP: Record<string, string> = Object.fromEntries(
  Object.entries(AUDITOR_PROPRIETARY_REGISTRY).map(([id, meta]) => [id, meta.name])
);

export function getAuditorProprietaryMeta(auditorId: string): AuditorProprietaryMeta | undefined {
  return AUDITOR_PROPRIETARY_REGISTRY[resolveCanonicalAuditorId(auditorId)];
}

export function getPlainAuditorLabel(auditorId: string): string {
  const meta = getAuditorProprietaryMeta(auditorId);
  if (meta) return meta.plainLabel;
  return sanitizeTextForWeldShield(auditorId);
}

export interface SubsystemProprietaryMeta {
  name: string;
  code: string;
  role: string;
  rationale: string;
}

export const SUBSYSTEM_PROPRIETARY_REGISTRY: Record<string, SubsystemProprietaryMeta> = {
  'weld-relay': {
    name: 'WeldRelay',
    code: 'PW-RELAY',
    role: 'Cross-repo audit-exchange bus, gap & false-positive feedback queue',
    rationale: 'Relays sanitized findings, rule-gap proposals, and false-positive reports cleanly across repositories.'
  },
  'weld-quarry': {
    name: 'WeldQuarry',
    code: 'PW-QUARRY',
    role: 'Public OSS bug-pattern miner & corpus harvester',
    rationale: 'Quarries real-world security and reliability fixes from public repositories to seed new audit rules.'
  },
  'arc-beacon': {
    name: 'ArcBeacon',
    code: 'PW-BEACON',
    role: 'Client-side & edge telemetry / health beacon monitor',
    rationale: 'Acts as a structural beacon surfacing runtime anomalies, policy drift, and deployment readiness signals.'
  },
  'weld-splint': {
    name: 'WeldSplint',
    code: 'PW-SPLINT',
    role: 'Automated remediation plan & minimal patch synthesizer',
    rationale: 'Splints fractured code seams with minimal, reviewable fix plans and mechanical patch suggestions.'
  },
  'weld-anvil': {
    name: 'WeldAnvil',
    code: 'PW-ANVIL',
    role: 'Calibration benchmark & mutation self-test harness',
    rationale: 'Forges every auditor against planted traps and clean controls on the anvil before trusting a pass.'
  },
  'weld-sentinel': {
    name: 'WeldSentinel',
    code: 'PW-SENTINEL',
    role: 'Autonomous weekly evolution & Draft PR CI guardian',
    rationale: 'Stands watch on a scheduled cadence, mining gaps, checking false-positive queues, and opening review-only Draft PRs.'
  },
  'arc-radar': {
    name: 'ArcRadar',
    code: 'PW-RADAR',
    role: 'Proactive surface & deprecation drift scanner',
    rationale: 'Sweeps ahead for emerging deprecations, blind spots, and cross-target drift before they reach production.'
  },
  'weld-arbiter': {
    name: 'WeldArbiter',
    code: 'PW-ARBITER',
    role: 'Cross-cutting two-stage finding adjudicator',
    rationale: 'Cross-examines raw findings against comment/test/dev-guard/middleware mitigations so confirmed defects carry proof and false positives are overturned automatically.'
  },
  'weld-corpus': {
    name: 'WeldCorpus',
    code: 'PW-CORPUS',
    role: 'Multi-archetype OSS/passive web corpus harvester & GHSA CVE replay',
    rationale: 'Continuously calibrates ProdWeld across 12 public app archetypes, passive accessible controls, and public GHSA advisories.'
  },
  'weld-chain': {
    name: 'WeldChain',
    code: 'PW-CHAIN',
    role: 'Cross-auditor compound exploit chain & app feature-impact correlator',
    rationale: 'Correlates findings across independent auditors to surface multi-step compound attack chains, cross-feature blast radius, and Mega-Forge Arena fusions.'
  },
  'arc-context': {
    name: 'ArcContext',
    code: 'PW-CONTEXT',
    role: 'Shared repository architecture & security context graph builder',
    rationale: 'Maps auth guards, global edge security headers, API/payment routes, and DB layers once per scan so auditors and WeldArbiter adjudicate with full-app context.'
  }
};

export function getSubsystemProprietaryMeta(id: string): SubsystemProprietaryMeta | undefined {
  return SUBSYSTEM_PROPRIETARY_REGISTRY[id];
}

function rewriteRawToolMentions(input: string): string {
  let out = input;
  for (const [pattern, replacement] of TOOL_NAME_REWRITES) {
    pattern.lastIndex = 0;
    out = out.replace(pattern, replacement);
  }
  return out;
}

export function sanitizeTextForWeldShield(
  input: string,
  opts: WeldShieldTextSanitizeOptions = {}
): string {
  const repoAlias = opts.repoAlias ?? 'repo://pw-target';
  const rawPrefixes = (opts.redactPaths ?? [])
    .map((p) => p.trim())
    .filter(Boolean)
    .sort((a, b) => b.length - a.length);
  const prefixMatchers = [...new Set(rawPrefixes)].map(buildPrefixRegex);
  let out = sanitizeString(input, repoAlias, prefixMatchers);
  if (opts.rewriteToolNames !== false) {
    out = rewriteRawToolMentions(out);
  }
  return out;
}

export function mapAuditorIdToProprietaryName(auditorId: string): string {
  const canonical = resolveCanonicalAuditorId(auditorId);
  const mapped = AUDITOR_ID_PROPRIETARY_MAP[canonical];
  if (mapped) return mapped;
  return sanitizeTextForWeldShield(auditorId);
}

const ALREADY_PW_CODE_RE = /^PW-[A-Z0-9-]+$/;
const POST_PATH_BOUNDARY = '(?=$|[\\s"\'\\x60,:;)\\]}]|(?:\\.(?=$|\\s|["\'\\x60,;)\\]}])))';

function indexToAlphaSuffix(index: number): string {
  let n = index;
  let out = '';
  while (n >= 0) {
    out = String.fromCharCode(65 + (n % 26)) + out;
    n = Math.floor(n / 26) - 1;
  }
  return out;
}

function extractRelativePath(sanitizedPath: string, repoAlias: string): string {
  const norm = normalizeSlashes(sanitizedPath).trim();
  const aliasNorm = normalizeSlashes(repoAlias).replace(/\/+$/, '');
  if (norm === aliasNorm) return '';
  if (norm.startsWith(`${aliasNorm}/`)) {
    return norm.slice(aliasNorm.length + 1).replace(/^\.\//, '');
  }
  return norm.replace(/^\.\//, '');
}

const UNLISTED_REPO_PATH_RE = new RegExp(
  `(?<![A-Za-z0-9_./\\\\-])(?:src|app|apps|packages|server|api|lib|utils|helpers|services|routes|middleware|controllers|components|pages|hooks|scripts|functions|db|config)[\\\\/][A-Za-z0-9._/@\\\\-]+\\.(?:ts|tsx|js|jsx|mjs|cjs|py|sql|json|yml|yaml|toml|html|css|rules|sh|go|rs|java|rb|php|md)${POST_PATH_BOUNDARY}`,
  'gi'
);

function redactUnlistedRepoPaths(text: string, repoAlias: string): string {
  const aliasEscaped = escapeRegExp(repoAlias.replace(/[\\/]+$/, ''));
  const prefixedAliasRe = new RegExp(
    `${aliasEscaped}[\\\\/][A-Za-z0-9._/@\\\\-]*[A-Za-z0-9_/@\\\\-]${POST_PATH_BOUNDARY}`,
    'gi'
  );
  return text
    .replace(prefixedAliasRe, 'PW-APP-MOD')
    .replace(UNLISTED_REPO_PATH_RE, 'PW-APP-MOD');
}

function replacePathMentionsInText(
  text: string,
  prefixedMatchers: ReadonlyArray<{ regex: RegExp; code: string }>,
  relativeMatchers: ReadonlyArray<{ regex: RegExp; code: string }>
): string {
  let out = text;
  for (const { regex, code } of prefixedMatchers) {
    regex.lastIndex = 0;
    out = out.replace(regex, code);
  }
  for (const { regex, code } of relativeMatchers) {
    regex.lastIndex = 0;
    out = out.replace(regex, code);
  }
  return out;
}

export function applyWeldShieldPublicTransform(
  report: AuditReport,
  opts: WeldShieldPublicTransformOptions = {}
): AuditReport {
  const repoAlias = opts.repoAlias ?? 'repo://pw-target';
  const stripScreenshotPaths = opts.stripScreenshotPaths ?? true;
  const anonymizeFilePaths = opts.anonymizeFilePaths ?? true;
  const rewriteToolNames = opts.rewriteToolNames ?? true;

  const redactPaths = [
    ...(opts.redactPaths ?? []),
    ...(report.target.staticDir ? [report.target.staticDir] : [])
  ];

  const baseSanitized = sanitizeAuditReportForPublic(report, {
    ...opts,
    repoAlias,
    redactPaths,
    stripScreenshotPaths
  });

  const ensuredTarget = {
    ...baseSanitized.target,
    ...(baseSanitized.target.repoPath !== undefined
      ? {
          repoPath: baseSanitized.target.repoPath.startsWith(repoAlias)
            ? baseSanitized.target.repoPath
            : repoAlias
        }
      : {}),
    ...(baseSanitized.target.staticDir !== undefined
      ? {
          staticDir: baseSanitized.target.staticDir.startsWith(repoAlias)
            ? baseSanitized.target.staticDir
            : repoAlias
        }
      : {})
  };

  let transformedFindings = baseSanitized.findings;
  let transformedResults = baseSanitized.results;
  let transformedCompoundChains = baseSanitized.compoundChains;
  let transformedFeatureImpacts = baseSanitized.featureImpacts;
  let transformedKeystoneFixes = baseSanitized.keystoneFixes;
  let transformedCounterfactual = (
    baseSanitized as AuditReport & { counterfactualSummary?: CounterfactualFixDiff }
  ).counterfactualSummary;
  let transformedDiagnosticWarnings = baseSanitized.diagnosticWarnings;
  let transformedCoverageWarnings = baseSanitized.coverageWarnings;
  let transformedCoverageGaps = baseSanitized.coverageGaps;
  let transformedRuntimeMitigation = baseSanitized.runtimeMitigation;

  if (anonymizeFilePaths) {
    const encounteredKeys: string[] = [];
    const keySet = new Set<string>();
    const rawVariantsByKey = new Map<string, Set<string>>();
    const preAssignedByKey = new Map<string, string>();

    const registerPath = (sanitizedPath: string | undefined, originalPath?: string): void => {
      if (!sanitizedPath) return;
      const trimmed = sanitizedPath.trim();
      if (!trimmed) return;

      if (ALREADY_PW_CODE_RE.test(trimmed)) {
        if (!keySet.has(trimmed)) {
          keySet.add(trimmed);
          encounteredKeys.push(trimmed);
          preAssignedByKey.set(trimmed, trimmed);
        }
        return;
      }

      const relPath = extractRelativePath(trimmed, repoAlias);
      const canonicalKey = relPath || repoAlias;
      if (!keySet.has(canonicalKey)) {
        keySet.add(canonicalKey);
        encounteredKeys.push(canonicalKey);
        rawVariantsByKey.set(canonicalKey, new Set());
      }
      const variants = rawVariantsByKey.get(canonicalKey)!;
      variants.add(trimmed);
      variants.add(normalizeSlashes(trimmed));
      variants.add(trimmed.replaceAll('/', '\\'));
      if (originalPath) {
        const orig = originalPath.trim();
        if (orig) {
          variants.add(orig);
          variants.add(normalizeSlashes(orig));
          variants.add(orig.replaceAll('/', '\\'));
        }
      }
      if (relPath) {
        const aliasClean = repoAlias.replace(/[\\/]+$/, '');
        variants.add(`${aliasClean}/${relPath}`);
        variants.add(`${aliasClean}\\${relPath.replaceAll('/', '\\')}`);
        variants.add(relPath);
        variants.add(relPath.replaceAll('/', '\\'));
      }
    };

    const collectFinding = (sanitizedFinding: AuditFinding, originalFinding?: AuditFinding): void => {
      registerPath(sanitizedFinding.filePath, originalFinding?.filePath);
      if (sanitizedFinding.siblingCluster?.siblingFiles) {
        sanitizedFinding.siblingCluster.siblingFiles.forEach((sf, idx) => {
          registerPath(sf, originalFinding?.siblingCluster?.siblingFiles[idx]);
        });
      }
    };

    baseSanitized.findings.forEach((f, idx) => collectFinding(f, report.findings[idx]));
    baseSanitized.results.forEach((r, rIdx) => {
      r.findings.forEach((f, fIdx) => collectFinding(f, report.results[rIdx]?.findings[fIdx]));
    });

    const keysByCode = new Map<string, string[]>();
    for (const key of encounteredKeys) {
      if (preAssignedByKey.has(key)) continue;
      const { code } = mapPathToProprietaryComponent(key);
      const group = keysByCode.get(code) ?? [];
      group.push(key);
      keysByCode.set(code, group);
    }

    const codeAssignment = new Map<string, string>();
    for (const [key, existingCode] of preAssignedByKey.entries()) {
      codeAssignment.set(key, existingCode);
    }
    for (const [code, keys] of keysByCode.entries()) {
      if (keys.length === 1) {
        codeAssignment.set(keys[0]!, code);
      } else {
        keys.forEach((key, idx) => {
          codeAssignment.set(key, `${code}-${indexToAlphaSuffix(idx)}`);
        });
      }
    }

    const prefixedPairs: Array<{ literal: string; code: string }> = [];
    const relativePairs: Array<{ literal: string; code: string }> = [];
    const seenPrefixed = new Set<string>();
    const seenRelative = new Set<string>();

    for (const key of encounteredKeys) {
      const assignedCode = codeAssignment.get(key);
      const variants = rawVariantsByKey.get(key);
      if (!assignedCode || !variants) continue;

      const aliasClean = normalizeSlashes(repoAlias).replace(/\/+$/, '');
      for (const variant of variants) {
        const normV = normalizeSlashes(variant);
        const isPrefixed =
          normV.startsWith(aliasClean) ||
          /^[A-Za-z]:[\\/]/.test(variant) ||
          normV.startsWith('/');
        if (isPrefixed) {
          if (!seenPrefixed.has(variant)) {
            seenPrefixed.add(variant);
            prefixedPairs.push({ literal: variant, code: assignedCode });
          }
        } else if (!seenRelative.has(variant)) {
          seenRelative.add(variant);
          relativePairs.push({ literal: variant, code: assignedCode });
        }
      }
    }

    prefixedPairs.sort((a, b) => b.literal.length - a.literal.length);
    relativePairs.sort((a, b) => b.literal.length - a.literal.length);

    const prefixedMatchers = prefixedPairs.map(({ literal, code }) => ({
      regex: new RegExp(`${escapeRegExp(literal)}${POST_PATH_BOUNDARY}`, 'g'),
      code
    }));
    const relativeMatchers = relativePairs.map(({ literal, code }) => ({
      regex: new RegExp(`(?<![A-Za-z0-9_./\\\\-])${escapeRegExp(literal)}${POST_PATH_BOUNDARY}`, 'g'),
      code
    }));

    const resolveAssignedCode = (filePath: string): string => {
      const trimmed = filePath.trim();
      if (ALREADY_PW_CODE_RE.test(trimmed)) return trimmed;
      const rel = extractRelativePath(trimmed, repoAlias);
      const canonicalKey = rel || repoAlias;
      return codeAssignment.get(canonicalKey) ?? mapPathToProprietaryComponent(canonicalKey).code;
    };

    const transformFindingPaths = (f: AuditFinding): AuditFinding => ({
      ...f,
      title: replacePathMentionsInText(f.title, prefixedMatchers, relativeMatchers),
      detail: replacePathMentionsInText(f.detail, prefixedMatchers, relativeMatchers),
      evidence: replacePathMentionsInText(f.evidence, prefixedMatchers, relativeMatchers),
      recommendation: replacePathMentionsInText(f.recommendation, prefixedMatchers, relativeMatchers),
      ...(f.filePath !== undefined
        ? { filePath: resolveAssignedCode(f.filePath) }
        : {}),
      ...(f.proofBasis !== undefined
        ? {
            proofBasis: redactUnlistedRepoPaths(
              replacePathMentionsInText(f.proofBasis, prefixedMatchers, relativeMatchers),
              repoAlias
            )
          }
        : {}),
      ...(f.siblingCluster !== undefined
        ? {
            siblingCluster: {
              ...f.siblingCluster,
              rootCauseKey: redactUnlistedRepoPaths(
                replacePathMentionsInText(
                  f.siblingCluster.rootCauseKey,
                  prefixedMatchers,
                  relativeMatchers
                ),
                repoAlias
              ),
              siblingFiles: f.siblingCluster.siblingFiles.map((sf) => resolveAssignedCode(sf))
            }
          }
        : {})
    });

    transformedFindings = transformedFindings.map(transformFindingPaths);
    transformedResults = transformedResults.map((r) => ({
      ...r,
      findings: r.findings.map(transformFindingPaths)
    }));

    const ROOT_REPO_FILE_RE =
      /^(?:\.env(?:\.[a-z0-9._-]+)?|\.gitignore|dockerfile|wrangler\.(?:toml|jsonc?)|[a-z0-9._-]+\.(?:ts|tsx|js|jsx|mjs|cjs|py|sql|json|yml|yaml|toml|html|css|rules|sh|md))$/i;
    const SCOPED_NPM_PACKAGE_RE = /^@[a-z0-9._-]+\/[a-z0-9._-]+(?:\/[a-z0-9._/-]+)?$/i;
    const UNSCOPED_NPM_PACKAGE_RE = /^[a-z0-9._-]+(?:\/[a-z0-9._/-]+)?$/i;

    const anonSingleSegment = (rawSeg: string, preservePackage = false): string => {
      const seg = rawSeg.trim();
      if (!seg || /^https?:\/\//i.test(seg) || ALREADY_PW_CODE_RE.test(seg)) {
        return replacePathMentionsInText(seg, prefixedMatchers, relativeMatchers);
      }
      // Preserve scoped npm packages and subpaths (e.g. @scope/pkg, @scope/pkg/subpath)
      // and trailing package targets in Rule 12 (`route -> pkg` / `route -> pkg/subpath`).
      if (SCOPED_NPM_PACKAGE_RE.test(seg)) {
        return replacePathMentionsInText(seg, prefixedMatchers, relativeMatchers);
      }
      if (
        preservePackage &&
        UNSCOPED_NPM_PACKAGE_RE.test(seg) &&
        !ROOT_REPO_FILE_RE.test(seg)
      ) {
        return replacePathMentionsInText(seg, prefixedMatchers, relativeMatchers);
      }
      const withoutLine = seg.replace(/:\d+$/, '');
      const lineSuffix = seg.slice(withoutLine.length);
      const replaced = replacePathMentionsInText(withoutLine, prefixedMatchers, relativeMatchers);
      if (replaced !== withoutLine) return `${replaced}${lineSuffix}`;
      if (
        withoutLine.includes('/') ||
        withoutLine.includes('\\') ||
        ROOT_REPO_FILE_RE.test(withoutLine)
      ) {
        return `${resolveAssignedCode(withoutLine)}${lineSuffix}`;
      }
      return replaced;
    };

    const anonTargetValue = (
      raw: string,
      optsAnon?: { preserveTrailingPackage?: boolean }
    ): string =>
      sanitizeArrowDelimitedValue(raw, (seg, idx, total) =>
        anonSingleSegment(
          seg,
          Boolean(optsAnon?.preserveTrailingPackage && total > 1 && idx === total - 1)
        )
      );

    if (transformedCompoundChains) {
      const scrubChainText = (text: string): string =>
        redactUnlistedRepoPaths(
          replacePathMentionsInText(text, prefixedMatchers, relativeMatchers),
          repoAlias
        );
      transformedCompoundChains = transformedCompoundChains.map((rawChain) => {
        const chain = rawChain as CompoundExploitChainV4;
        const maybeSummary = (chain as { summary?: unknown }).summary;
        const segTransform = (v: string) => anonTargetValue(v);
        return {
          ...chain,
          ...(typeof maybeSummary === 'string'
            ? { summary: scrubChainText(maybeSummary) }
            : {}),
          title: scrubChainText(chain.title),
          targetScope: anonTargetValue(chain.targetScope, {
            preserveTrailingPackage: chain.chainType === 'reachable-cve-fusion'
          }),
          appImpactSummary: scrubChainText(chain.appImpactSummary),
          ...(chain.sharedAssets
            ? {
                sharedAssets: chain.sharedAssets.map((asset) =>
                  replacePathMentionsInText(asset, prefixedMatchers, relativeMatchers)
                )
              }
            : {}),
          ...(chain.confidenceRationale
            ? {
                confidenceRationale: scrubChainText(chain.confidenceRationale)
              }
            : {}),
          ...(chain.attackPath
            ? {
                attackPath: {
                  summary: scrubChainText(
                    sanitizeArrowDelimitedValue(chain.attackPath.summary, (s) => segTransform(s))
                  ),
                  stages: chain.attackPath.stages.map((st) => ({
                    ...st,
                    label: scrubChainText(st.label),
                    detail: scrubChainText(st.detail),
                    ...(st.target ? { target: anonTargetValue(st.target) } : {})
                  }))
                }
              }
            : {}),
          ...(chain.graphPath
            ? { graphPath: sanitizeGraphPathWith(chain.graphPath, segTransform, scrubChainText) }
            : {}),
          ...(chain.symbolReachability
            ? {
                symbolReachability: sanitizeSymbolProofWith(
                  chain.symbolReachability,
                  segTransform,
                  scrubChainText
                )
              }
            : {}),
          ...(chain.cuttableNodeIds
            ? { cuttableNodeIds: chain.cuttableNodeIds.map((n) => anonTargetValue(n)) }
            : {}),
          remediationOrder: chain.remediationOrder.map((step) => scrubChainText(step)),
          links: chain.links.map((link) => ({
            ...link,
            target: anonTargetValue(link.target)
          })),
          ...(chain.liveProof
            ? {
                liveProof: {
                  ...chain.liveProof,
                  probeUrl: replacePathMentionsInText(
                    chain.liveProof.probeUrl,
                    prefixedMatchers,
                    relativeMatchers
                  ),
                  summary: scrubChainText(chain.liveProof.summary)
                }
              }
            : {})
        };
      });
    }
    if (transformedKeystoneFixes) {
      transformedKeystoneFixes = transformedKeystoneFixes.map((rawFix) => {
        const fix = rawFix as Partial<KeystoneFixRecommendationV2> & typeof rawFix;
        return {
          ...fix,
          target: anonTargetValue(fix.target),
          ...(typeof fix.nodeId === 'string' ? { nodeId: anonTargetValue(fix.nodeId) } : {}),
          summary: replacePathMentionsInText(fix.summary, prefixedMatchers, relativeMatchers),
          ...(fix.chainBreakerRecipe
            ? {
                chainBreakerRecipe: {
                  actionTitle: replacePathMentionsInText(
                    fix.chainBreakerRecipe.actionTitle,
                    prefixedMatchers,
                    relativeMatchers
                  ),
                  steps: fix.chainBreakerRecipe.steps.map((s) =>
                    replacePathMentionsInText(s, prefixedMatchers, relativeMatchers)
                  ),
                  agentPrompt: replacePathMentionsInText(
                    fix.chainBreakerRecipe.agentPrompt,
                    prefixedMatchers,
                    relativeMatchers
                  ),
                  regressionAssertion: replacePathMentionsInText(
                    fix.chainBreakerRecipe.regressionAssertion,
                    prefixedMatchers,
                    relativeMatchers
                  )
                }
              }
            : {})
        };
      });
    }
    if (transformedCounterfactual) {
      transformedCounterfactual = sanitizeCounterfactualWith(
        transformedCounterfactual,
        (s) => anonTargetValue(s),
        (v) => replacePathMentionsInText(v, prefixedMatchers, relativeMatchers)
      );
    }
    if (transformedFeatureImpacts) {
      transformedFeatureImpacts = transformedFeatureImpacts.map((impact) => ({
        ...impact,
        impactNote: replacePathMentionsInText(impact.impactNote, prefixedMatchers, relativeMatchers)
      }));
    }
    const scrubAdvisoryPathText = (text: string): string =>
      redactUnlistedRepoPaths(
        replacePathMentionsInText(text, prefixedMatchers, relativeMatchers),
        repoAlias
      );
    const scrubRootConfigFileNames = (text: string): string =>
      scrubAdvisoryPathText(text).replace(
        /(?<![A-Za-z0-9_./\\-])(?:wrangler\.(?:toml|jsonc?)|\.env(?:\.[a-z0-9._-]+)?|dockerfile|docker-compose\.ya?ml|package\.json|tsconfig\.json|next\.config\.[a-z]+|vite\.config\.[a-z]+)(?![A-Za-z0-9_./\\-])/gi,
        'PW-APP-MOD'
      );
    if (transformedDiagnosticWarnings) {
      transformedDiagnosticWarnings = transformedDiagnosticWarnings.map((w) => ({
        ...w,
        ruleId: scrubAdvisoryPathText(w.ruleId),
        ...(w.surfaceSignal !== undefined
          ? { surfaceSignal: scrubAdvisoryPathText(w.surfaceSignal) }
          : {}),
        message: scrubAdvisoryPathText(w.message),
        guidance: scrubAdvisoryPathText(w.guidance)
      }));
    }
    if (transformedCoverageWarnings) {
      transformedCoverageWarnings = transformedCoverageWarnings.map((w) => ({
        ...w,
        message: scrubAdvisoryPathText(w.message),
        details: w.details.map(scrubAdvisoryPathText)
      }));
    }
    if (transformedCoverageGaps) {
      transformedCoverageGaps = transformedCoverageGaps.map((g) => ({
        ...g,
        stack: scrubRootConfigFileNames(g.stack),
        evidence: scrubRootConfigFileNames(g.evidence),
        recommendation: scrubRootConfigFileNames(g.recommendation),
        matchedAuditors: g.matchedAuditors.map(scrubAdvisoryPathText)
      }));
    }
    if (transformedRuntimeMitigation && typeof transformedRuntimeMitigation === 'object') {
      const scrubAny = (value: unknown): unknown => {
        if (typeof value === 'string') return scrubRootConfigFileNames(value);
        if (Array.isArray(value)) return value.map(scrubAny);
        if (value && typeof value === 'object') {
          const out: Record<string, unknown> = {};
          for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
            out[k] = scrubAny(v);
          }
          return out;
        }
        return value;
      };
      transformedRuntimeMitigation = scrubAny(
        transformedRuntimeMitigation
      ) as typeof transformedRuntimeMitigation;
    }
  }

  const rewriteText = (value: string): string =>
    rewriteToolNames ? rewriteRawToolMentions(value) : value;

  const transformFindingTools = (f: AuditFinding): AuditFinding => {
    const maybeAuditorName = (f as AuditFinding & { auditorName?: unknown }).auditorName;
    const sanitizedAuditorName =
      typeof maybeAuditorName === 'string'
        ? (AUDITOR_ID_PROPRIETARY_MAP[maybeAuditorName.toLowerCase()] ?? rewriteText(maybeAuditorName))
        : undefined;
    return {
      ...f,
      ...(sanitizedAuditorName !== undefined ? { auditorName: sanitizedAuditorName } : {}),
      title: rewriteText(f.title),
      detail: rewriteText(f.detail),
      evidence: rewriteText(f.evidence),
      recommendation: rewriteText(f.recommendation),
      ...(f.proofBasis !== undefined ? { proofBasis: rewriteText(f.proofBasis) } : {}),
      ...(f.siblingCluster !== undefined
        ? {
            siblingCluster: {
              ...f.siblingCluster,
              rootCauseKey: rewriteText(f.siblingCluster.rootCauseKey)
            }
          }
        : {})
    };
  };

  const {
    overturnedFindings: _baseOverturned,
    suppressedFindings: _baseSuppressed,
    adaptiveCalibration: _baseAdaptiveCalibration,
    baseline: _baseBaseline,
    ...baseWithoutInternal
  } = baseSanitized;

  const rewriteUnknownDeep = (value: unknown): unknown => {
    if (typeof value === 'string') {
      return rewriteText(
        sanitizeTextForWeldShield(value, { repoAlias, redactPaths, rewriteToolNames: false })
      );
    }
    if (Array.isArray(value)) return value.map(rewriteUnknownDeep);
    if (value && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = rewriteUnknownDeep(v);
      }
      return out;
    }
    return value;
  };

  return {
    ...baseWithoutInternal,
    target: {
      ...ensuredTarget,
      label: rewriteText(ensuredTarget.label)
    },
    findings: transformedFindings.map(transformFindingTools),
    results: transformedResults.map((r) => ({
      ...r,
      displayName: rewriteText(sanitizeTextForWeldShield(r.displayName, { repoAlias, redactPaths, rewriteToolNames: false })),
      ...(r.skipReason !== undefined ? { skipReason: rewriteText(r.skipReason) } : {}),
      findings: r.findings.map(transformFindingTools)
    })),
    ...(transformedCompoundChains
      ? {
          compoundChains: transformedCompoundChains.map((rawChain) => {
            const chain = rawChain as CompoundExploitChainV4;
            const maybeSummary = (chain as { summary?: unknown }).summary;
            return {
              ...chain,
              ...(typeof maybeSummary === 'string'
                ? { summary: rewriteText(maybeSummary) }
                : {}),
              title: rewriteText(chain.title),
              megaAuditorName: rewriteText(chain.megaAuditorName),
              megaAuditorCode: rewriteText(chain.megaAuditorCode),
              targetScope: rewriteText(chain.targetScope),
              appImpactSummary: rewriteText(chain.appImpactSummary),
              ...(chain.sharedAssets
                ? { sharedAssets: chain.sharedAssets.map(rewriteText) }
                : {}),
              ...(chain.confidenceRationale
                ? { confidenceRationale: rewriteText(chain.confidenceRationale) }
                : {}),
              ...(chain.attackPath
                ? {
                    attackPath: {
                      summary: rewriteText(chain.attackPath.summary),
                      stages: chain.attackPath.stages.map((st) => ({
                        ...st,
                        label: rewriteText(st.label),
                        detail: rewriteText(st.detail),
                        ...(st.target ? { target: rewriteText(st.target) } : {})
                      }))
                    }
                  }
                : {}),
              ...(chain.graphPath
                ? { graphPath: sanitizeGraphPathWith(chain.graphPath, rewriteText, rewriteText) }
                : {}),
              ...(chain.symbolReachability
                ? {
                    symbolReachability: sanitizeSymbolProofWith(
                      chain.symbolReachability,
                      rewriteText,
                      rewriteText
                    )
                  }
                : {}),
              ...(chain.cuttableNodeIds
                ? { cuttableNodeIds: chain.cuttableNodeIds.map(rewriteText) }
                : {}),
              remediationOrder: chain.remediationOrder.map(rewriteText),
              links: chain.links.map((link) => ({
                ...link,
                target: rewriteText(link.target)
              })),
              ...(chain.liveProof
                ? {
                    liveProof: {
                      ...chain.liveProof,
                      probeUrl: rewriteText(chain.liveProof.probeUrl),
                      summary: rewriteText(chain.liveProof.summary)
                    }
                  }
                : {})
            };
          })
        }
      : {}),
    ...(transformedKeystoneFixes
      ? {
          keystoneFixes: transformedKeystoneFixes.map((rawFix) => {
            const fix = rawFix as Partial<KeystoneFixRecommendationV2> & typeof rawFix;
            return {
              ...fix,
              target: rewriteText(fix.target),
              ...(typeof fix.nodeId === 'string' ? { nodeId: rewriteText(fix.nodeId) } : {}),
              chainNames: fix.chainNames.map(rewriteText),
              summary: rewriteText(fix.summary),
              ...(fix.chainBreakerRecipe
                ? {
                    chainBreakerRecipe: {
                      actionTitle: rewriteText(fix.chainBreakerRecipe.actionTitle),
                      steps: fix.chainBreakerRecipe.steps.map(rewriteText),
                      agentPrompt: rewriteText(fix.chainBreakerRecipe.agentPrompt),
                      regressionAssertion: rewriteText(fix.chainBreakerRecipe.regressionAssertion)
                    }
                  }
                : {})
            };
          })
        }
      : {}),
    ...(transformedCounterfactual
      ? {
          counterfactualSummary: sanitizeCounterfactualWith(
            transformedCounterfactual,
            rewriteText,
            rewriteText
          )
        }
      : {}),
    ...(baseSanitized.appContextSummary
      ? {
          appContextSummary: sanitizeAppContextSummaryValue(
            baseSanitized.appContextSummary,
            rewriteText
          )
        }
      : {}),
    ...(baseSanitized.arccontextV2Summary
      ? {
          arccontextV2Summary: sanitizeAppContextSummaryValue(
            baseSanitized.arccontextV2Summary,
            rewriteText
          )
        }
      : {}),
    ...(transformedFeatureImpacts
      ? {
          featureImpacts: transformedFeatureImpacts.map((impact) => ({
            ...impact,
            impactNote: rewriteText(impact.impactNote)
          }))
        }
      : {}),
    ...(baseSanitized.surfaceProfile
      ? {
          surfaceProfile: {
            ...baseSanitized.surfaceProfile,
            paymentEvidence: baseSanitized.surfaceProfile.paymentEvidence.map((e) =>
              rewriteText(sanitizeTextForWeldShield(e, { repoAlias, redactPaths, rewriteToolNames: false }))
            ),
            authEvidence: baseSanitized.surfaceProfile.authEvidence.map((e) =>
              rewriteText(sanitizeTextForWeldShield(e, { repoAlias, redactPaths, rewriteToolNames: false }))
            ),
            cookiesTrackingEvidence: baseSanitized.surfaceProfile.cookiesTrackingEvidence.map((e) =>
              rewriteText(sanitizeTextForWeldShield(e, { repoAlias, redactPaths, rewriteToolNames: false }))
            ),
            piiEvidence: baseSanitized.surfaceProfile.piiEvidence.map((e) =>
              rewriteText(sanitizeTextForWeldShield(e, { repoAlias, redactPaths, rewriteToolNames: false }))
            )
          }
        }
      : {}),
    ...(baseSanitized.edgeFingerprint
      ? {
          edgeFingerprint: {
            ...baseSanitized.edgeFingerprint,
            evidenceHeaders: baseSanitized.edgeFingerprint.evidenceHeaders.map(rewriteText),
            wafPassiveSummary: rewriteText(baseSanitized.edgeFingerprint.wafPassiveSummary),
            stack: baseSanitized.edgeFingerprint.stack.map((item) => ({
              ...item,
              displayLabel: rewriteText(item.displayLabel)
            }))
          }
        }
      : {}),
    ...(baseSanitized.aiCrawlerMatrix
      ? {
          aiCrawlerMatrix: {
            ...baseSanitized.aiCrawlerMatrix,
            ...(baseSanitized.aiCrawlerMatrix.robotsUrl !== undefined
              ? { robotsUrl: rewriteText(baseSanitized.aiCrawlerMatrix.robotsUrl) }
              : {}),
            contentSignals: {
              ...baseSanitized.aiCrawlerMatrix.contentSignals,
              raw: baseSanitized.aiCrawlerMatrix.contentSignals.raw.map(rewriteText)
            },
            bots: baseSanitized.aiCrawlerMatrix.bots.map((b) => ({
              ...b,
              note: rewriteText(b.note),
              matchedRule: b.matchedRule !== null ? rewriteText(b.matchedRule) : null
            }))
          }
        }
      : {}),
    ...(baseSanitized.scopeCoverage
      ? {
          scopeCoverage: {
            ...baseSanitized.scopeCoverage,
            ...(baseSanitized.scopeCoverage.bannerTitle !== undefined
              ? { bannerTitle: rewriteText(baseSanitized.scopeCoverage.bannerTitle) }
              : {}),
            disclosureNote: rewriteText(baseSanitized.scopeCoverage.disclosureNote)
          }
        }
      : {}),
    ...(transformedDiagnosticWarnings
      ? {
          diagnosticWarnings: transformedDiagnosticWarnings.map((w) => {
            const sanitizedRuleId = rewriteToolNames ? sanitizePublicIdentifier(w.ruleId) : w.ruleId;
            const rewriteDiagnosticText = (value: string): string => {
              let out = value;
              if (rewriteToolNames && w.ruleId && sanitizedRuleId !== w.ruleId) {
                out = out.replace(new RegExp(escapeRegExp(w.ruleId), 'g'), sanitizedRuleId);
              }
              return rewriteText(out);
            };
            return {
              ...w,
              ruleId: sanitizedRuleId,
              ...(w.surfaceSignal !== undefined
                ? { surfaceSignal: rewriteDiagnosticText(w.surfaceSignal) }
                : {}),
              message: rewriteDiagnosticText(w.message),
              guidance: rewriteDiagnosticText(w.guidance)
            };
          })
        }
      : {}),
    ...(transformedCoverageWarnings
      ? {
          coverageWarnings: transformedCoverageWarnings.map((w) => ({
            ...w,
            message: rewriteText(w.message),
            details: w.details.map(rewriteText)
          }))
        }
      : {}),
    ...(transformedCoverageGaps
      ? {
          coverageGaps: transformedCoverageGaps.map((g) => ({
            ...g,
            stack: rewriteText(
              sanitizeTextForWeldShield(g.stack, { repoAlias, redactPaths, rewriteToolNames: false })
            ),
            evidence: rewriteText(
              sanitizeTextForWeldShield(g.evidence, { repoAlias, redactPaths, rewriteToolNames: false })
            ),
            recommendation: rewriteText(
              sanitizeTextForWeldShield(g.recommendation, {
                repoAlias,
                redactPaths,
                rewriteToolNames: false
              })
            ),
            matchedAuditors: g.matchedAuditors.map((id) =>
              rewriteToolNames
                ? (AUDITOR_ID_PROPRIETARY_MAP[id.toLowerCase()] ?? sanitizePublicIdentifier(rewriteText(id)))
                : id
            )
          }))
        }
      : {}),
    ...(transformedRuntimeMitigation
      ? {
          runtimeMitigation: rewriteUnknownDeep(
            transformedRuntimeMitigation
          ) as typeof transformedRuntimeMitigation
        }
      : {})
  };
}

export function sanitizePublicIdentifier(value: string): string {
  return value
    .replace(/\bsemgrep\b/gi, 'pw-sast')
    .replace(/\baxe-core\b/gi, 'pw-a11y')
    .replace(/\baxe\b/gi, 'pw-a11y')
    .replace(/\bplaywright\b/gi, 'pw-flow')
    .replace(/\bchromium\b/gi, 'pw-core')
    .replace(/\bantigravity\b/gi, 'pw-core')
    .replace(/\bvitest\b/gi, 'pw-bench');
}

function sanitizeFindingIdentifiers(finding: AuditFinding): AuditFinding {
  const maybeAuditorName = (finding as AuditFinding & { auditorName?: unknown }).auditorName;
  const sanitizedAuditorName =
    typeof maybeAuditorName === 'string'
      ? (AUDITOR_ID_PROPRIETARY_MAP[maybeAuditorName.toLowerCase()] ??
          sanitizePublicIdentifier(rewriteRawToolMentions(maybeAuditorName)))
      : undefined;
  return {
    ...finding,
    ...(sanitizedAuditorName !== undefined ? { auditorName: sanitizedAuditorName } : {}),
    auditorId: sanitizePublicIdentifier(finding.auditorId),
    bugClass: sanitizePublicIdentifier(finding.bugClass)
  };
}

export function toWeldShieldPublicJsonReport(report: AuditReport): AuditReport {
  const {
    ephemeralScanHints: _rawEphemeral,
    overturnedFindings: _rawOverturned,
    suppressedFindings: _rawSuppressed,
    adaptiveCalibration: _rawAdaptiveCalibration,
    baseline: _rawBaseline,
    ...reportWithoutEphemeral
  } = report as AuditReport & {
    ephemeralScanHints?: unknown;
  };
  const scrubPublicUnknown = (value: unknown): unknown => {
    if (typeof value === 'string') {
      return sanitizePublicIdentifier(sanitizeTextForWeldShield(value, { rewriteToolNames: true }));
    }
    if (Array.isArray(value)) return value.map(scrubPublicUnknown);
    if (value && typeof value === 'object') {
      const out: Record<string, unknown> = {};
      for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
        out[k] = scrubPublicUnknown(v);
      }
      return out;
    }
    return value;
  };
  return {
    ...reportWithoutEphemeral,
    ...(report.appContextSummary
      ? {
          appContextSummary: sanitizeAppContextSummaryValue(
            report.appContextSummary,
            sanitizePublicIdentifier
          )
        }
      : {}),
    ...(report.arccontextV2Summary
      ? {
          arccontextV2Summary: sanitizeAppContextSummaryValue(
            report.arccontextV2Summary,
            sanitizePublicIdentifier
          )
        }
      : {}),
    bugClassCoverage: report.bugClassCoverage.map((entry) => ({
      ...entry,
      auditorId: sanitizePublicIdentifier(entry.auditorId),
      bugClass: sanitizePublicIdentifier(entry.bugClass)
    })),
    results: report.results.map((result) => ({
      ...result,
      auditorId: sanitizePublicIdentifier(result.auditorId),
      bugClassesDeclared: result.bugClassesDeclared.map(sanitizePublicIdentifier),
      findings: result.findings.map(sanitizeFindingIdentifiers)
    })),
    findings: report.findings.map(sanitizeFindingIdentifiers),
    ...(report.compoundChains
      ? {
          compoundChains: report.compoundChains.map((rawChain) => {
            const chain = rawChain as CompoundExploitChainV4;
            return {
              ...chain,
              title: sanitizePublicIdentifier(chain.title),
              appImpactSummary: sanitizePublicIdentifier(chain.appImpactSummary),
              ...(chain.sharedAssets
                ? { sharedAssets: chain.sharedAssets.map(sanitizePublicIdentifier) }
                : {}),
              ...(chain.confidenceRationale
                ? { confidenceRationale: sanitizePublicIdentifier(chain.confidenceRationale) }
                : {}),
              ...(chain.attackPath
                ? {
                    attackPath: {
                      summary: sanitizePublicIdentifier(chain.attackPath.summary),
                      stages: chain.attackPath.stages.map((st) => ({
                        ...st,
                        label: sanitizePublicIdentifier(st.label),
                        detail: sanitizePublicIdentifier(st.detail),
                        ...(st.target ? { target: sanitizePublicIdentifier(st.target) } : {})
                      }))
                    }
                  }
                : {}),
              ...(chain.graphPath
                ? {
                    graphPath: sanitizeGraphPathWith(
                      chain.graphPath,
                      sanitizePublicIdentifier,
                      sanitizePublicIdentifier
                    )
                  }
                : {}),
              ...(chain.symbolReachability
                ? {
                    symbolReachability: sanitizeSymbolProofWith(
                      chain.symbolReachability,
                      sanitizePublicIdentifier,
                      sanitizePublicIdentifier
                    )
                  }
                : {}),
              ...(chain.cuttableNodeIds
                ? { cuttableNodeIds: chain.cuttableNodeIds.map(sanitizePublicIdentifier) }
                : {}),
              remediationOrder: chain.remediationOrder.map(sanitizePublicIdentifier),
              auditorIds: chain.auditorIds.map(sanitizePublicIdentifier),
              links: chain.links.map((link) => ({
                ...link,
                auditorId: sanitizePublicIdentifier(link.auditorId),
                bugClass: sanitizePublicIdentifier(link.bugClass)
              })),
              ...(chain.liveProof
                ? {
                    liveProof: {
                      ...chain.liveProof,
                      summary: sanitizePublicIdentifier(chain.liveProof.summary)
                    }
                  }
                : {})
            };
          })
        }
      : {}),
    ...( (report as AuditReport & { counterfactualSummary?: CounterfactualFixDiff }).counterfactualSummary
      ? {
          counterfactualSummary: sanitizeCounterfactualWith(
            (report as AuditReport & { counterfactualSummary?: CounterfactualFixDiff }).counterfactualSummary!,
            sanitizePublicIdentifier,
            sanitizePublicIdentifier
          )
        }
      : {}),
    ...(report.keystoneFixes
      ? {
          keystoneFixes: report.keystoneFixes.map((fix) => ({
            ...fix,
            summary: sanitizePublicIdentifier(fix.summary),
            ...(fix.chainBreakerRecipe
              ? {
                  chainBreakerRecipe: {
                    actionTitle: sanitizePublicIdentifier(fix.chainBreakerRecipe.actionTitle),
                    steps: fix.chainBreakerRecipe.steps.map(sanitizePublicIdentifier),
                    agentPrompt: sanitizePublicIdentifier(fix.chainBreakerRecipe.agentPrompt),
                    regressionAssertion: sanitizePublicIdentifier(fix.chainBreakerRecipe.regressionAssertion)
                  }
                }
              : {})
          }))
        }
      : {}),
    ...(report.featureImpacts
      ? {
          featureImpacts: report.featureImpacts.map((impact) => ({
            ...impact,
            auditorIds: impact.auditorIds.map(sanitizePublicIdentifier)
          }))
        }
      : {}),
    ...(report.surfaceProfile
      ? {
          surfaceProfile: {
            ...report.surfaceProfile,
            paymentEvidence: report.surfaceProfile.paymentEvidence.map((e) =>
              sanitizePublicIdentifier(sanitizeTextForWeldShield(e, { rewriteToolNames: true }))
            ),
            authEvidence: report.surfaceProfile.authEvidence.map((e) =>
              sanitizePublicIdentifier(sanitizeTextForWeldShield(e, { rewriteToolNames: true }))
            ),
            cookiesTrackingEvidence: report.surfaceProfile.cookiesTrackingEvidence.map((e) =>
              sanitizePublicIdentifier(sanitizeTextForWeldShield(e, { rewriteToolNames: true }))
            ),
            piiEvidence: report.surfaceProfile.piiEvidence.map((e) =>
              sanitizePublicIdentifier(sanitizeTextForWeldShield(e, { rewriteToolNames: true }))
            )
          }
        }
      : {}),
    ...(report.edgeFingerprint
      ? {
          edgeFingerprint: {
            ...report.edgeFingerprint,
            evidenceHeaders: report.edgeFingerprint.evidenceHeaders.map((h) =>
              sanitizePublicIdentifier(sanitizeTextForWeldShield(h, { rewriteToolNames: true }))
            ),
            wafPassiveSummary: sanitizePublicIdentifier(
              sanitizeTextForWeldShield(report.edgeFingerprint.wafPassiveSummary, { rewriteToolNames: true })
            ),
            stack: report.edgeFingerprint.stack.map((item) => ({
              ...item,
              displayLabel: sanitizePublicIdentifier(
                sanitizeTextForWeldShield(item.displayLabel, { rewriteToolNames: true })
              )
            }))
          }
        }
      : {}),
    ...(report.aiCrawlerMatrix
      ? {
          aiCrawlerMatrix: {
            ...report.aiCrawlerMatrix,
            ...(report.aiCrawlerMatrix.robotsUrl !== undefined
              ? {
                  robotsUrl: sanitizePublicIdentifier(
                    sanitizeTextForWeldShield(report.aiCrawlerMatrix.robotsUrl, { rewriteToolNames: true })
                  )
                }
              : {}),
            contentSignals: {
              ...report.aiCrawlerMatrix.contentSignals,
              raw: report.aiCrawlerMatrix.contentSignals.raw.map((r) =>
                sanitizePublicIdentifier(sanitizeTextForWeldShield(r, { rewriteToolNames: true }))
              )
            },
            bots: report.aiCrawlerMatrix.bots.map((b) => ({
              ...b,
              note: sanitizePublicIdentifier(sanitizeTextForWeldShield(b.note, { rewriteToolNames: true })),
              matchedRule:
                b.matchedRule !== null
                  ? sanitizePublicIdentifier(
                      sanitizeTextForWeldShield(b.matchedRule, { rewriteToolNames: true })
                    )
                  : null
            }))
          }
        }
      : {}),
    ...(report.scopeCoverage
      ? {
          scopeCoverage: {
            ...report.scopeCoverage,
            ...(report.scopeCoverage.bannerTitle !== undefined
              ? {
                  bannerTitle: sanitizePublicIdentifier(
                    sanitizeTextForWeldShield(report.scopeCoverage.bannerTitle, { rewriteToolNames: true })
                  )
                }
              : {}),
            disclosureNote: sanitizePublicIdentifier(
              sanitizeTextForWeldShield(report.scopeCoverage.disclosureNote, { rewriteToolNames: true })
            )
          }
        }
      : {}),
    ...(Array.isArray(report.diagnosticWarnings)
      ? {
          diagnosticWarnings: report.diagnosticWarnings
            .filter((w): w is NonNullable<typeof w> => Boolean(w && typeof w === 'object'))
            .map((w) => {
              const rawRuleId = typeof w.ruleId === 'string' ? w.ruleId : '';
              const sanitizedRuleId = rawRuleId
                ? sanitizePublicIdentifier(
                    sanitizeTextForWeldShield(rawRuleId, { rewriteToolNames: false })
                  )
                : '';
              const scrubDiagnosticText = (value: unknown): string => {
                if (typeof value !== 'string') return '';
                let out = value;
                if (rawRuleId && sanitizedRuleId !== rawRuleId) {
                  out = out.replace(new RegExp(escapeRegExp(rawRuleId), 'g'), sanitizedRuleId);
                }
                return sanitizePublicIdentifier(
                  sanitizeTextForWeldShield(out, { rewriteToolNames: true })
                );
              };
              return {
                ...w,
                ruleId: sanitizedRuleId,
                ...(typeof w.surfaceSignal === 'string'
                  ? { surfaceSignal: scrubDiagnosticText(w.surfaceSignal) }
                  : {}),
                message: scrubDiagnosticText(w.message),
                guidance: scrubDiagnosticText(w.guidance)
              };
            })
        }
      : {}),
    ...(Array.isArray(report.coverageWarnings)
      ? {
          coverageWarnings: report.coverageWarnings
            .filter((w): w is NonNullable<typeof w> => Boolean(w && typeof w === 'object'))
            .map((w) => ({
              ...w,
              message:
                typeof w.message === 'string'
                  ? sanitizePublicIdentifier(
                      sanitizeTextForWeldShield(w.message, { rewriteToolNames: true })
                    )
                  : '',
              details: Array.isArray(w.details)
                ? w.details
                    .filter((d): d is string => typeof d === 'string')
                    .map((d) =>
                      sanitizePublicIdentifier(
                        sanitizeTextForWeldShield(d, { rewriteToolNames: true })
                      )
                    )
                : []
            }))
        }
      : {}),
    ...(Array.isArray(report.coverageGaps)
      ? {
          coverageGaps: report.coverageGaps
            .filter((g): g is NonNullable<typeof g> => Boolean(g && typeof g === 'object'))
            .map((g) => ({
              ...g,
              stack:
                typeof g.stack === 'string'
                  ? sanitizePublicIdentifier(
                      sanitizeTextForWeldShield(g.stack, { rewriteToolNames: true })
                    )
                  : '',
              evidence:
                typeof g.evidence === 'string'
                  ? sanitizePublicIdentifier(
                      sanitizeTextForWeldShield(g.evidence, { rewriteToolNames: true })
                    )
                  : '',
              recommendation:
                typeof g.recommendation === 'string'
                  ? sanitizePublicIdentifier(
                      sanitizeTextForWeldShield(g.recommendation, { rewriteToolNames: true })
                    )
                  : '',
              matchedAuditors: Array.isArray(g.matchedAuditors)
                ? g.matchedAuditors
                    .filter((id): id is string => typeof id === 'string')
                    .map((id) =>
                      AUDITOR_ID_PROPRIETARY_MAP[id.toLowerCase()] ??
                      sanitizePublicIdentifier(
                        sanitizeTextForWeldShield(id, { rewriteToolNames: true })
                      )
                    )
                : []
            }))
        }
      : {}),
    ...(report.runtimeMitigation && typeof report.runtimeMitigation === 'object'
      ? {
          runtimeMitigation: scrubPublicUnknown(
            report.runtimeMitigation
          ) as typeof report.runtimeMitigation
        }
      : {})
  };
}

export function assertNoPrivateTerms(
  content: string,
  forbiddenPatterns: readonly RegExp[],
  contextLabel?: string
): void {
  const prefix = contextLabel ? `[${contextLabel}] ` : '';
  for (const pattern of forbiddenPatterns) {
    const flags = pattern.flags.replace('g', '');
    const checkRe = new RegExp(pattern.source, flags);
    const match = checkRe.exec(content);
    if (match) {
      throw new Error(
        `${prefix}Private/forbidden term detected matching /${pattern.source}/${pattern.flags}: "${match[0]}"`
      );
    }
  }
}
