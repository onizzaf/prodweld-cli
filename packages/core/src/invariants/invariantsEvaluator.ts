import { isBlockingChain } from '../report/scoring.js';
import type {
  AppContextGraph,
  AppContextRoute,
  AppContextRouteV2,
  ArcContextGraphV2,
  AuditFinding,
  CompoundExploitChainV4,
  InvariantEnforcement,
  InvariantRule,
  ProdWeldInvariantsFile,
  SuppressedFindingRecord
} from '../types.js';
import { MAX_INVARIANT_EVALS, MAX_INVARIANT_RULES } from './invariantsSchema.js';

export interface InvariantViolation {
  invariantId: string;
  ruleKind: InvariantRule['kind'];
  severity: 'P0' | 'P1' | 'P2';
  enforcement: InvariantEnforcement;
  target: string;
  filePath?: string;
  line?: number;
  message: string;
}

export interface RejectedInvariantException {
  invariantId: string;
  target: string;
  reason: 'expired' | 'invalid-expiry' | 'wildcard-forbidden';
}

export interface InvariantEvaluationOptions {
  nowIso?: string;
  strictCve?: boolean;
  suppressedFindings?: readonly SuppressedFindingRecord[];
  suppressedSeverities?: Readonly<Record<string, 'P0' | 'P1' | 'P2'>>;
  activeSuppressionsCount?: number;
}

const KNOWN_P0_BUG_CLASSES = new Set<string>([
  'secret-exposure',
  'committed-env',
  'client-bundle-secret-leak',
  'sql-raw-query-interpolation',
  'command-injection-shell-exec',
  'ssrf-unvalidated-fetch',
  'unverified-stripe-webhook',
  'missing-rls',
  'open-firestore-rules',
  'known-dependency-cve',
  'jwt-unverified-decode'
]);

export interface InvariantEvaluationResult {
  passed: boolean;
  rulesEvaluated: number;
  evalOpsUsed: number;
  truncated: boolean;
  truncationReason?: string;
  violations: InvariantViolation[];
  blockingViolations: InvariantViolation[];
  warningViolations: InvariantViolation[];
  proposedViolations: InvariantViolation[];
  appliedExceptionsCount: number;
  rejectedExceptions: RejectedInvariantException[];
}

function normalizePosix(raw: string): string {
  const trimmed = raw.trim();
  const slashed = trimmed.indexOf('\\') >= 0 ? trimmed.replace(/\\/g, '/') : trimmed;
  return slashed.startsWith('./') ? slashed.slice(2) : slashed;
}

/**
 * Linear-time glob / prefix matcher (supports `*` within a segment and `**` across segments).
 * Never constructs `new RegExp(userPattern)` — immune to ReDoS.
 */
export function matchesGlobLinear(rawPattern: string, rawTarget: string): boolean {
  const pattern = normalizePosix(rawPattern);
  const target = normalizePosix(rawTarget);
  return matchesGlobNormalized(pattern, target);
}

function matchesGlobNormalized(pattern: string, target: string): boolean {
  if (!pattern) return false;
  if (pattern === target) return true;

  if (pattern.endsWith('/**')) {
    const prefix = pattern.slice(0, -3);
    if (target === prefix || target.startsWith(`${prefix}/`)) return true;
  }

  const patSegs = pattern.split('/');
  const tgtSegs = target.split('/');
  return matchSegments(patSegs, tgtSegs);
}

function matchSegments(patSegs: readonly string[], tgtSegs: readonly string[]): boolean {
  let pi = 0;
  let ti = 0;
  let starPi = -1;
  let starTi = 0;

  while (ti < tgtSegs.length) {
    if (pi < patSegs.length && patSegs[pi] === '**') {
      starPi = pi;
      starTi = ti;
      pi += 1;
    } else if (pi < patSegs.length && matchSegmentWildcard(patSegs[pi]!, tgtSegs[ti]!)) {
      pi += 1;
      ti += 1;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      starTi += 1;
      ti = starTi;
    } else {
      return false;
    }
  }

  while (pi < patSegs.length && patSegs[pi] === '**') {
    pi += 1;
  }
  return pi === patSegs.length;
}

function matchSegmentWildcard(pat: string, seg: string): boolean {
  if (pat === '*') return true;
  if (!pat.includes('*')) return pat === seg;

  let pi = 0;
  let si = 0;
  let starPi = -1;
  let starSi = 0;

  while (si < seg.length) {
    if (pi < pat.length && pat[pi] === seg[si]) {
      pi += 1;
      si += 1;
    } else if (pi < pat.length && pat[pi] === '*') {
      starPi = pi;
      starSi = si;
      pi += 1;
    } else if (starPi !== -1) {
      pi = starPi + 1;
      starSi += 1;
      si = starSi;
    } else {
      return false;
    }
  }

  while (pi < pat.length && pat[pi] === '*') {
    pi += 1;
  }
  return pi === pat.length;
}

interface CompiledPrefixOrGlob {
  kind: 'empty' | 'glob' | 'slash-prefix' | 'prefix';
  pat: string;
  patTrimmedSlash: string;
}

function compilePrefixOrGlob(rawPattern: string): CompiledPrefixOrGlob {
  const pat = normalizePosix(rawPattern);
  if (!pat) return { kind: 'empty', pat: '', patTrimmedSlash: '' };
  if (pat.includes('*')) return { kind: 'glob', pat, patTrimmedSlash: '' };
  if (pat.endsWith('/')) {
    return { kind: 'slash-prefix', pat, patTrimmedSlash: pat.slice(0, -1) };
  }
  return { kind: 'prefix', pat, patTrimmedSlash: '' };
}

function matchCompiled(compiled: CompiledPrefixOrGlob, normTarget: string): boolean {
  switch (compiled.kind) {
    case 'empty':
      return false;
    case 'glob':
      return matchesGlobNormalized(compiled.pat, normTarget);
    case 'slash-prefix':
      return normTarget.startsWith(compiled.pat) || normTarget === compiled.patTrimmedSlash;
    case 'prefix':
      return normTarget.startsWith(compiled.pat);
  }
}

function isArcContextV2(ctx: AppContextGraph | ArcContextGraphV2): ctx is ArcContextGraphV2 {
  return (ctx as ArcContextGraphV2).schemaVersion === '2.0.0';
}

function isRouteV2(route: AppContextRoute | AppContextRouteV2): route is AppContextRouteV2 {
  return typeof (route as AppContextRouteV2).authVerdict === 'string';
}

interface PrecomputedRouteEntry {
  raw: AppContextRoute | AppContextRouteV2;
  pathNorm: string;
  fileNorm: string;
  methodUpper: string;
  routeTarget: string;
  isPublicAllowlisted: boolean;
  guardValid: boolean;
  authVerdict: string;
  guardSet: Set<string>;
}

export function evaluateInvariants(params: {
  invariantsFile: ProdWeldInvariantsFile;
  appContext: AppContextGraph | ArcContextGraphV2;
  compoundChains?: readonly CompoundExploitChainV4[];
  findings?: readonly AuditFinding[];
  options?: InvariantEvaluationOptions;
}): InvariantEvaluationResult {
  const { invariantsFile, appContext } = params;
  const chains = params.compoundChains ?? [];
  const findings = params.findings ?? [];
  const options = params.options ?? {};

  const nowMs = options.nowIso ? Date.parse(options.nowIso) : Date.now();
  const effectiveNowMs = Number.isNaN(nowMs) ? Date.now() : nowMs;

  // Validate and index exact non-wildcard, non-expired exceptions
  const validExceptions = new Map<string, Set<string>>();
  const rejectedExceptions: RejectedInvariantException[] = [];
  for (const ex of invariantsFile.exceptions) {
    const target = ex.target.trim();
    if (target.includes('*')) {
      rejectedExceptions.push({
        invariantId: ex.invariantId,
        target: ex.target,
        reason: 'wildcard-forbidden'
      });
      continue;
    }
    const expTs = Date.parse(ex.expiresAt);
    if (Number.isNaN(expTs)) {
      rejectedExceptions.push({
        invariantId: ex.invariantId,
        target: ex.target,
        reason: 'invalid-expiry'
      });
      continue;
    }
    if (expTs <= effectiveNowMs) {
      rejectedExceptions.push({
        invariantId: ex.invariantId,
        target: ex.target,
        reason: 'expired'
      });
      continue;
    }
    let set = validExceptions.get(ex.invariantId);
    if (!set) {
      set = new Set<string>();
      validExceptions.set(ex.invariantId, set);
    }
    set.add(normalizePosix(target));
  }

  let appliedExceptionsCount = 0;
  const hasExceptions = validExceptions.size > 0;
  const isExempt = (invariantId: string, target: string, filePath?: string): boolean => {
    if (!hasExceptions) return false;
    const set = validExceptions.get(invariantId);
    if (!set) return false;
    if (set.has(normalizePosix(target))) {
      appliedExceptionsCount += 1;
      return true;
    }
    if (filePath && set.has(normalizePosix(filePath))) {
      appliedExceptionsCount += 1;
      return true;
    }
    return false;
  };

  let evalOpsUsed = 0;
  let truncated = false;
  let evalBudgetExhausted = false;
  let truncationReason: string | undefined;

  const consumeEval = (): boolean => {
    if (evalOpsUsed >= MAX_INVARIANT_EVALS) {
      evalBudgetExhausted = true;
      truncated = true;
      truncationReason = `Evaluation budget exceeded MAX_INVARIANT_EVALS (${MAX_INVARIANT_EVALS}).`;
      return false;
    }
    evalOpsUsed += 1;
    return true;
  };

  const rulesToEvaluate = invariantsFile.invariants.slice(0, MAX_INVARIANT_RULES);
  if (invariantsFile.invariants.length > MAX_INVARIANT_RULES) {
    truncated = true;
    truncationReason = `Rule count (${invariantsFile.invariants.length}) exceeded MAX_INVARIANT_RULES (${MAX_INVARIANT_RULES}).`;
  }

  const violations: InvariantViolation[] = [];
  const arcV2 = isArcContextV2(appContext) ? appContext : undefined;

  // Precompute route metadata ONCE before evaluating rules (eliminates repeated inner-loop allocations)
  let needsRoutes = false;
  for (let i = 0; i < rulesToEvaluate.length; i++) {
    const kind = rulesToEvaluate[i]!.rule.kind;
    if (kind === 'route-requires-guard' || kind === 'webhook-requires-raw-body-and-idempotency') {
      needsRoutes = true;
      break;
    }
  }

  let preRoutes: PrecomputedRouteEntry[] = [];
  if (needsRoutes && appContext.routes.length > 0) {
    const middlewareById = new Map(
      (arcV2?.middlewareMounts ?? []).map((m) => [m.id, m] as const)
    );
    const routes = appContext.routes;
    preRoutes = new Array<PrecomputedRouteEntry>(routes.length);
    for (let i = 0; i < routes.length; i++) {
      const route = routes[i]!;
      const v2 = isRouteV2(route);
      const methodUpper = route.method.toUpperCase();
      const fileNorm = normalizePosix(route.filePath);
      const pathNorm = normalizePosix(route.path);
      const guardSet = new Set<string>(route.authGuardNames);
      if (v2 && route.inheritedMiddlewareIds.length > 0) {
        for (let m = 0; m < route.inheritedMiddlewareIds.length; m++) {
          const mw = middlewareById.get(route.inheritedMiddlewareIds[m]!);
          if (mw) {
            for (let g = 0; g < mw.guardNames.length; g++) {
              guardSet.add(mw.guardNames[g]!);
            }
          }
        }
      }
      preRoutes[i] = {
        raw: route,
        pathNorm,
        fileNorm,
        methodUpper,
        routeTarget: v2 ? route.routeKey : `${fileNorm}::${methodUpper}::${route.path}`,
        isPublicAllowlisted: v2 && Boolean(route.isPublicAllowlisted),
        guardValid: v2 ? route.authGuardValid : route.hasAuthGuard,
        authVerdict: v2 ? route.authVerdict : route.hasAuthGuard ? 'VERIFIED_BLOCKING' : 'UNKNOWN_CUSTOM_GUARD',
        guardSet
      };
    }
  }

  let rulesEvaluated = 0;

  for (let rIdx = 0; rIdx < rulesToEvaluate.length; rIdx++) {
    if (evalBudgetExhausted) break;
    const entry = rulesToEvaluate[rIdx]!;
    rulesEvaluated += 1;
    const { rule, severity, enforcement } = entry;

    const recordViolation = (
      target: string,
      message: string,
      loc?: { filePath?: string; line?: number }
    ): void => {
      if (isExempt(rule.id, target, loc?.filePath)) return;
      violations.push({
        invariantId: rule.id,
        ruleKind: rule.kind,
        severity,
        enforcement,
        target,
        ...(loc?.filePath ? { filePath: loc.filePath } : {}),
        ...(loc?.line ? { line: loc.line } : {}),
        message
      });
    };

    if (rule.kind === 'route-requires-guard') {
      const compiledPrefix = compilePrefixOrGlob(rule.routePrefix);
      const compiledPublicPaths = rule.allowPublicPaths
        ? rule.allowPublicPaths.map(compilePrefixOrGlob)
        : undefined;
      const allowMethods = rule.methods ? new Set<string>(rule.methods) : undefined;
      const reqGuards = rule.requiredGuardsAnyOf;
      const reqGuardsLen = reqGuards.length;
      const reqGuard0 = reqGuards[0];

      for (let i = 0; i < preRoutes.length; i++) {
        if (!consumeEval()) break;
        const pr = preRoutes[i]!;
        if (!matchCompiled(compiledPrefix, pr.pathNorm)) continue;
        if (allowMethods && !allowMethods.has(pr.methodUpper)) continue;
        if (pr.isPublicAllowlisted) continue;

        if (compiledPublicPaths) {
          let isPublic = false;
          for (let p = 0; p < compiledPublicPaths.length; p++) {
            if (matchCompiled(compiledPublicPaths[p]!, pr.pathNorm)) {
              isPublic = true;
              break;
            }
          }
          if (isPublic) continue;
        }

        let hasRequiredGuard = false;
        if (pr.guardValid) {
          if (reqGuardsLen === 1) {
            hasRequiredGuard = pr.guardSet.has(reqGuard0!);
          } else {
            for (let g = 0; g < reqGuardsLen; g++) {
              if (pr.guardSet.has(reqGuards[g]!)) {
                hasRequiredGuard = true;
                break;
              }
            }
          }
        }

        if (!pr.guardValid || !hasRequiredGuard) {
          recordViolation(
            pr.routeTarget,
            `Route ${pr.methodUpper} ${pr.raw.path} lacks a valid required guard (${reqGuards.join(' | ')}).`,
            { filePath: pr.raw.filePath, line: pr.raw.line }
          );
        }
      }
    } else if (rule.kind === 'sql-tables-require-rls') {
      const schemaAllow = new Set(rule.schemaAllowlist.map((s) => s.toLowerCase()));
      const excludeSet = new Set((rule.excludeTables ?? []).map((t) => t.toLowerCase()));

      if (arcV2?.dbSchema) {
        for (const table of Object.values(arcV2.dbSchema.tables)) {
          if (!consumeEval()) break;
          if (!schemaAllow.has(table.schemaName.toLowerCase())) continue;
          const qualified = `${table.schemaName}.${table.name}`.toLowerCase();
          if (excludeSet.has(table.name.toLowerCase()) || excludeSet.has(qualified)) continue;

          if (!table.rlsEnabled || table.rlsExplicitlyDisabled === true) {
            recordViolation(
              `${table.schemaName}.${table.name}`,
              `Table "${table.schemaName}.${table.name}" does not have active Row Level Security enabled in merged schema state.`,
              { filePath: table.filePath, line: table.line }
            );
          }
        }
      } else {
        for (const f of findings) {
          if (!consumeEval()) break;
          if (f.bugClass !== 'missing-rls' && f.bugClass !== 'schema-rls-operation-drift') continue;
          const target = f.filePath ? normalizePosix(f.filePath) : f.id;
          recordViolation(
            target,
            f.title,
            { filePath: f.filePath, line: f.line }
          );
        }
      }
    } else if (rule.kind === 'forbidden-import-edge') {
      const fromPatNorm = normalizePosix(rule.fromGlob);
      const toPatsNorm = rule.toPatterns.map(normalizePosix);
      const checkedKeys = new Set<string>();
      const runtimeEdgePairs = new Set<string>();
      const typeOnlyEdgePairs = new Set<string>();

      if (arcV2 && arcV2.symbolEdges.length > 0) {
        for (const edge of arcV2.symbolEdges) {
          const isTypeOnly = (edge as { isTypeOnly?: boolean }).isTypeOnly === true;
          const fromNorm = normalizePosix(edge.fromFile);
          const targets = [edge.targetFile, edge.targetPackage, edge.specifier].filter(
            (x): x is string => typeof x === 'string' && x.length > 0
          );
          for (const tgt of targets) {
            const key = `${fromNorm}->${normalizePosix(tgt)}`;
            if (isTypeOnly) {
              typeOnlyEdgePairs.add(key);
            } else {
              runtimeEdgePairs.add(key);
            }
          }
        }

        for (const edge of arcV2.symbolEdges) {
          if (!consumeEval()) break;
          const maybeTypeOnly = (edge as { isTypeOnly?: boolean }).isTypeOnly === true;
          if (maybeTypeOnly) continue;
          const fromNorm = normalizePosix(edge.fromFile);
          if (!matchesGlobNormalized(fromPatNorm, fromNorm)) continue;

          const targets = [edge.targetFile, edge.targetPackage, edge.specifier].filter(
            (x): x is string => typeof x === 'string' && x.length > 0
          );
          for (const tgt of targets) {
            const tgtNorm = normalizePosix(tgt);
            const matchesForbidden = toPatsNorm.some((pat) => matchesGlobNormalized(pat, tgtNorm));
            if (matchesForbidden) {
              const pairKey = `${fromNorm}->${tgtNorm}`;
              if (!checkedKeys.has(pairKey)) {
                checkedKeys.add(pairKey);
                recordViolation(
                  pairKey,
                  `Forbidden non-type import edge from "${edge.fromFile}" to "${tgt}".`,
                  { filePath: edge.fromFile, line: edge.callLines?.[0] }
                );
              }
              break;
            }
          }
        }
      }

      const importEdges = appContext.importEdges ?? {};
      for (const [fromFile, targets] of Object.entries(importEdges)) {
        if (evalBudgetExhausted) break;
        const fromNorm = normalizePosix(fromFile);
        if (!matchesGlobNormalized(fromPatNorm, fromNorm)) continue;
        for (const tgt of targets) {
          if (!consumeEval()) break;
          const tgtNorm = normalizePosix(tgt);
          const pairKey = `${fromNorm}->${tgtNorm}`;
          if (typeOnlyEdgePairs.has(pairKey) && !runtimeEdgePairs.has(pairKey)) {
            continue;
          }
          if (checkedKeys.has(pairKey)) continue;
          const matchesForbidden = toPatsNorm.some((pat) => matchesGlobNormalized(pat, tgtNorm));
          if (matchesForbidden) {
            checkedKeys.add(pairKey);
            recordViolation(
              pairKey,
              `Forbidden non-type import edge from "${fromFile}" to "${tgt}".`,
              { filePath: fromFile }
            );
          }
        }
      }
    } else if (rule.kind === 'max-compound-chains') {
      const blockingByMega = new Map<string, number>();
      let blockingCount = 0;

      const findingMap = new Map(findings.map((f) => [f.id, f] as const));
      for (const chain of chains) {
        if (!consumeEval()) break;
        if (chain.fusionKind === 'corroborated-root-cause') continue;
        const hasMaliciousPackage =
          Boolean(chain.hasMaliciousPackage) ||
          chain.findingIds.some((fid) => findingMap.get(fid)?.isMaliciousPackage === true);
        const hasCisaKev =
          Boolean(chain.hasCisaKev) ||
          chain.findingIds.some((fid) => findingMap.get(fid)?.activelyExploited === true);
        if (
          !isBlockingChain(chain, {
            strictCve: options.strictCve,
            hasMaliciousPackage,
            hasCisaKev
          })
        ) {
          continue;
        }
        blockingCount += 1;
        blockingByMega.set(
          chain.megaAuditorName,
          (blockingByMega.get(chain.megaAuditorName) ?? 0) + 1
        );
      }

      if (blockingCount > rule.maxBlockingChains) {
        recordViolation(
          'compound-chains:total',
          `Blocking compound exploit chains (${blockingCount}) exceed allowed maximum (${rule.maxBlockingChains}).`
        );
      }
      if (rule.maxByMegaAuditor) {
        for (const [mega, limit] of Object.entries(rule.maxByMegaAuditor)) {
          const observed = blockingByMega.get(mega) ?? 0;
          if (observed > limit) {
            recordViolation(
              `compound-chains:${mega}`,
              `Blocking chains for ${mega} (${observed}) exceed allowed maximum (${limit}).`
            );
          }
        }
      }
    } else if (rule.kind === 'no-unscoped-orm-mutation') {
      const ormSet = new Set(rule.orms.map((o) => o.toLowerCase()));
      const selectTables = new Set((rule.requireExplicitSelectOnTables ?? []).map((t) => t.toLowerCase()));

      if (rule.requireTenantOrOwnerPredicate) {
        for (const f of findings) {
          if (!consumeEval()) break;
          if (
            f.bugClass !== 'schema-tenant-scope-omitted' &&
            f.bugClass !== 'idor-missing-owner-scope' &&
            f.bugClass !== 'mass-assignment-orm-write'
          ) {
            continue;
          }
          const haystack = `${f.title} ${f.detail} ${f.evidence}`.toLowerCase();
          const mentionsKnownOrm = ['prisma', 'drizzle', 'supabase'].some((o) => haystack.includes(o));
          const matchesConfiguredOrm =
            !mentionsKnownOrm || [...ormSet].some((o) => haystack.includes(o));
          if (!matchesConfiguredOrm) continue;

          const target = f.filePath ? `${normalizePosix(f.filePath)}:${f.line ?? 0}` : f.id;
          recordViolation(target, f.title, { filePath: f.filePath, line: f.line });
        }
      }

      if (selectTables.size > 0) {
        for (const f of findings) {
          if (!consumeEval()) break;
          if (f.bugClass !== 'silent-pii-credential-overfetch') continue;
          const haystack = `${f.title} ${f.detail} ${f.evidence}`.toLowerCase();
          if ([...selectTables].some((t) => haystack.includes(t))) {
            const target = f.filePath ? `${normalizePosix(f.filePath)}:${f.line ?? 0}` : f.id;
            recordViolation(target, f.title, { filePath: f.filePath, line: f.line });
          }
        }
        if (arcV2?.rscBoundaries) {
          for (const edge of arcV2.rscBoundaries.serverToClientPropEdges) {
            if (!consumeEval()) break;
            if (!edge.isUnprojectedOrmRow || !edge.tableHint) continue;
            if (selectTables.has(edge.tableHint.toLowerCase())) {
              const target = `${normalizePosix(edge.serverFile)}:${edge.line}:${edge.tableHint}`;
              recordViolation(
                target,
                `Unprojected ORM row for table "${edge.tableHint}" passed via RSC prop "${edge.propName}".`,
                { filePath: edge.serverFile, line: edge.line }
              );
            }
          }
        }
      }
    } else if (rule.kind === 'webhook-requires-raw-body-and-idempotency') {
      const compiledRoutePat = compilePrefixOrGlob(rule.routePattern);
      const webhookBugClasses = new Set([
        'unverified-stripe-webhook',
        'webhook-parsed-json-before-verify',
        'webhook-missing-idempotency',
        'webhook-replay-timestamp-unguarded'
      ]);
      const matchedRouteFiles = new Set<string>();

      for (let i = 0; i < preRoutes.length; i++) {
        const pr = preRoutes[i]!;
        if (!matchCompiled(compiledRoutePat, pr.pathNorm)) continue;
        matchedRouteFiles.add(pr.fileNorm);
        if (!consumeEval()) break;
        if (!pr.guardValid) {
          recordViolation(
            pr.routeTarget,
            `Webhook route ${pr.methodUpper} ${pr.raw.path} lacks verified raw-body signature/guard (${pr.authVerdict}).`,
            { filePath: pr.raw.filePath, line: pr.raw.line }
          );
        }
      }

      for (const f of findings) {
        if (!consumeEval()) break;
        if (!webhookBugClasses.has(f.bugClass)) continue;
        const normFile = f.filePath ? normalizePosix(f.filePath) : undefined;
        if (
          normFile &&
          matchedRouteFiles.size > 0 &&
          !matchedRouteFiles.has(normFile) &&
          !matchCompiled(compiledRoutePat, normFile)
        ) {
          continue;
        }
        const target = normFile ? `${normFile}:${f.bugClass}` : f.id;
        recordViolation(target, f.title, { filePath: f.filePath, line: f.line });
      }
    } else if (rule.kind === 'no-new-suppression-for-severity') {
      const blockedSevs = new Set(rule.blockedSeverities);
      const findingById = new Map(findings.map((f) => [f.id, f] as const));
      for (const sup of options.suppressedFindings ?? []) {
        if (!consumeEval()) break;
        const sev =
          options.suppressedSeverities?.[sup.findingId] ??
          sup.severity ??
          findingById.get(sup.findingId)?.severity ??
          (KNOWN_P0_BUG_CLASSES.has(sup.bugClass) ? 'P0' : undefined);
        if (sev && blockedSevs.has(sev as 'P0')) {
          const target = sup.filePath
            ? `${normalizePosix(sup.filePath)}::${sup.bugClass}`
            : sup.bugClass;
          recordViolation(
            target,
            `Suppression of ${sev} finding "${sup.bugClass}" violates policy.`,
            { filePath: sup.filePath }
          );
        }
      }
      const activeCount =
        options.activeSuppressionsCount ?? options.suppressedFindings?.length;
      if (
        rule.maxActiveSuppressions !== undefined &&
        activeCount !== undefined &&
        activeCount > rule.maxActiveSuppressions
      ) {
        if (consumeEval()) {
          recordViolation(
            'suppressions:total',
            `Active suppressions (${activeCount}) exceed allowed maximum (${rule.maxActiveSuppressions}).`
          );
        }
      }
    }
  }

  const blockingViolations = violations.filter((v) => v.enforcement === 'enforce');
  const warningViolations = violations.filter((v) => v.enforcement === 'warn');
  const proposedViolations = violations.filter((v) => v.enforcement === 'proposed');

  return {
    passed: blockingViolations.length === 0,
    rulesEvaluated,
    evalOpsUsed,
    truncated,
    ...(truncationReason ? { truncationReason } : {}),
    violations,
    blockingViolations,
    warningViolations,
    proposedViolations,
    appliedExceptionsCount,
    rejectedExceptions
  };
}
