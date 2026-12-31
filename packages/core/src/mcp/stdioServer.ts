import fs from 'node:fs';
import path from 'node:path';
import {
  verifyMcpManifestLock,
  type McpLockManifest,
  type McpLockToolInput,
  type McpToolAnnotations
} from '../analysis/mcpManifestLock.js';
import type { DeterministicCodemodId } from '../autofix/autofixCatalog.js';
import { MULTI_FILE_RECIPE_IDS, type MultiFileRecipeId } from '../autofix/recipes/index.js';
import { rollbackJournalById } from '../autofix/rollbackJournal.js';
import { runVerifiedAutoFixWithChainZeroGate } from '../autofix/verifiedFixRunner.js';
import { evaluateInvariants } from '../invariants/invariantsEvaluator.js';
import { inferInvariantsFromArcContext, writeInvariantsFile } from '../invariants/invariantsInfer.js';
import { validateInvariantsFile } from '../invariants/invariantsSchema.js';
import { runPreShipGuard, type GuardMode, type GuardPhase } from './guardRunner.js';
import { finalizeFixLoop, startFixLoop, stepFixLoop } from '../loops/fixLoop.js';
import { verifyPatchWithBreaker } from '../loops/patchBreakerVerifier.js';
import { runClientPack } from '../loops/clientPack.js';
import { checkBadgeEligibility, renderVerifiedBadge } from '../report/badgeRenderer.js';
import { summarizeCompliance } from '../report/complianceMap.js';
import { diffReports } from '../report/diff.js';
import {
  buildWeldedShutProofModel,
  renderWeldedShutMarkdown,
  writeWeldedShutProofArtifacts
} from '../report/weldedShutProofRenderer.js';
import { simulateKeystoneFix } from '../runner/counterfactualSimulator.js';
import { loadProdWeldConfig, runAudit } from '../runner/runAudit.js';
import { addSuppressionToFile } from '../runner/suppressions.js';
import { loadOrRefreshWarmContext } from './warmContextCache.js';
import type { AuditFinding, AuditReport, CompoundExploitChain } from '../types.js';

export const MCP_PROTOCOL_VERSION = '2024-11-05';
export const MCP_SERVER_NAME = 'prodweld-mcp';
export const MCP_SERVER_VERSION = '2.3.0';

const RESERVED_WINDOWS_DEVICE_RE = /^(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\..*)?$/i;

interface ParsedPathNamespace {
  normalized: string;
  isUnc: boolean;
  uncShareRoot?: string;
}

function parseAndValidatePathNamespace(rawPath: string): ParsedPathNamespace {
  if (typeof rawPath !== 'string' || rawPath.trim().length === 0) {
    throw new Error('Path rejected: empty path.');
  }
  const trimmed = rawPath;

  // Rule 1a: Null bytes and ASCII control chars
  if (/[\x00-\x1f\x7f]/.test(trimmed)) {
    throw new Error('Path rejected: contains null byte or control character.');
  }

  // Rule 1b: URL-encoded traversal or path separators
  if (/(?:%2e|%2f|%5c)/i.test(trimmed)) {
    throw new Error('Path rejected: URL-encoded traversal or separator is forbidden.');
  }

  // Rule 1c: Windows device namespace paths (\\.\*, //./*, \\?\GLOBALROOT\*, //?/GLOBALROOT/*)
  if (/^(?:\\\\\.|\/\/\.|\\\\\?\\GLOBALROOT|\/\/\?\/GLOBALROOT)/i.test(trimmed)) {
    throw new Error(`Path rejected: Windows device namespace is forbidden (${trimmed}).`);
  }

  // Rule 1d: Windows drive-relative paths (e.g. C:foo.ts, D:../secret.ts)
  if (/^[A-Za-z]:(?![\\/])/.test(trimmed)) {
    throw new Error(`Path rejected: Windows drive-relative path is forbidden (${trimmed}).`);
  }

  // Rule 2: Normalize Windows extended-length prefixes (\\?\C:\... and \\?\UNC\server\share\...)
  let work = trimmed;
  if (/^(?:\\\\\?\\UNC\\|\/\/\?\/UNC\/)/i.test(work)) {
    work = '//' + work.slice(8).replace(/\\/g, '/');
  } else if (/^(?:\\\\\?\\|\/\/\?\/)[A-Za-z]:[\\/]/i.test(work)) {
    work = work.slice(4);
  } else if (/^(?:\\\\\?\\|\/\/\?\/)/.test(work)) {
    throw new Error(`Path rejected: unsupported extended-length namespace (${trimmed}).`);
  }

  const slashNorm = work.replace(/\\/g, '/');
  const isUnc = slashNorm.startsWith('//');
  let uncShareRoot: string | undefined;
  if (isUnc) {
    const parts = slashNorm.slice(2).split('/').filter(Boolean);
    if (parts.length < 2) {
      throw new Error(`Path rejected: malformed UNC path (${trimmed}).`);
    }
    uncShareRoot = `//${parts[0]!.toLowerCase()}/${parts[1]!.toLowerCase()}`;
  }

  // Rule 4: Validate raw segments BEFORE path.resolve strips trailing dots/spaces or ADS
  const segSource = isUnc ? slashNorm.slice(2) : work;
  const rawSegments = segSource.split(/[\\/]+/);
  for (let i = 0; i < rawSegments.length; i++) {
    const seg = rawSegments[i]!;
    if (!seg || seg === '.' || seg === '..') continue;
    // Allow Windows drive letter prefix ONLY at index 0 (e.g. C:)
    if (i === 0 && /^[A-Za-z]:$/.test(seg)) continue;

    if (seg.includes(':')) {
      throw new Error(`Path rejected: NTFS Alternate Data Stream (":") is forbidden in "${seg}".`);
    }
    if (/[.\s]$/.test(seg)) {
      throw new Error(`Path rejected: trailing dot or space in segment "${seg}" is forbidden.`);
    }
    if (RESERVED_WINDOWS_DEVICE_RE.test(seg)) {
      throw new Error(`Path rejected: reserved Windows device name "${seg}" is forbidden.`);
    }
  }

  return { normalized: work, isUnc, uncShareRoot };
}

function toBoundaryPosix(p: string, caseInsensitive = process.platform === 'win32'): string {
  const posix = p.replace(/\\/g, '/').replace(/\/+$/, '');
  return caseInsensitive ? posix.toLowerCase() : posix;
}

function isWithinPosixBoundary(
  candAbs: string,
  rootAbs: string,
  caseInsensitive = process.platform === 'win32'
): boolean {
  const cand = toBoundaryPosix(candAbs, caseInsensitive);
  const root = toBoundaryPosix(rootAbs, caseInsensitive);
  if (root === '') {
    return cand.startsWith('/');
  }
  return cand === root || cand.startsWith(`${root}/`);
}

export interface PathJailFsOps {
  existsSync: typeof fs.existsSync;
  lstatSync: typeof fs.lstatSync;
  realpathSync: {
    (p: fs.PathLike): string;
    native?: (p: fs.PathLike) => string;
  };
}

function resolveExistingPathNative(absPath: string, fsOps: PathJailFsOps): string {
  if (typeof fsOps.realpathSync.native === 'function') {
    return fsOps.realpathSync.native(absPath);
  }
  return fsOps.realpathSync(absPath);
}

function assertExistingPrefixComponentsSafe(
  absCandidate: string,
  realRoot: string,
  fsOps: PathJailFsOps,
  isWinMode: boolean
): void {
  const pmod = isWinMode ? path.win32 : path;
  const parsed = pmod.parse(absCandidate);
  const remainder = absCandidate.slice(parsed.root.length);
  const segments = remainder.split(/[\\/]+/).filter(Boolean);
  let cursor = parsed.root;

  for (const seg of segments) {
    cursor = pmod.join(cursor, seg);
    let st: fs.Stats | null = null;
    try {
      st = fsOps.lstatSync(cursor);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === 'ENOENT') {
        break;
      }
      throw new Error(`Path rejected: cannot inspect "${cursor}" (${code ?? 'error'}).`);
    }
    if (st && st.isSymbolicLink()) {
      let realLinkTarget: string;
      try {
        realLinkTarget = resolveExistingPathNative(cursor, fsOps);
      } catch {
        throw new Error(`Path rejected: broken symlink/junction at "${cursor}".`);
      }
      if (!isWithinPosixBoundary(realLinkTarget, realRoot, isWinMode)) {
        throw new Error(`Path rejected: symlink/junction "${cursor}" escapes allowed root.`);
      }
    }
  }
}

/**
 * SVL-Hardened Windows & POSIX Path-Jail (`canonicalizeAndAssertInRoot`):
 * Enforces all 5 Blueprint §2.5 rules:
 * 1. Rejects null bytes, control chars, URL-encoded traversal, Windows device namespaces (`\\.\*`, `\\?\GLOBALROOT\*`), and drive-relative paths (`C:foo.ts`).
 * 2. Normalizes `\\?\C:\...` and `\\?\UNC\server\share\...`; rejects UNC paths unless `allowedRoot` is that exact UNC share root.
 * 3. Uses `fs.realpathSync.native()` (resolves 8.3 short names, NTFS junctions, symlinks); walks up to deepest existing ancestor for non-existent paths and `lstatSync`s prefix components.
 * 4. Rejects NTFS Alternate Data Streams (`:`), reserved Windows device names (`CON`..`LPT9`), and trailing dots/spaces on segments.
 * 5. Enforces boundary-safe POSIX equality (`cand === root || cand.startsWith(root + '/')`).
 */
export function canonicalizeAndAssertInRoot(
  targetPath: string,
  allowedRoot: string,
  fsOps: PathJailFsOps = fs
): string {
  const rootNs = parseAndValidatePathNamespace(allowedRoot);
  const targetNs = parseAndValidatePathNamespace(targetPath);

  const isWinMode =
    process.platform === 'win32' ||
    /^[A-Za-z]:[\\/]/.test(rootNs.normalized) ||
    rootNs.isUnc ||
    /^[A-Za-z]:[\\/]/.test(targetNs.normalized) ||
    targetNs.isUnc;
  const pmod = isWinMode ? path.win32 : path;

  const resolvedRootRaw = pmod.resolve(rootNs.normalized);
  const realRoot = fsOps.existsSync(resolvedRootRaw)
    ? resolveExistingPathNative(resolvedRootRaw, fsOps)
    : resolvedRootRaw;

  if (targetNs.isUnc) {
    if (!rootNs.isUnc || targetNs.uncShareRoot !== rootNs.uncShareRoot) {
      throw new Error(`Path rejected: UNC path "${targetPath}" is outside allowed root.`);
    }
  }

  const isTargetAbs =
    pmod.isAbsolute(targetNs.normalized) ||
    targetNs.isUnc ||
    /^[A-Za-z]:[\\/]/.test(targetNs.normalized);
  const absCandidate = isTargetAbs
    ? pmod.resolve(targetNs.normalized)
    : pmod.resolve(realRoot, targetNs.normalized);

  // Check intermediate existing components for symlink/junction escapes
  assertExistingPrefixComponentsSafe(absCandidate, realRoot, fsOps, isWinMode);

  let canonicalTarget: string;
  let lstatTarget: fs.Stats | null = null;
  try {
    lstatTarget = fsOps.lstatSync(absCandidate);
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code;
    if (code !== 'ENOENT') {
      throw new Error(`Path rejected: cannot stat "${absCandidate}" (${code ?? 'error'}).`);
    }
  }

  if (lstatTarget !== null) {
    if (lstatTarget.isSymbolicLink()) {
      try {
        canonicalTarget = resolveExistingPathNative(absCandidate, fsOps);
      } catch {
        throw new Error(`Path rejected: broken symlink/junction "${absCandidate}".`);
      }
    } else {
      canonicalTarget = resolveExistingPathNative(absCandidate, fsOps);
    }
  } else {
    // Non-existent target: walk up to deepest existing ancestor, realpathSync.native it, and re-append tail segments
    let current = pmod.dirname(absCandidate);
    const tailSegments: string[] = [pmod.basename(absCandidate)];
    while (true) {
      if (fsOps.existsSync(current)) {
        const realAncestor = resolveExistingPathNative(current, fsOps);
        canonicalTarget = pmod.join(realAncestor, ...tailSegments.reverse());
        break;
      }
      const parent = pmod.dirname(current);
      if (parent === current) {
        throw new Error(`Path rejected: no existing ancestor found for "${absCandidate}".`);
      }
      tailSegments.push(pmod.basename(current));
      current = parent;
    }
  }

  if (!isWithinPosixBoundary(canonicalTarget, realRoot, isWinMode)) {
    throw new Error(
      `Path rejected: "${targetPath}" resolves outside allowed root "${realRoot}".`
    );
  }

  return canonicalTarget;
}

export interface JsonRpcRequest {
  jsonrpc: '2.0';
  id?: string | number | null;
  method: string;
  params?: Record<string, unknown>;
}

export interface JsonRpcResponse {
  jsonrpc: '2.0';
  id: string | number | null;
  result?: unknown;
  error?: { code: number; message: string; data?: unknown };
}

export interface McpToolDefinition {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export const MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'prodweld_check_fast',
    description: 'Run Tier 1 fast repo audit (secrets, RLS, injection/SSRF, vibe-code structural pack, CI workflows, false-green tests, hygiene) with Keystone-prioritized paginated findings and paginated compound chains.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Absolute or relative path to the target repository.' },
        page: { type: 'number', description: '1-indexed findings page number (default 1).' },
        pageSize: { type: 'number', description: 'Findings per page (default 50, max 200).' },
        chainPage: { type: 'number', description: '1-indexed compound chains page number (default 1).' },
        chainPageSize: { type: 'number', description: 'Compound chains per page (default 20, max 100).' },
        chainCursor: { type: 'string', description: 'Optional opaque cursor for compound chains pagination.' }
      },
      required: ['repoPath']
    }
  },
  {
    name: 'prodweld_check_release',
    description: 'Run Tier 3 release audit across repo and/or live URL or static build directory (includes WeldXRay, WeldEdge, WeldA11y, WeldCrawl) with Keystone-prioritized paginated findings and paginated compound chains.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Optional repository path.' },
        url: { type: 'string', description: 'Optional live http/https URL.' },
        staticDir: { type: 'string', description: 'Optional static build directory.' },
        routes: { type: 'array', items: { type: 'string' }, description: 'Optional explicit route list.' },
        crawl: { type: 'boolean', description: 'Enable same-origin multi-page route discovery.' },
        online: { type: 'boolean', description: 'Enable online supply-chain & DNS/TLS checks.' },
        outDir: { type: 'string', description: 'Optional output directory.' },
        page: { type: 'number', description: '1-indexed findings page number (default 1).' },
        pageSize: { type: 'number', description: 'Findings per page (default 50, max 200).' },
        chainPage: { type: 'number', description: '1-indexed compound chains page number (default 1).' },
        chainPageSize: { type: 'number', description: 'Compound chains per page (default 20, max 100).' },
        chainCursor: { type: 'string', description: 'Optional opaque cursor for compound chains pagination.' }
      }
    }
  },
  {
    name: 'prodweld_scan_diff',
    description: 'Run PR-diff incremental repo audit scoped to changedFiles or baseRef while preserving full ArcContext graph awareness and paginated compound chains.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path.' },
        changedFiles: { type: 'array', items: { type: 'string' }, description: 'Explicit list of changed relative file paths.' },
        baseRef: { type: 'string', description: 'Git base ref (e.g. origin/main).' },
        tier: { type: 'string', description: 'fast or push (default fast).' },
        page: { type: 'number', description: '1-indexed findings page number (default 1).' },
        pageSize: { type: 'number', description: 'Findings per page (default 50, max 200).' },
        chainPage: { type: 'number', description: '1-indexed compound chains page number (default 1).' },
        chainPageSize: { type: 'number', description: 'Compound chains per page (default 20, max 100).' },
        chainCursor: { type: 'string', description: 'Optional opaque cursor for compound chains pagination.' }
      },
      required: ['repoPath']
    }
  },
  {
    name: 'prodweld_apply_and_verify_fix',
    description: 'Plan, sandbox-verify (target typecheck + tests + WeldDiff Chain-Zero proof), and optionally apply deterministic ProdWeld codemods atomically. Requires planDigest from apply: false preview when apply: true.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path.' },
        staticDir: { type: 'string', description: 'Optional static public directory.' },
        apply: { type: 'boolean', description: 'Commit verified patch to repoPath only if all gates pass (default false dry-run).' },
        recipeIds: { type: 'array', items: { type: 'string' }, description: 'Optional subset of codemod/recipe IDs to execute.' },
        codemodIds: { type: 'array', items: { type: 'string' }, description: 'Optional subset of deterministic codemod IDs.' },
        planDigest: { type: 'string', description: 'SHA-256 planDigest from dry-run preview (required when apply: true).' },
        expectedHeadSha: { type: 'string', description: 'Optional expected git HEAD SHA TOCTOU guard.' },
        requireChainZero: { type: 'boolean', description: 'Require 0 remaining active compound exploit chains.' },
        verifyLiveUrl: { type: 'string', description: 'Optional live URL to verify post-patch.' },
        trustTargetScripts: { type: 'boolean', description: 'Allow executing target package.json typecheck/test scripts (default false).' }
      },
      required: ['repoPath']
    }
  },
  {
    name: 'prodweld_loop_start',
    description: 'Initialize a baseline-driven WeldFix loop (writes loop-state.json in outDir).',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path.' },
        url: { type: 'string', description: 'Optional live target URL.' },
        staticDir: { type: 'string', description: 'Optional static build directory.' },
        outDir: { type: 'string', description: 'Directory for loop-state.json and artifacts.' }
      },
      required: ['repoPath', 'outDir']
    }
  },
  {
    name: 'prodweld_loop_step',
    description: 'Run targeted delta replay inside an active WeldFix loop (loop-state.json in outDir).',
    inputSchema: {
      type: 'object',
      properties: {
        outDir: { type: 'string', description: 'Directory containing loop-state.json.' }
      },
      required: ['outDir']
    }
  },
  {
    name: 'prodweld_loop_finalize',
    description: 'Run the mandatory un-skipped RELEASE_VERIFIED gate to close an active WeldFix loop.',
    inputSchema: {
      type: 'object',
      properties: {
        outDir: { type: 'string', description: 'Directory containing loop-state.json.' },
        renderPdf: { type: 'boolean', description: 'Render PDF diff artifact (default true).' }
      },
      required: ['outDir']
    }
  },
  {
    name: 'prodweld_suppress',
    description: 'Add a governed, expiring suppression entry to .prodweld-suppressions.json (zero silent/wildcard ignores).',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path.' },
        bugClass: { type: 'string', description: 'Explicit non-wildcard bugClass ID.' },
        filePath: { type: 'string', description: 'Optional relative file path scope.' },
        reason: { type: 'string', description: 'Justification reason.' },
        owner: { type: 'string', description: 'Responsible team or owner.' },
        expiresAt: { type: 'string', description: 'Future ISO expiration date (YYYY-MM-DD).' }
      },
      required: ['repoPath', 'bugClass', 'reason', 'owner', 'expiresAt']
    }
  },
  {
    name: 'prodweld_verify_badge',
    description: 'Evaluate 95-100/100 PASS + Chain-Zero (0 active exploit chains) eligibility for the Verified Clean by ProdWeld SVG badge from an AuditReport JSON file.',
    inputSchema: {
      type: 'object',
      properties: {
        reportPath: { type: 'string', description: 'Path to scorecard.json AuditReport file.' },
        scorecardUrl: { type: 'string', description: 'Optional target link URL for the embed snippet.' },
        label: { type: 'string', description: 'Optional short display label (sanitized via WeldShield).' }
      },
      required: ['reportPath']
    }
  },
  {
    name: 'prodweld_client_pack',
    description: 'Generate a complete WeldShield-verified paid client delivery pack (SOW, scorecard, fix plan, red-team guide, handoff, gated badge, manifest).',
    inputSchema: {
      type: 'object',
      properties: {
        clientName: { type: 'string', description: 'Client display name.' },
        packageName: { type: 'string', description: 'Optional package label.' },
        repoPath: { type: 'string', description: 'Optional repository path.' },
        url: { type: 'string', description: 'Optional live target URL.' },
        staticDir: { type: 'string', description: 'Optional static build directory.' },
        outDir: { type: 'string', description: 'Optional output directory.' },
        renderPdf: { type: 'boolean', description: 'Render scorecard PDF (default false for fast agent calls).' }
      },
      required: ['clientName']
    }
  },
  {
    name: 'prodweld_render_proof_card',
    description: 'Render a WeldShield-sanitized shareable Welded-Shut Proof Card (1200x630 OG PNG, self-contained HTML, and Markdown scorecard) from a single AuditReport JSON or before/after pair.',
    inputSchema: {
      type: 'object',
      properties: {
        afterReportPath: { type: 'string', description: 'Path to the verified AuditReport scorecard.json.' },
        beforeReportPath: { type: 'string', description: 'Optional baseline scorecard.json for Before -> After delta proof.' },
        outDir: { type: 'string', description: 'Optional output directory to write welded-shut-proof.{html,md,png}.' },
        skipPng: { type: 'boolean', description: 'Skip headless browser PNG rendering (default false).' }
      },
      required: ['afterReportPath']
    }
  },
  {
    name: 'prodweld_guard_edit',
    description: 'Run the <2s WeldMCP Pre-Ship Firewall on recently edited files (+ 1-hop ArcContext importers) using warm in-memory caching. Defaults to non-blocking diagnostic feedback on post-edit; opt-in autoHeal runs isolated verifiedFixRunner.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path.' },
        filePaths: { type: 'array', items: { type: 'string' }, description: 'Changed or targeted relative/absolute file paths.' },
        staged: { type: 'boolean', description: 'Include currently git-staged files (default false).' },
        phase: { type: 'string', description: 'Hook phase: pre-tool, post-edit, or pre-commit (default post-edit).' },
        mode: { type: 'string', description: 'Guard mode: block, suggest, or auto-heal (defaults to block for pre-tool/pre-commit, suggest for post-edit).' },
        maxLatencyMs: { type: 'number', description: 'Latency budget in milliseconds (default 2000).' },
        commandText: { type: 'string', description: 'Optional shell command text to inspect for secret-dump patterns.' }
      },
      required: ['repoPath']
    },
    annotations: { readOnlyHint: false, destructiveHint: false }
  },
  {
    name: 'prodweld_verify_mcp_manifest',
    description: 'Compute deterministic Web-Crypto SHA-256 tool hashes (mcp-lock.json), verify against an existing lockfile for rug-pull mutations, and check MCP tool definitions for hidden Unicode/bidi spoofing, cross-server shadowing, and unguarded destructive tools.',
    inputSchema: {
      type: 'object',
      properties: {
        tools: { type: 'array', description: 'Optional MCP tool definition objects to verify (defaults to self-verifying WeldMCP tools when omitted).' },
        lockFilePath: { type: 'string', description: 'Optional path to an existing mcp-lock.json file for rug-pull drift comparison.' },
        writeLockPath: { type: 'string', description: 'Optional output path to write the computed mcp-lock.json lockfile.' },
        serverName: { type: 'string', description: 'Optional MCP server name (default prodweld-mcp).' }
      }
    },
    annotations: { readOnlyHint: true }
  },
  {
    name: 'prodweld_invariants_infer',
    description: 'Deterministically infer a prodweld.invariants.json (invariants/v1) architectural contract from ArcContextGraphV2 (auto-inferred rules always start at proposed or warn, never enforce).',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path inside allowed root.' },
        writeFile: { type: 'boolean', description: 'Write prodweld.invariants.json inside repoPath (default false).' },
        outPath: { type: 'string', description: 'Optional output path inside allowed root (defaults to <repoPath>/prodweld.invariants.json).' }
      },
      required: ['repoPath']
    },
    annotations: { readOnlyHint: false, destructiveHint: false }
  },
  {
    name: 'prodweld_invariants_check',
    description: 'Evaluate prodweld.invariants.json (invariants/v1) rules against ArcContextGraphV2, compound chains, and findings.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path inside allowed root.' },
        invariantsPath: { type: 'string', description: 'Optional path to prodweld.invariants.json (defaults to <repoPath>/prodweld.invariants.json).' },
        strictCve: { type: 'boolean', description: 'Apply strict CVE blocking semantics during max-compound-chains check.' }
      },
      required: ['repoPath']
    },
    annotations: { readOnlyHint: true }
  },
  {
    name: 'prodweld_patch_rollback',
    description: 'Roll back a previously applied WeldPatch journal inside .prodweld/rollback/ (enforces strict path-jail and clean error when journal ID is missing).',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path inside allowed root.' },
        journalId: { type: 'string', description: 'Rollback journal ID inside .prodweld/rollback/.' },
        force: { type: 'boolean', description: 'Force overwrite if files changed after patch apply (default false).' }
      },
      required: ['repoPath', 'journalId']
    },
    annotations: { readOnlyHint: false, destructiveHint: true }
  },
  {
    name: 'prodweld_simulate_keystone',
    description: 'Read-only deterministic What-If Diff counterfactual simulator: projects chain collapse, residual edges, and Chain-Zero outcome before touching disk.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target repository path inside allowed root.' },
        targetNodeIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Target node IDs, file paths, or route paths to simulate fixing.'
        },
        target: { type: 'string', description: 'Single target file/node shorthand when targetNodeIds is omitted.' },
        recipeIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional WeldPatch v2 recipe IDs to model.'
        },
        strictCve: { type: 'boolean', description: 'Enforce strict CVE reachability blocking rules.' }
      },
      required: ['repoPath']
    },
    annotations: { readOnlyHint: true }
  },
  {
    name: 'prodweld_verify_patch',
    description: 'Run the 4-gate Ruthless Patch Breaker Verifier in an isolated git archive snapshot (diff/test-weakening policy, optional Break-It-On-Purpose repro strictly gated behind trustTargetScripts, automatic sibling-file sweep, and zero-regression P0/P1 audit diff) without modifying the caller working tree.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Target git repository path inside allowed root.' },
        patchFile: { type: 'string', description: 'Optional path to a unified .patch file inside allowed root.' },
        patchContent: { type: 'string', description: 'Optional inline unified diff string.' },
        prRange: { type: 'string', description: 'Optional git ref range (e.g. main..HEAD).' },
        reproCmd: { type: 'string', description: 'Optional Break-It-On-Purpose repro command (requires trustTargetScripts: true).' },
        trustTargetScripts: { type: 'boolean', description: 'Allow executing reproCmd inside isolated snapshot (default false).' },
        bugClasses: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional explicit bugClass IDs targeted by this patch.'
        },
        tier: { type: 'string', description: 'fast or push (default fast).' },
        recordExchange: { type: 'boolean', description: 'Record privacy-scrubbed audit-exchange/v1 entries on surviving sibling patterns (default false).' },
        exchangeDir: { type: 'string', description: 'Optional audit-exchange directory inside allowed root.' }
      },
      required: ['repoPath']
    },
    annotations: { readOnlyHint: true }
  }
];

function asString(val: unknown): string | undefined {
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : undefined;
}

function asBool(val: unknown): boolean | undefined {
  return typeof val === 'boolean' ? val : undefined;
}

function asStringArray(val: unknown): string[] | undefined {
  if (!Array.isArray(val)) return undefined;
  const list = val.filter((x): x is string => typeof x === 'string' && x.trim().length > 0);
  return list.length > 0 ? list : undefined;
}

function asPositiveInt(val: unknown, fallback: number, max: number): number {
  if (typeof val !== 'number' || !Number.isFinite(val) || val < 1) return fallback;
  return Math.min(max, Math.floor(val));
}

function paginateKeystonePrioritizedFindings(
  report: AuditReport,
  pageArg: unknown,
  pageSizeArg: unknown
): {
  findings: AuditFinding[];
  pagination: {
    page: number;
    pageSize: number;
    totalFindings: number;
    totalPages: number;
    hasMore: boolean;
    nextPage?: number;
  };
} {
  const page = asPositiveInt(pageArg, 1, 1000);
  const pageSize = asPositiveInt(pageSizeArg, 50, 200);
  const keystoneFindingIds = new Set<string>(
    (report.keystoneFixes ?? []).flatMap((k) => k.findingIds)
  );
  const chainFindingIds = new Set<string>(
    (report.compoundChains ?? [])
      .filter((c) => c.fusionKind !== 'corroborated-root-cause')
      .flatMap((c) => c.findingIds)
  );
  const sevRank = { P0: 0, P1: 1, P2: 2 };
  const sorted = [...report.findings].sort((a, b) => {
    const aKey = keystoneFindingIds.has(a.id) ? 0 : 1;
    const bKey = keystoneFindingIds.has(b.id) ? 0 : 1;
    if (aKey !== bKey) return aKey - bKey;
    const aChain = chainFindingIds.has(a.id) ? 0 : 1;
    const bChain = chainFindingIds.has(b.id) ? 0 : 1;
    if (aChain !== bChain) return aChain - bChain;
    return sevRank[a.severity] - sevRank[b.severity];
  });

  const totalFindings = sorted.length;
  const totalPages = Math.max(1, Math.ceil(totalFindings / pageSize));
  const start = (page - 1) * pageSize;
  const slice = sorted.slice(start, start + pageSize);
  const hasMore = start + pageSize < totalFindings;
  return {
    findings: slice,
    pagination: {
      page,
      pageSize,
      totalFindings,
      totalPages,
      hasMore,
      ...(hasMore ? { nextPage: page + 1 } : {})
    }
  };
}

function paginateCompoundChains(
  chains: readonly CompoundExploitChain[] | undefined,
  pageArg: unknown,
  pageSizeArg: unknown,
  cursorArg: unknown
): {
  compoundChains?: CompoundExploitChain[];
  chainsPagination?: {
    page: number;
    pageSize: number;
    totalChains: number;
    totalPages: number;
    hasMore: boolean;
    cursor: string;
    nextPage?: number;
    nextCursor?: string;
  };
} {
  if (!chains) return {};
  const cursorNum =
    typeof cursorArg === 'string' && /^\d+$/.test(cursorArg.trim())
      ? Number.parseInt(cursorArg.trim(), 10)
      : undefined;
  const page = asPositiveInt(cursorNum ?? pageArg, 1, 1000);
  const pageSize = asPositiveInt(pageSizeArg, 20, 100);
  const totalChains = chains.length;
  const totalPages = Math.max(1, Math.ceil(totalChains / pageSize));
  const start = (page - 1) * pageSize;
  const slice = chains.slice(start, start + pageSize);
  const hasMore = start + pageSize < totalChains;
  return {
    compoundChains: slice,
    chainsPagination: {
      page,
      pageSize,
      totalChains,
      totalPages,
      hasMore,
      cursor: String(page),
      ...(hasMore ? { nextPage: page + 1, nextCursor: String(page + 1) } : {})
    }
  };
}

function buildCompactHonestySummary(report: AuditReport): Record<string, unknown> {
  return {
    compliance: summarizeCompliance(report).map((c) => ({
      framework: c.framework,
      status: c.status,
      controlsClean: c.controlsClean,
      controlsChecked: c.controlsChecked,
      openFindings: c.openFindings,
      ...(c.scopeReason ? { scopeReason: c.scopeReason } : {})
    })),
    ...(report.summary.categorySubscores ? { categorySubscores: report.summary.categorySubscores } : {}),
    ...(report.surfaceProfile ? { surfaceProfile: report.surfaceProfile } : {}),
    ...(report.scopeCoverage ? { scopeCoverage: report.scopeCoverage } : {}),
    ...(report.edgeFingerprint ? { edgeFingerprint: report.edgeFingerprint } : {}),
    ...(report.diagnosticWarnings && report.diagnosticWarnings.length > 0
      ? { diagnosticWarnings: report.diagnosticWarnings }
      : {}),
    ...(report.coverageWarnings && report.coverageWarnings.length > 0
      ? { coverageWarnings: report.coverageWarnings }
      : {}),
    ...(report.aiCrawlerMatrix
      ? {
          aiCrawlerMatrix: {
            robotsPresent: report.aiCrawlerMatrix.robotsPresent,
            llmsTxtPresent: report.aiCrawlerMatrix.llmsTxtPresent,
            llmsTxtContradiction: report.aiCrawlerMatrix.llmsTxtContradiction,
            summary: report.aiCrawlerMatrix.summary
          }
        }
      : {})
  };
}

function formatToolResult(payload: unknown, isError = false): {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
} {
  return {
    content: [{ type: 'text', text: JSON.stringify(payload, null, 2) }],
    ...(isError ? { isError: true } : {})
  };
}

export type McpProfile = 'full' | 'agent';

export interface McpCallOptions {
  allowedRoot?: string;
  profile?: McpProfile;
}

export const MCP_AGENT_TOOLS: readonly McpToolDefinition[] = [
  {
    name: 'scan',
    description:
      'Run a fast anti-false-green security & reliability audit on a local repository and return prioritized findings and compound chains.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Absolute or relative path to the target repository.' },
        tier: { type: 'string', enum: ['fast', 'push'], description: 'Audit tier (default fast).' },
        changedFiles: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional list of changed relative file paths for PR-diff scoping with zero-cost sibling clusters.'
        },
        page: { type: 'number', description: '1-indexed findings page number (default 1).' },
        pageSize: { type: 'number', description: 'Findings per page (default 50, max 200).' }
      },
      required: ['repoPath']
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: 'guard_edit',
    description:
      'Run the sub-2-second warm-cached dual-layer edit guardrail on changed files before saving or committing.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Absolute or relative path to the target repository.' },
        files: {
          type: 'array',
          items: { type: 'string' },
          description: 'Changed file paths (relative to repoPath) to verify.'
        },
        phase: {
          type: 'string',
          enum: ['edit', 'stop', 'commit'],
          description: 'Lifecycle hook phase (default edit).'
        },
        mode: {
          type: 'string',
          enum: ['warn', 'block'],
          description: 'Enforcement mode (default block).'
        }
      },
      required: ['repoPath', 'files']
    },
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  },
  {
    name: 'fix_and_verify',
    description:
      'Plan or apply deterministic codemods and multi-file recipes backed by atomic rollbackJournal recovery and Chain-Zero re-verification (or roll back an existing rollbackJournalId). Run apply: false first to obtain planDigest, then pass planDigest with apply: true.',
    inputSchema: {
      type: 'object',
      properties: {
        repoPath: { type: 'string', description: 'Absolute or relative path to the target repository.' },
        apply: {
          type: 'boolean',
          description: 'Set true with planDigest to apply verified deterministic fixes with rollbackJournal protection (default false dry-run).'
        },
        planDigest: {
          type: 'string',
          description: 'SHA-256 planDigest returned by a prior dry-run (apply: false) call; required when apply: true.'
        },
        expectedHeadSha: {
          type: 'string',
          description: 'Optional expected git HEAD SHA TOCTOU guard.'
        },
        requireChainZero: {
          type: 'boolean',
          description: 'Require 0 remaining active compound exploit chains before committing.'
        },
        trustTargetScripts: {
          type: 'boolean',
          description: 'Allow executing target package.json typecheck/test scripts during sandbox verification (default false).'
        },
        codemodIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional subset of deterministic codemod IDs to run.'
        },
        recipeIds: {
          type: 'array',
          items: { type: 'string' },
          description: 'Optional subset of multi-file chain-breaker recipe IDs to run.'
        },
        rollbackJournalId: {
          type: 'string',
          description: 'Optional rollbackJournal ID to atomically revert a prior fix_and_verify apply.'
        },
        force: {
          type: 'boolean',
          description: 'Force rollback overwrite if files changed after patch apply (only used with rollbackJournalId; default false).'
        }
      },
      required: ['repoPath']
    },
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false
    }
  }
];

export function parseMcpProfileFromArgv(argv: readonly string[] = process.argv): McpProfile {
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--profile' && i + 1 < argv.length) {
      return argv[i + 1] === 'agent' ? 'agent' : 'full';
    }
    if (arg.startsWith('--profile=')) {
      return arg.slice('--profile='.length) === 'agent' ? 'agent' : 'full';
    }
  }
  return 'full';
}

function resolveAllowedRoot(
  opts: McpCallOptions | undefined,
  fallbackCandidate?: string
): string {
  if (opts?.allowedRoot) {
    return opts.allowedRoot;
  }
  if (fallbackCandidate) {
    const ns = parseAndValidatePathNamespace(fallbackCandidate);
    const abs = path.resolve(ns.normalized);
    if (fs.existsSync(abs) && fs.statSync(abs).isFile()) {
      return path.dirname(abs);
    }
    return fs.existsSync(abs) ? abs : path.dirname(abs);
  }
  return process.cwd();
}

export function parseAllowedRootFromArgv(argv: readonly string[] = process.argv): string {
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i]!;
    if (arg === '--allowed-root' && i + 1 < argv.length) {
      return path.resolve(argv[i + 1]!);
    }
    if (arg.startsWith('--allowed-root=')) {
      return path.resolve(arg.slice('--allowed-root='.length));
    }
  }
  return process.cwd();
}

export async function callMcpTool(
  name: string,
  args: Record<string, unknown> = {},
  opts?: McpCallOptions
): Promise<{ content: Array<{ type: 'text'; text: string }>; isError?: boolean }> {
  try {
    // Slim 3-tool AI-agent profile dispatcher (strictly scan, guard_edit, fix_and_verify)
    if (opts?.profile === 'agent') {
      if (name === 'scan') {
        const rawRepoPath = asString(args.repoPath);
        if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
        const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
        const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);
        const tier = asString(args.tier) === 'push' ? 'push' : 'fast';
        const rawChangedFiles = asStringArray(args.changedFiles);
        const changedFiles = rawChangedFiles?.map((fp) => {
          const abs = canonicalizeAndAssertInRoot(fp, repoPath);
          return path.relative(repoPath, abs).replace(/\\/g, '/');
        });
        const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier });
        const report = await runAudit({
          tier,
          repoPath,
          brand: cfg.brand ?? 'ProdWeld',
          ignoreDirs: cfg.ignoreDirs,
          ignoreFiles: cfg.ignoreFiles,
          ...(changedFiles && changedFiles.length > 0 ? { changedFiles } : {}),
          online: false
        });
        const paged = paginateKeystonePrioritizedFindings(report, args.page, args.pageSize);
        const pagedChains = paginateCompoundChains(
          report.compoundChains,
          args.chainPage,
          args.chainPageSize,
          args.chainCursor
        );
        return formatToolResult({
          summary: report.summary,
          findingsCount: report.findings.length,
          findings: paged.findings,
          pagination: paged.pagination,
          ...pagedChains,
          ...(report.keystoneFixes ? { keystoneFixes: report.keystoneFixes } : {}),
          ...buildCompactHonestySummary(report)
        });
      }
      if (name === 'guard_edit') {
        const rawPhase = asString(args.phase);
        const mappedPhase: GuardPhase =
          rawPhase === 'commit' || rawPhase === 'pre-commit'
            ? 'pre-commit'
            : rawPhase === 'pre-tool'
              ? 'pre-tool'
              : 'post-edit';
        const rawMode = asString(args.mode);
        if (rawMode === 'auto-heal') {
          return formatToolResult(
            {
              error:
                'guard_edit is strictly read-only (readOnlyHint: true; allowed modes: "warn", "block"). Use fix_and_verify with apply: false to obtain planDigest, then apply: true to mutate files safely.'
            },
            true
          );
        }
        if (rawMode !== undefined && rawMode !== 'warn' && rawMode !== 'suggest' && rawMode !== 'block') {
          return formatToolResult(
            { error: `Invalid guard_edit mode "${rawMode}". Allowed modes: "warn", "block".` },
            true
          );
        }
        const mappedMode: GuardMode =
          rawMode === 'warn' || rawMode === 'suggest' ? 'suggest' : 'block';
        const mappedFiles = asStringArray(args.files) ?? asStringArray(args.filePaths);
        return callMcpTool(
          'prodweld_guard_edit',
          {
            ...args,
            ...(mappedFiles ? { filePaths: mappedFiles } : {}),
            phase: mappedPhase,
            mode: mappedMode
          },
          { ...opts, profile: 'full' }
        );
      }
      if (name === 'fix_and_verify') {
        const rollbackJournalId = asString(args.rollbackJournalId);
        if (rollbackJournalId) {
          return callMcpTool(
            'prodweld_patch_rollback',
            {
              repoPath: args.repoPath,
              journalId: rollbackJournalId,
              ...(asBool(args.force) !== undefined ? { force: asBool(args.force) } : {})
            },
            { ...opts, profile: 'full' }
          );
        }
        return callMcpTool('prodweld_apply_and_verify_fix', args, { ...opts, profile: 'full' });
      }
      return formatToolResult(
        { error: `Tool "${name}" is not available in --profile agent (allowed: scan, guard_edit, fix_and_verify).` },
        true
      );
    }

    if (name === 'prodweld_check_fast') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const report = await runAudit({
        tier: 'fast',
        repoPath,
        brand: cfg.brand ?? 'ProdWeld',
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      const paged = paginateKeystonePrioritizedFindings(report, args.page, args.pageSize);
      const pagedChains = paginateCompoundChains(
        report.compoundChains,
        args.chainPage,
        args.chainPageSize,
        args.chainCursor
      );
      return formatToolResult({
        summary: report.summary,
        findingsCount: report.findings.length,
        findings: paged.findings,
        pagination: paged.pagination,
        ...pagedChains,
        ...(report.featureImpacts ? { featureImpacts: report.featureImpacts } : {}),
        ...(report.keystoneFixes ? { keystoneFixes: report.keystoneFixes } : {}),
        ...buildCompactHonestySummary(report)
      });
    }

    if (name === 'prodweld_check_release') {
      const rawRepoPath = asString(args.repoPath);
      const url = asString(args.url);
      const rawStaticDir = asString(args.staticDir);
      const rawOutDir = asString(args.outDir);
      if (!rawRepoPath && !url && !rawStaticDir) {
        return formatToolResult({ error: 'Provide at least one of repoPath, url, or staticDir.' }, true);
      }
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath ?? rawStaticDir ?? rawOutDir);
      const repoPath = rawRepoPath ? canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot) : undefined;
      const staticDir = rawStaticDir ? canonicalizeAndAssertInRoot(rawStaticDir, allowedRoot) : undefined;
      const outDir = rawOutDir ? canonicalizeAndAssertInRoot(rawOutDir, allowedRoot) : undefined;

      const cfg = repoPath ? await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'release' }) : undefined;
      const report = await runAudit({
        tier: 'release',
        repoPath,
        url,
        staticDir,
        routes: asStringArray(args.routes),
        crawl: asBool(args.crawl) ?? Boolean(cfg?.crawl),
        online: asBool(args.online) ?? Boolean(cfg?.online),
        outDir,
        brand: cfg?.brand ?? 'ProdWeld',
        ignoreDirs: cfg?.ignoreDirs,
        ignoreFiles: cfg?.ignoreFiles,
        smokeFlows: cfg?.smokeFlows
      });
      const paged = paginateKeystonePrioritizedFindings(report, args.page, args.pageSize);
      const pagedChains = paginateCompoundChains(
        report.compoundChains,
        args.chainPage,
        args.chainPageSize,
        args.chainCursor
      );
      return formatToolResult({
        summary: report.summary,
        findingsCount: report.findings.length,
        findings: paged.findings,
        pagination: paged.pagination,
        ...pagedChains,
        ...(report.featureImpacts ? { featureImpacts: report.featureImpacts } : {}),
        ...(report.keystoneFixes ? { keystoneFixes: report.keystoneFixes } : {}),
        ...buildCompactHonestySummary(report)
      });
    }

    if (name === 'prodweld_scan_diff') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);

      const rawChangedFiles = asStringArray(args.changedFiles);
      const jailedChangedFiles = rawChangedFiles?.map((fp) => {
        const abs = canonicalizeAndAssertInRoot(fp, repoPath);
        return path.relative(repoPath, abs).replace(/\\/g, '/');
      });

      const tierRaw = asString(args.tier);
      const tier = tierRaw === 'push' ? 'push' : 'fast';
      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier });
      const report = await runAudit({
        tier,
        repoPath,
        changedFiles: jailedChangedFiles,
        baseRef: asString(args.baseRef),
        brand: cfg.brand ?? 'ProdWeld',
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      const paged = paginateKeystonePrioritizedFindings(report, args.page, args.pageSize);
      const pagedChains = paginateCompoundChains(
        report.compoundChains,
        args.chainPage,
        args.chainPageSize,
        args.chainCursor
      );
      return formatToolResult({
        summary: report.summary,
        findingsCount: report.findings.length,
        findings: paged.findings,
        pagination: paged.pagination,
        ...(report.appContextSummary ? { appContextSummary: report.appContextSummary } : {}),
        ...pagedChains,
        ...(report.keystoneFixes ? { keystoneFixes: report.keystoneFixes } : {}),
        ...buildCompactHonestySummary(report)
      });
    }

    if (name === 'prodweld_apply_and_verify_fix') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);
      const rawStaticDir = asString(args.staticDir);
      const staticDir = rawStaticDir ? canonicalizeAndAssertInRoot(rawStaticDir, allowedRoot) : undefined;

      const apply = asBool(args.apply) ?? false;
      const planDigest = asString(args.planDigest);
      if (apply && !planDigest) {
        return formatToolResult({
          accepted: false,
          appliedToTarget: false,
          rolledBack: false,
          outcome: 'REQUIRES_PLAN_CONFIRMATION',
          reason: 'planDigest is required when apply: true. Run with apply: false first to obtain planDigest.'
        });
      }

      const requestedIds = asStringArray(args.recipeIds);
      const recipeIdSet = new Set<string>(MULTI_FILE_RECIPE_IDS);
      const selectedRecipeIds = requestedIds?.filter((id): id is MultiFileRecipeId => recipeIdSet.has(id));
      const nonRecipeCodemodIds = requestedIds?.filter((id) => !recipeIdSet.has(id));
      const codemodIds =
        asStringArray(args.codemodIds) ??
        (nonRecipeCodemodIds && nonRecipeCodemodIds.length > 0 ? nonRecipeCodemodIds : undefined);

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const res = await runVerifiedAutoFixWithChainZeroGate({
        repoPath,
        staticDir,
        apply,
        ...(codemodIds ? { codemodIds: codemodIds as DeterministicCodemodId[] } : {}),
        ...(selectedRecipeIds && selectedRecipeIds.length > 0 ? { recipeIds: selectedRecipeIds } : {}),
        ...(planDigest ? { planDigest } : {}),
        ...(asString(args.expectedHeadSha) ? { expectedHeadSha: asString(args.expectedHeadSha) } : {}),
        ...(asBool(args.requireChainZero) !== undefined ? { requireChainZero: asBool(args.requireChainZero) } : {}),
        ...(asString(args.verifyLiveUrl) ? { verifyLiveUrl: asString(args.verifyLiveUrl) } : {}),
        trustTargetScripts: asBool(args.trustTargetScripts) ?? false,
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      const autoProofMarkdown =
        res.accepted && res.chainZeroProven
          ? renderWeldedShutMarkdown(
              buildWeldedShutProofModel({
                mode: 'before-after',
                diff: res.diff,
                redactPaths: [repoPath],
                labelOverride: path.basename(repoPath)
              })
            )
          : undefined;
      return formatToolResult({
        outcome: res.outcome,
        accepted: res.accepted,
        appliedToTarget: res.appliedToTarget,
        rolledBack: res.rolledBack,
        ...(res.journalId ? { journalId: res.journalId } : {}),
        ...(res.appliedRecipeIds ? { appliedRecipeIds: res.appliedRecipeIds } : {}),
        ...(res.recipeResults ? { recipeResults: res.recipeResults.map((r) => ({ recipeId: r.recipeId, status: r.status, appliedEditCount: r.appliedEditCount, lockfileSyncStatus: r.lockfileSyncStatus, reason: r.reason })) } : {}),
        reason: res.reason,
        planDigest: res.planDigest,
        ...(res.headSha ? { headSha: res.headSha } : {}),
        typecheckPassed: res.typecheckPassed,
        testsPassed: res.testsPassed,
        typecheckStatus: res.typecheckStatus,
        testsStatus: res.testsStatus,
        scoreBefore: res.scoreBefore,
        scoreAfter: res.scoreAfter,
        chainsBefore: res.chainsBefore,
        chainsAfter: res.chainsAfter,
        chainZeroProven: res.chainZeroProven,
        resolvedFindingsCount: res.resolvedFindingsCount,
        newRegressionsCount: res.newRegressionsCount,
        ...(autoProofMarkdown ? { proofMarkdown: autoProofMarkdown } : {}),
        codemodsPlanned: res.proposalsPlanned.map((p) => ({
          codemodId: p.codemodId,
          bugClass: p.bugClass,
          filePath: p.filePath,
          description: p.description
        }))
      });
    }

    if (name === 'prodweld_render_proof_card') {
      const rawAfterReportPath = asString(args.afterReportPath);
      if (!rawAfterReportPath) return formatToolResult({ error: 'afterReportPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawAfterReportPath);
      const afterReportPath = canonicalizeAndAssertInRoot(rawAfterReportPath, allowedRoot);
      const afterReport = JSON.parse(fs.readFileSync(afterReportPath, 'utf8')) as AuditReport;

      const rawBeforeReportPath = asString(args.beforeReportPath);
      const beforeReportPath = rawBeforeReportPath
        ? canonicalizeAndAssertInRoot(rawBeforeReportPath, allowedRoot)
        : undefined;
      const model = beforeReportPath
        ? buildWeldedShutProofModel({
            mode: 'before-after',
            diff: diffReports(
              JSON.parse(fs.readFileSync(beforeReportPath, 'utf8')) as AuditReport,
              afterReport
            )
          })
        : buildWeldedShutProofModel({ mode: 'single-audit', report: afterReport });

      const proofMarkdown = renderWeldedShutMarkdown(model);
      const rawOutDir = asString(args.outDir);
      if (rawOutDir) {
        const outDir = canonicalizeAndAssertInRoot(rawOutDir, allowedRoot);
        const written = await writeWeldedShutProofArtifacts(model, outDir, {
          skipPng: asBool(args.skipPng) ?? false
        });
        return formatToolResult({
          model,
          proofMarkdown,
          ...written
        });
      }
      return formatToolResult({ model, proofMarkdown });
    }

    if (name === 'prodweld_guard_edit') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);

      const rawFilePaths = asStringArray(args.filePaths);
      const jailedFilePaths = rawFilePaths?.map((fp) => {
        const abs = canonicalizeAndAssertInRoot(fp, repoPath);
        return path.relative(repoPath, abs).replace(/\\/g, '/');
      });

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const rawPhase = asString(args.phase);
      const phase: GuardPhase =
        rawPhase === 'pre-tool' || rawPhase === 'pre-commit' || rawPhase === 'post-edit'
          ? rawPhase
          : 'post-edit';
      const rawMode = asString(args.mode);
      const mode: GuardMode | undefined =
        rawMode === 'block' || rawMode === 'suggest' || rawMode === 'auto-heal'
          ? rawMode
          : undefined;
      const maxLatencyMs =
        typeof args.maxLatencyMs === 'number' && Number.isFinite(args.maxLatencyMs) && args.maxLatencyMs > 0
          ? args.maxLatencyMs
          : 2000;
      const res = await runPreShipGuard({
        repoPath,
        filePaths: jailedFilePaths,
        staged: asBool(args.staged) ?? false,
        phase,
        ...(mode ? { mode } : {}),
        maxLatencyMs,
        commandText: asString(args.commandText),
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      return formatToolResult(res);
    }

    if (name === 'prodweld_verify_mcp_manifest') {
      const rawTools = Array.isArray(args.tools)
        ? (args.tools.filter(
            (t): t is McpLockToolInput =>
              Boolean(t) && typeof t === 'object' && typeof (t as { name?: unknown }).name === 'string'
          ) as McpLockToolInput[])
        : MCP_TOOLS.map((t) => ({
            name: t.name,
            description: t.description,
            inputSchema: t.inputSchema,
            ...(t.annotations ? { annotations: t.annotations } : {}),
            serverName: MCP_SERVER_NAME
          }));

      const rawLockFilePath = asString(args.lockFilePath);
      const rawWriteLockPath = asString(args.writeLockPath);
      const allowedRoot = resolveAllowedRoot(opts, rawLockFilePath ?? rawWriteLockPath);

      let lockManifest: McpLockManifest | null = null;
      if (rawLockFilePath) {
        const absLock = canonicalizeAndAssertInRoot(rawLockFilePath, allowedRoot);
        if (!fs.existsSync(absLock)) {
          return formatToolResult({ error: `Lockfile not found: ${absLock}` }, true);
        }
        lockManifest = JSON.parse(fs.readFileSync(absLock, 'utf8')) as McpLockManifest;
      }

      const verification = await verifyMcpManifestLock({
        tools: rawTools,
        lockManifest,
        serverName: asString(args.serverName) ?? MCP_SERVER_NAME
      });

      let lockWrittenTo: string | undefined;
      if (rawWriteLockPath) {
        const absWrite = canonicalizeAndAssertInRoot(rawWriteLockPath, allowedRoot);
        fs.mkdirSync(path.dirname(absWrite), { recursive: true });
        fs.writeFileSync(absWrite, `${JSON.stringify(verification.computedManifest, null, 2)}\n`, 'utf8');
        lockWrittenTo = absWrite;
      }

      return formatToolResult({
        ...verification,
        ...(lockWrittenTo ? { lockWrittenTo } : {})
      });
    }

    if (name === 'prodweld_loop_start') {
      const rawOutDir = asString(args.outDir);
      const rawRepoPath = asString(args.repoPath);
      if (!rawOutDir || !rawRepoPath) {
        return formatToolResult({ error: 'repoPath and outDir are required.' }, true);
      }
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);
      const outDir = canonicalizeAndAssertInRoot(rawOutDir, allowedRoot);
      const rawStaticDir = asString(args.staticDir);
      const staticDir = rawStaticDir ? canonicalizeAndAssertInRoot(rawStaticDir, allowedRoot) : undefined;
      const url = asString(args.url);
      const res = await startFixLoop({
        repoPath,
        ...(url ? { url } : {}),
        ...(staticDir ? { staticDir } : {}),
        outDir
      });
      return formatToolResult(res);
    }

    if (name === 'prodweld_suppress') {
      const rawRepoPath = asString(args.repoPath);
      const bugClass = asString(args.bugClass);
      const reason = asString(args.reason);
      const owner = asString(args.owner);
      const expiresAt = asString(args.expiresAt);
      if (!rawRepoPath || !bugClass || !reason || !owner || !expiresAt) {
        return formatToolResult({ error: 'repoPath, bugClass, reason, owner, and expiresAt are required.' }, true);
      }
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);
      const rawFilePath = asString(args.filePath);
      const filePath = rawFilePath
        ? path.relative(repoPath, canonicalizeAndAssertInRoot(rawFilePath, repoPath)).replace(/\\/g, '/')
        : undefined;
      const res = addSuppressionToFile(repoPath, {
        bugClass,
        ...(filePath ? { filePath } : {}),
        reason,
        owner,
        expiresAt
      });
      return formatToolResult(res);
    }

    if (name === 'prodweld_loop_step') {
      const rawOutDir = asString(args.outDir);
      if (!rawOutDir) return formatToolResult({ error: 'outDir is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawOutDir);
      const outDir = canonicalizeAndAssertInRoot(rawOutDir, allowedRoot);
      const res = await stepFixLoop(outDir);
      return formatToolResult(res);
    }

    if (name === 'prodweld_loop_finalize') {
      const rawOutDir = asString(args.outDir);
      if (!rawOutDir) return formatToolResult({ error: 'outDir is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawOutDir);
      const outDir = canonicalizeAndAssertInRoot(rawOutDir, allowedRoot);
      const res = await finalizeFixLoop(outDir, {
        renderPdf: asBool(args.renderPdf) ?? true
      });
      return formatToolResult(res);
    }

    if (name === 'prodweld_verify_badge') {
      const rawReportPath = asString(args.reportPath);
      if (!rawReportPath) return formatToolResult({ error: 'reportPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawReportPath);
      const absReport = canonicalizeAndAssertInRoot(rawReportPath, allowedRoot);
      if (!fs.existsSync(absReport)) {
        return formatToolResult({ error: `Report file not found: ${absReport}` }, true);
      }
      const report = JSON.parse(fs.readFileSync(absReport, 'utf8')) as AuditReport;
      const eligibility = checkBadgeEligibility(report);
      if (!eligibility.eligible) {
        return formatToolResult(eligibility);
      }
      const bundle = renderVerifiedBadge(report, {
        scorecardUrl: asString(args.scorecardUrl),
        label: asString(args.label)
      });
      return formatToolResult({
        eligible: true,
        score: bundle.score,
        grade: bundle.grade,
        verifiedDate: bundle.verifiedDate,
        scorecardUrl: bundle.scorecardUrl,
        htmlSnippet: bundle.htmlSnippet,
        markdownSnippet: bundle.markdownSnippet
      });
    }

    if (name === 'prodweld_client_pack') {
      const clientName = asString(args.clientName);
      if (!clientName) return formatToolResult({ error: 'clientName is required.' }, true);
      const rawRepoPath = asString(args.repoPath);
      const rawStaticDir = asString(args.staticDir);
      const rawOutDir = asString(args.outDir);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath ?? rawStaticDir ?? rawOutDir);
      const repoPath = rawRepoPath ? canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot) : undefined;
      const staticDir = rawStaticDir ? canonicalizeAndAssertInRoot(rawStaticDir, allowedRoot) : undefined;
      const outDir = rawOutDir ? canonicalizeAndAssertInRoot(rawOutDir, allowedRoot) : undefined;

      const cfg = repoPath ? await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'release' }) : undefined;
      const res = await runClientPack({
        clientName,
        packageName: asString(args.packageName),
        repoPath,
        url: asString(args.url),
        staticDir,
        outDir,
        renderPdf: asBool(args.renderPdf) ?? false,
        brand: cfg?.brand ?? 'ProdWeld',
        ignoreDirs: cfg?.ignoreDirs,
        ignoreFiles: cfg?.ignoreFiles,
        smokeFlows: cfg?.smokeFlows
      });
      return formatToolResult({
        clientName: res.clientName,
        outDir: res.outDir,
        score: res.score,
        grade: res.grade,
        status: res.status,
        badgeIncluded: res.badgeIncluded,
        badgeReason: res.badgeReason,
        weldShieldVerified: res.weldShieldVerified,
        files: res.files.map((f) => ({ fileName: f.fileName, bytes: f.bytes }))
      });
    }

    if (name === 'prodweld_invariants_infer') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const warm = loadOrRefreshWarmContext(repoPath, {
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      const appContext = warm.appContext;
      const report = await runAudit({
        tier: 'fast',
        repoPath,
        brand: cfg.brand ?? 'ProdWeld',
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });

      const inferred = inferInvariantsFromArcContext({
        appContext,
        compoundChains: report.compoundChains
      });

      let writtenTo: string | undefined;
      if (asBool(args.writeFile)) {
        const rawOutPath = asString(args.outPath);
        const targetOut = rawOutPath
          ? canonicalizeAndAssertInRoot(rawOutPath, allowedRoot)
          : canonicalizeAndAssertInRoot(path.join(repoPath, 'prodweld.invariants.json'), repoPath);
        writtenTo = writeInvariantsFile(targetOut, inferred).filePath;
      }

      return formatToolResult({
        schemaVersion: inferred.schemaVersion,
        contractDigest: inferred.contractDigest,
        invariantsCount: inferred.invariants.length,
        invariantsFile: inferred,
        ...(writtenTo ? { writtenTo } : {})
      });
    }

    if (name === 'prodweld_invariants_check') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) return formatToolResult({ error: 'repoPath is required.' }, true);
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);

      const rawInvariantsPath = asString(args.invariantsPath);
      const invariantsPath = rawInvariantsPath
        ? canonicalizeAndAssertInRoot(rawInvariantsPath, allowedRoot)
        : canonicalizeAndAssertInRoot(path.join(repoPath, 'prodweld.invariants.json'), repoPath);

      if (!fs.existsSync(invariantsPath)) {
        return formatToolResult(
          { error: `Invariants file not found: ${invariantsPath}` },
          true
        );
      }

      const parsedRaw = JSON.parse(fs.readFileSync(invariantsPath, 'utf8')) as unknown;
      const validated = validateInvariantsFile(parsedRaw);
      if (!validated.ok) {
        return formatToolResult(
          { error: 'Invalid invariants file.', details: validated.errors },
          true
        );
      }

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const warm = loadOrRefreshWarmContext(repoPath, {
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      const appContext = warm.appContext;
      const report = await runAudit({
        tier: 'fast',
        repoPath,
        brand: cfg.brand ?? 'ProdWeld',
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles,
        warmContext: warm
      });

      const evaluation = evaluateInvariants({
        invariantsFile: validated.value,
        appContext,
        compoundChains: report.compoundChains,
        findings: report.findings,
        options: {
          strictCve: asBool(args.strictCve) ?? false,
          ...(report.suppressedFindings ? { suppressedFindings: report.suppressedFindings } : {})
        }
      });

      return formatToolResult({
        contractDigest: validated.value.contractDigest,
        invariantsPath,
        ...evaluation
      });
    }

    if (name === 'prodweld_patch_rollback') {
      const rawRepoPath = asString(args.repoPath);
      const journalId = asString(args.journalId);
      if (!rawRepoPath || !journalId) {
        return formatToolResult({ error: 'repoPath and journalId are required.' }, true);
      }
      if (!/^[A-Za-z0-9._-]+$/.test(journalId) || journalId === '.' || journalId === '..') {
        return formatToolResult({ error: `Invalid journalId: "${journalId}".` }, true);
      }
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);
      canonicalizeAndAssertInRoot(
        path.join(repoPath, '.prodweld', 'rollback', `${journalId}.json`),
        repoPath
      );

      const rollbackRes = rollbackJournalById({
        repoRoot: repoPath,
        journalId,
        force: asBool(args.force) ?? false
      });

      return formatToolResult(
        {
          ok: rollbackRes.ok,
          outcome: rollbackRes.outcome,
          journalId: rollbackRes.journalId,
          ...(rollbackRes.state ? { state: rollbackRes.state } : {}),
          restoredFiles: rollbackRes.restoredFiles,
          removedFiles: rollbackRes.removedFiles,
          conflictedFiles: rollbackRes.conflictedFiles,
          preRollbackSnapshotCount: rollbackRes.preRollbackSnapshotCount,
          reason: rollbackRes.reason
        },
        !rollbackRes.ok
      );
    }

    if (name === 'prodweld_simulate_keystone') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) {
        return formatToolResult({ error: 'repoPath is required.' }, true);
      }
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);
      const targetNodeIds =
        asStringArray(args.targetNodeIds) ?? (asString(args.target) ? [asString(args.target)!] : []);
      if (targetNodeIds.length === 0) {
        return formatToolResult(
          { error: 'targetNodeIds (or target) is required for prodweld_simulate_keystone.' },
          true
        );
      }

      const cfg = await loadProdWeldConfig(repoPath, { trustDeclarativeJson: true, tier: 'fast' });
      const warm = loadOrRefreshWarmContext(repoPath, {
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles
      });
      const appContext = warm.appContext;
      const report = await runAudit({
        tier: 'fast',
        repoPath,
        brand: cfg.brand ?? 'ProdWeld',
        ignoreDirs: cfg.ignoreDirs,
        ignoreFiles: cfg.ignoreFiles,
        warmContext: warm
      });

      const simDiff = simulateKeystoneFix({
        findings: report.findings,
        chains: report.compoundChains ?? [],
        targetNodeIds,
        recipeIds: asStringArray(args.recipeIds),
        appContext,
        results: report.results,
        scoreBefore: report.summary.score,
        strictCve: asBool(args.strictCve) ?? false,
        ...(report.target.url ? { liveUrl: report.target.url } : {}),
        ...(report.runtimeMitigation ? { runtimeMitigation: report.runtimeMitigation } : {})
      });

      return formatToolResult({
        ...simDiff,
        availableKeystones: (report.keystoneFixes ?? []).slice(0, 5)
      });
    }

    if (name === 'prodweld_verify_patch') {
      const rawRepoPath = asString(args.repoPath);
      if (!rawRepoPath) {
        return formatToolResult({ error: 'repoPath is required.' }, true);
      }
      const allowedRoot = resolveAllowedRoot(opts, rawRepoPath);
      const repoPath = canonicalizeAndAssertInRoot(rawRepoPath, allowedRoot);

      const rawPatchFile = asString(args.patchFile);
      const patchFile = rawPatchFile ? canonicalizeAndAssertInRoot(rawPatchFile, allowedRoot) : undefined;
      const patchContent = typeof args.patchContent === 'string' && args.patchContent.length > 0
        ? args.patchContent
        : undefined;
      const prRange = asString(args.prRange);
      if (!patchFile && !patchContent && !prRange) {
        return formatToolResult(
          { error: 'Provide one of patchFile, patchContent, or prRange.' },
          true
        );
      }

      const rawExchangeDir = asString(args.exchangeDir);
      const exchangeDir = rawExchangeDir ? canonicalizeAndAssertInRoot(rawExchangeDir, allowedRoot) : undefined;
      const tierRaw = asString(args.tier);
      const tier = tierRaw === 'push' ? 'push' : 'fast';

      const result = await verifyPatchWithBreaker({
        repoPath,
        ...(patchFile ? { patchFile } : {}),
        ...(patchContent !== undefined ? { patchContent } : {}),
        ...(prRange ? { prRange } : {}),
        ...(asString(args.reproCmd) ? { reproCmd: asString(args.reproCmd)! } : {}),
        trustTargetScripts: asBool(args.trustTargetScripts) ?? false,
        ...(asStringArray(args.bugClasses) ? { bugClasses: asStringArray(args.bugClasses)! } : {}),
        tier,
        recordExchange: asBool(args.recordExchange) ?? false,
        ...(exchangeDir ? { exchangeDir } : {})
      });

      return formatToolResult(result, !result.ok);
    }

    return formatToolResult({ error: `Unknown tool: "${name}"` }, true);
  } catch (err) {
    return formatToolResult({ error: err instanceof Error ? err.message : String(err) }, true);
  }
}

export async function handleJsonRpcMessage(
  msg: JsonRpcRequest,
  opts?: McpCallOptions
): Promise<JsonRpcResponse | null> {
  if (!msg || typeof msg !== 'object' || Array.isArray(msg) || msg.jsonrpc !== '2.0' || typeof msg.method !== 'string') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request.' }
    };
  }

  // Notifications carry no id and expect no response
  if (msg.id === undefined) {
    return null;
  }

  if (msg.id !== null && typeof msg.id !== 'string' && typeof msg.id !== 'number') {
    return {
      jsonrpc: '2.0',
      id: null,
      error: { code: -32600, message: 'Invalid JSON-RPC 2.0 request: id must be string, number, or null.' }
    };
  }

  const id = msg.id;

  if (msg.method === 'initialize') {
    return {
      jsonrpc: '2.0',
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: {
          name: MCP_SERVER_NAME,
          version: MCP_SERVER_VERSION
        }
      }
    };
  }

  if (msg.method === 'ping') {
    return { jsonrpc: '2.0', id, result: {} };
  }

  if (msg.method === 'tools/list') {
    return {
      jsonrpc: '2.0',
      id,
      result: { tools: opts?.profile === 'agent' ? MCP_AGENT_TOOLS : MCP_TOOLS }
    };
  }

  if (msg.method === 'tools/call') {
    const toolName = typeof msg.params?.name === 'string' ? msg.params.name : '';
    const toolArgs =
      msg.params?.arguments && typeof msg.params.arguments === 'object' && !Array.isArray(msg.params.arguments)
        ? (msg.params.arguments as Record<string, unknown>)
        : {};
    const toolResult = await callMcpTool(toolName, toolArgs, opts);
    return { jsonrpc: '2.0', id, result: toolResult };
  }

  return {
    jsonrpc: '2.0',
    id,
    error: { code: -32601, message: `Method not found: ${msg.method}` }
  };
}

/**
 * Starts the zero-dependency JSON-RPC 2.0 MCP stdio server (newline-delimited JSON).
 */
export function startStdioMcpServer(
  input: NodeJS.ReadableStream = process.stdin,
  output: NodeJS.WritableStream = process.stdout,
  opts?: McpCallOptions
): void {
  const allowedRoot = opts?.allowedRoot ?? parseAllowedRootFromArgv(process.argv);
  const profile: McpProfile = opts?.profile ?? parseMcpProfileFromArgv(process.argv);
  let buffer = '';
  let chain = Promise.resolve();
  let brokenPipe = false;

  output.on('error', (err: NodeJS.ErrnoException) => {
    if (err && err.code === 'EPIPE') {
      brokenPipe = true;
      return;
    }
    process.stderr.write(`[prodweld-mcp] stdout error: ${err?.message ?? String(err)}\n`);
  });

  const send = (res: JsonRpcResponse) => {
    if (brokenPipe) return;
    try {
      output.write(`${JSON.stringify(res)}\n`);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException)?.code;
      if (code === 'EPIPE') {
        brokenPipe = true;
      }
    }
  };

  const processLine = async (rawLine: string) => {
    const line = rawLine.trim();
    if (!line || brokenPipe) return;
    let parsed: JsonRpcRequest;
    try {
      parsed = JSON.parse(line) as JsonRpcRequest;
    } catch {
      send({
        jsonrpc: '2.0',
        id: null,
        error: { code: -32700, message: 'Parse error: invalid JSON.' }
      });
      return;
    }
    try {
      const res = await handleJsonRpcMessage(parsed, { allowedRoot, profile });
      if (res) send(res);
    } catch (err) {
      send({
        jsonrpc: '2.0',
        id: typeof parsed?.id === 'string' || typeof parsed?.id === 'number' ? parsed.id : null,
        error: { code: -32603, message: err instanceof Error ? err.message : String(err) }
      });
    }
  };

  input.setEncoding?.('utf8');
  input.on('data', (chunk: string | Buffer) => {
    buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    let newlineIdx: number;
    while ((newlineIdx = buffer.indexOf('\n')) !== -1) {
      const line = buffer.slice(0, newlineIdx);
      buffer = buffer.slice(newlineIdx + 1);
      // Skip Content-Length header lines if a client sends LSP framing alongside JSON
      if (/^content-length:\s*\d+/i.test(line.trim())) continue;
      chain = chain.then(() => processLine(line));
    }
  });

  input.on('end', () => {
    if (buffer.trim()) {
      const leftover = buffer;
      buffer = '';
      chain = chain.then(() => processLine(leftover));
    }
  });
}

function isDirectCliRun(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return path.basename(entry).includes('prodweld-mcp') || path.basename(entry) === 'stdioServer.ts';
  } catch {
    return false;
  }
}

if (isDirectCliRun()) {
  startStdioMcpServer();
}
