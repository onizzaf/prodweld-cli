import { execFile } from 'node:child_process';
import type { AuditFinding, RepoFileEntry } from '../../types.js';
import type { RecipeFileEdit, RecipePlanResult } from './index.js';

interface ParsedCveUpgrade {
  pkg: string;
  fixedIn: string;
}

function extractCveUpgrades(findings: readonly AuditFinding[]): ParsedCveUpgrade[] {
  const upgrades = new Map<string, string>();
  for (const f of findings) {
    if (
      f.bugClass !== 'known-dependency-cve' &&
      f.bugClass !== 'reachable-dependency-cve' &&
      f.bugClass !== 'vulnerable-dependency'
    ) {
      continue;
    }
    if (!f.fixAvailable || !f.fixedIn) continue;
    const pkgMatch =
      /([@a-z0-9_.-]+\/[a-z0-9_.-]+|[a-z0-9_.-]+)@/i.exec(f.evidence) ??
      /([@a-z0-9_.-]+\/[a-z0-9_.-]+|[a-z0-9_.-]+)/i.exec(f.title);
    const pkg = pkgMatch?.[1]?.trim();
    if (!pkg) continue;
    if (!/^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?$/.test(f.fixedIn.trim())) continue;
    upgrades.set(pkg, f.fixedIn.trim());
  }
  return [...upgrades.entries()].map(([pkg, fixedIn]) => ({ pkg, fixedIn }));
}

function bumpDepMap(
  record: Record<string, string> | undefined,
  upgrades: readonly ParsedCveUpgrade[]
): boolean {
  if (!record) return false;
  let changed = false;
  for (const { pkg, fixedIn } of upgrades) {
    const existing = record[pkg];
    if (!existing) continue;
    if (existing.includes(fixedIn)) continue;
    const prefix = existing.startsWith('~') ? '~' : existing.startsWith('^') ? '^' : '^';
    const nextVal = `${prefix}${fixedIn}`;
    if (existing !== nextVal) {
      record[pkg] = nextVal;
      changed = true;
    }
  }
  return changed;
}

export async function planWorkspaceCveBumpRecipe(params: {
  repoRoot: string;
  files: readonly RepoFileEntry[];
  findings: readonly AuditFinding[];
  online?: boolean;
  syncLockfile?: boolean;
  maxChangedFiles?: number;
}): Promise<RecipePlanResult> {
  const { repoRoot, files, findings } = params;
  const maxFiles = Math.min(5, Math.max(1, params.maxChangedFiles ?? 5));
  const upgrades = extractCveUpgrades(findings);

  if (upgrades.length === 0) {
    return {
      recipeId: 'workspace-synced-reachable-cve-bump',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings: [],
      lockfileSyncStatus: 'SKIPPED',
      reason: 'No reachable CVE findings with verified fixedIn versions found.'
    };
  }

  const packageJsons = files.filter((f) => {
    const norm = f.relPath.replace(/\\/g, '/');
    return norm === 'package.json' || norm.endsWith('/package.json');
  });

  const edits: RecipeFileEdit[] = [];
  const warnings: string[] = [];

  for (const pkgFile of packageJsons) {
    if (edits.length >= maxFiles) break;
    const beforeText = pkgFile.readText();
    let parsed: Record<string, unknown>;
    try {
      parsed = JSON.parse(beforeText) as Record<string, unknown>;
    } catch {
      continue;
    }

    let changed = false;
    changed = bumpDepMap(parsed.dependencies as Record<string, string> | undefined, upgrades) || changed;
    changed = bumpDepMap(parsed.devDependencies as Record<string, string> | undefined, upgrades) || changed;
    changed = bumpDepMap(parsed.optionalDependencies as Record<string, string> | undefined, upgrades) || changed;
    changed = bumpDepMap(parsed.overrides as Record<string, string> | undefined, upgrades) || changed;

    const pnpm = parsed.pnpm as { overrides?: Record<string, string> } | undefined;
    if (pnpm?.overrides) {
      changed = bumpDepMap(pnpm.overrides, upgrades) || changed;
    }

    if (!changed) continue;

    const nextContent = `${JSON.stringify(parsed, null, 2)}\n`;
    edits.push({
      relPath: pkgFile.relPath.replace(/\\/g, '/'),
      existedBefore: true,
      beforeContent: beforeText,
      afterContent: nextContent,
      description: `Workspace-synced reachable CVE bump (${upgrades.map((u) => `${u.pkg}@^${u.fixedIn}`).join(', ')}) in ${pkgFile.relPath}`
    });
  }

  if (edits.length === 0) {
    return {
      recipeId: 'workspace-synced-reachable-cve-bump',
      status: 'NO_TARGET',
      appliedEditCount: 0,
      edits: [],
      warnings,
      lockfileSyncStatus: 'SKIPPED',
      reason: 'Matching CVE dependencies were not found in workspace package.json manifests.'
    };
  }

  let lockfileSyncStatus: 'PASSED' | 'FAILED' | 'SKIPPED' = 'SKIPPED';
  if (params.online && params.syncLockfile) {
    const isWin = process.platform === 'win32';
    const cmd = isWin ? (process.env.ComSpec || 'cmd.exe') : 'npm';
    const args = isWin
      ? ['/d', '/s', '/c', 'npm.cmd', 'install', '--package-lock-only', '--ignore-scripts']
      : ['install', '--package-lock-only', '--ignore-scripts'];

    lockfileSyncStatus = await new Promise<'PASSED' | 'FAILED'>((resolve) => {
      try {
        execFile(cmd, args, { cwd: repoRoot, timeout: 60_000, windowsHide: true }, (err) => {
          resolve(err ? 'FAILED' : 'PASSED');
        });
      } catch {
        resolve('FAILED');
      }
    });
  } else {
    warnings.push(
      params.online
        ? 'Lockfile sync skipped (syncLockfile not explicitly enabled; --ignore-scripts lockfile-only mode required).'
        : 'lockfile-sync: SKIPPED (online: false — zero network or lifecycle scripts executed).'
    );
  }

  return {
    recipeId: 'workspace-synced-reachable-cve-bump',
    status: 'APPLICABLE',
    appliedEditCount: edits.length,
    edits,
    warnings,
    lockfileSyncStatus,
    reason: `Synchronized ${upgrades.length} reachable CVE dependency bump(s) across ${edits.length} workspace manifest(s) (lockfile-sync: ${lockfileSyncStatus}).`
  };
}
