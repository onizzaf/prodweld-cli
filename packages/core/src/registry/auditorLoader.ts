import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import type { AuditScope, AuditTier, ProdWeldAuditor } from '../types.js';
import { BUNDLED_AUDITORS } from './bundledAuditors.js';

const VALID_SCOPES = new Set<AuditScope>(['repo', 'url']);
const VALID_TIERS = new Set<AuditTier>(['fast', 'push', 'release']);

export function validateAuditor(candidate: unknown, sourcePath: string): ProdWeldAuditor {
  if (!candidate || typeof candidate !== 'object') {
    throw new Error(`Invalid auditor export in "${sourcePath}": expected exported object "auditor".`);
  }
  const a = candidate as Record<string, unknown>;
  if (typeof a.id !== 'string' || !a.id.trim()) {
    throw new Error(`Invalid auditor in "${sourcePath}": missing non-empty string "id".`);
  }
  if (typeof a.displayName !== 'string' || !a.displayName.trim()) {
    throw new Error(`Invalid auditor "${a.id}" in "${sourcePath}": missing "displayName".`);
  }
  if (typeof a.description !== 'string' || !a.description.trim()) {
    throw new Error(`Invalid auditor "${a.id}" in "${sourcePath}": missing "description".`);
  }
  if (typeof a.scope !== 'string' || !VALID_SCOPES.has(a.scope as AuditScope)) {
    throw new Error(`Invalid auditor "${a.id}" in "${sourcePath}": invalid scope "${String(a.scope)}".`);
  }
  if (typeof a.tier !== 'string' || !VALID_TIERS.has(a.tier as AuditTier)) {
    throw new Error(`Invalid auditor "${a.id}" in "${sourcePath}": invalid tier "${String(a.tier)}".`);
  }
  if (
    !Array.isArray(a.bugClasses) ||
    a.bugClasses.length === 0 ||
    a.bugClasses.some((b) => typeof b !== 'string' || !b.trim())
  ) {
    throw new Error(`Invalid auditor "${a.id}" in "${sourcePath}": "bugClasses" must be a non-empty string array.`);
  }
  if (typeof a.run !== 'function') {
    throw new Error(`Invalid auditor "${a.id}" in "${sourcePath}": missing "run" function.`);
  }
  return candidate as ProdWeldAuditor;
}

function getDefaultAuditorsDir(): string {
  const thisFile = fileURLToPath(import.meta.url);
  const direct = path.resolve(path.dirname(thisFile), '..', 'auditors');
  if (fs.existsSync(direct)) return direct;
  const monorepoSrc = path.resolve(path.dirname(thisFile), '..', 'packages', 'core', 'src', 'auditors');
  if (fs.existsSync(monorepoSrc)) return monorepoSrc;
  return direct;
}

function walkAuditorFiles(rootDir: string): string[] {
  if (!fs.existsSync(rootDir)) return [];
  const found: string[] = [];
  const stack = [rootDir];
  while (stack.length > 0) {
    const dir = stack.pop()!;
    const entries = fs.readdirSync(dir, { withFileTypes: true });
    for (const entry of entries) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile() && entry.name.endsWith('.auditor.ts') && !entry.name.endsWith('.test.ts')) {
        found.push(fullPath);
      }
    }
  }
  return found.sort((a, b) => a.localeCompare(b));
}

export interface DiscoveredAuditorEntry {
  filePath: string;
  auditor: ProdWeldAuditor;
}

/**
 * Dual-runtime self-expanding auditor loader.
 * Auto-discovers every `*.auditor.ts` module under `auditors/repo/` and `auditors/url/`
 * without any manual registration list.
 */
export async function discoverAuditors(auditorsDir: string = getDefaultAuditorsDir()): Promise<ProdWeldAuditor[]> {
  const entries = await discoverAuditorEntries(auditorsDir);
  return entries.map((e) => e.auditor);
}

export async function discoverAuditorEntries(
  auditorsDir: string = getDefaultAuditorsDir()
): Promise<DiscoveredAuditorEntry[]> {
  const loaded: DiscoveredAuditorEntry[] = [];
  const defaultAuditorsDir = getDefaultAuditorsDir();

  if (path.resolve(auditorsDir) === defaultAuditorsDir && Array.isArray(BUNDLED_AUDITORS)) {
    for (const entry of BUNDLED_AUDITORS) {
      const resolvedPath = path.resolve(defaultAuditorsDir, entry.relPath);
      const auditor = validateAuditor(entry.auditor, entry.relPath);
      loaded.push({ filePath: resolvedPath, auditor });
    }
  } else {
    const files = walkAuditorFiles(auditorsDir);
    for (const absPath of files) {
      const mod = (await import(/* @vite-ignore */ pathToFileURL(absPath).href)) as Record<string, unknown>;
      const auditor = validateAuditor(mod.auditor, absPath);
      loaded.push({ filePath: absPath, auditor });
    }
  }

  // Enforce unique auditor IDs loudly
  const seenIds = new Map<string, string>();
  for (const entry of loaded) {
    const prev = seenIds.get(entry.auditor.id);
    if (prev) {
      throw new Error(
        `Duplicate auditor id "${entry.auditor.id}" declared in both "${prev}" and "${entry.filePath}".`
      );
    }
    seenIds.set(entry.auditor.id, entry.filePath);
  }

  const tierRank: Record<AuditTier, number> = { fast: 1, push: 2, release: 3 };
  loaded.sort((a, b) => {
    if (a.auditor.scope !== b.auditor.scope) {
      return a.auditor.scope.localeCompare(b.auditor.scope);
    }
    if (tierRank[a.auditor.tier] !== tierRank[b.auditor.tier]) {
      return tierRank[a.auditor.tier] - tierRank[b.auditor.tier];
    }
    return a.auditor.id.localeCompare(b.auditor.id);
  });

  return loaded;
}
