import type { ProdWeldAuditor } from '../types.js';

export interface BundledAuditorRecord {
  relPath: string;
  auditor: ProdWeldAuditor;
}

/**
 * In source/tsx/vitest execution this stays `null` so `auditorLoader.ts`
 * walks `packages/core/src/auditors/` dynamically on disk.
 * When `scripts/buildCli.ts` bundles `dist/prodweld.mjs`, an esbuild `onLoad`
 * plugin replaces this module with deterministic static imports of every
 * discovered `*.auditor.ts` module.
 */
export const BUNDLED_AUDITORS: readonly BundledAuditorRecord[] | null = null;
