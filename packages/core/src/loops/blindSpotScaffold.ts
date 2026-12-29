import fs from 'node:fs';
import path from 'node:path';
import type { AuditScope, AuditTier } from '../types.js';

export interface BlindSpotScaffoldOptions {
  rootDir: string;
  id: string;
  scope: AuditScope;
  tier: AuditTier;
  bugClass: string;
  title: string;
  proprietaryName?: string;
  description?: string;
  dryRun?: boolean;
}

export interface BlindSpotScaffoldResult {
  auditorPath: string;
  testPath: string;
  ledgerPath: string;
  proprietaryName: string;
  dryRun: boolean;
}

function kebabToCamel(slug: string): string {
  return slug.replace(/-([a-z0-9])/g, (_m, c: string) => c.toUpperCase());
}

function deriveProprietaryName(id: string, scope: AuditScope, explicit?: string): string {
  const clean = explicit?.trim();
  if (clean) return clean;
  const camel = kebabToCamel(id);
  const pascal = camel.charAt(0).toUpperCase() + camel.slice(1);
  return `${scope === 'url' ? 'Weld' : 'Arc'}${pascal}`;
}

/**
 * Loop 6: Blind-Spot Capture -> Auto-Discovered Auditor Scaffolder.
 * Creates the paired `.auditor.ts` + `.auditor.test.ts` and appends to `docs/AUDIT_BLIND_SPOT_LEDGER.md`
 * so every real client defect permanently upgrades ProdWeld with zero manual test registration.
 */
export function scaffoldBlindSpotAuditor(opts: BlindSpotScaffoldOptions): BlindSpotScaffoldResult {
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(opts.id)) {
    throw new Error(`Invalid auditor id "${opts.id}": use lowercase kebab-case (e.g. "cors-wildcard").`);
  }
  if (!/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(opts.bugClass)) {
    throw new Error(`Invalid bugClass "${opts.bugClass}": use lowercase kebab-case.`);
  }

  const rootDir = path.resolve(opts.rootDir);
  const baseName = kebabToCamel(opts.id);
  const targetDir = path.join(rootDir, 'packages', 'core', 'src', 'auditors', opts.scope);
  const auditorPath = path.join(targetDir, `${baseName}.auditor.ts`);
  const testPath = path.join(targetDir, `${baseName}.auditor.test.ts`);
  const ledgerPath = path.join(rootDir, 'docs', 'AUDIT_BLIND_SPOT_LEDGER.md');

  if (fs.existsSync(auditorPath) || fs.existsSync(testPath)) {
    throw new Error(`Auditor files for "${opts.id}" already exist at ${targetDir}`);
  }

  const description = opts.description?.trim() || `Regression guard added for ${opts.title}.`;
  const proprietaryName = deriveProprietaryName(opts.id, opts.scope, opts.proprietaryName);
  const displayName = opts.title.startsWith(`${proprietaryName} — `)
    ? opts.title
    : `${proprietaryName} — ${opts.title}`;
  const typeImport = opts.scope === 'repo' ? 'ProdWeldRepoAuditor' : 'ProdWeldUrlAuditor';

  const auditorSource =
    opts.scope === 'repo'
      ? `import type { AuditFinding, ${typeImport} } from '../../types.js';

// Forge Emblem: inherits a deterministic procedural sprite via getAuditorSprite('${opts.id}', 'repo').
// Optionally register a bespoke 24x24 emblem in packages/core/src/report/auditorSprites.ts.
export const auditor: ${typeImport} = {
  id: '${opts.id}',
  scope: 'repo',
  tier: '${opts.tier}',
  displayName: '${displayName.replaceAll("'", "\\'")}',
  description: '${description.replaceAll("'", "\\'")}',
  bugClasses: ['${opts.bugClass}'],
  run(ctx) {
    const findings: AuditFinding[] = [];
    const checksEvaluated = Math.max(ctx.files.length, 1);
    // Replace with real detection logic for "${opts.bugClass}".
    return {
      status: findings.some((f) => f.severity === 'P0' || f.severity === 'P1') ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
`
      : `import type { AuditFinding, ${typeImport} } from '../../types.js';

// Forge Emblem: inherits a deterministic procedural sprite via getAuditorSprite('${opts.id}', 'url').
// Optionally register a bespoke 24x24 emblem in packages/core/src/report/auditorSprites.ts.
export const auditor: ${typeImport} = {
  id: '${opts.id}',
  scope: 'url',
  tier: '${opts.tier}',
  displayName: '${displayName.replaceAll("'", "\\'")}',
  description: '${description.replaceAll("'", "\\'")}',
  bugClasses: ['${opts.bugClass}'],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    const checksEvaluated = 1;
    // Replace with real live-browser detection logic for "${opts.bugClass}".
    void ctx;
    return {
      status: findings.some((f) => f.severity === 'P0' || f.severity === 'P1') ? 'FAIL' : 'PASS',
      checksEvaluated,
      findings
    };
  }
};
`;

  const testSource =
    opts.scope === 'repo'
      ? `import { describe, it, expect } from 'vitest';
import { auditor } from './${baseName}.auditor.js';

describe('${baseName}.auditor', () => {
  it('declares valid contract metadata for ${opts.bugClass}', () => {
    expect(auditor.id).toBe('${opts.id}');
    expect(auditor.bugClasses).toContain('${opts.bugClass}');
  });

  it('fails loudly on a planted ${opts.bugClass} defect', async () => {
    const out = await auditor.run({
      scope: 'repo',
      repoRoot: '.',
      files: [
        {
          relPath: 'src/planted-defect.ts',
          absPath: 'src/planted-defect.ts',
          sizeBytes: 64,
          readText: () => '// Replace with a minimal planted-defect fixture for ${opts.bugClass}\\n'
        }
      ],
      ignoreDirs: [],
      ignoreFiles: []
    });
    expect(out.status).toBe('FAIL');
    expect(out.findings.length).toBeGreaterThan(0);
    expect(out.findings.some((f) => f.bugClass === '${opts.bugClass}')).toBe(true);
  });

  it('passes cleanly with zero false positives on a clean control fixture', async () => {
    const out = await auditor.run({
      scope: 'repo',
      repoRoot: '.',
      files: [
        {
          relPath: 'src/clean-control.ts',
          absPath: 'src/clean-control.ts',
          sizeBytes: 42,
          readText: () => 'export const healthyControl = true;\\n'
        }
      ],
      ignoreDirs: [],
      ignoreFiles: []
    });
    expect(out.status).toBe('PASS');
    expect(out.findings).toEqual([]);
  });
});
`
      : `import { describe, it, expect } from 'vitest';
import type { PlaywrightPageLike, UrlTelemetry } from '../../types.js';
import { auditor } from './${baseName}.auditor.js';

const mockPage: PlaywrightPageLike = {
  url: () => 'https://app.test/',
  goto: async () => undefined,
  setViewportSize: async () => undefined,
  waitForTimeout: async () => undefined,
  screenshot: async () => Buffer.alloc(0),
  evaluate: async () => ({}) as never
};

function makeTelemetry(overrides: Partial<UrlTelemetry> = {}): UrlTelemetry {
  return {
    initialUrl: 'https://app.test/',
    finalUrl: 'https://app.test/',
    mainStatus: 200,
    mainHeaders: {},
    domContentLoadedMs: 100,
    loadMs: 150,
    consoleErrors: [],
    pageErrors: [],
    networkRecords: [],
    ...overrides
  };
}

describe('${baseName}.auditor', () => {
  it('declares valid contract metadata for ${opts.bugClass}', () => {
    expect(auditor.id).toBe('${opts.id}');
    expect(auditor.bugClasses).toContain('${opts.bugClass}');
  });

  it('fails loudly on a planted ${opts.bugClass} defect', async () => {
    const out = await auditor.run({
      scope: 'url',
      url: 'https://app.test/',
      outDir: '.',
      page: mockPage,
      telemetry: makeTelemetry()
    });
    expect(out.status).toBe('FAIL');
    expect(out.findings.length).toBeGreaterThan(0);
    expect(out.findings.some((f) => f.bugClass === '${opts.bugClass}')).toBe(true);
  });

  it('passes cleanly with zero false positives on a clean control fixture', async () => {
    const out = await auditor.run({
      scope: 'url',
      url: 'https://app.test/',
      outDir: '.',
      page: mockPage,
      telemetry: makeTelemetry()
    });
    expect(out.status).toBe('PASS');
    expect(out.findings).toEqual([]);
  });
});
`;

  const ledgerRow = `| **${opts.id.toUpperCase()}** | **${opts.title}** (\`${opts.bugClass}\`) | Captured via \`blindspot:add\` | \`${baseName}.auditor.ts\` + paired test (Active) |\n`;
  const complianceMapPath = path.join(rootDir, 'packages', 'core', 'src', 'report', 'complianceMap.ts');

  if (!opts.dryRun) {
    fs.mkdirSync(targetDir, { recursive: true });
    fs.mkdirSync(path.dirname(ledgerPath), { recursive: true });
    fs.writeFileSync(auditorPath, auditorSource, 'utf8');
    fs.writeFileSync(testPath, testSource, 'utf8');

    if (fs.existsSync(complianceMapPath)) {
      const cmap = fs.readFileSync(complianceMapPath, 'utf8');
      if (!cmap.includes(`'${opts.bugClass}'`)) {
        const entryLine = `  '${opts.bugClass}': { launch: 'Custom Blind-Spot Check' },\n`;
        const updatedCmap = cmap.replace(
          /,?\s*\r?\n\};\s*\r?\n\s*export function getComplianceMapping/,
          `,\n${entryLine}};\n\nexport function getComplianceMapping`
        );
        if (updatedCmap !== cmap) {
          fs.writeFileSync(complianceMapPath, updatedCmap, 'utf8');
        }
      }
    }

    if (!fs.existsSync(ledgerPath)) {
      fs.writeFileSync(
        ledgerPath,
        `# Audit Blind-Spot Ledger\n\n| # | Bug Class / Incident | Root Cause | Permanent Guardrail Now Blocking It |\n| :--- | :--- | :--- | :--- |\n${ledgerRow}`,
        'utf8'
      );
    } else {
      const existing = fs.readFileSync(ledgerPath, 'utf8');
      const openScopeMatch = /\r?\n## Open Scope Boundaries/.exec(existing);
      if (openScopeMatch && openScopeMatch.index !== undefined) {
        const before = existing.slice(0, openScopeMatch.index).replace(/(?:\r?\n)+$/, '');
        const after = existing.slice(openScopeMatch.index + (openScopeMatch[0].startsWith('\r\n') ? 2 : 1));
        fs.writeFileSync(ledgerPath, `${before}\n${ledgerRow}\n${after}`, 'utf8');
      } else {
        const sep = existing.endsWith('\n') ? '' : '\n';
        fs.writeFileSync(ledgerPath, `${existing}${sep}${ledgerRow}`, 'utf8');
      }
    }
  }

  return { auditorPath, testPath, ledgerPath, proprietaryName, dryRun: Boolean(opts.dryRun) };
}

export interface BlindSpotScaffoldPreview {
  auditorId: string;
  proprietaryName: string;
  scope: AuditScope;
  tier: AuditTier;
  bugClass: string;
  title: string;
  dryRun: true;
  alreadyExists: boolean;
  command: string;
  files: Array<{ relPath: string; action: 'create' | 'update' | 'exists'; summary: string }>;
  rules: string[];
}

export function previewBlindSpotScaffold(
  opts: Omit<BlindSpotScaffoldOptions, 'dryRun'>
): BlindSpotScaffoldPreview {
  const safeId = /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(opts.id)
    ? opts.id
    : opts.id
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'custom-blindspot';
  const safeBugClass = /^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(opts.bugClass)
    ? opts.bugClass
    : opts.bugClass
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '') || 'custom-bug-class';

  const rootDir = path.resolve(opts.rootDir);
  const baseName = kebabToCamel(safeId);
  const relAuditor = `packages/core/src/auditors/${opts.scope}/${baseName}.auditor.ts`;
  const relTest = `packages/core/src/auditors/${opts.scope}/${baseName}.auditor.test.ts`;
  const relLedger = 'docs/AUDIT_BLIND_SPOT_LEDGER.md';
  const relCompliance = 'packages/core/src/report/complianceMap.ts';
  const alreadyExists =
    fs.existsSync(path.join(rootDir, relAuditor)) || fs.existsSync(path.join(rootDir, relTest));
  const proprietaryName = deriveProprietaryName(safeId, opts.scope, opts.proprietaryName);
  const cleanTitle = opts.title.replace(/"/g, "'").trim();
  const command = `npm.cmd run blindspot:add -- --id ${safeId} --scope ${opts.scope} --tier ${opts.tier} --bug-class ${safeBugClass} --title "${cleanTitle}" --dry-run`;

  return {
    auditorId: safeId,
    proprietaryName,
    scope: opts.scope,
    tier: opts.tier,
    bugClass: safeBugClass,
    title: cleanTitle,
    dryRun: true,
    alreadyExists,
    command,
    files: [
      {
        relPath: relAuditor,
        action: alreadyExists ? 'exists' : 'create',
        summary: `Exports ${proprietaryName} (${opts.scope}/${opts.tier}) checking "${safeBugClass}".`
      },
      {
        relPath: relTest,
        action: alreadyExists ? 'exists' : 'create',
        summary: `Paired negative-mutation + clean-control Vitest suite for ${safeBugClass}.`
      },
      {
        relPath: relCompliance,
        action: 'update',
        summary: `Registers "${safeBugClass}" in COMPLIANCE_MAP (auto-discovered by P8/compliance).`
      },
      {
        relPath: relLedger,
        action: 'update',
        summary: `Appends permanent blind-spot row for ${safeId.toUpperCase()}.`
      }
    ],
    rules: [
      `Register bugClass "${safeBugClass}" inside BUG_CLASS_FAMILY_MAP`,
      `Register "${safeId}" in AUDITOR_PROPRIETARY_REGISTRY (${opts.scope})`,
      `Pass negative-mutation & clean-control tests plus npm.cmd run audit:full`
    ]
  };
}
