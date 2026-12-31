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

function sanitizeKebabSlug(raw: string, fallback: string): string {
  if (/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(raw)) return raw;
  return (
    raw
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '') || fallback
  );
}

function escapeTsSingleQuoted(value: string): string {
  return value
    .replaceAll('\\', '\\\\')
    .replaceAll("'", "\\'")
    .replaceAll('\r', '\\r')
    .replaceAll('\n', '\\n')
    .replaceAll('\u2028', '\\u2028')
    .replaceAll('\u2029', '\\u2029');
}

function renderBlindSpotSources(opts: {
  id: string;
  scope: AuditScope;
  tier: AuditTier;
  bugClass: string;
  title: string;
  proprietaryName: string;
  description: string;
}): { auditorSource: string; testSource: string } {
  const baseName = kebabToCamel(opts.id);
  const displayName = opts.title.startsWith(`${opts.proprietaryName} — `)
    ? opts.title
    : `${opts.proprietaryName} — ${opts.title}`;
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
  displayName: '${escapeTsSingleQuoted(displayName)}',
  description: '${escapeTsSingleQuoted(opts.description)}',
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
  displayName: '${escapeTsSingleQuoted(displayName)}',
  description: '${escapeTsSingleQuoted(opts.description)}',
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

  return { auditorSource, testSource };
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
  const { auditorSource, testSource } = renderBlindSpotSources({
    id: opts.id,
    scope: opts.scope,
    tier: opts.tier,
    bugClass: opts.bugClass,
    title: opts.title,
    proprietaryName,
    description
  });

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

export interface BlindSpotScaffoldFilePreview {
  relPath: string;
  action: 'create' | 'update' | 'exists';
  summary: string;
  contentPreview?: string;
}

export interface BlindSpotScaffoldPreview {
  mode?: 'new-auditor' | 'upgrade';
  auditorId: string;
  targetAuditorId?: string;
  proprietaryName: string;
  scope: AuditScope;
  tier: AuditTier;
  bugClass: string;
  title: string;
  dryRun: true;
  alreadyExists: boolean;
  command: string;
  files: BlindSpotScaffoldFilePreview[];
  rules: string[];
}

export function previewBlindSpotScaffold(
  opts: Omit<BlindSpotScaffoldOptions, 'dryRun'>
): BlindSpotScaffoldPreview {
  const safeId = sanitizeKebabSlug(opts.id, 'custom-blindspot');
  const safeBugClass = sanitizeKebabSlug(opts.bugClass, 'custom-bug-class');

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
  const description = opts.description?.trim() || `Regression guard added for ${cleanTitle}.`;
  const { auditorSource, testSource } = renderBlindSpotSources({
    id: safeId,
    scope: opts.scope,
    tier: opts.tier,
    bugClass: safeBugClass,
    title: cleanTitle,
    proprietaryName,
    description
  });
  const command = `npm.cmd run blindspot:add -- --id ${safeId} --scope ${opts.scope} --tier ${opts.tier} --bug-class ${safeBugClass} --title "${cleanTitle}" --dry-run`;

  return {
    mode: 'new-auditor',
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
        summary: `Exports ${proprietaryName} (${opts.scope}/${opts.tier}) checking "${safeBugClass}".`,
        contentPreview: auditorSource
      },
      {
        relPath: relTest,
        action: alreadyExists ? 'exists' : 'create',
        summary: `Paired negative-mutation + clean-control Vitest suite for ${safeBugClass}.`,
        contentPreview: testSource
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

export interface UpgradeStarterScaffoldOptions {
  rootDir: string;
  exchangeDir: string;
  targetAuditorId: string;
  proprietaryName: string;
  scope: AuditScope;
  tier: AuditTier;
  bugClass: string;
  title: string;
  summary?: string;
}

export interface UpgradeStarterScaffoldResult {
  mode: 'upgrade';
  targetAuditorId: string;
  proprietaryName: string;
  bugClass: string;
  createdFiles: string[];
  gitCommitted: false;
}

function renderUpgradeStarterSources(opts: {
  targetAuditorId: string;
  proprietaryName: string;
  scope: AuditScope;
  tier: AuditTier;
  bugClass: string;
  title: string;
  summary: string;
}): { ruleSnippet: string; testStub: string; registrationJson: string } {
  const fnBase = kebabToCamel(opts.bugClass);
  const fnName = `check${fnBase.charAt(0).toUpperCase()}${fnBase.slice(1)}`;
  const safeTitle = escapeTsSingleQuoted(opts.title);
  const safeSummary = escapeTsSingleQuoted(opts.summary);

  const ruleSnippet = `import type { AuditFinding } from '../../../../packages/core/src/types.js';

/**
 * Starter upgrade rule snippet for existing auditor "${opts.targetAuditorId}" (${opts.proprietaryName}).
 * Wire into ${opts.targetAuditorId}.auditor.ts and add '${opts.bugClass}' to bugClasses[].
 */
export function ${fnName}(relPath: string, content: string): AuditFinding[] {
  const findings: AuditFinding[] = [];
  // Replace with AST/parser detection logic for "${opts.bugClass}".
  if (content.includes('PLANTED_DEFECT_${opts.bugClass.toUpperCase().replaceAll('-', '_')}')) {
    findings.push({
      id: '${opts.targetAuditorId}:${opts.bugClass}',
      auditorId: '${opts.targetAuditorId}',
      bugClass: '${opts.bugClass}',
      severity: 'P1',
      title: '${safeTitle}',
      detail: '${safeSummary}',
      evidence: \`\${relPath}:1 matched planted ${opts.bugClass} pattern\`,
      filePath: relPath,
      line: 1,
      recommendation: 'Replace the unsafe pattern with a validated implementation and add a regression test.'
    });
  }
  return findings;
}
`;

  const testStub = `import { describe, it, expect } from 'vitest';
import { ${fnName} } from './${kebabToCamel(opts.targetAuditorId)}--${fnBase}.rule-snippet.js';

describe('${opts.targetAuditorId} upgrade: ${opts.bugClass}', () => {
  it('flags a minimal planted ${opts.bugClass} defect', () => {
    const findings = ${fnName}(
      'src/planted-defect.ts',
      '// PLANTED_DEFECT_${opts.bugClass.toUpperCase().replaceAll('-', '_')}\\n'
    );
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0]?.bugClass).toBe('${opts.bugClass}');
  });

  it('produces zero false positives on a clean control', () => {
    const findings = ${fnName}('src/clean-control.ts', 'export const ok = true;\\n');
    expect(findings).toEqual([]);
  });
});
`;

  const registrationJson = `${JSON.stringify(
    {
      mode: 'upgrade',
      targetAuditorId: opts.targetAuditorId,
      proprietaryName: opts.proprietaryName,
      scope: opts.scope,
      tier: opts.tier,
      bugClass: opts.bugClass,
      title: opts.title,
      checklist: [
        `Add '${opts.bugClass}' to bugClasses[] in ${opts.targetAuditorId}.auditor.ts`,
        `Map '${opts.bugClass}' in packages/core/src/exchange/bugClassFamilyMap.ts`,
        `Register '${opts.bugClass}' in packages/core/src/report/complianceMap.ts`,
        'Run npm.cmd run typecheck && npm.cmd test'
      ]
    },
    null,
    2
  )}\n`;

  return { ruleSnippet, testStub, registrationJson };
}

export function previewUpgradeStarterScaffold(
  opts: UpgradeStarterScaffoldOptions
): BlindSpotScaffoldPreview {
  const safeTarget = sanitizeKebabSlug(opts.targetAuditorId, 'existing-auditor');
  const safeBugClass = sanitizeKebabSlug(opts.bugClass, 'custom-upgrade-rule');
  const rootDir = path.resolve(opts.rootDir);
  const exchangeDir = path.resolve(opts.exchangeDir);
  const scaffoldDir = path.join(exchangeDir, 'evolution-plan', 'scaffolds', safeTarget);
  const snippetBase = `${kebabToCamel(safeTarget)}--${kebabToCamel(safeBugClass)}`;
  const relBase = path.relative(rootDir, scaffoldDir).replace(/\\/g, '/');
  const relPrefix = relBase.startsWith('..') ? `audit-exchange/evolution-plan/scaffolds/${safeTarget}` : relBase;

  const relSnippet = `${relPrefix}/${snippetBase}.rule-snippet.ts`;
  const relTest = `${relPrefix}/${snippetBase}.test-stub.ts`;
  const relReg = `${relPrefix}/${snippetBase}.registration.json`;

  const absSnippet = path.join(scaffoldDir, `${snippetBase}.rule-snippet.ts`);
  const absTest = path.join(scaffoldDir, `${snippetBase}.test-stub.ts`);
  const alreadyExists = fs.existsSync(absSnippet) || fs.existsSync(absTest);

  const cleanTitle = opts.title.replace(/"/g, "'").trim();
  const cleanSummary = (opts.summary ?? cleanTitle).trim();
  const { ruleSnippet, testStub, registrationJson } = renderUpgradeStarterSources({
    targetAuditorId: safeTarget,
    proprietaryName: opts.proprietaryName,
    scope: opts.scope,
    tier: opts.tier,
    bugClass: safeBugClass,
    title: cleanTitle,
    summary: cleanSummary
  });

  return {
    mode: 'upgrade',
    auditorId: safeTarget,
    targetAuditorId: safeTarget,
    proprietaryName: opts.proprietaryName,
    scope: opts.scope,
    tier: opts.tier,
    bugClass: safeBugClass,
    title: cleanTitle,
    dryRun: true,
    alreadyExists,
    command: `npm.cmd run promote:batch -- --plan --include-in-lane --scaffold --exchange-dir audit-exchange --out audit-exchange/evolution-plan`,
    files: [
      {
        relPath: relSnippet,
        action: alreadyExists ? 'exists' : 'create',
        summary: `Starter rule check helper for upgrading ${opts.proprietaryName} (${safeTarget}) without overwriting live auditor files.`,
        contentPreview: ruleSnippet
      },
      {
        relPath: relTest,
        action: alreadyExists ? 'exists' : 'create',
        summary: `Paired TP/TN unit test stub for "${safeBugClass}".`,
        contentPreview: testStub
      },
      {
        relPath: relReg,
        action: alreadyExists ? 'exists' : 'create',
        summary: `Registration checklist JSON for wiring "${safeBugClass}" into ${opts.proprietaryName}.`,
        contentPreview: registrationJson
      }
    ],
    rules: [
      `Drop helper into packages/core/src/auditors/${opts.scope}/ and append "${safeBugClass}" to ${safeTarget}.auditor.ts`,
      `Map "${safeBugClass}" in BUG_CLASS_FAMILY_MAP and COMPLIANCE_MAP`,
      'Zero git commits made automatically — review and run npm.cmd test when ready'
    ]
  };
}

export function createUpgradeStarterScaffold(
  opts: UpgradeStarterScaffoldOptions
): UpgradeStarterScaffoldResult {
  const safeTarget = sanitizeKebabSlug(opts.targetAuditorId, 'existing-auditor');
  const safeBugClass = sanitizeKebabSlug(opts.bugClass, 'custom-upgrade-rule');
  const exchangeDir = path.resolve(opts.exchangeDir);
  const scaffoldDir = path.join(exchangeDir, 'evolution-plan', 'scaffolds', safeTarget);
  const snippetBase = `${kebabToCamel(safeTarget)}--${kebabToCamel(safeBugClass)}`;

  const absSnippet = path.join(scaffoldDir, `${snippetBase}.rule-snippet.ts`);
  const absTest = path.join(scaffoldDir, `${snippetBase}.test-stub.ts`);
  const absReg = path.join(scaffoldDir, `${snippetBase}.registration.json`);

  if (fs.existsSync(absSnippet) || fs.existsSync(absTest)) {
    throw new Error(`Upgrade starter files for "${safeTarget}/${safeBugClass}" already exist in ${scaffoldDir}`);
  }

  const cleanTitle = opts.title.replace(/"/g, "'").trim();
  const cleanSummary = (opts.summary ?? cleanTitle).trim();
  const { ruleSnippet, testStub, registrationJson } = renderUpgradeStarterSources({
    targetAuditorId: safeTarget,
    proprietaryName: opts.proprietaryName,
    scope: opts.scope,
    tier: opts.tier,
    bugClass: safeBugClass,
    title: cleanTitle,
    summary: cleanSummary
  });

  fs.mkdirSync(scaffoldDir, { recursive: true });
  fs.writeFileSync(absSnippet, ruleSnippet, 'utf8');
  fs.writeFileSync(absTest, testStub, 'utf8');
  fs.writeFileSync(absReg, registrationJson, 'utf8');

  return {
    mode: 'upgrade',
    targetAuditorId: safeTarget,
    proprietaryName: opts.proprietaryName,
    bugClass: safeBugClass,
    createdFiles: [absSnippet, absTest, absReg],
    gitCommitted: false
  };
}
