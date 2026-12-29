import fs from 'node:fs';
import { builtinModules } from 'node:module';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import * as esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '..');

export interface BuildCliOptions {
  repoRoot?: string;
  outFile?: string;
  syncCliPackage?: boolean;
}

export interface BuildCliResult {
  outFile: string;
  templatesDir: string;
  uiDir?: string;
  cliPackageOutFile?: string;
  bundledAuditors: string[];
}

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

function discoverAuditorFiles(auditorsRoot: string): string[] {
  if (!fs.existsSync(auditorsRoot)) return [];
  const found: string[] = [];
  const stack = [auditorsRoot];
  while (stack.length > 0) {
    const cur = stack.pop()!;
    for (const entry of fs.readdirSync(cur, { withFileTypes: true })) {
      const fullPath = path.join(cur, entry.name);
      if (entry.isDirectory()) {
        stack.push(fullPath);
      } else if (entry.isFile() && entry.name.endsWith('.auditor.ts') && !entry.name.endsWith('.test.ts')) {
        found.push(fullPath);
      }
    }
  }
  return found.sort((a, b) => toPosix(a).localeCompare(toPosix(b)));
}

export async function buildCli(options: BuildCliOptions = {}): Promise<BuildCliResult> {
  const repoRoot = path.resolve(options.repoRoot ?? REPO_ROOT);
  const cliEntry = path.join(repoRoot, 'packages', 'core', 'src', 'cli.ts');
  const outFile = path.resolve(options.outFile ?? path.join(repoRoot, 'dist', 'prodweld.mjs'));
  const outDir = path.dirname(outFile);
  const auditorsRoot = path.join(repoRoot, 'packages', 'core', 'src', 'auditors');
  const bundledAuditorsTarget = path.resolve(
    repoRoot,
    'packages',
    'core',
    'src',
    'registry',
    'bundledAuditors.ts'
  );
  const registryDir = path.dirname(bundledAuditorsTarget);

  const auditorFiles = discoverAuditorFiles(auditorsRoot);
  const relAuditors = auditorFiles.map((absPath) => toPosix(path.relative(auditorsRoot, absPath)));

  // Playwright and axe-core are optional runtime dependencies (loaded lazily only for live URL/browser audits).
  // TypeScript is declared as a runtime dependency of packages/cli (loaded dynamically by astHelper.ts).
  const nodeBuiltins = [...builtinModules, ...builtinModules.map((m) => `node:${m}`)];
  const external = [...nodeBuiltins, 'playwright', 'playwright-core', 'axe-core', 'typescript'];

  const bundledAuditorsPlugin: esbuild.Plugin = {
    name: 'prodweld-bundled-auditors',
    setup(build) {
      build.onLoad({ filter: /bundledAuditors\.ts$/ }, (args) => {
        const resolvedArg = path.resolve(args.path);
        const sameFile =
          process.platform === 'win32'
            ? resolvedArg.toLowerCase() === bundledAuditorsTarget.toLowerCase()
            : resolvedArg === bundledAuditorsTarget;
        if (!sameFile) return undefined;

        const imports: string[] = [];
        const entries: string[] = [];
        auditorFiles.forEach((absPath, idx) => {
          const importRel = toPosix(path.relative(registryDir, absPath));
          const specifier = importRel.startsWith('.') ? importRel : `./${importRel}`;
          const ident = `auditor_${idx}`;
          imports.push(`import { auditor as ${ident} } from ${JSON.stringify(specifier)};`);
          entries.push(`  { relPath: ${JSON.stringify(relAuditors[idx]!)}, auditor: ${ident} }`);
        });

        const contents = [
          `import type { ProdWeldAuditor } from '../types.js';`,
          ...imports,
          '',
          'export interface BundledAuditorRecord {',
          '  relPath: string;',
          '  auditor: ProdWeldAuditor;',
          '}',
          '',
          'export const BUNDLED_AUDITORS: readonly BundledAuditorRecord[] = [',
          entries.join(',\n'),
          '];',
          ''
        ].join('\n');

        return {
          contents,
          loader: 'ts',
          resolveDir: registryDir
        };
      });
    }
  };

  fs.mkdirSync(outDir, { recursive: true });

  await esbuild.build({
    entryPoints: [cliEntry],
    bundle: true,
    platform: 'node',
    format: 'esm',
    target: 'node22',
    outfile: outFile,
    banner: {
      js: '#!/usr/bin/env node'
    },
    external,
    plugins: [bundledAuditorsPlugin]
  });

  const srcTemplatesDir = path.join(repoRoot, 'packages', 'client-kit', 'templates');
  const dstTemplatesDir = path.join(outDir, 'templates');
  if (fs.existsSync(srcTemplatesDir)) {
    fs.rmSync(dstTemplatesDir, { recursive: true, force: true });
    fs.cpSync(srcTemplatesDir, dstTemplatesDir, { recursive: true });
  }
  const srcSowMd = path.join(repoRoot, 'launch-kit', '05-one-page-sow-and-consent.md');
  if (fs.existsSync(srcSowMd)) {
    fs.mkdirSync(dstTemplatesDir, { recursive: true });
    fs.copyFileSync(srcSowMd, path.join(dstTemplatesDir, '05-one-page-sow-and-consent.md'));
  }

  const srcGuideMd = path.join(repoRoot, 'docs', 'USER_GUIDE.md');
  if (fs.existsSync(srcGuideMd)) {
    fs.copyFileSync(srcGuideMd, path.join(outDir, 'USER_GUIDE.md'));
  }
  const srcGuidePdf = path.join(repoRoot, 'dist', 'USER_GUIDE.pdf');
  const dstGuidePdf = path.join(outDir, 'USER_GUIDE.pdf');
  if (
    fs.existsSync(srcGuidePdf) &&
    path.resolve(srcGuidePdf).toLowerCase() !== path.resolve(dstGuidePdf).toLowerCase()
  ) {
    fs.copyFileSync(srcGuidePdf, dstGuidePdf);
  }

  const defaultDistDir = path.resolve(repoRoot, 'dist');
  const defaultUiDir = path.join(defaultDistDir, 'ui');
  const dstUiDir = path.join(outDir, 'ui');
  const dashboardConfigPath = path.join(repoRoot, 'apps', 'dashboard', 'vite.config.ts');
  const isDefaultDist =
    process.platform === 'win32'
      ? path.resolve(outDir).toLowerCase() === defaultDistDir.toLowerCase()
      : path.resolve(outDir) === defaultDistDir;

  let resolvedUiDir: string | undefined;
  if (!isDefaultDist && fs.existsSync(path.join(defaultUiDir, 'index.html'))) {
    fs.rmSync(dstUiDir, { recursive: true, force: true });
    fs.cpSync(defaultUiDir, dstUiDir, { recursive: true });
    resolvedUiDir = dstUiDir;
  } else if (fs.existsSync(dashboardConfigPath)) {
    const { build: viteBuild } = await import('vite');
    await viteBuild({
      configFile: dashboardConfigPath,
      mode: 'production',
      build: {
        outDir: dstUiDir,
        emptyOutDir: true
      }
    });
    resolvedUiDir = dstUiDir;
  }

  let cliPackageOutFile: string | undefined;
  const shouldSyncCliPkg = options.syncCliPackage ?? isDefaultDist;
  const cliPkgDir = path.join(repoRoot, 'packages', 'cli');
  if (shouldSyncCliPkg && fs.existsSync(path.join(cliPkgDir, 'package.json'))) {
    const cliPkgDist = path.join(cliPkgDir, 'dist');
    fs.mkdirSync(cliPkgDist, { recursive: true });
    cliPackageOutFile = path.join(cliPkgDist, 'prodweld.mjs');
    fs.copyFileSync(outFile, cliPackageOutFile);
    const cliPkgTemplates = path.join(cliPkgDist, 'templates');
    if (fs.existsSync(dstTemplatesDir)) {
      fs.rmSync(cliPkgTemplates, { recursive: true, force: true });
      fs.cpSync(dstTemplatesDir, cliPkgTemplates, { recursive: true });
    }
    const dstGuideMd = path.join(outDir, 'USER_GUIDE.md');
    if (fs.existsSync(dstGuideMd)) {
      fs.copyFileSync(dstGuideMd, path.join(cliPkgDist, 'USER_GUIDE.md'));
    }
  }

  return {
    outFile,
    templatesDir: dstTemplatesDir,
    ...(resolvedUiDir ? { uiDir: resolvedUiDir } : {}),
    ...(cliPackageOutFile ? { cliPackageOutFile } : {}),
    bundledAuditors: relAuditors
  };
}

function isMainModule(): boolean {
  const entryArg = process.argv[1];
  if (!entryArg) return false;
  try {
    const resolvedEntry = fs.realpathSync(path.resolve(entryArg));
    const resolvedSelf = fs.realpathSync(fileURLToPath(import.meta.url));
    if (process.platform === 'win32') {
      return resolvedEntry.toLowerCase() === resolvedSelf.toLowerCase();
    }
    return resolvedEntry === resolvedSelf;
  } catch {
    return false;
  }
}

if (isMainModule()) {
  buildCli()
    .then((res) => {
      console.log(
        `Built standalone ProdWeld CLI: ${res.outFile} (${res.bundledAuditors.length} bundled auditors, templates copied to ${res.templatesDir}${res.uiDir ? `, ui built at ${res.uiDir}` : ''})`
      );
    })
    .catch((err) => {
      console.error('[buildCli ERROR]', err instanceof Error ? err.message : err);
      process.exitCode = 1;
    });
}
