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
  opsOutFile?: string;
  syncCliPackage?: boolean;
}

export interface BuildCliResult {
  outFile: string;
  opsOutFile?: string;
  templatesDir: string;
  uiDir?: string;
  cliPackageOutFile?: string;
  bundledAuditors: string[];
}

function toPosix(p: string): string {
  return p.split(path.sep).join('/');
}

/**
 * ESM bundles that inline CommonJS dependencies (TypeScript's parser) need real `require`, `__filename`,
 * and `__dirname` bindings; esbuild's ESM `__require` shim otherwise throws "Dynamic require of fs is not
 * supported". The aliases keep the banner from colliding with bundled top-level identifiers.
 */
export const ESM_CJS_COMPAT_BANNER = [
  '#!/usr/bin/env node',
  "import { createRequire as __pwCreateRequire } from 'node:module';",
  "import { fileURLToPath as __pwFileURLToPath } from 'node:url';",
  "import { dirname as __pwDirname } from 'node:path';",
  'const require = __pwCreateRequire(import.meta.url);',
  'const __filename = __pwFileURLToPath(import.meta.url);',
  'const __dirname = __pwDirname(__filename);'
].join('\n');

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
  const publicCliEntry = path.join(repoRoot, 'packages', 'core', 'src', 'cliPublic.ts');
  const opsCliEntry = path.join(repoRoot, 'packages', 'core', 'src', 'cli.ts');
  const cliEntry = fs.existsSync(publicCliEntry) ? publicCliEntry : opsCliEntry;
  const outFile = path.resolve(options.outFile ?? path.join(repoRoot, 'dist', 'prodweld.mjs'));
  const outDir = path.dirname(outFile);
  const opsOutFile = path.resolve(options.opsOutFile ?? path.join(outDir, 'prodweld-ops.mjs'));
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
  const cliPkgPath = path.join(repoRoot, 'packages', 'cli', 'package.json');
  let cliVersion = '2.3.1';
  if (fs.existsSync(cliPkgPath)) {
    try {
      const parsedPkg = JSON.parse(fs.readFileSync(cliPkgPath, 'utf8')) as { version?: unknown };
      if (typeof parsedPkg.version === 'string' && parsedPkg.version.trim()) {
        cliVersion = parsedPkg.version.trim();
      }
    } catch {
      // Fallback to default version string if manifest is unreadable
    }
  }

  // Playwright and axe-core are optional runtime dependencies (loaded lazily only for live URL/browser audits).
  // TypeScript (parser only) is bundled into the CLI so the published package has zero runtime dependencies.
  const nodeBuiltins = [...builtinModules, ...builtinModules.map((m) => `node:${m}`)];
  const external = [...nodeBuiltins, 'playwright', 'playwright-core', 'axe-core'];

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
    minify: true,
    platform: 'node',
    format: 'esm',
    target: 'node20',
    outfile: outFile,
    define: {
      __PRODWELD_CLI_VERSION__: JSON.stringify(cliVersion)
    },
    banner: {
      js: ESM_CJS_COMPAT_BANNER
    },
    external,
    plugins: [bundledAuditorsPlugin]
  });

  let builtOpsOutFile: string | undefined;
  if (fs.existsSync(publicCliEntry) && fs.existsSync(opsCliEntry)) {
    await esbuild.build({
      entryPoints: [opsCliEntry],
      bundle: true,
      minify: true,
      platform: 'node',
      format: 'esm',
      target: 'node20',
      outfile: opsOutFile,
      define: {
        __PRODWELD_CLI_VERSION__: JSON.stringify(cliVersion)
      },
      banner: {
        js: ESM_CJS_COMPAT_BANNER
      },
      external,
      plugins: [bundledAuditorsPlugin]
    });
    builtOpsOutFile = opsOutFile;
  }

  const srcTemplatesDir = path.join(repoRoot, 'packages', 'client-kit', 'templates');
  const dstTemplatesDir = path.join(outDir, 'templates');
  if (fs.existsSync(srcTemplatesDir)) {
    fs.rmSync(dstTemplatesDir, { recursive: true, force: true });
    fs.cpSync(srcTemplatesDir, dstTemplatesDir, { recursive: true });
  }

  const srcGuideMd = path.join(repoRoot, 'docs', 'USER_GUIDE.md');
  if (fs.existsSync(srcGuideMd)) {
    fs.copyFileSync(srcGuideMd, path.join(outDir, 'USER_GUIDE.md'));
  }
  const srcWeldBench = path.join(repoRoot, 'apps', 'web', 'src', 'data', 'weldBenchPublic.json');
  const fallbackWeldBench = path.join(repoRoot, 'calibration', 'weldBenchPublic.json');
  const resolvedWeldBench = fs.existsSync(srcWeldBench)
    ? srcWeldBench
    : fs.existsSync(fallbackWeldBench)
      ? fallbackWeldBench
      : undefined;
  if (resolvedWeldBench) {
    fs.copyFileSync(resolvedWeldBench, path.join(outDir, 'weldBenchPublic.json'));
  }
  const srcWeldBenchManifest = path.join(repoRoot, 'calibration', 'manifests', 'weldbench-v2-manifest.json');
  if (fs.existsSync(srcWeldBenchManifest)) {
    fs.copyFileSync(srcWeldBenchManifest, path.join(outDir, 'weldbench-v2-manifest.json'));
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
    // Strip internal operator manual from the public npm CLI package (keep docs/USER_GUIDE.md in monorepo)
    fs.rmSync(path.join(cliPkgDist, 'USER_GUIDE.md'), { force: true });
    fs.rmSync(path.join(cliPkgDist, 'USER_GUIDE.pdf'), { force: true });
    const dstWeldBench = path.join(outDir, 'weldBenchPublic.json');
    if (fs.existsSync(dstWeldBench)) {
      fs.copyFileSync(dstWeldBench, path.join(cliPkgDist, 'weldBenchPublic.json'));
    }
    const dstWeldBenchManifest = path.join(outDir, 'weldbench-v2-manifest.json');
    if (fs.existsSync(dstWeldBenchManifest)) {
      fs.copyFileSync(dstWeldBenchManifest, path.join(cliPkgDist, 'weldbench-v2-manifest.json'));
    }
  }

  return {
    outFile,
    ...(builtOpsOutFile ? { opsOutFile: builtOpsOutFile } : {}),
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
