import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

declare const __PRODWELD_CLI_VERSION__: string | undefined;

let cachedCliVersion: string | null = null;

export function resolveCliVersion(): string {
  if (typeof __PRODWELD_CLI_VERSION__ === 'string' && __PRODWELD_CLI_VERSION__.trim()) {
    return __PRODWELD_CLI_VERSION__.trim();
  }
  if (cachedCliVersion) {
    return cachedCliVersion;
  }
  const baseDir = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [
    path.resolve(baseDir, '../package.json'),
    path.resolve(baseDir, '../packages/cli/package.json'),
    path.resolve(baseDir, '../../cli/package.json'),
    path.resolve(baseDir, '../../../packages/cli/package.json')
  ];
  for (const candidate of candidates) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const pkg = JSON.parse(fs.readFileSync(candidate, 'utf8')) as {
        name?: unknown;
        version?: unknown;
      };
      if (pkg.name === 'prodweld' && typeof pkg.version === 'string' && pkg.version.trim()) {
        cachedCliVersion = pkg.version.trim();
        return cachedCliVersion;
      }
    } catch {
      // Continue checking remaining candidate manifests
    }
  }
  return process.env.npm_package_version?.trim() || '0.0.0-dev';
}
