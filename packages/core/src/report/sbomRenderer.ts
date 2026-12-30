import { createHash } from 'node:crypto';
import { parseRepoDependencies } from '../feeds/osvAdvisoryClient.js';
import type { RepoFileEntry } from '../types.js';
import { resolveCliVersion } from '../version.js';

export interface CycloneDxComponent {
  type: 'library';
  name: string;
  version: string;
  purl: string;
  properties: Array<{ name: string; value: string }>;
}

export interface CycloneDxBom {
  bomFormat: 'CycloneDX';
  specVersion: '1.5';
  serialNumber: string;
  version: 1;
  metadata: {
    timestamp: string;
    tools: Array<{ vendor: string; name: string; version: string }>;
    component?: {
      type: 'application';
      name: string;
      version: string;
    };
  };
  components: CycloneDxComponent[];
}

function deterministicUuidUrn(seed: string): string {
  const hex = createHash('sha256').update(seed).digest('hex');
  return `urn:uuid:${hex.slice(0, 8)}-${hex.slice(8, 12)}-5${hex.slice(13, 16)}-8${hex.slice(17, 20)}-${hex.slice(20, 32)}`;
}

function buildPurl(ecosystem: 'npm' | 'PyPI', name: string, version: string): string {
  if (ecosystem === 'npm') {
    const encodedName = name.startsWith('@')
      ? `%40${encodeURIComponent(name.slice(1)).replace(/%2F/g, '/')}`
      : encodeURIComponent(name);
    return `pkg:npm/${encodedName}@${encodeURIComponent(version)}`;
  }
  return `pkg:pypi/${encodeURIComponent(name.toLowerCase())}@${encodeURIComponent(version)}`;
}

export function renderCycloneDxSbom(
  files: readonly RepoFileEntry[],
  opts: {
    appName?: string;
    appVersion?: string;
    timestamp?: string;
    toolVersion?: string;
  } = {}
): CycloneDxBom {
  const deps = parseRepoDependencies(files);
  let appName = opts.appName ?? 'application';
  let appVersion = opts.appVersion ?? '0.0.0';

  const rootPkg = files.find((f) => f.relPath === 'package.json');
  if (rootPkg) {
    try {
      const parsed = JSON.parse(rootPkg.readText()) as { name?: string; version?: string };
      if (!opts.appName && typeof parsed.name === 'string' && parsed.name.trim()) {
        appName = parsed.name.trim();
      }
      if (!opts.appVersion && typeof parsed.version === 'string' && parsed.version.trim()) {
        appVersion = parsed.version.trim();
      }
    } catch {
      // ignore malformed package.json
    }
  }

  const components: CycloneDxComponent[] = deps
    .map((d): CycloneDxComponent => ({
      type: 'library',
      name: d.name,
      version: d.version,
      purl: buildPurl(d.ecosystem, d.name, d.version),
      properties: [
        { name: 'prodweld:ecosystem', value: d.ecosystem },
        { name: 'prodweld:sourceFile', value: d.sourceFile }
      ]
    }))
    .sort((a, b) => a.purl.localeCompare(b.purl));

  return {
    bomFormat: 'CycloneDX',
    specVersion: '1.5',
    serialNumber: deterministicUuidUrn(`prodweld-sbom:${appName}@${appVersion}:${components.length}`),
    version: 1,
    metadata: {
      timestamp: opts.timestamp ?? new Date().toISOString(),
      tools: [{ vendor: 'ProdWeld', name: 'ProdWeld WeldSupply SBOM', version: opts.toolVersion ?? resolveCliVersion() }],
      component: {
        type: 'application',
        name: appName,
        version: appVersion
      }
    },
    components
  };
}
