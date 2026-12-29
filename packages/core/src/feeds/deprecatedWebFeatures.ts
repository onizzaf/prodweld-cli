import rawRegistry from './deprecatedWebFeatures.json' with { type: 'json' };

export type DeprecatedFeatureSeverity = 'P1' | 'P2';

export interface DeprecatedFeedSource {
  name: string;
  url: string;
}

export interface DeprecatedPermissionsPolicyEntry {
  token: string;
  severity: DeprecatedFeatureSeverity;
  reason: string;
  replacement: string;
}

export interface DeprecatedHttpHeaderEntry {
  header: string;
  severity: DeprecatedFeatureSeverity;
  reason: string;
  replacement: string;
}

export interface DeprecatedCspDirectiveEntry {
  directive: string;
  requiresAbsent?: string;
  severity: DeprecatedFeatureSeverity;
  reason: string;
  replacement: string;
}

export interface DeprecatedBrowserApiEntry {
  id: string;
  pattern: string;
  flags?: string;
  severity: DeprecatedFeatureSeverity;
  reason: string;
  replacement: string;
}

export interface DeprecatedWebFeaturesRegistry {
  schemaVersion: '1.0.0';
  updatedAt: string;
  sources: DeprecatedFeedSource[];
  permissionsPolicyDirectives: DeprecatedPermissionsPolicyEntry[];
  httpHeaders: DeprecatedHttpHeaderEntry[];
  cspDirectives: DeprecatedCspDirectiveEntry[];
  browserApis: DeprecatedBrowserApiEntry[];
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return Boolean(value) && typeof value === 'object' && !Array.isArray(value);
}

function assertNonEmptyString(value: unknown, fieldPath: string): string {
  if (typeof value !== 'string' || value.trim().length === 0) {
    throw new Error(`Invalid deprecation feed: "${fieldPath}" must be a non-empty string.`);
  }
  return value;
}

function assertSeverity(value: unknown, fieldPath: string): DeprecatedFeatureSeverity {
  if (value !== 'P1' && value !== 'P2') {
    throw new Error(`Invalid deprecation feed: "${fieldPath}" must be "P1" or "P2".`);
  }
  return value;
}

export function validateDeprecatedWebFeaturesRegistry(raw: unknown): DeprecatedWebFeaturesRegistry {
  if (!isRecord(raw)) {
    throw new Error('Invalid deprecation feed: root must be a JSON object.');
  }

  if (raw.schemaVersion !== '1.0.0') {
    throw new Error(`Invalid deprecation feed: schemaVersion must be "1.0.0", got ${String(raw.schemaVersion)}.`);
  }

  const updatedAt = assertNonEmptyString(raw.updatedAt, 'updatedAt');
  if (Number.isNaN(Date.parse(updatedAt))) {
    throw new Error(`Invalid deprecation feed: updatedAt "${updatedAt}" is not a valid ISO-8601 date.`);
  }

  if (!Array.isArray(raw.sources) || raw.sources.length === 0) {
    throw new Error('Invalid deprecation feed: "sources" must be a non-empty array.');
  }
  const sources: DeprecatedFeedSource[] = raw.sources.map((src, idx) => {
    if (!isRecord(src)) {
      throw new Error(`Invalid deprecation feed: sources[${idx}] must be an object.`);
    }
    const name = assertNonEmptyString(src.name, `sources[${idx}].name`);
    const url = assertNonEmptyString(src.url, `sources[${idx}].url`);
    return { name, url };
  });

  if (!Array.isArray(raw.permissionsPolicyDirectives)) {
    throw new Error('Invalid deprecation feed: "permissionsPolicyDirectives" must be an array.');
  }
  const seenPpTokens = new Set<string>();
  const permissionsPolicyDirectives: DeprecatedPermissionsPolicyEntry[] = raw.permissionsPolicyDirectives.map(
    (entry, idx) => {
      if (!isRecord(entry)) {
        throw new Error(`Invalid deprecation feed: permissionsPolicyDirectives[${idx}] must be an object.`);
      }
      const token = assertNonEmptyString(entry.token, `permissionsPolicyDirectives[${idx}].token`).toLowerCase();
      if (seenPpTokens.has(token)) {
        throw new Error(`Invalid deprecation feed: duplicate permissionsPolicyDirectives token "${token}".`);
      }
      seenPpTokens.add(token);
      return {
        token,
        severity: assertSeverity(entry.severity, `permissionsPolicyDirectives[${idx}].severity`),
        reason: assertNonEmptyString(entry.reason, `permissionsPolicyDirectives[${idx}].reason`),
        replacement: assertNonEmptyString(entry.replacement, `permissionsPolicyDirectives[${idx}].replacement`)
      };
    }
  );

  if (!Array.isArray(raw.httpHeaders)) {
    throw new Error('Invalid deprecation feed: "httpHeaders" must be an array.');
  }
  const seenHeaders = new Set<string>();
  const httpHeaders: DeprecatedHttpHeaderEntry[] = raw.httpHeaders.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid deprecation feed: httpHeaders[${idx}] must be an object.`);
    }
    const header = assertNonEmptyString(entry.header, `httpHeaders[${idx}].header`).toLowerCase();
    if (seenHeaders.has(header)) {
      throw new Error(`Invalid deprecation feed: duplicate httpHeaders header "${header}".`);
    }
    seenHeaders.add(header);
    return {
      header,
      severity: assertSeverity(entry.severity, `httpHeaders[${idx}].severity`),
      reason: assertNonEmptyString(entry.reason, `httpHeaders[${idx}].reason`),
      replacement: assertNonEmptyString(entry.replacement, `httpHeaders[${idx}].replacement`)
    };
  });

  if (!Array.isArray(raw.cspDirectives)) {
    throw new Error('Invalid deprecation feed: "cspDirectives" must be an array.');
  }
  const seenCsp = new Set<string>();
  const cspDirectives: DeprecatedCspDirectiveEntry[] = raw.cspDirectives.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid deprecation feed: cspDirectives[${idx}] must be an object.`);
    }
    const directive = assertNonEmptyString(entry.directive, `cspDirectives[${idx}].directive`).toLowerCase();
    if (seenCsp.has(directive)) {
      throw new Error(`Invalid deprecation feed: duplicate cspDirectives directive "${directive}".`);
    }
    seenCsp.add(directive);
    const requiresAbsent =
      entry.requiresAbsent !== undefined
        ? assertNonEmptyString(entry.requiresAbsent, `cspDirectives[${idx}].requiresAbsent`).toLowerCase()
        : undefined;
    return {
      directive,
      ...(requiresAbsent !== undefined ? { requiresAbsent } : {}),
      severity: assertSeverity(entry.severity, `cspDirectives[${idx}].severity`),
      reason: assertNonEmptyString(entry.reason, `cspDirectives[${idx}].reason`),
      replacement: assertNonEmptyString(entry.replacement, `cspDirectives[${idx}].replacement`)
    };
  });

  if (!Array.isArray(raw.browserApis)) {
    throw new Error('Invalid deprecation feed: "browserApis" must be an array.');
  }
  const seenApiIds = new Set<string>();
  const browserApis: DeprecatedBrowserApiEntry[] = raw.browserApis.map((entry, idx) => {
    if (!isRecord(entry)) {
      throw new Error(`Invalid deprecation feed: browserApis[${idx}] must be an object.`);
    }
    const id = assertNonEmptyString(entry.id, `browserApis[${idx}].id`).toLowerCase();
    if (seenApiIds.has(id)) {
      throw new Error(`Invalid deprecation feed: duplicate browserApis id "${id}".`);
    }
    seenApiIds.add(id);
    const pattern = assertNonEmptyString(entry.pattern, `browserApis[${idx}].pattern`);
    const flags =
      entry.flags !== undefined ? String(entry.flags) : undefined;
    try {
      new RegExp(pattern, flags ?? '');
    } catch (err) {
      throw new Error(
        `Invalid deprecation feed: browserApis[${idx}].pattern "${pattern}" failed to compile: ${
          err instanceof Error ? err.message : String(err)
        }`
      );
    }
    return {
      id,
      pattern,
      ...(flags !== undefined && flags.length > 0 ? { flags } : {}),
      severity: assertSeverity(entry.severity, `browserApis[${idx}].severity`),
      reason: assertNonEmptyString(entry.reason, `browserApis[${idx}].reason`),
      replacement: assertNonEmptyString(entry.replacement, `browserApis[${idx}].replacement`)
    };
  });

  return {
    schemaVersion: '1.0.0',
    updatedAt,
    sources,
    permissionsPolicyDirectives,
    httpHeaders,
    cspDirectives,
    browserApis
  };
}

const VALIDATED_REGISTRY: DeprecatedWebFeaturesRegistry = validateDeprecatedWebFeaturesRegistry(rawRegistry);

const PP_BY_TOKEN = new Map<string, DeprecatedPermissionsPolicyEntry>(
  VALIDATED_REGISTRY.permissionsPolicyDirectives.map((entry) => [entry.token, entry])
);

const HEADER_BY_NAME = new Map<string, DeprecatedHttpHeaderEntry>(
  VALIDATED_REGISTRY.httpHeaders.map((entry) => [entry.header, entry])
);

const CSP_BY_DIRECTIVE = new Map<string, DeprecatedCspDirectiveEntry>(
  VALIDATED_REGISTRY.cspDirectives.map((entry) => [entry.directive, entry])
);

export function getDeprecatedWebFeatures(): DeprecatedWebFeaturesRegistry {
  return VALIDATED_REGISTRY;
}

export function findDeprecatedPermissionsPolicyTokens(
  headerValue: string
): DeprecatedPermissionsPolicyEntry[] {
  if (!headerValue || !headerValue.trim()) return [];
  const found: DeprecatedPermissionsPolicyEntry[] = [];
  const seen = new Set<string>();

  for (const rawPart of headerValue.split(',')) {
    const trimmed = rawPart.trim();
    if (!trimmed) continue;
    const eqIdx = trimmed.indexOf('=');
    const token = (eqIdx >= 0 ? trimmed.slice(0, eqIdx) : trimmed).trim().toLowerCase();
    if (!token || seen.has(token)) continue;
    const entry = PP_BY_TOKEN.get(token);
    if (entry) {
      seen.add(token);
      found.push(entry);
    }
  }

  return found;
}

export function findDeprecatedHttpHeaders(
  headers: Record<string, string>
): DeprecatedHttpHeaderEntry[] {
  const found: DeprecatedHttpHeaderEntry[] = [];
  const seen = new Set<string>();

  for (const [rawKey, rawValue] of Object.entries(headers)) {
    if (typeof rawValue !== 'string' || rawValue.trim().length === 0) continue;
    const key = rawKey.trim().toLowerCase();
    if (!key || seen.has(key)) continue;
    const entry = HEADER_BY_NAME.get(key);
    if (entry) {
      seen.add(key);
      found.push(entry);
    }
  }

  return found;
}

export function findDeprecatedCspDirectives(
  cspValue: string,
  hasReportingEndpoints = false
): DeprecatedCspDirectiveEntry[] {
  if (!cspValue || !cspValue.trim()) return [];
  const presentDirectives: string[] = [];
  const presentSet = new Set<string>();

  for (const rawDirective of cspValue.split(';')) {
    const trimmed = rawDirective.trim();
    if (!trimmed) continue;
    const firstToken = trimmed.split(/\s+/)[0]?.toLowerCase();
    if (!firstToken || presentSet.has(firstToken)) continue;
    presentSet.add(firstToken);
    presentDirectives.push(firstToken);
  }

  const found: DeprecatedCspDirectiveEntry[] = [];
  for (const directive of presentDirectives) {
    const entry = CSP_BY_DIRECTIVE.get(directive);
    if (!entry) continue;
    if (entry.requiresAbsent) {
      if (presentSet.has(entry.requiresAbsent)) {
        continue;
      }
      if (entry.directive === 'report-uri' && hasReportingEndpoints) {
        continue;
      }
    }
    found.push(entry);
  }

  return found;
}
