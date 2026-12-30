import path from 'node:path';
import type { AuditFinding, ProdWeldRepoAuditor } from '../../types.js';
import { iacCloudExposureChecks } from './checks/iacCloudExposureChecks.js';
import { mergeRepoAuditorOutputs } from './mergedAuditorHelper.js';
import {
  extractDelimitedWindow,
  findLineNumber,
  hasTopLevelSqlKeyword,
  lexSqlStatements,
  SQL_SKIP_RE,
  getStrippedCode,
  stripLeadingSqlCte
} from './lexingHelpers.js';
import { getProductionFiles } from '../../runner/posixPathUtils.js';

const AUDITOR_ID = 'infra-config';
const SKIP_DIR_RE = /(?:^|\/)(?:node_modules|\.git|dist|out|coverage|fixtures|__tests__)\//i;

const DOCKERFILE_RE = /(?:^|\/)(?:Dockerfile(?:\.[^/]+)?|[^/]+\.dockerfile)$/i;
const NEXT_CONFIG_RE = /(?:^|\/)next\.config\.(?:js|mjs|cjs|ts)$/i;
const VITE_CONFIG_RE = /(?:^|\/)vite\.config\.(?:js|mjs|cjs|ts)$/i;
const SQL_FILE_RE = /\.sql$/i;
const EDGE_CLOUD_CONFIG_RE =
  /(?:^|\/)(?:wrangler\.(?:toml|jsonc|json)|vercel\.json|netlify\.toml|firebase\.json|\.firebaserc)$/i;
const EXAMPLE_OR_TEST_FILE_RE =
  /\.(?:example|sample|template)(?:\.[^/]+)?$|\.(?:test|spec)\.[^/]+$|\.auditor\.[a-z]+$/i;
const WORKER_HANDLER_CODE_RE = /\.(?:[cm]?[jt]sx?)$/i;

const PLACEHOLDER_BINDING_PATTERNS: ReadonlyArray<{ label: string; regex: RegExp }> = [
  {
    label: 'all-zero placeholder UUID',
    regex: /\b00000000-0000-0000-0000-000000000000\b/
  },
  {
    label: 'REPLACE_ME placeholder token',
    regex: /["'=:\s]REPLACE_ME(?:_[A-Z0-9_]+)?\b/i
  },
  {
    label: 'angle-bracket placeholder token',
    regex: /<YOUR_[A-Z0-9_-]+>/i
  },
  {
    label: 'YOUR_*_ID placeholder token',
    regex: /["'=:\s]YOUR_(?:DATABASE|D1|KV|R2|PROJECT|ACCOUNT|BUCKET|QUEUE|NAMESPACE|ZONE|APP|SERVICE|SITE)_ID\b/i
  },
  {
    label: 'changeme placeholder token',
    regex: /["'=:\s]changeme\b/i
  }
];

const OPTIONAL_BUCKET_PUT_RE = /\benv\s*\.\s*([A-Z][A-Z0-9_]{2,})\s*\?\.\s*put\s*\(/g;
const IF_GUARDED_BUCKET_PUT_RE =
  /\bif\s*\(\s*(?:[^)]*?\b)?env\s*\.\s*([A-Z][A-Z0-9_]{2,})\b[^)]*\)\s*\{[^}]{0,400}\benv\s*\.\s*\1\s*\.\s*put\s*\(/g;

function stripTomlCommentsPreserveLines(text: string): string {
  return text
    .split('\n')
    .map((line) => {
      let quote: '"' | '\'' | null = null;
      for (let i = 0; i < line.length; i++) {
        const ch = line[i]!;
        if (quote) {
          if (ch === '\\' && quote === '"') {
            i++;
            continue;
          }
          if (ch === quote) quote = null;
          continue;
        }
        if (ch === '"' || ch === '\'') {
          quote = ch;
          continue;
        }
        if (ch === '#') {
          return line.slice(0, i);
        }
      }
      return line;
    })
    .join('\n');
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function hasReadHandlerFallback(code: string, bucketName: string, getIndex: number): boolean {
  const afterGet = code.slice(getIndex);
  // Look for explicit D1/KV/inline fallback column or alternate binding read after the bucket read
  const fallbackPatterns = [
    /\b(?:row|record|item|entry|existing)\s*\.\s*(?:report_json|payload_json|data_json|body_json|content_json|cached_json|blob_json|fallback\w*|inline\w*|json)\b/i,
    /\?\?\s*(?:row|record|item)\s*\./,
    /\bif\s*\(\s*![a-zA-Z0-9_$]+\s*&&\s*(?:row|record|item|existing)\s*\./
  ];
  const otherBindingRe = new RegExp(
    `\\benv\\s*\\.\\s*(?!${escapeRegExp(bucketName)}\\b)[A-Z][A-Z0-9_]*\\s*(?:\\?\\.|\\.)\\s*(?:get|prepare)\\s*\\(`
  );
  if (otherBindingRe.test(afterGet)) return true;
  return fallbackPatterns.some((re) => re.test(afterGet));
}

const HTTP_404_OR_503_RE =
  /\bstatus\s*:\s*(?:404|503)\b|\b(?:jsonError|cloudJson|errorResponse|c\.(?:json|text|body)|res\.status)\s*\([^)]*\b(?:404|503)\b/;

function hasHardUnboundCliff(code: string, bucketName: string): boolean {
  const escaped = escapeRegExp(bucketName);
  const guardRe = new RegExp(`\\bif\\s*\\([^)]*!\\s*env\\s*\\.\\s*${escaped}\\b[^)]*\\)`, 'g');
  let m: RegExpExecArray | null;
  while ((m = guardRe.exec(code)) !== null) {
    let cursor = m.index + m[0].length;
    while (cursor < code.length && /\s/.test(code[cursor]!)) cursor++;
    let body = '';
    if (code[cursor] === '{') {
      body = extractDelimitedWindow(code, cursor, '{', '}', 600);
    } else {
      const semi = code.indexOf(';', cursor);
      const nl = code.indexOf('\n', cursor);
      const end =
        semi >= 0 && (nl < 0 || semi < nl)
          ? semi + 1
          : nl >= 0
            ? nl
            : Math.min(code.length, cursor + 260);
      body = code.slice(cursor, end);
    }
    if (HTTP_404_OR_503_RE.test(body)) {
      return true;
    }
  }
  return false;
}

const VITE_RAW_PROCESS_ENV_RE =
  /(?<!['"])\b(?:process\.env\??\.(?:VITE_[A-Z0-9_]+)|process\.env\[['"]VITE_[A-Z0-9_]+['"]\]|(?<!import\.meta\.)env\??\.VITE_[A-Z0-9_]+)/;
const VITE_SAFE_ENV_API_RE = /\bloadEnv\s*\(|\bconfigResolved\s*\(|\bconfig\.env\b/;

const DOCKER_SECRET_ARG_ENV_RE =
  /^\s*(?:ARG|ENV)\s+[A-Z0-9_]*(?:SECRET|API_KEY|PRIVATE_KEY|TOKEN|PASSWORD|DATABASE_URL)\b/im;
const DOCKER_LATEST_FROM_RE = /^\s*FROM\s+[^\s]+:latest(?:\s|$)/im;
const DOCKER_FROM_SPLIT_RE = /^\s*FROM\s+/im;
const DOCKER_NON_ROOT_USER_RE = /^\s*USER\s+(?!root\b|0\b)\S+/im;

const NEXT_IGNORE_BUILD_ERR_RE = /\bignoreBuildErrors\s*:\s*true\b/;
const NEXT_SVG_RE = /\bdangerouslyAllowSVG\s*:\s*true\b/;
const NEXT_ATTACHMENT_RE = /\bcontentDispositionType\s*:\s*['"]attachment['"]/;
const NEXT_WILDCARD_HOST_RE = /\bhostname\s*:\s*['"]\*\*['"]/;

const SQL_APPROVED_RE = /--\s*prodweld-approved-destructive\b/i;
const SQL_DROP_TABLE_RE = /\bDROP\s+TABLE\b/i;
const SQL_TRUNCATE_TABLE_RE = /^\s*TRUNCATE\s+(?:TABLE\s+)?(?:ONLY\s+)?(?!TABLE\b|ONLY\b)[\w."`]+/i;
const SQL_DELETE_FROM_RE = /^\s*DELETE\s+FROM\s+(?:ONLY\s+)?[\w."`]+/i;

// Wave F0: reserved /healthz path (strictly gated on reserved-platform configs: Cloud Run / GCP / App Engine / K8s / Terraform / Helm / managed proxies)
const RESERVED_HEALTHZ_CONFIG_PATH_RE =
  /(?:^|\/)(?:app\.ya?ml|cloudbuild\.ya?ml|cloud-?run\.ya?ml|apphosting\.ya?ml|service\.ya?ml|knative\.ya?ml|(?:k8s|kubernetes|deploy|helm|charts)\/.+\.ya?ml|\.github\/workflows\/[^/]+\.ya?ml|[^/]+\.tf|(?:infra|terraform)\/.+\.tf)$/i;
const RESERVED_HEALTHZ_PLATFORM_SIGNAL_RE =
  /serving\.knative\.dev|run\.googleapis\.com|gcloud\s+(?:alpha\s+|beta\s+)?run\s+deploy|google-github-actions\/deploy-cloudrun|gcr\.io\/google\.com\/cloudsdktool|\bapphosting\.yaml\b|kubernetes\.io\/ingress\.class\s*:\s*["']?gce\b|google_cloud_run(?:_v2)?_service|google_app_engine_|^\s*runtime\s*:\s*(?:nodejs|python|go|java)\d+/im;
const HEALTHZ_ROUTE_HANDLER_RE =
  /(?:\b(?:app|router|server|fastify|hono)\.(?:get|all|use|route)\s*\(\s*['"]\/healthz['"]|\b(?:pathname|req\.url|url\.pathname)\s*===?\s*['"]\/healthz['"]|\bpath\s*:\s*['"]\/healthz['"])/g;

export const auditor: ProdWeldRepoAuditor = {
  id: AUDITOR_ID,
  scope: 'repo',
  tier: 'fast',
  displayName: 'ArcChassis — Docker, Next.js, Vite, Edge IaC & SQL Config Auditor',
  description:
    'Checks Dockerfiles for root execution, latest tags, or secret ARGs/ENVs; Next.js configs for unsafe build/image/SVG flags; Vite configs for raw process.env.VITE_* reads; production Edge/Cloud configs for placeholder binding IDs; optional edge storage bindings for 404/503 read cliffs; and SQL migrations for destructive unprotected drops/truncates/deletes.',
  bugClasses: [
    'docker-root-or-secret-arg',
    'nextjs-unsafe-config',
    'vite-config-raw-process-env',
    'destructive-db-migration-unprotected',
    'iac-placeholder-binding-id',
    'edge-optional-binding-no-fallback',
    'reserved-healthz-path',
    ...iacCloudExposureChecks.bugClasses
  ],
  async run(ctx) {
    const findings: AuditFinding[] = [];
    let checksEvaluated = 0;

    const workerCodeFiles: Array<{ normPath: string; text: string; code: string }> = [];
    const routeCodeFiles: Array<{ normPath: string; text: string; code: string }> = [];
    let reservedPlatformEvidence: string | undefined;

    for (const file of getProductionFiles(ctx)) {
      const normPath = file.relPath.replace(/\\/g, '/');
      if (SKIP_DIR_RE.test(normPath)) continue;

      const base = path.posix.basename(normPath);
      const isExampleOrTest = EXAMPLE_OR_TEST_FILE_RE.test(normPath);
      const isDocker = DOCKERFILE_RE.test(normPath) && !base.endsWith('.md');
      const isNextConfig = NEXT_CONFIG_RE.test(normPath);
      const isViteConfig = VITE_CONFIG_RE.test(normPath);
      const isSql = SQL_FILE_RE.test(normPath) && !SQL_SKIP_RE.test(normPath);
      const isEdgeConfig = EDGE_CLOUD_CONFIG_RE.test(normPath) && !isExampleOrTest;
      const isWorkerCode = WORKER_HANDLER_CODE_RE.test(normPath) && !isExampleOrTest;
      const isPlatformConfigCandidate = RESERVED_HEALTHZ_CONFIG_PATH_RE.test(normPath) && !isExampleOrTest;

      if (
        !isDocker &&
        !isNextConfig &&
        !isViteConfig &&
        !isSql &&
        !isEdgeConfig &&
        !isWorkerCode &&
        !isPlatformConfigCandidate
      ) {
        continue;
      }

      const text = file.readText();
      if (!text) continue;

      if (isPlatformConfigCandidate && !reservedPlatformEvidence) {
        if (
          /(?:^|\/)apphosting\.ya?ml$/i.test(normPath) ||
          RESERVED_HEALTHZ_PLATFORM_SIGNAL_RE.test(text)
        ) {
          reservedPlatformEvidence = normPath;
        }
      }

      if (isWorkerCode) {
        const hasWorkerEnv = /\benv\s*\.\s*[A-Z][A-Z0-9_]{2,}/.test(text);
        const hasHealthz = text.includes('/healthz');
        if (hasWorkerEnv || hasHealthz) {
          const strippedCode = getStrippedCode(file);
          if (hasWorkerEnv) {
            workerCodeFiles.push({
              normPath,
              text,
              code: strippedCode
            });
          }
          if (hasHealthz && /\/healthz/.test(strippedCode)) {
            routeCodeFiles.push({
              normPath,
              text,
              code: strippedCode
            });
          }
        }
      }

      if (!isDocker && !isNextConfig && !isViteConfig && !isSql && !isEdgeConfig) continue;
      checksEvaluated++;

      if (isEdgeConfig) {
        const cleaned = normPath.endsWith('.toml')
          ? stripTomlCommentsPreserveLines(text)
          : getStrippedCode(file);
        for (const pat of PLACEHOLDER_BINDING_PATTERNS) {
          const hit = pat.regex.exec(cleaned);
          if (hit) {
            const line = findLineNumber(cleaned, hit.index);
            findings.push({
              id: `iac-placeholder-binding-id-${normPath}-${line}`,
              auditorId: AUDITOR_ID,
              bugClass: 'iac-placeholder-binding-id',
              severity: 'P0',
              title: `Placeholder cloud binding ID in production config (${normPath})`,
              detail:
                `Production edge/cloud configuration contains an unprovisioned ${pat.label}. Deploying placeholder D1/KV/R2/project IDs causes immediate runtime binding failures or misrouted production writes.`,
              evidence: hit[0].trim().slice(0, 120),
              filePath: normPath,
              line,
              recommendation:
                'Provision the real cloud resource ID (e.g., via wrangler d1/kv/r2 create) and replace the placeholder before deploying, or move template configs into *.example files.'
            });
            break;
          }
        }
      }

      if (isDocker) {
        const issues: string[] = [];
        let firstLine = 1;

        const secretMatch = DOCKER_SECRET_ARG_ENV_RE.exec(text);
        if (secretMatch) {
          issues.push(`secret ARG/ENV (${secretMatch[0].trim()})`);
          firstLine = findLineNumber(text, secretMatch.index);
        }

        const latestMatch = DOCKER_LATEST_FROM_RE.exec(text);
        if (latestMatch) {
          issues.push(`unpinned :latest base image (${latestMatch[0].trim()})`);
          if (!secretMatch) firstLine = findLineNumber(text, latestMatch.index);
        }

        // Check final stage for a non-root USER instruction
        const stageSplit = text.split(/^(?=\s*FROM\s+)/im);
        const finalStage = stageSplit[stageSplit.length - 1] ?? text;
        if (DOCKER_FROM_SPLIT_RE.test(finalStage) && !DOCKER_NON_ROOT_USER_RE.test(finalStage)) {
          issues.push('final stage runs as root (missing non-root USER)');
        }

        if (issues.length > 0) {
          findings.push({
            id: `docker-root-or-secret-arg-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'docker-root-or-secret-arg',
            severity: 'P1',
            title: `Hardening gap in Dockerfile (${normPath})`,
            detail: `Container configuration contains: ${issues.join('; ')}.`,
            evidence: issues.join(' | ').slice(0, 160),
            filePath: normPath,
            line: firstLine,
            recommendation:
              'Pin base images to an explicit version/digest, never bake secrets into ARG/ENV layers, and drop privileges with a non-root USER in the final stage.'
          });
        }
      }

      if (isNextConfig) {
        const nextCode = getStrippedCode(file);
        const issues: string[] = [];
        let firstLine = 1;

        const buildErrMatch = NEXT_IGNORE_BUILD_ERR_RE.exec(nextCode);
        if (buildErrMatch) {
          issues.push('typescript.ignoreBuildErrors: true');
          firstLine = findLineNumber(text, buildErrMatch.index);
        }

        const svgMatch = NEXT_SVG_RE.exec(nextCode);
        if (svgMatch && !NEXT_ATTACHMENT_RE.test(nextCode)) {
          issues.push('dangerouslyAllowSVG: true without contentDispositionType: "attachment"');
          if (!buildErrMatch) firstLine = findLineNumber(text, svgMatch.index);
        }

        const wildMatch = NEXT_WILDCARD_HOST_RE.exec(nextCode);
        if (wildMatch) {
          issues.push('wildcard remotePatterns hostname: "**"');
          if (!buildErrMatch && !svgMatch) firstLine = findLineNumber(text, wildMatch.index);
        }

        if (issues.length > 0) {
          findings.push({
            id: `nextjs-unsafe-config-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'nextjs-unsafe-config',
            severity: 'P1',
            title: `Unsafe Next.js configuration in ${normPath}`,
            detail: `Detected risky Next.js config flag(s): ${issues.join('; ')}.`,
            evidence: issues.join(' | ').slice(0, 160),
            filePath: normPath,
            line: firstLine,
            recommendation:
              'Re-enable TypeScript build checks, restrict remotePatterns hostnames explicitly, and set contentDispositionType: "attachment" whenever dangerouslyAllowSVG is enabled.'
          });
        }
      }

      if (isViteConfig) {
        const viteCode = getStrippedCode(file);
        const rawEnvMatch = VITE_RAW_PROCESS_ENV_RE.exec(viteCode);
        const usesProcessEnv = /\bprocess\??\.env\b/.test(viteCode);
        if (rawEnvMatch && usesProcessEnv && !VITE_SAFE_ENV_API_RE.test(viteCode)) {
          findings.push({
            id: `vite-config-raw-process-env-${normPath}`,
            auditorId: AUDITOR_ID,
            bugClass: 'vite-config-raw-process-env',
            severity: 'P1',
            title: `Vite config reads process.env.VITE_* without loadEnv() or configResolved() (${normPath})`,
            detail:
              'Vite does not populate .env / .env.production VITE_* variables onto Node process.env during vite.config evaluation, causing silently missing CSP origins, API URLs, or build flags.',
            evidence: rawEnvMatch[0].trim().slice(0, 120),
            filePath: normPath,
            line: findLineNumber(text, rawEnvMatch.index),
            recommendation:
              'Use loadEnv(mode, process.cwd(), "") inside a function config export, or read config.env inside a plugin configResolved(config) hook.'
          });
        }
      }

      if (isSql && !SQL_APPROVED_RE.test(text)) {
        const statements = lexSqlStatements(text);
        for (const stmt of statements) {
          const coreSql = stripLeadingSqlCte(stmt.codeOnly);
          let hit: string | null = null;
          const dropMatch = SQL_DROP_TABLE_RE.exec(coreSql);
          const truncMatch = SQL_TRUNCATE_TABLE_RE.exec(coreSql);
          if (dropMatch) {
            hit = dropMatch[0];
          } else if (truncMatch) {
            hit = truncMatch[0];
          } else if (SQL_DELETE_FROM_RE.test(coreSql) && !hasTopLevelSqlKeyword(coreSql, 'WHERE')) {
            hit = stmt.text;
          }
          if (hit) {
            findings.push({
              id: `destructive-db-migration-unprotected-${normPath}`,
              auditorId: AUDITOR_ID,
              bugClass: 'destructive-db-migration-unprotected',
              severity: 'P1',
              title: `Unprotected destructive SQL statement in ${normPath}`,
              detail:
                'SQL migration contains DROP TABLE, TRUNCATE TABLE, or DELETE FROM without a WHERE clause, risking irreversible production data loss.',
              evidence: hit.replace(/\s+/g, ' ').trim().slice(0, 120),
              filePath: normPath,
              line: findLineNumber(text, stmt.startIndex),
              recommendation:
                'Verify backups and replace destructive statements with additive migrations, or explicitly annotate intentional cleanups with `-- prodweld-approved-destructive`.'
            });
            break;
          }
        }
      }
    }

    // Cross-file check: optional edge storage binding writes (env.<BUCKET>?.put) paired with hard 404/503 read cliffs
    if (workerCodeFiles.length > 0) {
      const optionalWrittenBuckets = new Map<string, string>(); // bucketName -> writerFile
      for (const wf of workerCodeFiles) {
        OPTIONAL_BUCKET_PUT_RE.lastIndex = 0;
        let m: RegExpExecArray | null;
        while ((m = OPTIONAL_BUCKET_PUT_RE.exec(wf.code)) !== null) {
          if (m[1] && !optionalWrittenBuckets.has(m[1])) {
            optionalWrittenBuckets.set(m[1], wf.normPath);
          }
        }
        IF_GUARDED_BUCKET_PUT_RE.lastIndex = 0;
        while ((m = IF_GUARDED_BUCKET_PUT_RE.exec(wf.code)) !== null) {
          if (m[1] && !optionalWrittenBuckets.has(m[1])) {
            optionalWrittenBuckets.set(m[1], wf.normPath);
          }
        }
      }

      if (optionalWrittenBuckets.size > 0) {
        checksEvaluated++;
        for (const [bucketName, writerPath] of optionalWrittenBuckets.entries()) {
          const escaped = escapeRegExp(bucketName);
          const getRe = new RegExp(`\\benv\\s*\\.\\s*${escaped}\\s*(?:\\?\\.|\\.)\\s*get\\s*\\(`);

          for (const wf of workerCodeFiles) {
            const getMatch = getRe.exec(wf.code);
            if (!getMatch) continue;
            if (!HTTP_404_OR_503_RE.test(wf.code)) continue;

            const unboundCliff = hasHardUnboundCliff(wf.code, bucketName);
            const hasFallback = hasReadHandlerFallback(wf.code, bucketName, getMatch.index);

            if (unboundCliff || !hasFallback) {
              const line = findLineNumber(wf.code, getMatch.index);
              findings.push({
                id: `edge-optional-binding-no-fallback-${bucketName}-${wf.normPath}`,
                auditorId: AUDITOR_ID,
                bugClass: 'edge-optional-binding-no-fallback',
                severity: 'P1',
                title: `Optional edge binding env.${bucketName} hard-fails 404/503 on read without fallback (${wf.normPath})`,
                detail:
                  `Handler "${writerPath}" writes optionally via env.${bucketName}?.put(...), but paired read handler "${wf.normPath}" returns HTTP 404/503 when env.${bucketName} is unbound or empty without falling back to a D1/KV inline column.`,
                evidence: `writer=${writerPath} (optional env.${bucketName} put) vs reader=${wf.normPath}:${line} (404/503 without D1/KV fallback)`,
                filePath: wf.normPath,
                line,
                recommendation:
                  `Persist a D1/KV fallback column (e.g., report_json) when env.${bucketName} is unbound and read from that fallback in ${wf.normPath} before returning 404.`
              });
            }
          }
        }
      }
    }

    // Cross-file check: /healthz route mounted alongside reserved-platform configs (Cloud Run / GCP / App Engine / K8s)
    if (reservedPlatformEvidence && routeCodeFiles.length > 0) {
      checksEvaluated++;
      for (const rf of routeCodeFiles) {
        HEALTHZ_ROUTE_HANDLER_RE.lastIndex = 0;
        const hit = HEALTHZ_ROUTE_HANDLER_RE.exec(rf.code);
        if (!hit) continue;
        const line = findLineNumber(rf.text, hit.index);
        findings.push({
          id: `reserved-healthz-path-${rf.normPath}-${line}`,
          auditorId: AUDITOR_ID,
          bugClass: 'reserved-healthz-path',
          severity: 'P2',
          title: `App defines /healthz route on platform where /healthz is reserved (${rf.normPath})`,
          detail:
            `Detected managed-platform config (${reservedPlatformEvidence}) where /healthz can be intercepted or reserved by Cloud Run / App Engine / GCP / Kubernetes proxies.`,
          evidence: `${hit[0]} alongside ${reservedPlatformEvidence} (line ${line})`,
          filePath: rf.normPath,
          line,
          recommendation:
            'Expose application health checks on a non-reserved path such as /api/health or /health instead of /healthz.'
        });
      }
    }

    const hasFail = findings.some((f) => f.severity === 'P0' || f.severity === 'P1');
    const hostOut =
      checksEvaluated === 0
        ? {
            status: 'SKIP_WITH_REASON' as const,
            checksEvaluated: 0,
            skipReason:
              'No Dockerfile, Next.js/Vite/Edge config, Worker binding handler, or SQL migration files detected in repository',
            findings: [] as AuditFinding[]
          }
        : {
            status: (hasFail ? 'FAIL' : 'PASS') as 'FAIL' | 'PASS',
            checksEvaluated,
            findings
          };
    const iacOut = await iacCloudExposureChecks.run(ctx);
    return mergeRepoAuditorOutputs(AUDITOR_ID, [
      {
        output: hostOut,
        bugClasses: [
          'docker-root-or-secret-arg',
          'nextjs-unsafe-config',
          'vite-config-raw-process-env',
          'destructive-db-migration-unprotected',
          'iac-placeholder-binding-id',
          'edge-optional-binding-no-fallback',
          'reserved-healthz-path'
        ]
      },
      { output: iacOut, bugClasses: iacCloudExposureChecks.bugClasses }
    ]);
  }
};
