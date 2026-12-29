import fs from 'node:fs';
import type { DeployRecord, DeployStatus, GitCommitRecord, TimelineManifest, TimelineSnapshot } from './types.js';

function isValidHttpsOrHttpUrl(raw: unknown): raw is string {
  if (typeof raw !== 'string' || !raw.trim()) return false;
  try {
    const u = new URL(raw.trim());
    return u.protocol === 'https:' || u.protocol === 'http:';
  } catch {
    return false;
  }
}

function normalizeCfRestStatus(latestStageStatus: unknown): DeployStatus {
  const s = String(latestStageStatus ?? '').trim().toLowerCase();
  if (s === 'success' || s === 'active') return 'success';
  if (s === 'failure' || s === 'failed' || s === 'canceled' || s === 'cancelled' || s === 'error') {
    return 'failed';
  }
  return 'missing';
}

function normalizeWranglerStatus(rawStatus: unknown): DeployStatus {
  const s = String(rawStatus ?? '').trim().toLowerCase();
  if (!s) return 'missing';
  if (/fail|error|cancel/.test(s)) return 'failed';
  if (/success|active|ago|just now|second|minute|hour|day|week|month|year|\d{4}-\d{2}-\d{2}/.test(s)) {
    return 'success';
  }
  return 'missing';
}

/**
 * Parses Cloudflare Pages REST API JSON, Wrangler CLI `--json` output, or generic normalized JSON
 * into normalized `DeployRecord[]`.
 */
export function parseDeployManifest(rawInput: unknown): DeployRecord[] {
  let items: unknown[] = [];
  if (Array.isArray(rawInput)) {
    items = rawInput;
  } else if (rawInput && typeof rawInput === 'object') {
    const obj = rawInput as Record<string, unknown>;
    if (Array.isArray(obj.result)) items = obj.result;
    else if (Array.isArray(obj.deployments)) items = obj.deployments;
    else if (Array.isArray(obj.deploys)) items = obj.deploys;
  }

  const out: DeployRecord[] = [];
  for (const item of items) {
    if (!item || typeof item !== 'object') continue;
    const rec = item as Record<string, unknown>;

    // 1. Cloudflare Pages REST API / MCP envelope entry
    if (rec.deployment_trigger && typeof rec.deployment_trigger === 'object') {
      const trigger = rec.deployment_trigger as Record<string, unknown>;
      const meta = (trigger.metadata && typeof trigger.metadata === 'object'
        ? trigger.metadata
        : {}) as Record<string, unknown>;
      const latestStage = (rec.latest_stage && typeof rec.latest_stage === 'object'
        ? rec.latest_stage
        : {}) as Record<string, unknown>;

      const deployId = String(rec.id ?? '').trim();
      const deployUrl = isValidHttpsOrHttpUrl(rec.url) ? rec.url.trim() : '';
      const commitSha = String(meta.commit_hash ?? '').trim().toLowerCase();
      if (!deployId || !commitSha) continue;

      out.push({
        deployId,
        deployUrl,
        commitSha,
        status: normalizeCfRestStatus(latestStage.status),
        ...(typeof rec.created_on === 'string' ? { createdAt: rec.created_on } : {}),
        ...(typeof rec.environment === 'string' ? { environment: rec.environment } : {}),
        ...(typeof meta.branch === 'string' ? { branch: meta.branch } : {}),
        ...(typeof meta.commit_message === 'string' ? { commitMessage: meta.commit_message } : {})
      });
      continue;
    }

    // 2. Wrangler CLI `--json` format (`{ Id, Deployment, Status, Source, Branch, Environment }`)
    if ('Deployment' in rec && 'Source' in rec) {
      const deployId = String(rec.Id ?? '').trim();
      const deployUrl = isValidHttpsOrHttpUrl(rec.Deployment) ? rec.Deployment.trim() : '';
      const commitSha = String(rec.Source ?? '').trim().toLowerCase();
      if (!commitSha) continue;

      out.push({
        deployId: deployId || commitSha,
        deployUrl,
        commitSha,
        status: normalizeWranglerStatus(rec.Status),
        ...(typeof rec.Environment === 'string' ? { environment: rec.Environment } : {}),
        ...(typeof rec.Branch === 'string' ? { branch: rec.Branch } : {})
      });
      continue;
    }

    // 3. Generic normalized format (`{ deployId, deployUrl, commitSha, status, createdAt }`)
    const deployId = String(rec.deployId ?? rec.id ?? '').trim();
    const deployUrl = isValidHttpsOrHttpUrl(rec.deployUrl ?? rec.url)
      ? String(rec.deployUrl ?? rec.url).trim()
      : '';
    const commitSha = String(rec.commitSha ?? rec.commit_hash ?? rec.sha ?? '').trim().toLowerCase();
    if (!commitSha) continue;

    const rawStatus = String(rec.status ?? '').trim().toLowerCase();
    const status: DeployStatus =
      rawStatus === 'success'
        ? 'success'
        : rawStatus === 'failed'
          ? 'failed'
          : rawStatus === 'external'
            ? 'external'
            : 'missing';

    out.push({
      deployId: deployId || commitSha,
      deployUrl,
      commitSha,
      status,
      ...(typeof rec.createdAt === 'string' ? { createdAt: rec.createdAt } : {}),
      ...(typeof rec.environment === 'string' ? { environment: rec.environment } : {}),
      ...(typeof rec.branch === 'string' ? { branch: rec.branch } : {}),
      ...(typeof rec.commitMessage === 'string' ? { commitMessage: rec.commitMessage } : {})
    });
  }

  return out;
}

export function loadDeployManifestFile(filePath: string): DeployRecord[] {
  const raw = fs.readFileSync(filePath, 'utf8');
  return parseDeployManifest(JSON.parse(raw));
}

function matchDeployForCommit(
  commitSha: string,
  exactMap: ReadonlyMap<string, DeployRecord>,
  prefixEntries: readonly DeployRecord[]
): DeployRecord | undefined {
  const full = commitSha.toLowerCase();
  const exact = exactMap.get(full);
  if (exact) return exact;

  // Match short SHA prefixes (>= 7 chars) only when unambiguous
  const matches = prefixEntries.filter(
    (d) => d.commitSha.length >= 7 && (full.startsWith(d.commitSha) || d.commitSha.startsWith(full))
  );
  if (matches.length === 0) return undefined;
  const succeeded = matches.filter((m) => m.status === 'success' && Boolean(m.deployUrl));
  if (succeeded.length === 1) return succeeded[0];
  if (matches.length === 1) return matches[0];
  // Multiple deployments for the same commit: prefer the most recent successful one
  const sorted = [...(succeeded.length > 0 ? succeeded : matches)].sort((a, b) =>
    (b.createdAt ?? '').localeCompare(a.createdAt ?? '')
  );
  return sorted[0];
}

/**
 * Aligns git commits 1-to-1 with deployment records.
 * Failed or missing deploys stay `repo-only` so replay never probes broken/404 preview URLs.
 */
export function alignTimeline(
  commits: readonly GitCommitRecord[],
  deploys: readonly DeployRecord[],
  targetId: string,
  repoPath?: string
): TimelineManifest {
  const exactMap = new Map<string, DeployRecord>();
  const prefixEntries: DeployRecord[] = [];

  for (const d of deploys) {
    const sha = d.commitSha.toLowerCase();
    if (sha.length === 40) {
      const existing = exactMap.get(sha);
      if (!existing) {
        exactMap.set(sha, d);
      } else if (existing.status !== 'success' && d.status === 'success') {
        exactMap.set(sha, d);
      } else if (
        existing.status === d.status &&
        (d.createdAt ?? '') > (existing.createdAt ?? '')
      ) {
        exactMap.set(sha, d);
      }
    } else if (sha.length >= 7) {
      prefixEntries.push(d);
    }
  }

  let alignedRepoUrlCount = 0;
  let repoOnlyCount = 0;
  let failedDeployCount = 0;

  const snapshots: TimelineSnapshot[] = commits.map((c) => {
    const matched = matchDeployForCommit(c.commitSha, exactMap, prefixEntries);
    const hasLiveSuccess =
      matched !== undefined && matched.status === 'success' && isValidHttpsOrHttpUrl(matched.deployUrl);

    if (matched?.status === 'failed') {
      failedDeployCount++;
    }
    if (hasLiveSuccess) {
      alignedRepoUrlCount++;
    } else {
      repoOnlyCount++;
    }

    return {
      snapshotId: c.commitSha,
      targetId,
      timestamp: c.timestamp,
      mode: hasLiveSuccess ? 'repo+url' : 'repo-only',
      commitSha: c.commitSha,
      ...(c.parentSha ? { parentSha: c.parentSha } : {}),
      commitSubject: c.commitSubject,
      ...(c.conventionalType ? { conventionalType: c.conventionalType } : {}),
      conventionalScopes: c.conventionalScopes,
      changedFiles: c.changedFiles,
      insertions: c.insertions,
      deletions: c.deletions,
      isMerge: c.isMerge,
      ...(matched ? { deployId: matched.deployId, deployStatus: matched.status } : { deployStatus: 'missing' }),
      ...(hasLiveSuccess && matched ? { deployUrl: matched.deployUrl } : {})
    };
  });

  return {
    schemaVersion: '1.0.0',
    targetId,
    generatedAt: new Date().toISOString(),
    ...(repoPath ? { repoPath } : {}),
    totalCommits: commits.length,
    totalDeploys: deploys.length,
    alignedRepoUrlCount,
    repoOnlyCount,
    failedDeployCount,
    snapshots
  };
}
