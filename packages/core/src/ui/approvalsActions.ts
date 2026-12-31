import { DashboardHttpError } from './contract.js';

const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
]);

/**
 * Pure synchronous RFC 6234 SHA-256 hex digest (zero `node:*` imports; safe in browser & Workers).
 */
export function sha256Utf8Hex(text: string): string {
  const bytes = new TextEncoder().encode(text);
  const bitLen = bytes.length * 8;
  const paddedLen = Math.ceil((bytes.length + 9) / 64) * 64;
  const buf = new Uint8Array(paddedLen);
  buf.set(bytes);
  buf[bytes.length] = 0x80;
  const view = new DataView(buf.buffer);
  view.setUint32(paddedLen - 8, Math.floor(bitLen / 0x100000000), false);
  view.setUint32(paddedLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667;
  let h1 = 0xbb67ae85;
  let h2 = 0x3c6ef372;
  let h3 = 0xa54ff53a;
  let h4 = 0x510e527f;
  let h5 = 0x9b05688c;
  let h6 = 0x1f83d9ab;
  let h7 = 0x5be0cd19;

  const w = new Uint32Array(64);
  for (let offset = 0; offset < paddedLen; offset += 64) {
    for (let i = 0; i < 16; i += 1) {
      w[i] = view.getUint32(offset + i * 4, false);
    }
    for (let i = 16; i < 64; i += 1) {
      const s0 =
        ((w[i - 15]! >>> 7) | (w[i - 15]! << 25)) ^
        ((w[i - 15]! >>> 18) | (w[i - 15]! << 14)) ^
        (w[i - 15]! >>> 3);
      const s1 =
        ((w[i - 2]! >>> 17) | (w[i - 2]! << 15)) ^
        ((w[i - 2]! >>> 19) | (w[i - 2]! << 13)) ^
        (w[i - 2]! >>> 10);
      w[i] = (w[i - 16]! + s0 + w[i - 7]! + s1) >>> 0;
    }

    let a = h0;
    let b = h1;
    let c = h2;
    let d = h3;
    let e = h4;
    let f = h5;
    let g = h6;
    let h = h7;

    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const temp1 = (h + S1 + ch + SHA256_K[i]! + w[i]!) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const temp2 = (S0 + maj) >>> 0;

      h = g;
      g = f;
      f = e;
      e = (d + temp1) >>> 0;
      d = c;
      c = b;
      b = a;
      a = (temp1 + temp2) >>> 0;
    }

    h0 = (h0 + a) >>> 0;
    h1 = (h1 + b) >>> 0;
    h2 = (h2 + c) >>> 0;
    h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0;
    h5 = (h5 + f) >>> 0;
    h6 = (h6 + g) >>> 0;
    h7 = (h7 + h) >>> 0;
  }

  return [h0, h1, h2, h3, h4, h5, h6, h7]
    .map((v) => v.toString(16).padStart(8, '0'))
    .join('');
}

export type ApprovalActionKind =
  | 'commit-only'
  | 'push-only'
  | 'commit-and-push'
  | 'deploy-only'
  | 'push-and-deploy'
  | 'commit-push-and-deploy'
  | 'merge-pr'
  | 'merge-pr-and-deploy'
  | 'close-pr'
  | 'promote-gap'
  | 'resolve-fp'
  | 'dismiss-gap';

export type ApprovalRiskLane = 'safe-local' | 'github-sync' | 'live-production';

export type ApprovalRiskTier =
  | 'LOCAL ONLY'
  | 'REMOTE GIT'
  | 'REMOTE GIT + WORKFLOWS'
  | 'LIVE PRODUCTION';

export type ApprovalItemKind = 'repo' | 'pr' | 'gap' | 'fp';

export interface ApprovalQueueItem {
  itemId: string;
  itemKind: ApprovalItemKind;
  repoId?: string;
  repoName: string;
  branch?: string;
  defaultBranch?: string;
  expectedHeadSha: string;
  summary: string;
  detail?: string;
  uncommittedCount?: number;
  aheadCount?: number;
  behindCount?: number;
  deployScript?: string;
  verifyScript?: string;
  liveUrl?: string;
  prNumber?: number;
  prTitle?: string;
  prUrl?: string;
  isDraft?: boolean;
  touchesWorkflows?: boolean;
  activeEditWarning?: string;
  gapId?: string;
  gapStatus?: 'proposed' | 'accepted';
  fpId?: string;
  availableActions: ApprovalActionKind[];
  plansByAction?: Partial<Record<ApprovalActionKind, ApprovalPlan>>;
}

export interface ApprovalPlan {
  itemId: string;
  itemKind: ApprovalItemKind;
  repoId?: string;
  repoName: string;
  actionKind: ApprovalActionKind;
  displayLabel: string;
  shorthandAlias?: string;
  riskTier: ApprovalRiskTier;
  willRunSteps: string[];
  willNotDo: string[];
  confirmButtonLabel: string;
  expectedHeadSha: string;
  commitMessage?: string;
  activeEditWarning?: string;
  planDigest: string;
}

export interface PlanDigestInput {
  itemId: string;
  itemKind: ApprovalItemKind;
  repoId?: string;
  actionKind: ApprovalActionKind;
  expectedHeadSha: string;
  displayLabel: string;
  riskTier: ApprovalRiskTier;
  willRunSteps: readonly string[];
  commitMessage?: string;
}

export const DEPLOY_ACTION_KINDS = new Set<ApprovalActionKind>([
  'deploy-only',
  'push-and-deploy',
  'commit-push-and-deploy',
  'merge-pr-and-deploy'
]);

export const COMMIT_ACTION_KINDS = new Set<ApprovalActionKind>([
  'commit-only',
  'commit-and-push',
  'commit-push-and-deploy'
]);

export const ALL_APPROVAL_ACTION_KINDS: readonly ApprovalActionKind[] = [
  'commit-only',
  'push-only',
  'commit-and-push',
  'deploy-only',
  'push-and-deploy',
  'commit-push-and-deploy',
  'merge-pr',
  'merge-pr-and-deploy',
  'close-pr',
  'promote-gap',
  'resolve-fp',
  'dismiss-gap'
];

export function classifyActionRiskLane(actionKind: ApprovalActionKind): ApprovalRiskLane {
  if (DEPLOY_ACTION_KINDS.has(actionKind)) {
    return 'live-production';
  }
  if (
    actionKind === 'push-only' ||
    actionKind === 'commit-and-push' ||
    actionKind === 'merge-pr' ||
    actionKind === 'close-pr'
  ) {
    return 'github-sync';
  }
  return 'safe-local';
}

export function computePlanDigest(input: PlanDigestInput): string {
  const canonical = JSON.stringify({
    itemId: input.itemId,
    itemKind: input.itemKind,
    repoId: input.repoId ?? '',
    actionKind: input.actionKind,
    expectedHeadSha: input.expectedHeadSha,
    displayLabel: input.displayLabel,
    riskTier: input.riskTier,
    willRunSteps: [...input.willRunSteps],
    commitMessage: input.commitMessage ?? ''
  });
  return sha256Utf8Hex(canonical);
}

function defaultCommitMessage(item: ApprovalQueueItem): string {
  const branch = item.branch ?? item.defaultBranch ?? 'work';
  const count = item.uncommittedCount ?? 0;
  return `chore(${branch}): apply ${count > 0 ? `${count} pending change${count === 1 ? '' : 's'}` : 'verified updates'}`;
}

export function describeApprovalPlan(
  item: ApprovalQueueItem,
  actionKind: ApprovalActionKind,
  opts: { commitMessage?: string } = {}
): ApprovalPlan {
  if (!ALL_APPROVAL_ACTION_KINDS.includes(actionKind)) {
    throw new DashboardHttpError(400, `Unsupported approval actionKind: ${String(actionKind)}`);
  }

  const branch = item.branch ?? item.defaultBranch ?? 'main';
  const defaultBranch = item.defaultBranch ?? 'main';
  const deployScript = item.deployScript?.trim() || undefined;
  const verifyScript = item.verifyScript?.trim() || undefined;

  if (DEPLOY_ACTION_KINDS.has(actionKind) && !deployScript) {
    throw new DashboardHttpError(
      400,
      `Action "${actionKind}" requires an allowlisted deployScript configured on repo "${item.repoName}".`
    );
  }

  if (COMMIT_ACTION_KINDS.has(actionKind) && item.itemKind !== 'repo') {
    throw new DashboardHttpError(400, `Action "${actionKind}" is only valid for repository items.`);
  }

  if ((actionKind === 'merge-pr' || actionKind === 'merge-pr-and-deploy' || actionKind === 'close-pr') && item.itemKind !== 'pr') {
    throw new DashboardHttpError(400, `Action "${actionKind}" is only valid for pull request items.`);
  }

  if ((actionKind === 'promote-gap' || actionKind === 'dismiss-gap') && item.itemKind !== 'gap') {
    throw new DashboardHttpError(400, `Action "${actionKind}" is only valid for gap items.`);
  }

  if (actionKind === 'resolve-fp' && item.itemKind !== 'fp') {
    throw new DashboardHttpError(400, 'Action "resolve-fp" is only valid for false-positive items.');
  }

  const commitMessage = COMMIT_ACTION_KINDS.has(actionKind)
    ? (opts.commitMessage?.trim() || defaultCommitMessage(item)).slice(0, 240)
    : undefined;

  let displayLabel: string;
  let shorthandAlias: string | undefined;
  let riskTier: ApprovalRiskTier;
  const willRunSteps: string[] = [];
  const willNotDo: string[] = [];

  switch (actionKind) {
    case 'commit-only': {
      displayLabel = 'Commit Only';
      riskTier = 'LOCAL ONLY';
      willRunSteps.push(`Stage all tracked/untracked changes in ${item.repoName} (git add -A)`);
      willRunSteps.push(`Create local commit on ${branch}: "${commitMessage}"`);
      willNotDo.push('Will NOT push commits to remote origin.');
      willNotDo.push('Will NOT merge to main or modify pull requests.');
      willNotDo.push('Will NOT deploy live to production.');
      break;
    }
    case 'push-only': {
      displayLabel = 'Push Existing Commits';
      riskTier = 'REMOTE GIT';
      willRunSteps.push(`Verify HEAD matches ${item.expectedHeadSha.slice(0, 12)}`);
      willRunSteps.push(`Push existing commits on ${branch} to origin`);
      willNotDo.push('Will NOT stage or create a new commit.');
      willNotDo.push('Will NOT deploy live to production.');
      break;
    }
    case 'commit-and-push': {
      displayLabel = 'Commit + Push';
      shorthandAlias = 'ship it';
      riskTier = 'REMOTE GIT';
      willRunSteps.push(`Stage all pending changes in ${item.repoName} (git add -A)`);
      willRunSteps.push(`Create commit on ${branch}: "${commitMessage}"`);
      willRunSteps.push(`Push ${branch} to origin`);
      willNotDo.push('Will NOT deploy live to production.');
      willNotDo.push('Will NOT run live post-deploy verification checks.');
      break;
    }
    case 'deploy-only': {
      displayLabel = 'Live Deploy Only';
      riskTier = 'LIVE PRODUCTION';
      willRunSteps.push(`Run allowlisted deploy script: npm run ${deployScript}`);
      if (verifyScript) {
        willRunSteps.push(`Run allowlisted post-deploy verification: npm run ${verifyScript}`);
      }
      willNotDo.push('Will NOT create a new git commit.');
      willNotDo.push('Will NOT push commits to remote origin.');
      break;
    }
    case 'push-and-deploy': {
      displayLabel = 'Push Existing Commits + Live Deploy';
      riskTier = 'LIVE PRODUCTION';
      willRunSteps.push(`Push existing commits on ${branch} to origin`);
      willRunSteps.push(`Run allowlisted deploy script: npm run ${deployScript}`);
      if (verifyScript) {
        willRunSteps.push(`Run allowlisted post-deploy verification: npm run ${verifyScript}`);
      }
      willNotDo.push('Will NOT stage or create a new commit.');
      break;
    }
    case 'commit-push-and-deploy': {
      displayLabel = 'Commit + Push + Live Deploy';
      shorthandAlias = 'ship + deploy';
      riskTier = 'LIVE PRODUCTION';
      willRunSteps.push(`Stage all pending changes in ${item.repoName} (git add -A)`);
      willRunSteps.push(`Create commit on ${branch}: "${commitMessage}"`);
      willRunSteps.push(`Push ${branch} to origin`);
      willRunSteps.push(`Run allowlisted deploy script: npm run ${deployScript}`);
      if (verifyScript) {
        willRunSteps.push(`Run allowlisted post-deploy verification: npm run ${verifyScript}`);
      }
      willNotDo.push('Will NOT modify unconfigured external services or secrets.');
      break;
    }
    case 'merge-pr': {
      displayLabel = 'Merge PR to main';
      riskTier = item.touchesWorkflows ? 'REMOTE GIT + WORKFLOWS' : 'REMOTE GIT';
      const prLabel = item.prNumber ? `PR #${item.prNumber}` : 'pull request';
      if (item.isDraft) {
        willRunSteps.push(`Mark ${prLabel} ready for review (gh pr ready ${item.prNumber ?? ''})`.trim());
      }
      willRunSteps.push(`Merge ${prLabel} into ${defaultBranch} (gh pr merge --squash)`);
      willNotDo.push('Will NOT run a live production deploy script.');
      willNotDo.push('Will NOT force-push or rewrite unrelated branches.');
      break;
    }
    case 'merge-pr-and-deploy': {
      displayLabel = 'Merge PR + Live Deploy';
      riskTier = 'LIVE PRODUCTION';
      const prLabel = item.prNumber ? `PR #${item.prNumber}` : 'pull request';
      if (item.isDraft) {
        willRunSteps.push(`Mark ${prLabel} ready for review (gh pr ready ${item.prNumber ?? ''})`.trim());
      }
      willRunSteps.push(`Merge ${prLabel} into ${defaultBranch} (gh pr merge --squash)`);
      willRunSteps.push(`Fast-forward local ${defaultBranch} from origin`);
      willRunSteps.push(`Run allowlisted deploy script: npm run ${deployScript}`);
      if (verifyScript) {
        willRunSteps.push(`Run allowlisted post-deploy verification: npm run ${verifyScript}`);
      }
      willNotDo.push('Will NOT create unreviewed local commits.');
      break;
    }
    case 'close-pr': {
      displayLabel = 'Close PR Without Merging';
      riskTier = 'REMOTE GIT';
      const prLabel = item.prNumber ? `PR #${item.prNumber}` : 'pull request';
      willRunSteps.push(`Close ${prLabel} on GitHub without merging (gh pr close)`);
      willNotDo.push(`Will NOT merge changes into ${defaultBranch}.`);
      willNotDo.push('Will NOT deploy live to production.');
      break;
    }
    case 'promote-gap': {
      displayLabel = 'Local Ledger Update Only';
      riskTier = 'LOCAL ONLY';
      willRunSteps.push(`Approve and queue gap ${item.gapId ?? item.itemId} as accepted in local audit-exchange backlog`);
      willNotDo.push('Will NOT commit to git.');
      willNotDo.push('Will NOT push to remote origin.');
      willNotDo.push('Will NOT deploy live to production.');
      break;
    }
    case 'dismiss-gap': {
      displayLabel = 'Dismiss Gap (Out of Scope)';
      riskTier = 'LOCAL ONLY';
      willRunSteps.push(`Mark gap ${item.gapId ?? item.itemId} as out-of-scope (wont-fix) in local audit-exchange ledger`);
      willNotDo.push('Will NOT commit to git.');
      willNotDo.push('Will NOT push to remote origin.');
      willNotDo.push('Will NOT deploy live to production.');
      break;
    }
    case 'resolve-fp': {
      displayLabel = 'Local Ledger Update Only';
      riskTier = 'LOCAL ONLY';
      willRunSteps.push(`Mark false-positive ${item.fpId ?? item.itemId} as resolved in local audit-exchange ledger`);
      willNotDo.push('Will NOT commit to git.');
      willNotDo.push('Will NOT push to remote origin.');
      willNotDo.push('Will NOT deploy live to production.');
      break;
    }
  }

  const confirmButtonLabel = `Confirm: ${displayLabel}`;
  const planDigest = computePlanDigest({
    itemId: item.itemId,
    itemKind: item.itemKind,
    repoId: item.repoId,
    actionKind,
    expectedHeadSha: item.expectedHeadSha,
    displayLabel,
    riskTier,
    willRunSteps,
    commitMessage
  });

  return {
    itemId: item.itemId,
    itemKind: item.itemKind,
    repoId: item.repoId,
    repoName: item.repoName,
    actionKind,
    displayLabel,
    ...(shorthandAlias ? { shorthandAlias } : {}),
    riskTier,
    willRunSteps,
    willNotDo,
    confirmButtonLabel,
    expectedHeadSha: item.expectedHeadSha,
    ...(commitMessage !== undefined ? { commitMessage } : {}),
    ...(item.activeEditWarning ? { activeEditWarning: item.activeEditWarning } : {}),
    planDigest
  };
}

export function computeRepoAvailableActions(opts: {
  uncommittedCount: number;
  aheadCount: number;
  hasDeployScript: boolean;
}): ApprovalActionKind[] {
  const actions: ApprovalActionKind[] = [];
  const hasDirty = opts.uncommittedCount > 0;
  const hasAhead = opts.aheadCount > 0;

  if (hasDirty) {
    actions.push('commit-only', 'commit-and-push');
    if (opts.hasDeployScript) {
      actions.push('commit-push-and-deploy');
    }
  }
  if (hasAhead && !hasDirty) {
    actions.push('push-only');
    if (opts.hasDeployScript) {
      actions.push('push-and-deploy');
    }
  }
  if (opts.hasDeployScript) {
    actions.push('deploy-only');
  }
  return actions;
}
