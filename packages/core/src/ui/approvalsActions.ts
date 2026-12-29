import crypto from 'node:crypto';
import { DashboardHttpError } from './contract.js';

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
  | 'resolve-fp';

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
  fpId?: string;
  availableActions: ApprovalActionKind[];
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
  'resolve-fp'
];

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
  return crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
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

  if (actionKind === 'promote-gap' && item.itemKind !== 'gap') {
    throw new DashboardHttpError(400, 'Action "promote-gap" is only valid for gap items.');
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
      willRunSteps.push(`Promote gap ${item.gapId ?? item.itemId} to accepted in local audit-exchange ledger`);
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
