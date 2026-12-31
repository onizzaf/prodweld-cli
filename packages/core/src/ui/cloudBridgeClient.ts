import crypto from 'node:crypto';
import type { ApprovalActionKind } from './approvalsActions.js';
import { ApprovalsService } from './approvalsService.js';

export interface BridgeCommand {
  commandId: string;
  itemId: string;
  actionKind: ApprovalActionKind;
  expectedHeadSha: string;
  planDigest: string;
  commitMessage?: string;
}

export interface BridgeClientOptions {
  cloudUrl: string;
  token: string;
  service?: ApprovalsService;
  fetcher?: typeof fetch;
  onLog?: (msg: string) => void;
}

export function signBridgePayload(token: string, timestampSec: string, rawBody: string): string {
  return crypto
    .createHmac('sha256', token)
    .update(`${timestampSec}.${rawBody}`, 'utf8')
    .digest('hex');
}

function normalizeCloudOrigin(raw: string): string {
  const parsed = new URL(raw.trim());
  const isLocalHttp =
    parsed.protocol === 'http:' && (parsed.hostname === '127.0.0.1' || parsed.hostname === 'localhost');
  if (parsed.protocol !== 'https:' && !isLocalHttp) {
    throw new Error('PC Bridge URL must use https:// (or loopback http://127.0.0.1 for tests).');
  }
  return parsed.origin;
}

export async function runBridgeTick(opts: BridgeClientOptions): Promise<{
  ok: boolean;
  commandsReceived: number;
  commandsExecuted: number;
  results: Array<{ commandId: string; status: 'SUCCESS' | 'FAILED'; error?: string }>;
}> {
  const origin = normalizeCloudOrigin(opts.cloudUrl);
  const fetcher = opts.fetcher ?? fetch;
  const service = opts.service ?? new ApprovalsService();
  const log = opts.onLog ?? (() => {});

  const queue = await service.getQueue();
  const localRepos = queue.items.filter((i) => i.itemKind === 'repo');
  const hbBody = JSON.stringify({
    repos: localRepos,
    repoSnapshots: queue.repoSnapshots
  });
  const hbTs = String(Math.floor(Date.now() / 1000));
  const hbSig = signBridgePayload(opts.token, hbTs, hbBody);

  const hbRes = await fetcher(`${origin}/api/cloud/bridge/heartbeat`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${opts.token}`,
      'Content-Type': 'application/json',
      'X-ProdWeld-Timestamp': hbTs,
      'X-ProdWeld-Bridge-Signature': hbSig
    },
    body: hbBody
  });

  if (!hbRes.ok) {
    const errText = await hbRes.text().catch(() => '');
    throw new Error(`PC Bridge heartbeat failed (${hbRes.status}): ${errText}`);
  }

  const hbJson = (await hbRes.json()) as { commands?: BridgeCommand[] };
  const commands = Array.isArray(hbJson.commands) ? hbJson.commands : [];
  const results: Array<{ commandId: string; status: 'SUCCESS' | 'FAILED'; error?: string }> = [];

  for (const cmd of commands) {
    if (!cmd || !cmd.commandId || !cmd.itemId || !cmd.actionKind || !cmd.expectedHeadSha || !cmd.planDigest) {
      continue;
    }
    log(`[bridge] Executing user-confirmed ${cmd.actionKind} on ${cmd.itemId}`);

    let reportPayload: Record<string, unknown>;
    try {
      const execRes = await service.executeAction({
        itemId: cmd.itemId,
        actionKind: cmd.actionKind,
        expectedHeadSha: cmd.expectedHeadSha,
        planDigest: cmd.planDigest,
        ...(cmd.commitMessage ? { commitMessage: cmd.commitMessage } : {})
      });
      reportPayload = {
        commandId: cmd.commandId,
        itemId: cmd.itemId,
        actionKind: cmd.actionKind,
        repoName: execRes.plan.repoName,
        displayLabel: execRes.plan.displayLabel,
        riskTier: execRes.plan.riskTier,
        expectedHeadSha: cmd.expectedHeadSha,
        planDigest: cmd.planDigest,
        status: 'SUCCESS',
        steps: execRes.steps
      };
      results.push({ commandId: cmd.commandId, status: 'SUCCESS' });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      reportPayload = {
        commandId: cmd.commandId,
        itemId: cmd.itemId,
        actionKind: cmd.actionKind,
        repoName: cmd.itemId,
        displayLabel: cmd.actionKind,
        riskTier: 'LOCAL ONLY',
        expectedHeadSha: cmd.expectedHeadSha,
        planDigest: cmd.planDigest,
        status: 'FAILED',
        steps: [],
        error: message
      };
      results.push({ commandId: cmd.commandId, status: 'FAILED', error: message });
    }

    const resBody = JSON.stringify(reportPayload);
    const resTs = String(Math.floor(Date.now() / 1000));
    const resSig = signBridgePayload(opts.token, resTs, resBody);

    await fetcher(`${origin}/api/cloud/bridge/result`, {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${opts.token}`,
        'Content-Type': 'application/json',
        'X-ProdWeld-Timestamp': resTs,
        'X-ProdWeld-Bridge-Signature': resSig
      },
      body: resBody
    });
  }

  return {
    ok: true,
    commandsReceived: commands.length,
    commandsExecuted: results.length,
    results
  };
}

export async function runBridgeLoop(
  opts: BridgeClientOptions & { intervalMs?: number; once?: boolean; signal?: AbortSignal }
): Promise<void> {
  const intervalMs = Math.max(5_000, Math.min(300_000, opts.intervalMs ?? 15_000));
  const log = opts.onLog ?? ((m: string) => console.log(m));

  log(`[prodweld connect] Outbound PC Bridge started -> ${normalizeCloudOrigin(opts.cloudUrl)}`);
  do {
    try {
      const res = await runBridgeTick(opts);
      if (res.commandsReceived > 0) {
        log(`[prodweld connect] Processed ${res.commandsExecuted}/${res.commandsReceived} command(s).`);
      }
    } catch (err) {
      log(`[prodweld connect] Tick error: ${err instanceof Error ? err.message : String(err)}`);
    }
    if (opts.once || opts.signal?.aborted) break;
    await new Promise<void>((resolve) => {
      const timer = setTimeout(resolve, intervalMs);
      opts.signal?.addEventListener(
        'abort',
        () => {
          clearTimeout(timer);
          resolve();
        },
        { once: true }
      );
    });
  } while (!opts.signal?.aborted);
}
