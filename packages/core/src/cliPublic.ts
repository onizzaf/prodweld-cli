import { dispatchPublicCommand } from './cliPublicCore.js';

async function main(): Promise<void> {
  const rawArgs = process.argv.slice(2);
  const handled = await dispatchPublicCommand(rawArgs);
  if (!handled) {
    const command = rawArgs[0] ?? '';
    throw new Error(`Unknown command "${command}". Run with --help for usage.`);
  }
}

main().catch((err) => {
  console.error('[ProdWeld ERROR]', err instanceof Error ? err.message : err);
  process.exitCode = 1;
});
