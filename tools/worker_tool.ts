/**
 * Test-only command line driver with the interface of tools/pqsb_tool.c,
 * but going through the whole worker stack: client -> service -> WASM core
 * and, when Dawn is available, the GPU filter. tools/regtest.sh uses it to
 * let Bitcoin Core judge spends produced exactly as the app will.
 * Never use it with real keys: the vault key is passed on the command line.
 *
 *   worker_tool.ts lock  <key_hex> <level>
 *   worker_tool.ts spend <key_hex> <level> <funding_tx_hex> <vout> <dest_spk_hex> <dest_value> <max_fee>
 *
 * Environment: PQSB_WASM (path to pqsb.mjs), PQSB_WEBGPU_NODE (directory
 * with the `webgpu` package; without it the search runs on the CPU).
 */
import { createPqsbClient } from '../ts/client.ts';
import { inlinePort } from '../ts/inline.ts';
import type { PqsbProgress } from '../ts/messages.ts';
import { PqsbError } from '../ts/messages.ts';
import type { ServiceDeps } from '../ts/service.ts';
import { loadDawn, moduleLoader } from '../ts/tests/loopback.ts';

const PROGRESS_EVERY_MS = 10000;

function fromHex(hex: string): Uint8Array {
  return new Uint8Array(Buffer.from(hex, 'hex'));
}

function toHex(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('hex');
}

async function main(): Promise<void> {
  const [command, keyHex, levelText, ...rest] = process.argv.slice(2);
  const modulePath = process.env.PQSB_WASM;
  if (command === undefined || keyHex === undefined || levelText === undefined || modulePath === undefined) {
    process.stderr.write('usage: PQSB_WASM=<pqsb.mjs> worker_tool.ts lock|spend <key_hex> <level> ...\n');
    process.exit(2);
  }
  const deps: ServiceDeps = {
    loadModule: await moduleLoader(modulePath),
    gpu: await loadDawn(process.env.PQSB_WEBGPU_NODE),
  };
  const client = createPqsbClient(() => inlinePort(deps), { cpuWorkers: 1 });
  const vault = { vaultKey: fromHex(keyHex), level: Number(levelText), network: 'regtest' as const };

  if (command === 'lock') {
    const info = await client.createVault(vault);
    process.stdout.write(`spk ${toHex(info.scriptPubKey)}\n`);
    process.exit(0);
  }

  const [fundingHex, vout, destinationHex, value, maxFee] = rest;
  let lastReport = 0;

  function onProgress(progress: PqsbProgress): void {
    if (progress.elapsedMs - lastReport >= PROGRESS_EVERY_MS) {
      lastReport = progress.elapsedMs;
      process.stderr.write(
        `  ${progress.backend}: ${progress.tries} tries, ${(progress.ratePerSec / 1e6).toFixed(2)} M/s, ${Math.round(progress.elapsedMs / 1000)} s\n`,
      );
    }
  }

  const result = await client.spendVault(
    {
      ...vault,
      fundingTx: fromHex(fundingHex),
      vout: Number(vout),
      outputs: [{ scriptPubKey: fromHex(destinationHex), value: BigInt(value) }],
      maxFee: BigInt(maxFee),
    },
    onProgress,
  );
  process.stdout.write(`tx ${toHex(result.tx)}\n`);
  process.stdout.write(`txid ${result.txid}\n`);
  process.stdout.write(`tries ${result.tries}\n`);
  process.stdout.write(`weight ${result.weight}\n`);
  process.stdout.write(`backend ${result.backend}\n`);
  process.exit(0);
}

main().catch((error: unknown) => {
  let code = 'ERROR';
  if (error instanceof PqsbError) {
    code = error.code;
  }
  process.stderr.write(`worker_tool: failed (${code})\n`);
  process.exit(1);
});
