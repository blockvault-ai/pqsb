/*
 * Mean number of tries per spend, measured over many fresh vaults, against
 * the paper's expectation for the lock with tags over groups
 * (2^(level - 52.54); 2^27.46 at level 80).
 *
 * Usage: node tools/tries_stats.mjs build/wasm/pqsb.mjs [spends] [level]
 */
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { makeFunding } from '../tests/spend-verifier.mjs';

const NETWORK_TEST = 1;
const PREV_VALUE = 100000n;
const PAY_VALUE = 98000n;
const BATCH = 4096;
const EXPECTED_LOG2_OFFSET = 52.54;

function put(module, bytes) {
  const pointer = module._malloc(bytes.length);
  module.HEAPU8.set(bytes, pointer);
  return pointer;
}

function serializeOutput(value, script) {
  const out = new Uint8Array(9 + script.length);
  new DataView(out.buffer).setBigUint64(0, value, true);
  out[8] = script.length;
  out.set(script, 9);
  return out;
}

function spendOnce(module, level) {
  const vaultKey = put(module, randomBytes(32));
  const spkPointer = module._malloc(34);
  if (module._pqsb_vault_script_pubkey(vaultKey, level, NETWORK_TEST, spkPointer) !== 0) {
    throw new Error('vault script refused');
  }
  const scriptPubKey = module.HEAPU8.slice(spkPointer, spkPointer + 34);
  const outputBytes = serializeOutput(PAY_VALUE, new Uint8Array([0x00, 0x14, ...randomBytes(20)]));
  const outputs = put(module, outputBytes);
  const funding = makeFunding(scriptPubKey, PREV_VALUE);
  const fundingPointer = put(module, funding.bytes);
  const began = module._pqsb_spend_begin(
    vaultKey,
    level,
    NETWORK_TEST,
    fundingPointer,
    funding.bytes.length,
    funding.vout,
    outputs,
    outputBytes.length,
    PREV_VALUE - PAY_VALUE,
  );
  if (began !== 0) {
    throw new Error(`begin failed (${began})`);
  }
  let found = 0;
  while (found === 0) {
    found = module._pqsb_spend_search(BATCH);
  }
  if (found !== 1) {
    throw new Error(`search failed (${found})`);
  }
  const tries = Number(module._pqsb_spend_tries());
  module._pqsb_spend_end();
  for (const pointer of [vaultKey, spkPointer, outputs, fundingPointer]) {
    module._free(pointer);
  }
  return tries;
}

async function main() {
  const modulePath = process.argv[2];
  if (!modulePath) {
    process.stderr.write('usage: node tools/tries_stats.mjs <path to pqsb.mjs> [spends] [level]\n');
    process.exit(2);
  }
  const spends = Number(process.argv[3] ?? 400);
  const level = Number(process.argv[4] ?? 64);
  const { default: createPqsbModule } = await import(pathToFileURL(resolve(modulePath)).href);
  const module = await createPqsbModule();
  if (module._pqsb_selftest() !== 0) {
    throw new Error('selftest failed');
  }

  let total = 0;
  for (let i = 0; i < spends; i += 1) {
    total += spendOnce(module, level);
  }
  const mean = total / spends;
  const expected = 2 ** (level - EXPECTED_LOG2_OFFSET);
  /* Tries per spend are geometric: the mean of n spends has relative deviation 1/sqrt(n). */
  const sigma = (mean / expected - 1) * Math.sqrt(spends);
  process.stdout.write(
    `level ${level}: ${spends} spends, mean ${mean.toFixed(0)} tries (2^${Math.log2(mean).toFixed(2)}), ` +
      `paper 2^${(level - EXPECTED_LOG2_OFFSET).toFixed(2)} = ${expected.toFixed(0)}, ` +
      `ratio ${(mean / expected).toFixed(3)}, ${sigma.toFixed(1)} sigma\n`,
  );
}

main().catch((error) => {
  process.stderr.write(`${error.stack ?? error}\n`);
  process.exit(1);
});
