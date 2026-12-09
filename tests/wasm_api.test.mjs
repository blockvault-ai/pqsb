/*
 * The WASM module through its raw exports, with the resulting spend checked
 * by an independent stack (tests/spend-verifier.mjs).
 *
 * Usage: node tests/wasm_api.test.mjs build/wasm/pqsb.mjs | dist/pqsb.mjs
 * The .wasm next to the .mjs is read from disk, so a web-only build works
 * under node as well.
 */
import { randomBytes } from 'node:crypto';
import { readFile } from 'node:fs/promises';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import { makeFunding, spendProblems, toHex } from './spend-verifier.mjs';

const LEVEL = 64;
const NETWORK_MAINNET = 0;
const NETWORK_TEST = 1;
const ERR_STATE = -5;
const ERR_LEVEL = -6;
const ERR_FEE = -8;
const ERR_FUNDING = -11;
const TX_MAX = 5120;
const PREV_VALUE = 100000n;
const PAY_VALUE = 98000n;
const BATCH = 8192;
const MAX_BATCHES = 1024;

let failures = 0;

function check(condition, label) {
  if (!condition) {
    failures += 1;
    process.stderr.write(`FAIL ${label}\n`);
  }
}

function put(module, bytes) {
  const pointer = module._malloc(bytes.length);
  module.HEAPU8.set(bytes, pointer);
  return pointer;
}

function take(module, pointer, length) {
  return module.HEAPU8.slice(pointer, pointer + length);
}

function readU32(module, pointer) {
  return new DataView(module.HEAPU8.buffer).getUint32(pointer, true);
}

/* One output in Bitcoin serialization: 8-byte LE value, 1-byte length, script. */
function serializeOutput(value, script) {
  const out = new Uint8Array(9 + script.length);
  new DataView(out.buffer).setBigUint64(0, value, true);
  out[8] = script.length;
  out.set(script, 9);
  return out;
}

async function main() {
  const modulePath = process.argv[2];
  if (!modulePath) {
    process.stderr.write('usage: node wasm_api.test.mjs <path to pqsb.mjs>\n');
    process.exit(2);
  }
  const { default: createPqsbModule } = await import(pathToFileURL(resolve(modulePath)).href);
  const bytes = await readFile(join(dirname(resolve(modulePath)), 'pqsb.wasm'));
  function instantiateWasm(imports, receive) {
    WebAssembly.instantiate(bytes, imports).then((result) => receive(result.instance, result.module));
    return {};
  }
  const module = await createPqsbModule({ instantiateWasm });

  check(module._pqsb_selftest() === 0, 'selftest');

  const vaultKey = put(module, randomBytes(32));
  const spkPointer = module._malloc(34);
  check(module._pqsb_vault_script_pubkey(vaultKey, LEVEL, NETWORK_MAINNET, spkPointer) === ERR_LEVEL, 'level 64 refused on mainnet');
  check(module._pqsb_vault_script_pubkey(vaultKey, LEVEL, NETWORK_TEST, spkPointer) === 0, 'vault script pubkey');
  const scriptPubKey = take(module, spkPointer, 34);

  const payment = { scriptPubKey: new Uint8Array([0x00, 0x14, ...randomBytes(20)]), value: PAY_VALUE };
  const outputBytes = serializeOutput(payment.value, payment.scriptPubKey);
  const outputs = put(module, outputBytes);
  const weightPointer = module._malloc(4);
  check(module._pqsb_estimate_spend(80, outputs, outputBytes.length, weightPointer) === 0, 'estimate');
  check(readU32(module, weightPointer) === 4889, 'estimate at level 80 is 4,889 WU');
  check(module._pqsb_estimate_spend(LEVEL, outputs, outputBytes.length, weightPointer) === 0, 'estimate level 64');
  const weightBound = readU32(module, weightPointer);

  const funding = makeFunding(scriptPubKey, PREV_VALUE);
  const fundingPointer = put(module, funding.bytes);
  const fee = PREV_VALUE - PAY_VALUE;

  function begin(vout, maxFee) {
    return module._pqsb_spend_begin(vaultKey, LEVEL, NETWORK_TEST, fundingPointer, funding.bytes.length, vout, outputs, outputBytes.length, maxFee);
  }

  check(begin(funding.vout, fee - 1n) === ERR_FEE, 'fee above the caller cap is refused');
  check(begin(2, fee) === ERR_FUNDING, 'output index beyond the funding transaction is refused');
  check(begin(funding.vout, fee) === 0, 'begin');

  const started = performance.now();
  let found = 0;
  for (let batch = 0; batch < MAX_BATCHES && found === 0; batch += 1) {
    found = module._pqsb_spend_search(BATCH);
  }
  const seconds = (performance.now() - started) / 1000;
  check(found === 1, 'search finds a spend');
  const tries = Number(module._pqsb_spend_tries());

  const txPointer = module._malloc(TX_MAX);
  const lengthPointer = module._malloc(4);
  const txidPointer = module._malloc(32);
  check(module._pqsb_spend_result(txPointer, TX_MAX, lengthPointer, txidPointer, weightPointer) === 0, 'result');
  const txBytes = take(module, txPointer, readU32(module, lengthPointer));
  const txid = toHex(take(module, txidPointer, 32));
  const weight = readU32(module, weightPointer);

  module._pqsb_spend_end();
  check(module._pqsb_spend_result(txPointer, TX_MAX, lengthPointer, txidPointer, weightPointer) === ERR_STATE, 'no result after end');
  check(weight <= weightBound && weight + 16 > weightBound, 'weight within the estimate');

  for (const problem of spendProblems({ txBytes, txid, weight, funding, scriptPubKey, payment })) {
    check(false, problem);
  }

  process.stdout.write(
    `wasm api level ${LEVEL}: ${tries} tries in ${seconds.toFixed(2)} s (${Math.round(tries / seconds)} tries/s), ` +
      `${txBytes.length} bytes, weight ${weight}, 33 ECDSA checks by bitcoinjs-lib + tiny-secp256k1\n`,
  );
  if (failures > 0) {
    process.stderr.write(`${failures} failure(s)\n`);
    process.exit(1);
  }
  process.stdout.write('wasm api: all checks passed\n');
}

main().catch((error) => {
  process.stderr.write(`${error.stack ?? error}\n`);
  process.exit(1);
});
