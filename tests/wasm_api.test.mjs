/*
 * The WASM module through its exports, exactly as the worker will call it,
 * with the resulting spend checked by an independent stack: bitcoinjs-lib
 * (parsing, txid, BIP143 digests) and tiny-secp256k1 (ECDSA).
 *
 * Usage: node tests/wasm_api.test.mjs build/wasm/pqsb.mjs
 */
import { randomBytes } from 'node:crypto';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from 'tiny-secp256k1';

const LEVEL = 64;
const NETWORK_MAINNET = 0;
const NETWORK_TEST = 1;
const ERR_STATE = -5;
const ERR_LEVEL = -6;
const ERR_FEE = -8;
const TX_MAX = 4608;
const POSITIONS = 9;
const PINNED = 4;
const WITNESS_ITEMS = 51;
const SCRIPT_LEN = 1985;
const ECDSA_BLOCK_LEN = 15;
const SCRIPT_TAIL_LEN = 37;
const SIGHASH_ALL = 1;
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

function toHex(bytes) {
  return Buffer.from(bytes).toString('hex');
}

function put(module, bytes) {
  const ptr = module._malloc(bytes.length);
  module.HEAPU8.set(bytes, ptr);
  return ptr;
}

function take(module, ptr, length) {
  return module.HEAPU8.slice(ptr, ptr + length);
}

function readU32(module, ptr) {
  return new DataView(module.HEAPU8.buffer).getUint32(ptr, true);
}

/* One output in Bitcoin serialization: 8-byte LE value, 1-byte length, script. */
function serializeOutput(value, script) {
  const out = new Uint8Array(9 + script.length);
  new DataView(out.buffer).setBigUint64(0, value, true);
  out[8] = script.length;
  out.set(script, 9);
  return out;
}

/* Witness index of T for position l = 1..9: A, Sigma, B, j follow. */
function positionBase(position) {
  if (position > PINNED) {
    return 1 + 5 * (POSITIONS - position);
  }
  return 1 + 5 * (POSITIONS - PINNED) + 6 * (PINNED - position) + 1;
}

/* scriptCode of context k: the script after the k-th OP_CODESEPARATOR. */
function scriptCode(script, context) {
  if (context === 0) {
    return script;
  }
  return script.subarray(script.length - SCRIPT_TAIL_LEN - ECDSA_BLOCK_LEN * (POSITIONS - context));
}

function verifySignature(signature, publicKey, digest) {
  const decoded = bitcoin.script.signature.decode(signature);
  return decoded.hashType === SIGHASH_ALL && ecc.verify(digest, publicKey, decoded.signature, true);
}

/* All 37 ECDSA relations of the lock, recomputed outside the module. */
function countValidSignatures(tx, value) {
  const witness = tx.ins[0].witness;
  const script = witness[WITNESS_ITEMS - 1];
  const digests = [];
  for (let context = 0; context <= POSITIONS; context += 1) {
    digests.push(tx.hashForWitnessV0(0, scriptCode(script, context), value, SIGHASH_ALL));
  }
  const ordinaryKey = script.subarray(script.length - 34, script.length - 1);
  let valid = 0;
  if (verifySignature(witness[0], ordinaryKey, digests[POSITIONS])) {
    valid += 1;
  }
  for (let position = 1; position <= POSITIONS; position += 1) {
    const base = positionBase(position);
    const [shortSig, keyA, opening, keyB] = witness.slice(base, base + 4);
    const pairs = [
      [opening, keyA, digests[position - 1]],
      [shortSig, keyB, digests[position - 1]],
      [opening, keyB, digests[position]],
      [shortSig, keyA, digests[position]],
    ];
    for (const [signature, key, digest] of pairs) {
      if (verifySignature(signature, key, digest)) {
        valid += 1;
      }
    }
  }
  return valid;
}

async function main() {
  const modulePath = process.argv[2];
  if (!modulePath) {
    process.stderr.write('usage: node wasm_api.test.mjs <path to pqsb.mjs>\n');
    process.exit(2);
  }
  const { default: createPqsbModule } = await import(pathToFileURL(resolve(modulePath)).href);
  const module = await createPqsbModule();

  check(module._pqsb_selftest() === 0, 'selftest');

  const vaultKey = put(module, randomBytes(32));
  const spkPtr = module._malloc(34);
  check(module._pqsb_vault_script_pubkey(vaultKey, LEVEL, NETWORK_MAINNET, spkPtr) === ERR_LEVEL, 'level 64 refused on mainnet');
  check(module._pqsb_vault_script_pubkey(vaultKey, LEVEL, NETWORK_TEST, spkPtr) === 0, 'vault script pubkey');
  const scriptPubKey = take(module, spkPtr, 34);

  const destination = new Uint8Array([0x00, 0x14, ...randomBytes(20)]);
  const outputBytes = serializeOutput(PAY_VALUE, destination);
  const outputs = put(module, outputBytes);
  const weightPtr = module._malloc(4);
  check(module._pqsb_estimate_spend(80, outputs, outputBytes.length, weightPtr) === 0, 'estimate');
  check(readU32(module, weightPtr) === 4412, 'estimate at level 80 is 4,412 WU');
  check(module._pqsb_estimate_spend(LEVEL, outputs, outputBytes.length, weightPtr) === 0, 'estimate level 64');
  const weightBound = readU32(module, weightPtr);

  const prevTxid = randomBytes(32);
  const prevTxidPtr = put(module, prevTxid);
  const prevVout = 1;
  const fee = PREV_VALUE - PAY_VALUE;
  check(
    module._pqsb_spend_begin(vaultKey, LEVEL, NETWORK_TEST, prevTxidPtr, prevVout, PREV_VALUE, outputs, outputBytes.length, fee - 1n) === ERR_FEE,
    'fee above the caller cap is refused',
  );
  check(
    module._pqsb_spend_begin(vaultKey, LEVEL, NETWORK_TEST, prevTxidPtr, prevVout, PREV_VALUE, outputs, outputBytes.length, fee) === 0,
    'begin',
  );

  const started = performance.now();
  let found = 0;
  for (let batch = 0; batch < MAX_BATCHES && found === 0; batch += 1) {
    found = module._pqsb_spend_search(BATCH);
  }
  const seconds = (performance.now() - started) / 1000;
  check(found === 1, 'search finds a spend');
  const tries = Number(module._pqsb_spend_tries());

  const txPtr = module._malloc(TX_MAX);
  const txLenPtr = module._malloc(4);
  const txidPtr = module._malloc(32);
  check(module._pqsb_spend_result(txPtr, TX_MAX, txLenPtr, txidPtr, weightPtr) === 0, 'result');
  const txBytes = take(module, txPtr, readU32(module, txLenPtr));
  const txid = toHex(take(module, txidPtr, 32));
  const weight = readU32(module, weightPtr);

  module._pqsb_spend_end();
  check(module._pqsb_spend_result(txPtr, TX_MAX, txLenPtr, txidPtr, weightPtr) === ERR_STATE, 'no result after end');

  /* Independent checks: bitcoinjs-lib parses and hashes, tiny-secp256k1 verifies. */
  const tx = bitcoin.Transaction.fromBuffer(txBytes);
  const witness = tx.ins[0].witness;
  const script = witness[WITNESS_ITEMS - 1];
  check(tx.getId() === txid, 'txid matches bitcoinjs-lib');
  check(tx.weight() === weight, 'weight matches bitcoinjs-lib');
  check(weight <= weightBound && weight + 16 > weightBound, 'weight within the estimate');
  check(tx.version === 2 && tx.locktime === 0 && tx.ins.length === 1, 'template');
  check(tx.ins[0].sequence === 0xfffffffd && tx.ins[0].index === prevVout, 'input fields');
  check(toHex(Uint8Array.from(tx.ins[0].hash).reverse()) === toHex(prevTxid), 'spends the given outpoint');
  check(witness.length === WITNESS_ITEMS && script.length === SCRIPT_LEN, 'witness shape');
  check(toHex(scriptPubKey) === `0020${toHex(bitcoin.crypto.sha256(script))}`, 'witness script hashes to the vault');
  check(tx.outs.length === 2, 'payment plus nonce output');
  check(tx.outs[0].value === PAY_VALUE && toHex(tx.outs[0].script) === toHex(destination), 'payment output untouched');
  check(tx.outs[1].value === 0n && tx.outs[1].script.length === 34, 'nonce output shape');
  check(tx.outs[1].script[0] === 0x6a && tx.outs[1].script[1] === 0x20, 'nonce output is OP_RETURN <32 bytes>');
  check(countValidSignatures(tx, PREV_VALUE) === 4 * POSITIONS + 1, 'all 37 ECDSA checks');
  check(countValidSignatures(tx, PREV_VALUE - 1n) === 0, 'no signature holds for another input value');

  process.stdout.write(
    `wasm api level ${LEVEL}: ${tries} tries in ${seconds.toFixed(2)} s (${Math.round(tries / seconds)} tries/s), ` +
      `${txBytes.length} bytes, weight ${weight}, 37 ECDSA checks by bitcoinjs-lib + tiny-secp256k1\n`,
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
