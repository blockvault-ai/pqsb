/*
 * Independent verification of a PQSB-segwit spend for the JavaScript tests:
 * bitcoinjs-lib parses and computes the ten BIP143 digests, tiny-secp256k1
 * checks the 37 ECDSA relations. No code is shared with the C core.
 * Runs under node and in a browser.
 */
import * as bitcoin from 'bitcoinjs-lib';
import * as ecc from 'tiny-secp256k1';

const POSITIONS = 9;
const PINNED = 4;
const WITNESS_ITEMS = 51;
const SCRIPT_LENGTH = 1985;
const ECDSA_BLOCK_LENGTH = 15;
const SCRIPT_TAIL_LENGTH = 37;
const SIGHASH_ALL = 1;
const SIGNATURES = 4 * POSITIONS + 1;

export function toHex(bytes) {
  let out = '';
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

function randomBytes(length) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  return bytes;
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
  return script.subarray(script.length - SCRIPT_TAIL_LENGTH - ECDSA_BLOCK_LENGTH * (POSITIONS - context));
}

function verifySignature(signature, publicKey, digest) {
  const decoded = bitcoin.script.signature.decode(signature);
  return decoded.hashType === SIGHASH_ALL && ecc.verify(digest, publicKey, decoded.signature, true);
}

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

/* A funding transaction: 5,000 sat to someone else, then `value` to the vault at index 1. */
export function makeFunding(scriptPubKey, value) {
  const tx = new bitcoin.Transaction();
  tx.version = 2;
  tx.addInput(randomBytes(32), 0);
  tx.addOutput(new Uint8Array([0x00, 0x14, ...randomBytes(20)]), 5000n);
  tx.addOutput(scriptPubKey, value);
  return { bytes: new Uint8Array(tx.toBuffer()), txid: tx.getId(), vout: 1, value };
}

/*
 * Returns the list of problems found in a spend; an empty list means it
 * spends the funded vault output, pays exactly `payment` (and `change`,
 * when given), ends with the nonce output and carries 37 valid signatures
 * bound to the funded value.
 */
export function spendProblems({ txBytes, txid, weight, funding, scriptPubKey, payment, change }) {
  const requested = [payment];
  if (change !== undefined) {
    requested.push(change);
  }
  const problems = [];
  function expect(condition, label) {
    if (!condition) {
      problems.push(label);
    }
  }

  const tx = bitcoin.Transaction.fromBuffer(txBytes);
  const witness = tx.ins[0].witness;
  const script = witness[WITNESS_ITEMS - 1];
  expect(tx.getId() === txid, 'txid matches bitcoinjs-lib');
  expect(tx.weight() === weight, 'weight matches bitcoinjs-lib');
  expect(tx.version === 2 && tx.locktime === 0 && tx.ins.length === 1, 'template');
  expect(tx.ins[0].sequence === 0xfffffffd && tx.ins[0].index === funding.vout, 'input fields');
  expect(toHex(Uint8Array.from(tx.ins[0].hash).reverse()) === funding.txid, 'spends the funding outpoint');
  expect(witness.length === WITNESS_ITEMS && script.length === SCRIPT_LENGTH, 'witness shape');
  expect(toHex(scriptPubKey) === `0020${toHex(bitcoin.crypto.sha256(script))}`, 'witness script hashes to the vault');
  expect(tx.outs.length === requested.length + 1, 'requested outputs plus the nonce output');
  requested.forEach((output, i) => {
    const got = tx.outs[i];
    expect(got !== undefined && got.value === output.value && toHex(got.script) === toHex(output.scriptPubKey), `output ${i} untouched`);
  });
  const nonce = tx.outs[tx.outs.length - 1];
  expect(nonce.value === 0n && nonce.script.length === 34, 'nonce output shape');
  expect(nonce.script[0] === 0x6a && nonce.script[1] === 0x20, 'nonce output is OP_RETURN <32 bytes>');
  expect(countValidSignatures(tx, funding.value) === SIGNATURES, 'all 37 ECDSA checks');
  expect(countValidSignatures(tx, funding.value - 1n) === 0, 'no signature holds for another input value');
  return problems;
}
