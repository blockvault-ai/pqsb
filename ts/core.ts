/**
 * Typed binding of the WASM core (include/pqsb.h). It only moves bytes in
 * and out of the WASM heap; every decision is taken by the C core.
 *
 * Secrets copied into the heap (the vault key, the GPU job) are wiped
 * before the memory is freed.
 */
import type { KernelShape } from './kernel.ts';
import { GPU_LAYOUT, shapeOfJob } from './kernel.ts';
import type { PqsbErrorCode, PqsbNetwork, PqsbOutput } from './messages.ts';
import { PqsbError } from './messages.ts';

/** The exports of build/wasm/pqsb.mjs that this binding uses. */
export interface PqsbModule {
  /** The WASM memory; it is not shared and never grows, so this view stays valid. */
  HEAPU8: Uint8Array<ArrayBuffer>;
  _malloc(size: number): number;
  _free(pointer: number): void;
  _pqsb_selftest(): number;
  _pqsb_vault_script_pubkey(key: number, level: number, network: number, out: number): number;
  _pqsb_estimate_spend(level: number, outputs: number, length: number, weight: number): number;
  _pqsb_spend_begin(
    key: number,
    level: number,
    network: number,
    funding: number,
    fundingLength: number,
    vout: number,
    outputs: number,
    outputsLength: number,
    maxFee: bigint,
  ): number;
  _pqsb_spend_search(count: number): number;
  _pqsb_spend_check(counter: bigint): number;
  _pqsb_spend_tries(): bigint;
  _pqsb_spend_result(tx: number, capacity: number, length: number, txid: number, weight: number): number;
  _pqsb_spend_end(): void;
  _pqsb_spend_gpu_job(job: number, capacityWords: number): number;
  _pqsb_spend_gpu_probe(counter: bigint, count: number, records: number): number;
  _pqsb_gpu_selftest_begin(outputs: number, outputsLength: number): number;
  _pqsb_gpu_selftest_expect(start: bigint, count: number, hits: number, hitCount: number): number;
}

export interface SpendRequest {
  vaultKey: Uint8Array;
  level: number;
  network: PqsbNetwork;
  fundingTx: Uint8Array;
  vout: number;
  outputs: readonly PqsbOutput[];
  maxFee: bigint;
}

export interface SpendResult {
  tx: Uint8Array;
  txid: string;
  weight: number;
}

/** A GPU job in the WASM heap: upload `view`, then call `release`. */
export interface GpuJobLease {
  view: Uint8Array<ArrayBuffer>;
  /** The job's public shape: which kernel source runs it. */
  shape: KernelShape;
  release(): void;
}

export type CheckOutcome = 'found' | 'rejected' | 'gpu-mismatch';

export type PqsbCore = ReturnType<typeof createCore>;

const VAULT_KEY_LENGTH = 32;
const SCRIPT_PUBKEY_LENGTH = 34;
const TXID_LENGTH = 32;
const TX_CAPACITY = 5120;
const MAX_OUTPUT_SCRIPT = 64;
const GPU_MISMATCH = 2;
const NETWORK_MAINNET = 0;
const NETWORK_TEST = 1;

const ERROR_CODES: Record<number, PqsbErrorCode> = {
  [-1]: 'INTERNAL',
  [-2]: 'SELFTEST',
  [-3]: 'PARAM',
  [-4]: 'VERIFY',
  [-5]: 'STATE',
  [-6]: 'LEVEL',
  [-7]: 'OUTPUT',
  [-8]: 'FEE',
  [-9]: 'RANDOM',
  [-10]: 'GPU_FAULT',
  [-11]: 'FUNDING',
};

function fail(status: number, call: string): never {
  const code = ERROR_CODES[status] ?? 'INTERNAL';
  throw new PqsbError(code, `${call} failed with status ${status}`);
}

function networkId(network: PqsbNetwork): number {
  if (network === 'mainnet') {
    return NETWORK_MAINNET;
  }
  return NETWORK_TEST;
}

/** Outputs in Bitcoin serialization: 8-byte LE value, 1-byte length, script. */
function serializeOutputs(outputs: readonly PqsbOutput[]): Uint8Array {
  let length = 0;
  for (const output of outputs) {
    if (output.scriptPubKey.length === 0 || output.scriptPubKey.length > MAX_OUTPUT_SCRIPT) {
      throw new PqsbError('OUTPUT', 'output script length out of range');
    }
    if (output.value < 0n || output.value > 0xffffffffffffffffn) {
      throw new PqsbError('OUTPUT', 'output value out of range');
    }
    length += 9 + output.scriptPubKey.length;
  }
  const bytes = new Uint8Array(length);
  const view = new DataView(bytes.buffer);
  let position = 0;
  for (const output of outputs) {
    view.setBigUint64(position, output.value, true);
    bytes[position + 8] = output.scriptPubKey.length;
    bytes.set(output.scriptPubKey, position + 9);
    position += 9 + output.scriptPubKey.length;
  }
  return bytes;
}

function toHex(bytes: Uint8Array): string {
  let out = '';
  for (const byte of bytes) {
    out += byte.toString(16).padStart(2, '0');
  }
  return out;
}

export function createCore(module: PqsbModule) {
  const heap = module.HEAPU8;

  function allocate(size: number): number {
    const pointer = module._malloc(Math.max(size, 1));
    if (pointer === 0) {
      throw new PqsbError('INTERNAL', 'out of WASM memory');
    }
    return pointer;
  }

  function copyIn(bytes: Uint8Array): number {
    const pointer = allocate(bytes.length);
    heap.set(bytes, pointer);
    return pointer;
  }

  function wipeAndFree(pointer: number, size: number): void {
    heap.fill(0, pointer, pointer + size);
    module._free(pointer);
  }

  function readU32(pointer: number): number {
    return new DataView(heap.buffer, heap.byteOffset).getUint32(pointer, true);
  }

  function checkKey(vaultKey: Uint8Array): void {
    if (vaultKey.length !== VAULT_KEY_LENGTH) {
      throw new PqsbError('PARAM', 'vault key must be 32 bytes');
    }
  }

  function selftest(): void {
    const status = module._pqsb_selftest();
    if (status !== 0) {
      fail(status, 'pqsb_selftest');
    }
  }

  function vaultScriptPubKey(vaultKey: Uint8Array, level: number, network: PqsbNetwork): Uint8Array {
    checkKey(vaultKey);
    const key = copyIn(vaultKey);
    const out = allocate(SCRIPT_PUBKEY_LENGTH);
    try {
      const status = module._pqsb_vault_script_pubkey(key, level, networkId(network), out);
      if (status !== 0) {
        fail(status, 'pqsb_vault_script_pubkey');
      }
      return heap.slice(out, out + SCRIPT_PUBKEY_LENGTH);
    } finally {
      wipeAndFree(key, VAULT_KEY_LENGTH);
      module._free(out);
    }
  }

  function estimateSpendWeight(level: number, outputs: readonly PqsbOutput[]): number {
    const serialized = serializeOutputs(outputs);
    const pointer = copyIn(serialized);
    const weight = allocate(4);
    try {
      const status = module._pqsb_estimate_spend(level, pointer, serialized.length, weight);
      if (status !== 0) {
        fail(status, 'pqsb_estimate_spend');
      }
      return readU32(weight);
    } finally {
      module._free(pointer);
      module._free(weight);
    }
  }

  function spendBegin(request: SpendRequest): void {
    checkKey(request.vaultKey);
    const serialized = serializeOutputs(request.outputs);
    const key = copyIn(request.vaultKey);
    const funding = copyIn(request.fundingTx);
    const outputs = copyIn(serialized);
    try {
      const status = module._pqsb_spend_begin(
        key,
        request.level,
        networkId(request.network),
        funding,
        request.fundingTx.length,
        request.vout,
        outputs,
        serialized.length,
        request.maxFee,
      );
      if (status !== 0) {
        fail(status, 'pqsb_spend_begin');
      }
    } finally {
      wipeAndFree(key, VAULT_KEY_LENGTH);
      module._free(funding);
      module._free(outputs);
    }
  }

  /** True when a spend was found and verified by the core. */
  function spendSearch(count: number): boolean {
    const status = module._pqsb_spend_search(count);
    if (status < 0) {
      fail(status, 'pqsb_spend_search');
    }
    return status === 1;
  }

  function spendCheck(counter: bigint): CheckOutcome {
    const status = module._pqsb_spend_check(counter);
    if (status < 0) {
      fail(status, 'pqsb_spend_check');
    }
    if (status === 1) {
      return 'found';
    }
    if (status === GPU_MISMATCH) {
      return 'gpu-mismatch';
    }
    return 'rejected';
  }

  function spendTries(): bigint {
    return module._pqsb_spend_tries();
  }

  function spendResult(): SpendResult {
    const tx = allocate(TX_CAPACITY);
    const length = allocate(4);
    const txid = allocate(TXID_LENGTH);
    const weight = allocate(4);
    try {
      const status = module._pqsb_spend_result(tx, TX_CAPACITY, length, txid, weight);
      if (status !== 0) {
        fail(status, 'pqsb_spend_result');
      }
      return {
        tx: heap.slice(tx, tx + readU32(length)),
        txid: toHex(heap.subarray(txid, txid + TXID_LENGTH)),
        weight: readU32(weight),
      };
    } finally {
      module._free(tx);
      module._free(length);
      module._free(txid);
      module._free(weight);
    }
  }

  function spendEnd(): void {
    module._pqsb_spend_end();
  }

  /**
   * The job stays in the WASM heap: the caller uploads `view` to the GPU
   * and releases it, so the nonce key and the table never become a
   * JavaScript object of their own.
   */
  function gpuJob(): GpuJobLease {
    const size = 4 * GPU_LAYOUT.jobWords;
    const pointer = allocate(size);
    const status = module._pqsb_spend_gpu_job(pointer, GPU_LAYOUT.jobWords);
    if (status !== 0) {
      wipeAndFree(pointer, size);
      fail(status, 'pqsb_spend_gpu_job');
    }
    let released = false;
    function release(): void {
      if (!released) {
        released = true;
        wipeAndFree(pointer, size);
      }
    }
    let shape: KernelShape;
    try {
      shape = shapeOfJob(new Uint32Array(heap.buffer, heap.byteOffset + pointer, GPU_LAYOUT.jobWords));
    } catch (error: unknown) {
      release();
      throw error;
    }
    return { view: heap.subarray(pointer, pointer + size), shape, release };
  }

  function copyWords(words: Uint32Array): number {
    return copyIn(new Uint8Array(words.buffer, words.byteOffset, words.byteLength));
  }

  /** True when the kernel's probe records equal the core's own values. */
  function gpuProbe(counter: bigint, count: number, records: Uint32Array): boolean {
    const pointer = copyWords(records);
    try {
      const status = module._pqsb_spend_gpu_probe(counter, count, pointer);
      if (status !== 0 && ERROR_CODES[status] !== 'GPU_FAULT') {
        fail(status, 'pqsb_spend_gpu_probe');
      }
      return status === 0;
    } finally {
      wipeAndFree(pointer, records.byteLength);
    }
  }

  /** `outputs`: those of the spend to search next, so the self-test job has its shape. */
  function gpuSelftestBegin(outputs: readonly PqsbOutput[]): void {
    const serialized = serializeOutputs(outputs);
    const pointer = copyIn(serialized);
    try {
      const status = module._pqsb_gpu_selftest_begin(pointer, serialized.length);
      if (status !== 0) {
        fail(status, 'pqsb_gpu_selftest_begin');
      }
    } finally {
      module._free(pointer);
    }
  }

  /** True when `hits` (pairs of high, low words) is exactly the expected set. */
  function gpuSelftestExpect(start: bigint, count: number, hits: Uint32Array): boolean {
    const pointer = copyWords(hits);
    try {
      const status = module._pqsb_gpu_selftest_expect(start, count, pointer, hits.length / 2);
      if (status !== 0 && ERROR_CODES[status] !== 'GPU_FAULT') {
        fail(status, 'pqsb_gpu_selftest_expect');
      }
      return status === 0;
    } finally {
      module._free(pointer);
    }
  }

  return {
    selftest,
    vaultScriptPubKey,
    estimateSpendWeight,
    spendBegin,
    spendSearch,
    spendCheck,
    spendTries,
    spendResult,
    spendEnd,
    gpuJob,
    gpuProbe,
    gpuSelftestBegin,
    gpuSelftestExpect,
  };
}
