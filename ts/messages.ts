/**
 * Messages between the app and the pqsb worker (SPEC.md 0.2), version 1.
 * The only secret that crosses is `vaultKey`. Progress events never carry
 * a secret or a nonce.
 */

export const PROTOCOL_VERSION = 1;

export type PqsbNetwork = 'mainnet' | 'testnet' | 'regtest';
export type PqsbBackend = 'webgpu' | 'wasm';

export type PqsbErrorCode =
  | 'INTERNAL'
  | 'SELFTEST'
  | 'PARAM'
  | 'VERIFY'
  | 'STATE'
  | 'LEVEL'
  | 'OUTPUT'
  | 'FEE'
  | 'RANDOM'
  | 'FUNDING'
  | 'GPU_UNAVAILABLE'
  | 'GPU_FAULT'
  | 'CANCELLED'
  | 'BUSY';

export class PqsbError extends Error {
  code: PqsbErrorCode;

  constructor(code: PqsbErrorCode, message: string) {
    super(message);
    this.name = 'PqsbError';
    this.code = code;
  }
}

export interface PqsbOutput {
  scriptPubKey: Uint8Array;
  value: bigint;
}

/**
 * A P2WPKH-sized output: the commonest spend, a single payment. Its sizes
 * stand in for a spend's outputs when the GPU is tested before they are known.
 */
export function samplePayment(): PqsbOutput {
  const scriptPubKey = new Uint8Array(22);
  scriptPubKey[1] = 0x14;
  return { scriptPubKey, value: 1000n };
}

export interface SelftestPayload {
  /**
   * Outputs of the spend the user is preparing. The GPU kernel for their
   * sizes is compiled and tested now, so the spend does not wait for it.
   */
  outputs?: PqsbOutput[];
}

export interface CreateVaultPayload {
  vaultKey: Uint8Array;
  level: number;
  network: PqsbNetwork;
}

export interface EstimateSpendPayload {
  level: number;
  outputs: PqsbOutput[];
}

export interface SpendVaultPayload {
  vaultKey: Uint8Array;
  level: number;
  network: PqsbNetwork;
  /** Raw transaction that funded the vault; the core reads txid and value from it. */
  fundingTx: Uint8Array;
  vout: number;
  outputs: PqsbOutput[];
  maxFee: bigint;
  backend: PqsbBackend;
}

export type PqsbRequest =
  | { v: 1; id: number; type: 'selftest'; payload?: SelftestPayload }
  | { v: 1; id: number; type: 'createVault'; payload: CreateVaultPayload }
  | { v: 1; id: number; type: 'estimateSpend'; payload: EstimateSpendPayload }
  | { v: 1; id: number; type: 'spendVault'; payload: SpendVaultPayload }
  | { v: 1; id: number; type: 'cancel' };

export interface SelftestResult {
  ok: true;
  gpu: { available: boolean; reason?: string };
}

export interface CreateVaultResult {
  scriptPubKey: Uint8Array;
}

export interface EstimateSpendResult {
  weight: number;
  vsize: number;
}

export interface SpendVaultResult {
  tx: Uint8Array;
  txid: string;
  weight: number;
  vsize: number;
  tries: bigint;
  backend: PqsbBackend;
}

export interface CancelResult {
  cancelled: boolean;
}

export type PqsbResult = SelftestResult | CreateVaultResult | EstimateSpendResult | SpendVaultResult | CancelResult;

export interface PqsbProgress {
  tries: bigint;
  ratePerSec: number;
  elapsedMs: number;
  backend: PqsbBackend;
}

export type PqsbResponse =
  | { v: 1; id: number; result: PqsbResult }
  | { v: 1; id: number; error: { code: PqsbErrorCode; message: string } }
  | { v: 1; id: number; progress: PqsbProgress };

export function vsizeOf(weight: number): number {
  return Math.ceil(weight / 4);
}
