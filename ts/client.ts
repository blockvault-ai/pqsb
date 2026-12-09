/**
 * App-side client of the pqsb worker (SPEC.md 0.2). The app gives it a way
 * to spawn workers and calls four methods; it never sees scripts, nonces or
 * digests.
 *
 * Vault key: every method that takes `vaultKey` wipes the caller's array
 * before it returns. Derive the key again for the next call.
 *
 * Spend: the search starts on the GPU. If the GPU is missing or fails one
 * of the core's checks, the spend restarts from scratch on several CPU
 * workers, each with its own nonce key. The first verified spend is the
 * result; the other workers are terminated and whatever they hold is never
 * read. Exactly one signed transaction leaves this module per call.
 */
import { address, networks } from 'bitcoinjs-lib';

import type {
  CancelResult,
  CreateVaultResult,
  EstimateSpendResult,
  PqsbBackend,
  PqsbNetwork,
  PqsbOutput,
  PqsbProgress,
  PqsbRequest,
  PqsbResponse,
  PqsbResult,
  SelftestResult,
  SpendVaultResult,
} from './messages.ts';
import { PqsbError } from './messages.ts';

/** The part of a Web Worker the client uses. */
export interface PqsbPort {
  postMessage(message: PqsbRequest): void;
  onmessage: ((event: { data: PqsbResponse }) => void) | null;
  /** A worker that fails to load or throws: every pending request is rejected. */
  onerror?: ((event: unknown) => void) | null;
  terminate(): void;
}

export interface PqsbClientOptions {
  /** CPU workers used when the GPU cannot be used. 0 disables the fallback. */
  cpuWorkers?: number;
}

export interface VaultRequest {
  vaultKey: Uint8Array;
  level: number;
  network: PqsbNetwork;
}

export interface SpendRequest extends VaultRequest {
  fundingTx: Uint8Array;
  vout: number;
  outputs: PqsbOutput[];
  maxFee: bigint;
}

export interface VaultInfo {
  address: string;
  scriptPubKey: Uint8Array;
}

export type PqsbClient = ReturnType<typeof createPqsbClient>;

type ProgressListener = (progress: PqsbProgress) => void;

interface Pending {
  resolve(result: PqsbResult): void;
  reject(error: PqsbError): void;
  onProgress?: ProgressListener;
}

type WithoutEnvelope<T> = T extends unknown ? Omit<T, 'v' | 'id'> : never;

/** A request before the client adds the protocol version and the id. */
type RequestBody = WithoutEnvelope<PqsbRequest>;

const DEFAULT_CPU_WORKERS = 4;

const BITCOIN_NETWORKS = {
  mainnet: networks.bitcoin,
  testnet: networks.testnet,
  regtest: networks.regtest,
} as const;

/** One worker with request/response matching by id. */
function openChannel(port: PqsbPort) {
  const pending = new Map<number, Pending>();
  let nextId = 1;

  function onMessage(event: { data: PqsbResponse }): void {
    const response = event.data;
    const entry = pending.get(response.id);
    if (entry === undefined) {
      return;
    }
    if ('progress' in response) {
      entry.onProgress?.(response.progress);
      return;
    }
    pending.delete(response.id);
    if ('error' in response) {
      entry.reject(new PqsbError(response.error.code, response.error.message));
      return;
    }
    entry.resolve(response.result);
  }

  function onError(): void {
    for (const entry of pending.values()) {
      entry.reject(new PqsbError('INTERNAL', 'worker failed'));
    }
    pending.clear();
  }

  port.onmessage = onMessage;
  port.onerror = onError;

  function request(body: RequestBody, onProgress?: ProgressListener): Promise<PqsbResult> {
    const id = nextId;
    nextId += 1;
    return new Promise((resolve, reject) => {
      pending.set(id, { resolve, reject, onProgress });
      port.postMessage({ v: 1, id, ...body } as PqsbRequest);
    });
  }

  function close(): void {
    port.onmessage = null;
    port.onerror = null;
    port.terminate();
    for (const entry of pending.values()) {
      entry.reject(new PqsbError('CANCELLED', 'worker terminated'));
    }
    pending.clear();
  }

  return { request, close };
}

type Channel = ReturnType<typeof openChannel>;

function isGpuFailure(error: unknown): boolean {
  return error instanceof PqsbError && (error.code === 'GPU_UNAVAILABLE' || error.code === 'GPU_FAULT');
}

export function createPqsbClient(spawn: () => PqsbPort, options: PqsbClientOptions = {}) {
  const cpuWorkers = options.cpuWorkers ?? DEFAULT_CPU_WORKERS;
  const racing = new Set<Channel>();
  let primary: Channel | null = null;

  function main(): Channel {
    if (primary === null) {
      primary = openChannel(spawn());
    }
    return primary;
  }

  /** Sends one spend request with its own copy of the key, wiped once posted. */
  function requestSpend(
    channel: Channel,
    spend: SpendRequest,
    backend: PqsbBackend,
    onProgress: ProgressListener,
  ): Promise<SpendVaultResult> {
    const vaultKey = spend.vaultKey.slice();
    const sent = channel.request(
      {
        type: 'spendVault',
        payload: {
          vaultKey,
          level: spend.level,
          network: spend.network,
          fundingTx: spend.fundingTx,
          vout: spend.vout,
          outputs: spend.outputs,
          maxFee: spend.maxFee,
          backend,
        },
      },
      onProgress,
    );
    vaultKey.fill(0);
    return sent as Promise<SpendVaultResult>;
  }

  /** N independent CPU searches; the first verified spend wins. */
  async function raceOnCpu(spend: SpendRequest, onProgress?: ProgressListener): Promise<SpendVaultResult> {
    const latest = new Map<Channel, PqsbProgress>();

    function report(channel: Channel, progress: PqsbProgress): void {
      latest.set(channel, progress);
      let tries = 0n;
      let ratePerSec = 0;
      for (const entry of latest.values()) {
        tries += entry.tries;
        ratePerSec += entry.ratePerSec;
      }
      onProgress?.({ tries, ratePerSec, elapsedMs: progress.elapsedMs, backend: 'wasm' });
    }

    const attempts: Promise<SpendVaultResult>[] = [];
    for (let i = 0; i < cpuWorkers; i += 1) {
      const channel = openChannel(spawn());
      racing.add(channel);
      attempts.push(requestSpend(channel, spend, 'wasm', (progress) => report(channel, progress)));
    }
    try {
      return await Promise.any(attempts);
    } catch (error: unknown) {
      if (error instanceof AggregateError && error.errors[0] instanceof PqsbError) {
        throw error.errors[0];
      }
      throw error;
    } finally {
      for (const channel of racing) {
        channel.close();
      }
      racing.clear();
    }
  }

  /**
   * Tests the core and the GPU. Pass the outputs of the spend being prepared
   * (for example when its confirmation screen opens): the GPU kernel for
   * them is compiled now, which takes seconds, and the spend starts at once.
   */
  async function selftest(outputs?: PqsbOutput[]): Promise<SelftestResult> {
    return (await main().request({ type: 'selftest', payload: { outputs } })) as SelftestResult;
  }

  async function createVault(vault: VaultRequest): Promise<VaultInfo> {
    try {
      const vaultKey = vault.vaultKey.slice();
      const sent = main().request({
        type: 'createVault',
        payload: { vaultKey, level: vault.level, network: vault.network },
      });
      vaultKey.fill(0);
      const { scriptPubKey } = (await sent) as CreateVaultResult;
      return { scriptPubKey, address: address.fromOutputScript(scriptPubKey, BITCOIN_NETWORKS[vault.network]) };
    } finally {
      vault.vaultKey.fill(0);
    }
  }

  async function estimateSpend(level: number, outputs: PqsbOutput[]): Promise<EstimateSpendResult> {
    return (await main().request({ type: 'estimateSpend', payload: { level, outputs } })) as EstimateSpendResult;
  }

  /**
   * Signs the one spend of a vault. Persist the result before broadcasting
   * it, and never call this again for the same vault (SPEC.md 9).
   */
  async function spendVault(spend: SpendRequest, onProgress?: ProgressListener): Promise<SpendVaultResult> {
    function forward(progress: PqsbProgress): void {
      onProgress?.(progress);
    }
    try {
      try {
        return await requestSpend(main(), spend, 'webgpu', forward);
      } catch (error: unknown) {
        if (!isGpuFailure(error) || cpuWorkers < 1) {
          throw error;
        }
      }
      return await raceOnCpu(spend, onProgress);
    } finally {
      spend.vaultKey.fill(0);
    }
  }

  /** Stops the running spend, if any. Its promise rejects with CANCELLED. */
  async function cancel(): Promise<boolean> {
    const stopped = racing.size > 0;
    for (const channel of racing) {
      channel.close();
    }
    racing.clear();
    if (primary === null) {
      return stopped;
    }
    const { cancelled } = (await primary.request({ type: 'cancel' })) as CancelResult;
    return cancelled || stopped;
  }

  /** Terminates every worker. Their memory, secrets included, is released. */
  function dispose(): void {
    for (const channel of racing) {
      channel.close();
    }
    racing.clear();
    primary?.close();
    primary = null;
  }

  return { selftest, createVault, estimateSpend, spendVault, cancel, dispose };
}
