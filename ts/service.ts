/// <reference types="@webgpu/types" />
/**
 * The pqsb service: it answers the requests of SPEC.md 0.2 with the WASM
 * core and, when asked, the GPU filter. It is transport-agnostic; worker.ts
 * binds it to a Web Worker.
 *
 * Trust: the core decides everything. The GPU only proposes counters, and
 * every one of its outputs is checked by the core:
 *   - before each GPU search: a SHA-256 known answer, the exact hit list of
 *     a self-test job of the same shape (so the same kernel source), and
 *     probe records of both jobs;
 *   - during the search: every proposed counter must match position 1, and
 *     the number of proposals must be plausible for the tries made.
 * Any disagreement ends the GPU search with GPU_FAULT; the caller may then
 * restart on the CPU.
 */
import type { PqsbCore, PqsbModule } from './core.ts';
import { createCore } from './core.ts';
import type { GpuFilter, SearchOutcome } from './gpu.ts';
import { counterPairs, createGpuFilter } from './gpu.ts';
import type { KernelShape } from './kernel.ts';
import { GPU_DISPATCH, GPU_LAYOUT, shapeKey } from './kernel.ts';
import type {
  PqsbBackend,
  PqsbOutput,
  PqsbProgress,
  PqsbRequest,
  PqsbResponse,
  PqsbResult,
  SelftestResult,
  SpendVaultPayload,
  SpendVaultResult,
} from './messages.ts';
import { PqsbError, samplePayment, vsizeOf } from './messages.ts';

export interface ServiceDeps {
  loadModule(): Promise<PqsbModule>;
  /** `navigator.gpu`, when the platform has WebGPU. */
  gpu?: GPU;
  /** Test seam: replaces the GPU filter factory. */
  createFilter?(gpu: GPU, shape: KernelShape): Promise<GpuFilter>;
}

export type PqsbService = ReturnType<typeof createService>;

type Emit = (response: PqsbResponse) => void;

/** One GPU dispatch whose result has not been processed yet. */
interface Flight {
  start: bigint;
  groups: number;
  outcome: Promise<SearchOutcome>;
}

/**
 * Milliseconds for timing and progress. `performance` is not a global in
 * every runtime the service runs in (Bare has none), so it falls back to
 * the wall clock.
 */
function nowMs(): number {
  if (typeof globalThis.performance?.now === 'function') {
    return globalThis.performance.now();
  }
  return Date.now();
}

const PROBE_BASE = 0x8000000000000000n;
const SELFTEST_GROUPS = 4;
const SELFTEST_COUNTERS = SELFTEST_GROUPS * GPU_DISPATCH.countersPerGroup;
const INITIAL_GROUPS = 16;
/** GPU work per dispatch. It also bounds how long a cancel waits: depth x this. */
const TARGET_DISPATCH_MS = 100;
/** Dispatches in flight, so the GPU is never idle while a result travels back. */
const PIPELINE_DEPTH = 2;
/** A dispatch grows at most this much per step, so one noisy timing cannot overshoot. */
const MAX_GROWTH = 4;
/** Expected hits per dispatch stay below this share of the hit list. */
const HIT_LIST_SHARE = 8;
const TARGET_CPU_BATCH_MS = 40;
const INITIAL_CPU_BATCH = 1024;
const MAX_CPU_BATCH = 1 << 20;
const PROGRESS_INTERVAL_MS = 500;
const REPROBE_INTERVAL_MS = 30000;
const STARVATION_MIN_EXPECTED = 40;
const STARVATION_RATIO = 4;
const COUNTERS_PER_GROUP = BigInt(GPU_DISPATCH.countersPerGroup);

/** log2 of the chance that one nonce matches position 1 (SPEC.md 6.2). */
function position1Log2(level: number): number {
  return Math.log2(GPU_LAYOUT.intervals) - 17 - (level - 64);
}

function pause(): Promise<void> {
  return new Promise((resolve) => {
    setTimeout(resolve, 0);
  });
}

function describe(error: unknown): { code: PqsbError['code']; message: string } {
  if (error instanceof PqsbError) {
    return { code: error.code, message: error.message };
  }
  if (error instanceof Error) {
    return { code: 'INTERNAL', message: error.message };
  }
  return { code: 'INTERNAL', message: String(error) };
}

export function createService(deps: ServiceDeps) {
  let core: PqsbCore | null = null;
  let filter: GpuFilter | null = null;
  let filterFailure: string | null = null;
  let busy = false;
  let cancelRequested = false;
  /** The core holds one session: a self-test in progress ends before the next one or a spend starts. */
  let selftestDone: Promise<void> = Promise.resolve();

  async function ready(): Promise<PqsbCore> {
    if (core === null) {
      const loaded = createCore(await deps.loadModule());
      loaded.selftest();
      core = loaded;
    }
    return core;
  }

  /**
   * The GPU filter for jobs of this shape. One is kept: a spend of another
   * shape replaces it, which costs a kernel compilation. Throws
   * GPU_UNAVAILABLE when the platform cannot run it, and from then on.
   */
  async function filterFor(shape: KernelShape): Promise<GpuFilter> {
    if (filterFailure !== null) {
      throw new PqsbError('GPU_UNAVAILABLE', filterFailure);
    }
    if (filter !== null && filter.shape === shapeKey(shape)) {
      return filter;
    }
    if (deps.gpu === undefined) {
      filterFailure = 'WebGPU is not available';
      throw new PqsbError('GPU_UNAVAILABLE', filterFailure);
    }
    const replaced = filter;
    filter = null;
    if (replaced !== null) {
      await replaced.destroy().catch(() => undefined);
    }
    try {
      const create = deps.createFilter ?? createGpuFilter;
      filter = await create(deps.gpu, shape);
    } catch (error: unknown) {
      filterFailure = describe(error).message;
      throw new PqsbError('GPU_UNAVAILABLE', filterFailure);
    }
    return filter;
  }

  /** Drops a GPU that failed a check, so it is not used again in this worker. */
  async function retireFilter(reason: string): Promise<void> {
    const retired = filter;
    filter = null;
    filterFailure = reason;
    if (retired !== null) {
      await retired.destroy().catch(() => undefined);
    }
  }

  /** Uploads the session's job. Its shape must be the one the filter was built and tested for. */
  function uploadJob(active: PqsbCore, gpu: GpuFilter): void {
    const lease = active.gpuJob();
    try {
      if (shapeKey(lease.shape) !== gpu.shape) {
        throw new PqsbError('INTERNAL', 'GPU job shape differs from the tested kernel');
      }
      gpu.uploadJob(lease.view);
    } finally {
      lease.release();
    }
  }

  async function probeJob(active: PqsbCore, gpu: GpuFilter): Promise<void> {
    const records = await gpu.probe(PROBE_BASE, GPU_LAYOUT.probeMax);
    if (!active.gpuProbe(PROBE_BASE, GPU_LAYOUT.probeMax, records)) {
      throw new PqsbError('GPU_FAULT', 'GPU probe does not match the core');
    }
  }

  /**
   * SPEC.md 0.1: run before every GPU search, on the device and the kernel
   * that will search. The self-test job is built for `outputs`, so it has
   * the shape of the spend's job. Returns the tested filter.
   */
  async function selfcheckGpu(active: PqsbCore, outputs: readonly PqsbOutput[]): Promise<GpuFilter> {
    active.gpuSelftestBegin(outputs);
    try {
      const lease = active.gpuJob();
      let gpu: GpuFilter;
      try {
        gpu = await filterFor(lease.shape);
        gpu.uploadJob(lease.view);
      } finally {
        lease.release();
      }
      try {
        if (!(await gpu.knownAnswer())) {
          throw new PqsbError('GPU_FAULT', 'GPU SHA-256 known answer failed');
        }
        await probeJob(active, gpu);
        const outcome = await gpu.search(0n, SELFTEST_GROUPS);
        const complete = outcome.reported === outcome.counters.length;
        if (!complete || !active.gpuSelftestExpect(0n, SELFTEST_COUNTERS, counterPairs(outcome.counters))) {
          throw new PqsbError('GPU_FAULT', 'GPU self-test hit list does not match the core');
        }
      } finally {
        gpu.clearJob();
      }
      return gpu;
    } finally {
      active.spendEnd();
    }
  }

  function progress(emit: Emit, id: number, tries: bigint, startedAt: number, backend: PqsbBackend): void {
    const elapsedMs = nowMs() - startedAt;
    const event: PqsbProgress = {
      tries,
      ratePerSec: Math.round((Number(tries) * 1000) / Math.max(elapsedMs, 1)),
      elapsedMs: Math.round(elapsedMs),
      backend,
    };
    emit({ v: 1, id, progress: event });
  }

  function finish(active: PqsbCore, tries: bigint, backend: PqsbBackend): SpendVaultResult {
    const spend = active.spendResult();
    return { tx: spend.tx, txid: spend.txid, weight: spend.weight, vsize: vsizeOf(spend.weight), tries, backend };
  }

  function throwIfCancelled(): void {
    if (cancelRequested) {
      throw new PqsbError('CANCELLED', 'spend cancelled');
    }
  }

  async function searchGpu(
    active: PqsbCore,
    gpu: GpuFilter,
    level: number,
    emit: Emit,
    id: number,
  ): Promise<SpendVaultResult> {
    const startedAt = nowMs();
    const hitChance = 2 ** position1Log2(level);
    const inFlight: Flight[] = [];
    /* Dispatches are processed in counter order, so the first accepted spend is the one released. */
    let submitFrom = 0n;
    let processed = 0n;
    let groups = INITIAL_GROUPS;
    let groupLimit = Math.min(
      GPU_DISPATCH.maxGroups,
      Math.max(1, Math.floor(GPU_DISPATCH.maxHits / HIT_LIST_SHARE / (hitChance * GPU_DISPATCH.countersPerGroup))),
    );
    let candidates = 0;
    let lastCompletion = startedAt;
    let lastProgress = startedAt;
    let lastProbe = startedAt;

    function launch(): void {
      while (inFlight.length < PIPELINE_DEPTH) {
        const size = Math.min(groups, groupLimit);
        const outcome = gpu.search(submitFrom, size);
        /* A flight abandoned after a hit or an error must not raise an unhandled rejection. */
        outcome.catch(() => undefined);
        inFlight.push({ start: submitFrom, groups: size, outcome });
        submitFrom += BigInt(size) * COUNTERS_PER_GROUP;
      }
    }

    async function settle(): Promise<void> {
      await Promise.allSettled(inFlight.map((flight) => flight.outcome));
      inFlight.length = 0;
    }

    uploadJob(active, gpu);
    await probeJob(active, gpu);

    try {
      for (; ;) {
        throwIfCancelled();
        launch();
        const flight = inFlight[0];
        const outcome = await flight.outcome;
        inFlight.shift();
        const now = nowMs();
        const size = BigInt(flight.groups) * COUNTERS_PER_GROUP;

        /* The hit list overflowed: drop the later flights and redo this range in smaller dispatches. */
        if (outcome.reported > outcome.counters.length) {
          if (flight.groups === 1) {
            throw new PqsbError('GPU_FAULT', 'GPU reports more hits than one group can hold');
          }
          await settle();
          groupLimit = flight.groups >> 1;
          submitFrom = flight.start;
          lastCompletion = nowMs();
          continue;
        }

        for (const counter of outcome.counters) {
          candidates += 1;
          const verdict = active.spendCheck(counter);
          if (verdict === 'found') {
            const tries = flight.start + size;
            progress(emit, id, tries, startedAt, 'webgpu');
            return finish(active, tries, 'webgpu');
          }
          if (verdict === 'gpu-mismatch') {
            throw new PqsbError('GPU_FAULT', 'GPU proposed a counter that does not match position 1');
          }
        }
        processed = flight.start + size;

        const expected = Number(processed) * hitChance;
        if (expected > STARVATION_MIN_EXPECTED && candidates * STARVATION_RATIO < expected) {
          throw new PqsbError('GPU_FAULT', 'GPU proposes far fewer counters than expected');
        }
        if (now - lastProbe > REPROBE_INTERVAL_MS) {
          await probeJob(active, gpu);
          lastProbe = now;
        }

        /*
         * With the pipeline full, results arrive one GPU dispatch apart, so
         * this interval is the time the GPU spent on a dispatch of this size.
         */
        const interval = Math.max(now - lastCompletion, 1);
        lastCompletion = now;
        const wanted = Math.round((flight.groups * TARGET_DISPATCH_MS) / interval);
        groups = Math.max(1, Math.min(wanted, flight.groups * MAX_GROWTH, groupLimit));

        if (now - lastProgress > PROGRESS_INTERVAL_MS) {
          progress(emit, id, processed, startedAt, 'webgpu');
          lastProgress = now;
        }
      }
    } finally {
      /* The GPU finishes what was submitted before the job is cleared and the session ends. */
      await settle();
    }
  }

  async function searchCpu(active: PqsbCore, emit: Emit, id: number): Promise<SpendVaultResult> {
    const startedAt = nowMs();
    let batch = INITIAL_CPU_BATCH;
    let lastProgress = startedAt;

    for (; ;) {
      throwIfCancelled();
      const batchAt = nowMs();
      const found = active.spendSearch(batch);
      const now = nowMs();
      if (found) {
        const tries = active.spendTries();
        progress(emit, id, tries, startedAt, 'wasm');
        return finish(active, tries, 'wasm');
      }
      if (now - batchAt < TARGET_CPU_BATCH_MS / 2 && batch < MAX_CPU_BATCH) {
        batch *= 2;
      } else if (now - batchAt > TARGET_CPU_BATCH_MS * 2 && batch > 1) {
        batch >>= 1;
      }
      if (now - lastProgress > PROGRESS_INTERVAL_MS) {
        progress(emit, id, active.spendTries(), startedAt, 'wasm');
        lastProgress = now;
      }
      /* Lets a cancel request be delivered between batches. */
      await pause();
    }
  }

  async function spendOnGpu(active: PqsbCore, payload: SpendVaultPayload, emit: Emit, id: number): Promise<SpendVaultResult> {
    try {
      const gpu = await selfcheckGpu(active, payload.outputs);
      active.spendBegin(payload);
      payload.vaultKey.fill(0);
      return await searchGpu(active, gpu, payload.level, emit, id);
    } catch (error: unknown) {
      if (error instanceof PqsbError && error.code === 'GPU_FAULT') {
        await retireFilter(error.message);
      }
      throw error;
    } finally {
      filter?.clearJob();
    }
  }

  async function spendVault(payload: SpendVaultPayload, emit: Emit, id: number): Promise<SpendVaultResult> {
    if (busy) {
      throw new PqsbError('BUSY', 'a spend is already running');
    }
    busy = true;
    cancelRequested = false;
    let active: PqsbCore | null = null;
    try {
      active = await ready();
      await selftestDone;
      if (payload.backend === 'webgpu') {
        return await spendOnGpu(active, payload, emit, id);
      }
      active.spendBegin(payload);
      payload.vaultKey.fill(0);
      return await searchCpu(active, emit, id);
    } finally {
      payload.vaultKey.fill(0);
      active?.spendEnd();
      busy = false;
    }
  }

  async function selftestGpu(active: PqsbCore, outputs: readonly PqsbOutput[]): Promise<SelftestResult> {
    /* A spend in progress is not disturbed: it tests the GPU itself. */
    if (busy) {
      return { ok: true, gpu: { available: filter !== null, reason: filterFailure ?? undefined } };
    }
    try {
      await selfcheckGpu(active, outputs);
    } catch (error: unknown) {
      const failure = describe(error);
      /* Outputs the core refuses are the caller's error, not the GPU's. */
      if (failure.code !== 'GPU_FAULT' && failure.code !== 'GPU_UNAVAILABLE') {
        throw error;
      }
      if (failure.code === 'GPU_FAULT') {
        await retireFilter(failure.message);
      }
      return { ok: true, gpu: { available: false, reason: failure.message } };
    }
    return { ok: true, gpu: { available: true } };
  }

  /**
   * Core self-test, then the GPU on the kernel for `outputs` (a single
   * payment when none are given).
   */
  async function selftest(outputs: readonly PqsbOutput[]): Promise<SelftestResult> {
    const active = await ready();
    const result = selftestDone.then(() => selftestGpu(active, outputs));
    selftestDone = result.then(
      () => undefined,
      () => undefined,
    );
    return result;
  }

  async function answer(request: PqsbRequest, emit: Emit): Promise<PqsbResult> {
    if (request.type === 'cancel') {
      cancelRequested = busy;
      return { cancelled: busy };
    }
    if (request.type === 'selftest') {
      return selftest(request.payload?.outputs ?? [samplePayment()]);
    }
    if (request.type === 'spendVault') {
      return spendVault(request.payload, emit, request.id);
    }
    const active = await ready();
    if (request.type === 'createVault') {
      const { vaultKey, level, network } = request.payload;
      try {
        return { scriptPubKey: active.vaultScriptPubKey(vaultKey, level, network) };
      } finally {
        vaultKey.fill(0);
      }
    }
    const weight = active.estimateSpendWeight(request.payload.level, request.payload.outputs);
    return { weight, vsize: vsizeOf(weight) };
  }

  /** Answers one request: exactly one result or error, after any progress events. */
  async function handle(request: PqsbRequest, emit: Emit): Promise<void> {
    try {
      const result = await answer(request, emit);
      emit({ v: 1, id: request.id, result });
    } catch (error: unknown) {
      emit({ v: 1, id: request.id, error: describe(error) });
    }
  }

  async function dispose(): Promise<void> {
    core?.spendEnd();
    if (filter !== null) {
      await retireFilter('disposed');
    }
  }

  return { handle, dispose };
}
