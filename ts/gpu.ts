/// <reference types="@webgpu/types" />
/**
 * WebGPU side of the position-1 filter (SPEC.md 7): one device, one shader
 * module, three entry points (search, probe, kat) over the same buffers.
 *
 * Nothing here is trusted. Hits are proposals for the core to re-check,
 * and the probe and self-test outputs are compared by the core.
 *
 * Several searches may be in flight at once, so the GPU keeps working while
 * a result travels back. The queue runs them in submission order: each
 * submit carries its own start counter, clears the hit list, runs, and
 * copies the list to its own read-back buffer before the next one starts.
 */
import type { KernelShape } from './kernel.ts';
import { GPU_DISPATCH, GPU_LAYOUT, KAT_SHA256_ABC, kernelSource, shapeKey } from './kernel.ts';
import { PqsbError } from './messages.ts';

export interface SearchOutcome {
  /** Hits the kernel counted; above the list capacity some were dropped. */
  reported: number;
  /** Proposed counters, ascending. */
  counters: bigint[];
}

export type GpuFilter = Awaited<ReturnType<typeof createGpuFilter>>;

const HITS_WORDS = 1 + 2 * GPU_DISPATCH.maxHits;
const DUMP_WORDS = GPU_LAYOUT.probeMax * GPU_LAYOUT.probeWords;
const JOB_BYTES = 4 * GPU_LAYOUT.jobWords;
const WORD_MASK = 0xffffffffn;

function unavailable(reason: string): PqsbError {
  return new PqsbError('GPU_UNAVAILABLE', reason);
}

function faulty(reason: string): PqsbError {
  return new PqsbError('GPU_FAULT', reason);
}

function compareCounters(a: bigint, b: bigint): number {
  if (a < b) {
    return -1;
  }
  if (a > b) {
    return 1;
  }
  return 0;
}

/** Counters as (high word, low word) pairs, the form the core takes. */
export function counterPairs(counters: readonly bigint[]): Uint32Array {
  const pairs = new Uint32Array(2 * counters.length);
  counters.forEach((counter, i) => {
    pairs[2 * i] = Number(counter >> 32n);
    pairs[2 * i + 1] = Number(counter & WORD_MASK);
  });
  return pairs;
}

/** A filter runs jobs of one shape; `shape` is the key of the one it was built for. */
export async function createGpuFilter(gpu: GPU, shape: KernelShape) {
  const adapter = await gpu.requestAdapter({ powerPreference: 'high-performance' });
  if (!adapter) {
    throw unavailable('no WebGPU adapter');
  }
  const device = await adapter.requestDevice();
  let lost: string | null = null;
  void device.lost.then((info) => {
    lost = `WebGPU device lost: ${info.message}`;
  });

  const module = device.createShaderModule({ code: kernelSource(shape) });
  const compilation = await module.getCompilationInfo();
  const errors = compilation.messages.filter((message) => message.type === 'error');
  if (errors.length > 0) {
    device.destroy();
    throw unavailable(`kernel does not compile: ${errors[0].message}`);
  }

  const bindLayout = device.createBindGroupLayout({
    entries: [
      { binding: 0, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'uniform' } },
      { binding: 1, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'read-only-storage' } },
      { binding: 2, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
      { binding: 3, visibility: GPUShaderStage.COMPUTE, buffer: { type: 'storage' } },
    ],
  });
  const layout = device.createPipelineLayout({ bindGroupLayouts: [bindLayout] });

  function pipeline(entryPoint: string): Promise<GPUComputePipeline> {
    return device.createComputePipelineAsync({ layout, compute: { module, entryPoint } });
  }

  const [searchPipeline, probePipeline, katPipeline] = await Promise.all([
    pipeline('search'),
    pipeline('probe'),
    pipeline('kat'),
  ]);

  const dispatchBuffer = device.createBuffer({ size: 16, usage: GPUBufferUsage.UNIFORM | GPUBufferUsage.COPY_DST });
  const jobBuffer = device.createBuffer({ size: JOB_BYTES, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_DST });
  const hitsBuffer = device.createBuffer({
    size: 4 * HITS_WORDS,
    usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC | GPUBufferUsage.COPY_DST,
  });
  const dumpBuffer = device.createBuffer({ size: 4 * DUMP_WORDS, usage: GPUBufferUsage.STORAGE | GPUBufferUsage.COPY_SRC });
  const dumpRead = device.createBuffer({ size: 4 * DUMP_WORDS, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
  /* Read-back buffers of the hit list: one per search in flight, reused. */
  const hitReaders: GPUBuffer[] = [];
  const idleHitReaders: GPUBuffer[] = [];

  function borrowHitReader(): GPUBuffer {
    const idle = idleHitReaders.pop();
    if (idle !== undefined) {
      return idle;
    }
    const created = device.createBuffer({ size: 4 * HITS_WORDS, usage: GPUBufferUsage.MAP_READ | GPUBufferUsage.COPY_DST });
    hitReaders.push(created);
    return created;
  }

  const bindGroup = device.createBindGroup({
    layout: bindLayout,
    entries: [
      { binding: 0, resource: { buffer: dispatchBuffer } },
      { binding: 1, resource: { buffer: jobBuffer } },
      { binding: 2, resource: { buffer: hitsBuffer } },
      { binding: 3, resource: { buffer: dumpBuffer } },
    ],
  });

  /** Runs one entry point from `start` over columns x rows workgroups and copies `source` back; any GPU error is a fault. */
  async function run(
    entry: GPUComputePipeline,
    start: bigint,
    columns: number,
    rows: number,
    source: GPUBuffer,
    target: GPUBuffer,
    words: number,
  ): Promise<Uint32Array> {
    if (lost !== null) {
      throw faulty(lost);
    }
    device.pushErrorScope('validation');
    device.pushErrorScope('out-of-memory');
    device.queue.writeBuffer(dispatchBuffer, 0, new Uint32Array([Number(start >> 32n), Number(start & WORD_MASK), 0, 0]));
    const encoder = device.createCommandEncoder();
    const pass = encoder.beginComputePass();
    pass.setPipeline(entry);
    pass.setBindGroup(0, bindGroup);
    pass.dispatchWorkgroups(columns, rows);
    pass.end();
    encoder.copyBufferToBuffer(source, 0, target, 0, 4 * words);
    device.queue.submit([encoder.finish()]);
    /* Both scopes are popped before any await, so runs in flight never mix theirs. */
    const scopes = [device.popErrorScope(), device.popErrorScope()];
    const [memoryError, validationError] = await Promise.all(scopes);
    if (memoryError !== null || validationError !== null) {
      throw faulty(`WebGPU error: ${(memoryError ?? validationError)?.message}`);
    }
    await target.mapAsync(GPUMapMode.READ, 0, 4 * words);
    const out = new Uint32Array(target.getMappedRange(0, 4 * words).slice(0));
    target.unmap();
    return out;
  }

  /** `view` is the job inside the WASM heap; it is copied straight to the GPU queue. */
  function uploadJob(view: Uint8Array<ArrayBuffer>): void {
    if (view.length !== JOB_BYTES) {
      throw new PqsbError('INTERNAL', 'GPU job size mismatch');
    }
    device.queue.writeBuffer(jobBuffer, 0, view, 0, JOB_BYTES);
  }

  /** Overwrites the nonce key and the secret table held by the GPU. */
  function clearJob(): void {
    device.queue.writeBuffer(jobBuffer, 0, new Uint8Array(JOB_BYTES));
  }

  /** SHA-256("abc") computed by the kernel's compression function. */
  async function knownAnswer(): Promise<boolean> {
    const words = await run(katPipeline, 0n, 1, 1, dumpBuffer, dumpRead, 8);
    return KAT_SHA256_ABC.every((word, i) => words[i] === word);
  }

  /** Probe records of `count` counters from `start` (src/gpujob.h). */
  function probe(start: bigint, count: number): Promise<Uint32Array> {
    return run(probePipeline, start, count, 1, dumpBuffer, dumpRead, count * GPU_LAYOUT.probeWords);
  }

  /** Filters `groups` * 1,024 counters from `start`. May be called while others are in flight. */
  async function search(start: bigint, groups: number): Promise<SearchOutcome> {
    const reader = borrowHitReader();
    let words: Uint32Array;
    try {
      device.queue.writeBuffer(hitsBuffer, 0, new Uint32Array(1));
      words = await run(searchPipeline, start, GPU_DISPATCH.rowGroups, groups, hitsBuffer, reader, HITS_WORDS);
    } finally {
      idleHitReaders.push(reader);
    }
    const reported = words[0];
    const listed = Math.min(reported, GPU_DISPATCH.maxHits);
    const counters: bigint[] = [];
    for (let i = 0; i < listed; i += 1) {
      counters.push((BigInt(words[1 + 2 * i]) << 32n) | BigInt(words[2 + 2 * i]));
    }
    counters.sort(compareCounters);
    return { reported, counters };
  }

  async function destroy(): Promise<void> {
    if (lost === null) {
      clearJob();
      await device.queue.onSubmittedWorkDone();
    }
    for (const buffer of [dispatchBuffer, jobBuffer, hitsBuffer, dumpBuffer, dumpRead, ...hitReaders]) {
      buffer.destroy();
    }
    device.destroy();
  }

  return { uploadJob, clearJob, knownAnswer, probe, search, destroy, adapterInfo: adapter.info, shape: shapeKey(shape) };
}
