/**
 * Node entry: a client whose workers are worker_threads running the WASM
 * core on the CPU. For a GPU under Node (Dawn's `webgpu` package), build the
 * client with inline.ts and loadPqsbModule instead.
 */
import { Worker } from 'node:worker_threads';

import type { PqsbClient, PqsbClientOptions, PqsbPort } from './client.ts';
import { createPqsbClient } from './client.ts';

export { loadPqsbModule } from './node-wasm.ts';

/** Source (tests, tools) or compiled package. */
const WORKER_FILE = import.meta.url.endsWith('.ts') ? './node-worker.ts' : './node-worker.js';
const WORKER_URL = new URL(WORKER_FILE, import.meta.url);

/** One worker thread behind the PqsbPort interface. */
export function nodeWorkerPort(): PqsbPort {
  const worker = new Worker(WORKER_URL);
  const port: PqsbPort = {
    onmessage: null,
    onerror: null,
    postMessage(message) {
      worker.postMessage(message);
    },
    terminate() {
      void worker.terminate();
    },
  };
  worker.on('message', (data) => port.onmessage?.({ data }));
  worker.on('error', (error) => port.onerror?.(error));
  return port;
}

/**
 * The client with worker threads. The first spend attempt asks for the GPU,
 * gets GPU_UNAVAILABLE and races `cpuWorkers` threads (default 4).
 */
export function createNodeClient(options: PqsbClientOptions = {}): PqsbClient {
  return createPqsbClient(nodeWorkerPort, options);
}
