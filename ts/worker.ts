/// <reference lib="webworker" />
/// <reference types="@webgpu/types" />
/**
 * Web Worker entry of the pqsb service (SPEC.md 0.2). The app creates it
 * with `new Worker(new URL('./worker.ts', import.meta.url), { type: 'module' })`
 * and talks to it through client.ts. dist/pqsb.mjs and dist/pqsb.wasm are
 * produced by tools/build-wasm.sh.
 */
import createPqsbModule from '../dist/pqsb.mjs';
import type { PqsbRequest, PqsbResponse } from './messages.ts';
import { createService } from './service.ts';

declare const self: DedicatedWorkerGlobalScope;

const service = createService({ loadModule: createPqsbModule, gpu: self.navigator.gpu });

function post(response: PqsbResponse): void {
  self.postMessage(response);
}

function onMessage(event: MessageEvent<PqsbRequest>): void {
  void service.handle(event.data, post);
}

self.addEventListener('message', onMessage);
