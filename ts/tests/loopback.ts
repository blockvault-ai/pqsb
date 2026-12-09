/**
 * Node stand-ins for the browser pieces, shared by the tests and by
 * tools/worker_tool.ts: an in-process "worker" and Dawn's WebGPU.
 */
import { createRequire } from 'node:module';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import type { PqsbPort } from '../client.ts';
import type { PqsbModule } from '../core.ts';
import type { ServiceDeps } from '../service.ts';
import { createService } from '../service.ts';

/** A worker stand-in: its own service and WASM instance, messages cloned as a Worker would. */
export function loopbackPort(deps: ServiceDeps): PqsbPort {
  const service = createService(deps);
  let open = true;
  const port: PqsbPort = {
    onmessage: null,
    postMessage(message) {
      const received = structuredClone(message);
      queueMicrotask(() => {
        void service.handle(received, (response) => {
          if (open) {
            port.onmessage?.({ data: structuredClone(response) });
          }
        });
      });
    },
    terminate() {
      open = false;
      void service.dispose();
    },
  };
  return port;
}

/** The module factory of a built pqsb.mjs. */
export async function moduleLoader(modulePath: string): Promise<() => Promise<PqsbModule>> {
  const imported = await import(pathToFileURL(resolve(modulePath)).href);
  return imported.default;
}

/**
 * Dawn's WebGPU for node. `directory` must have the `webgpu` package in its
 * node_modules; undefined means no GPU.
 */
export async function loadDawn(directory: string | undefined): Promise<GPU | undefined> {
  if (directory === undefined || directory === '') {
    return undefined;
  }
  const entry = createRequire(resolve(directory, 'package.json')).resolve('webgpu');
  const dawn = await import(pathToFileURL(entry).href);
  Object.assign(globalThis, dawn.globals);
  return dawn.create([]) as GPU;
}
