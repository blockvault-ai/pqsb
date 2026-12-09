/**
 * Node helpers shared by the tests and by tools/worker_tool.ts: a module
 * factory from any build of pqsb.mjs, and Dawn's WebGPU.
 */
import { readFile } from 'node:fs/promises';
import { createRequire } from 'node:module';
import { dirname, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import type { PqsbModule } from '../core.ts';

type ReceiveInstance = (instance: WebAssembly.Instance, module: WebAssembly.Module) => void;

/**
 * The module factory of a built pqsb.mjs. The pqsb.wasm next to it is read
 * from disk, so web-only builds (dist/) load under node too.
 */
export async function moduleLoader(modulePath: string): Promise<() => Promise<PqsbModule>> {
  const path = resolve(modulePath);
  const imported = await import(pathToFileURL(path).href);
  const bytes = await readFile(join(dirname(path), 'pqsb.wasm'));

  function instantiateWasm(imports: WebAssembly.Imports, receive: ReceiveInstance): object {
    void WebAssembly.instantiate(bytes, imports).then((result) => receive(result.instance, result.module));
    return {};
  }

  return function load(): Promise<PqsbModule> {
    return imported.default({ instantiateWasm });
  };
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
