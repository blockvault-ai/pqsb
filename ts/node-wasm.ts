/**
 * Loads dist/pqsb.wasm under Node. dist/pqsb.mjs is the web/worker build
 * (there is one WASM binary for every runtime), so the bytes are read from
 * disk and handed to its instantiateWasm hook instead of being fetched.
 */
import { readFile } from 'node:fs/promises';

import createPqsbModule from '../dist/pqsb.mjs';
import type { PqsbModule } from './core.ts';

const WASM_URL = new URL('../dist/pqsb.wasm', import.meta.url);

type ReceiveInstance = (instance: WebAssembly.Instance, module: WebAssembly.Module) => void;

export async function loadPqsbModule(): Promise<PqsbModule> {
  const bytes = await readFile(WASM_URL);

  function instantiateWasm(imports: WebAssembly.Imports, receive: ReceiveInstance): object {
    void WebAssembly.instantiate(bytes, imports).then((result) => receive(result.instance, result.module));
    return {};
  }

  return createPqsbModule({ instantiateWasm });
}
