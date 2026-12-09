/**
 * Types of the Emscripten module that tools/build-wasm.sh writes next to
 * this file (pqsb.mjs + pqsb.wasm). The build output is not committed.
 */
import type { PqsbModule } from '../ts/core.ts';

declare function createPqsbModule(options?: Record<string, unknown>): Promise<PqsbModule>;

export default createPqsbModule;
