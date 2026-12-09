/**
 * Types of the Emscripten module that tools/build-wasm.sh writes next to
 * this file (pqsb.mjs + pqsb.wasm, committed and published). Used to
 * type-check the sources; not published.
 */
import type { PqsbModule } from '../ts/core.ts';

declare function createPqsbModule(options?: Record<string, unknown>): Promise<PqsbModule>;

export default createPqsbModule;
