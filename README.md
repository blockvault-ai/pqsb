# @blockvault-ai/pqsb

Post-quantum Bitcoin vaults that work on today's Bitcoin. A vault is a P2WSH
output locked with PQSB-segwit (tags over groups), from Espresso Systems'
quantum-safe Bitcoin construction. It can be spent **once**: the spend is
signed by a nonce search on WebGPU (or WASM on the CPU) and is safe against a
quantum attacker who sees it in the mempool, up to the vault's level.

- WASM core in C (libsecp256k1, Mbed TLS SHA/HMAC/HKDF): keys, script,
  search decisions, witness, signing. The GPU only proposes candidates; the
  core checks every one of them.
- WebGPU filter with a known-answer self-test before every search, and a CPU
  fallback that races several workers.
- One signed transaction leaves the module per call. Secrets stay inside the
  worker and are wiped.

> Experimental. The construction and its parameters are described in
> [SPEC.md](SPEC.md), with what is measured, what is inherited from the paper
> and what is not covered. Read sections 9 and 10 before holding real funds.

## Install

```sh
npm install @blockvault-ai/pqsb
```

Runtimes: browsers with module workers (WebGPU optional), Node 20.19+ (CPU).
ESM only. The package ships the compiled WASM (`dist/pqsb.wasm`); no
Emscripten is needed.

## Browser

The search runs in a module Worker. Create a one-line worker file in your
app, so your bundler emits it and its WASM asset:

```js
// pqsb.worker.js
import '@blockvault-ai/pqsb/worker';
```

```js
import { createPqsbClient } from '@blockvault-ai/pqsb';

const client = createPqsbClient(
  () => new Worker(new URL('./pqsb.worker.js', import.meta.url), { type: 'module' }),
  { cpuWorkers: 4 },
);
```

Vite: exclude the package from dependency pre-bundling, or the dev server
serves the WASM from the wrong URL (production builds work either way):

```js
// vite.config.js
export default { optimizeDeps: { exclude: ['@blockvault-ai/pqsb'] } };
```

## Node

```js
import { createNodeClient } from '@blockvault-ai/pqsb/node';

const client = createNodeClient({ cpuWorkers: 4 });
```

Each worker is a `worker_threads` thread on the CPU. For a GPU under Node
(Dawn's `webgpu` package), run the service in-thread with it:

```js
import { createPqsbClient } from '@blockvault-ai/pqsb';
import { inlinePort } from '@blockvault-ai/pqsb/inline';
import { loadPqsbModule } from '@blockvault-ai/pqsb/node';

const client = createPqsbClient(() => inlinePort({ loadModule: loadPqsbModule, gpu }));
```

## Use

```js
// vaultKey: 32 bytes from your wallet (see SPEC.md 3.1). Every call wipes it.
const vault = await client.createVault({ vaultKey: key(), level: 80, network: 'mainnet' });
// vault.address: bc1q… (P2WSH), vault.scriptPubKey

// Before signing: the worst-case size, to quote the fee.
const { vsize } = await client.estimateSpend(80, outputs);

// Optional: compile the GPU kernel for these outputs while the user confirms.
await client.selftest(outputs);

const spent = await client.spendVault(
  { vaultKey: key(), level: 80, network: 'mainnet', fundingTx, vout, outputs, maxFee },
  (progress) => console.log(progress.tries, progress.ratePerSec, progress.backend),
);
// spent: { tx, txid, weight, vsize, tries, backend }
// Persist spent.tx BEFORE broadcasting it, and never sign this vault again.

client.dispose();
```

| Method | Does |
|---|---|
| `selftest(outputs?)` | Core self-test, GPU known answers; reports `gpu.available`. |
| `createVault({ vaultKey, level, network })` | `{ address, scriptPubKey }` of the vault. |
| `estimateSpend(level, outputs)` | `{ weight, vsize }`, the largest the spend can be. |
| `spendVault(request, onProgress?)` | Signs the one spend: GPU first, CPU race on `GPU_UNAVAILABLE` / `GPU_FAULT`. |
| `cancel()` | Stops the running spend; its promise rejects with `CANCELLED`. |
| `dispose()` | Terminates every worker and releases their memory. |

`outputs` are `{ scriptPubKey: Uint8Array, value: bigint }`; the module adds
the nonce output (`OP_RETURN`, 32 bytes). `fundingTx` is the raw transaction
that funded the vault; the core reads the txid and value from it. Errors are
`PqsbError` with a `code`: `LEVEL`, `FEE`, `FUNDING`, `OUTPUT`, `BUSY`,
`CANCELLED`, `GPU_UNAVAILABLE`, `GPU_FAULT`, …

## Levels

| Level (bits) | Expected tries | Networks |
|---|---|---|
| 64 | 2^11.46 | regtest/testnet only |
| 72 | 2^19.46 | regtest/testnet only |
| **80** | **2^27.46** | **mainnet default** |
| 88 | 2^35.46 | mainnet, desktop-class GPU |

Measured at level 80 with one P2WPKH payment (SPEC.md 11): Galaxy S25 Ultra
72 M tries/s, spends 0.85–7.25 s (mean 4.0 s); desktop RTX 40 984 M tries/s,
spends 0.13–0.82 s. CPU only: ~0.4 M tries/s per worker, minutes at level 80.
Spend size: 4,889 WU / 1,223 vB (2,686-byte script, 45 witness items).

## Build from source

```sh
git clone --recurse-submodules https://github.com/blockvault-ai/pqsb && cd pqsb
npm ci
source ~/emsdk/emsdk_env.sh   # emsdk 7.0.3
tools/build-wasm.sh           # rebuilds dist/ and prints its SHA-256
npm run build && npm test
```

CI rebuilds `dist/` with the pinned emsdk and fails on any byte of
difference with the committed files, then runs the C suites, the WASM API
test, the worker stack and a Bitcoin Core regtest spend.

## License

MIT. See [NOTICE](NOTICE) for the PQSB construction (Espresso Systems, MIT),
libsecp256k1 (MIT) and Mbed TLS (Apache-2.0).
