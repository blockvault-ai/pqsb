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

> **In production:** [BlockVault](https://blockvault.ai) runs pqsb for its
> Quantum Vaults on Bitcoin mainnet. Integrators follow the
> [operating rules](spec/09-operations.md): one deposit and one signature per vault.

## Paper and specification

- **Paper:** *Practical Quantum Safe Bitcoin: Introspection Signatures*,
  Espresso Systems (revised Dec 2026), in
  [EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB)
  (`Paper/introspection-pqsb.pdf`). It defines the construction and proves
  its bounds.
- **Specification:** [`spec/`](spec/README.md) says exactly what this package
  builds. [How we use the paper](spec/01-construction.md) maps each paper
  section to our choices: same layout and lengths, our key derivation and
  PRF nonce, the GPU as an untrusted filter.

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

```sh
npm install @blockvault-ai/pqsb @scure/bip32 @scure/bip39 bitcoinjs-lib
```

```js
// vault.mjs
import { HDKey } from '@scure/bip32';
import { mnemonicToSeedSync } from '@scure/bip39';
import { createNodeClient } from '@blockvault-ai/pqsb/node';
import { Transaction, address, networks } from 'bitcoinjs-lib';

const network = 'regtest';
const level = 64; // 64/72 on test networks only; 80 on mainnet

/** The 32-byte vault key at m/9393'/coin'/v' (spec/03-keys.md). Each pqsb call wipes the copy it gets. */
function vaultKey(mnemonic, index) {
  const coin = network === 'mainnet' ? 0 : 1;
  const seed = mnemonicToSeedSync(mnemonic);
  const node = HDKey.fromMasterSeed(seed).derive(`m/9393'/${coin}'/${index}'`);
  const key = Uint8Array.from(node.privateKey);
  seed.fill(0);
  node.wipePrivateData();
  return key;
}

const mnemonic = process.env.MNEMONIC;
const client = createNodeClient({ cpuWorkers: 4 });
try {
  // 1. The vault: send coins to vault.address.
  const vault = await client.createVault({ vaultKey: vaultKey(mnemonic, 0), level, network });
  console.log('vault', vault.address);

  // 2. Quote: the largest the spend can be.
  const outputs = [
    { scriptPubKey: address.toOutputScript(process.env.TO, networks.regtest), value: 98_000n },
  ];
  const { vsize } = await client.estimateSpend(level, outputs);
  const maxFee = BigInt(vsize) * 2n; // sat/vB from your fee source

  // 3. Spend once: fundingTx is the raw transaction that paid the vault.
  const fundingTx = Buffer.from(process.env.FUNDING_TX_HEX, 'hex');
  const spent = await client.spendVault(
    { vaultKey: vaultKey(mnemonic, 0), level, network, fundingTx, vout: 0, outputs, maxFee },
    (p) => console.log(`${p.tries} tries, ${Math.round(p.ratePerSec)}/s on ${p.backend}`),
  );

  // 4. Persist spent.tx BEFORE broadcasting, and never sign this vault again.
  console.log(spent.txid, spent.vsize, 'vB', Transaction.fromBuffer(spent.tx).getId() === spent.txid);
  console.log(Buffer.from(spent.tx).toString('hex')); // bitcoin-cli sendrawtransaction <hex>
} finally {
  client.dispose();
}
```

```sh
MNEMONIC="…" TO=bcrt1q… FUNDING_TX_HEX=0200… node vault.mjs
```

Each worker is a `worker_threads` thread on the CPU. For a GPU under Node
(Dawn's `webgpu` package), run the service in-thread with it:

```js
import { createPqsbClient } from '@blockvault-ai/pqsb';
import { inlinePort } from '@blockvault-ai/pqsb/inline';
import { loadPqsbModule } from '@blockvault-ai/pqsb/node';

const client = createPqsbClient(() => inlinePort({ loadModule: loadPqsbModule, gpu }));
```

## Vue 3

One client per component tree; dispose it on unmount so the workers and
their secrets are released.

```ts
// usePqsb.ts
import { onBeforeUnmount, ref, shallowRef } from 'vue';
import { createPqsbClient, PqsbError, type PqsbProgress, type SpendRequest } from '@blockvault-ai/pqsb';

export function usePqsb() {
  const client = createPqsbClient(
    () => new Worker(new URL('./pqsb.worker.js', import.meta.url), { type: 'module' }),
  );
  const progress = shallowRef<PqsbProgress | null>(null);
  const signing = ref(false);
  const error = ref<string | null>(null);

  async function spend(request: SpendRequest) {
    signing.value = true;
    error.value = null;
    try {
      return await client.spendVault(request, (p) => {
        progress.value = p;
      });
    } catch (e: unknown) {
      error.value = e instanceof PqsbError ? e.code : String(e);
      throw e;
    } finally {
      signing.value = false;
    }
  }

  onBeforeUnmount(() => client.dispose());
  return { client, spend, cancel: client.cancel, progress, signing, error };
}
```

```vue
<script setup lang="ts">
import { computed } from 'vue';
import type { SpendRequest } from '@blockvault-ai/pqsb';
import { usePqsb } from './usePqsb';

const props = defineProps<{ request: () => SpendRequest }>();
const { spend, cancel, progress, signing, error } = usePqsb();
const rate = computed(() => ((progress.value?.ratePerSec ?? 0) / 1e6).toFixed(1));

async function withdraw() {
  const signed = await spend(props.request());
  // persist signed.tx, then broadcast it
}
</script>

<template>
  <button :disabled="signing" @click="withdraw">Withdraw</button>
  <button v-if="signing" @click="cancel">Cancel</button>
  <p v-if="signing">{{ progress?.backend }} · {{ rate }} M tries/s</p>
  <p v-if="error">{{ error }}</p>
</template>
```

## React

Create the client inside an effect (StrictMode mounts twice; each mount gets
its own client and the cleanup disposes it).

```tsx
// usePqsb.ts
import { useEffect, useRef, useState } from 'react';
import { createPqsbClient, PqsbError, type PqsbClient, type PqsbProgress, type SpendRequest } from '@blockvault-ai/pqsb';

export function usePqsb() {
  const client = useRef<PqsbClient | null>(null);
  const [progress, setProgress] = useState<PqsbProgress | null>(null);
  const [signing, setSigning] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const created = createPqsbClient(
      () => new Worker(new URL('./pqsb.worker.js', import.meta.url), { type: 'module' }),
    );
    client.current = created;
    return () => {
      created.dispose();
      client.current = null;
    };
  }, []);

  async function spend(request: SpendRequest) {
    if (client.current === null) throw new Error('pqsb client not ready');
    setSigning(true);
    setError(null);
    try {
      return await client.current.spendVault(request, setProgress);
    } catch (e: unknown) {
      setError(e instanceof PqsbError ? e.code : String(e));
      throw e;
    } finally {
      setSigning(false);
    }
  }

  function cancel() {
    void client.current?.cancel();
  }

  return { spend, cancel, progress, signing, error };
}
```

```tsx
export function Withdraw({ request }: { request: () => SpendRequest }) {
  const { spend, cancel, progress, signing, error } = usePqsb();

  async function withdraw() {
    const signed = await spend(request());
    // persist signed.tx, then broadcast it
  }

  return (
    <>
      <button disabled={signing} onClick={withdraw}>Withdraw</button>
      {signing && <button onClick={cancel}>Cancel</button>}
      {signing && <p>{progress?.backend} · {((progress?.ratePerSec ?? 0) / 1e6).toFixed(1)} M tries/s</p>}
      {error && <p>{error}</p>}
    </>
  );
}
```

Both need the one-line `pqsb.worker.js` from [Browser](#browser), and with
Vite the `optimizeDeps.exclude` entry. Pass `request` as a function that
derives the vault key on click: every call wipes the key it gets.

## Use

```js
// vaultKey: 32 bytes from your wallet (spec/03-keys.md). Every call wipes it.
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

Spend size at every level: about 4,889 WU / 1,223 vB with one P2WPKH payment
(2,686-byte script, 45 witness items).

## Benchmarks

Level 80, one P2WPKH payment, regtest vaults; every spend verified with
`bitcoinjs-lib` ([spec/11-measurements.md](spec/11-measurements.md)). Measured 2026-12-09.

| Device | Backend | Search rate | Warm-up | Spend time, level 80 |
|---|---|---|---|---|
| Galaxy S25 Ultra (Adreno 8xx), Chrome 158, Android | WebGPU | 72 M tries/s (74–76 M with change) | 0.1–0.6 s | 8 spends: 0.85–7.25 s, mean 4.0 s |
| Desktop RTX 40 (D3D12), Chromium | WebGPU | 984 M tries/s | 9.6 s (shader compile) | 6 spends: 0.13–0.82 s |
| Desktop x86-64, Node 22 / Chromium | WASM (CPU), 1 worker | ~0.39 M tries/s | — | ~8 min expected |

Expected time = expected tries / rate (CPU workers race independently, so
N workers divide the expected time by about N):

| Level | S25 Ultra, WebGPU | RTX 40, WebGPU | CPU, 4 workers |
|---|---|---|---|
| 64 (regtest) | < 0.1 s | < 0.1 s | < 0.1 s |
| 72 (regtest) | < 0.1 s | < 0.1 s (57–67 ms measured end to end) | ~0.5 s |
| **80** | **~2.6 s** | **~0.19 s** | **~2 min** |
| 88 | ~11 min, 15–25 min once throttled | ~48 s | ~8.5 h |

- Search time has high variance: it is geometric in the number of tries
  (1 spend in 20 needs about 3× the mean).
- Phones throttle: the S25 Ultra drops its GPU clock from 1,200 to 832 MHz
  after about a minute of full load. Level 80 finishes before that; level 88
  does not, and was not run on the phone.
- The desktop warm-up is the browser compiling the kernel for the spend's
  output shape; call `selftest(outputs)` while the user confirms to hide it.
- Not measured yet: iOS / Safari, low-end and mid-range Android GPUs (Mali,
  older Adreno), Apple Silicon. Results are welcome as issues.
- WebGPU needs a secure context: on a phone, open your page over HTTPS or as
  `localhost` through `adb reverse`.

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
