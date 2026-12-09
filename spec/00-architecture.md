# 0. Architecture

## 0.1 Layers

| Layer | Language | Runs in | Does |
|---|---|---|---|
| `src/` | C99 | WASM; host `gcc` for tests | keys, script, tx + digests, search state, hit decision, witness, interpreter |
| `ts/kernel.ts` | WGSL, one per output shape (§7.2) | WebGPU | **filter only:** nonce → digests → position-1 test |
| `ts/` | TypeScript | Web Worker / worker thread | WASM loader, GPU dispatch, CPU fallback, progress |
| Caller (app, WDK module) | any | main thread | UTXOs, fees, persistence, broadcast, UI |

Primitives come only from audited libraries:

| Primitive | Library | Version | License |
|---|---|---|---|
| secp256k1 keys, ECDSA (RFC6979, low-s), scalar and point ops | `bitcoin-core/secp256k1` | v0.8.0 | MIT |
| SHA-256, RIPEMD-160, HMAC, HKDF, zeroize | Mbed TLS LTS | v3.6.8 | Apache-2.0 |

- **Our code is protocol glue:** serialization, script, pool and tag rules,
  the interpreter for §4's opcodes, the search loop.
- **The GPU is untrusted.** It only proposes nonces; the core recomputes each
  one with the libraries above (§6.2–§6.5). A faulty GPU wastes time, never
  yields a wrong or weaker spend. Self-test before every search (§7.4).

## 0.2 Worker boundary

The caller knows nothing about scripts, tags, nonces or digests.

| Request | Caller sends | Worker returns |
|---|---|---|
| `selftest` | optional `outputs[]` | `{ ok, gpu: { available, reason? } }` |
| `createVault` | `vaultKey` (32 B, §3.1), `level`, `network` | `{ scriptPubKey }` (+ bech32 `address` from the client) |
| `estimateSpend` | `level`, `outputs[]` | `{ weight, vsize }`, the largest possible |
| `spendVault` | `vaultKey`, `level`, `network`, `fundingTx` (raw), `vout`, `outputs[]`, `maxFee`, `backend` | progress, then `{ tx, txid, weight, vsize, tries, backend }` |
| `cancel` | – | `{ cancelled }` |

Messages are `{ v: 1, id, type, payload }`; errors `{ v: 1, id, error: { code, message } }`.

| Rule | Enforced by |
|---|---|
| Only secret in: `vaultKey` (`m/9393'/coin'/v'`). The mnemonic never leaves the caller; every call wipes the key it gets | client, core |
| A zero `vaultKey` is refused (wiped buffer) | core |
| Levels 64/72 only on test networks | core |
| Fee 1..2,000 sat/vB on the largest size, outputs below the UTXO, fee ≤ `maxFee`; checked before any secret is derived | core |
| Funding: raw tx + index, never txid/value; the core reads both and requires the output to pay this vault | core (`PQSB_ERR_FUNDING`) |
| The witness script stays in the worker until the spend is returned | worker |
| Scalars, ordinary key, GPU buffers live only in the WASM heap / GPU; wiped on finish, cancel, error, `terminate()` | core, service |
| Outputs are final: the worker only appends the nonce output | core |
| Never re-sign: the worker is stateless; the caller persists the spend before broadcast | caller (§9) |
| Progress carries `{ tries, ratePerSec, elapsedMs, backend }` only | service |
| Backends: `webgpu` first; on `GPU_UNAVAILABLE` / `GPU_FAULT`, N `wasm` workers race | client |

`selftest(outputs)` while the user confirms compiles the kernel for that
shape (§7.2), so the spend does not wait for the shader compiler.

## 0.3 C API (`include/pqsb.h`)

One spend session per WASM instance.

| Call | Does |
|---|---|
| `pqsb_selftest()` | KATs of every primitive, constants, randomness. Required before anything else |
| `pqsb_vault_script_pubkey(key, level, network, spk)` | The P2WSH scriptPubKey; nothing else leaves |
| `pqsb_estimate_spend(level, outputs, len, weight)` | Largest weight (72-byte ordinary signature, 1-byte numbers). Level 80 + one P2WPKH: 4,889 WU |
| `pqsb_spend_begin(key, level, network, funding_tx, len, vout, outputs, len, max_fee)` | Validates, reads txid/value from the funding tx, derives keys, draws the nonce key |
| `pqsb_spend_search(count)` | Next `count` nonces on CPU: 1 found, 0 not yet, < 0 error |
| `pqsb_spend_check(counter)` | One GPU candidate, recomputed; `PQSB_GPU_MISMATCH` if it misses position 1 |
| `pqsb_spend_gpu_job(job, cap)` | The GPU job buffer (§7.2). Secret |
| `pqsb_spend_gpu_probe(counter, count, records)` | Compares kernel values with the core's (§7.4) |
| `pqsb_gpu_selftest_begin(outputs, len)` | Session with fixed test keys and these outputs' shape |
| `pqsb_gpu_selftest_expect(start, count, hits, n)` | Kernel hits vs the core's exact list |
| `pqsb_spend_tries()` / `pqsb_spend_result(…)` / `pqsb_spend_end()` | Tries; signed tx, txid, weight; wipe |

- **Outputs:** Bitcoin serialization, 1–3 of them. Refused (`PQSB_ERR_OUTPUT`):
  non-standard types, dust, `OP_RETURN`, the vault's own script.
- **Levels:** `PQSB_ERR_LEVEL` for 64/72 on mainnet and unknown values.
- **State:** one session; after a hit `search` and `check` close (§6.2 step 6).
- **Wiping:** on a hit, scalars, tables and nonce key go at once; any error
  wipes the session.
- **Randomness:** `getentropy()` (`crypto.getRandomValues` in WASM), for the
  nonce key and libsecp256k1 context blinding.
