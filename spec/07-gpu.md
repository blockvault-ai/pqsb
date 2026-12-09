# 7. GPU filter

> **Not in the paper.** Upstream grinds locktimes on the GPU; we use the GPU
> only to propose nonces that pass position 1, and the C core decides (§0.1).

## 7.1 Work split

| Step | Where | Share of nonces |
|---|---|---|
| `ρ_c`, `hashOutputs`, `z_0`, `z_1` (9 compressions with one P2WPKH payment, 8 with a P2WPKH change) | GPU | all |
| `d_1 = 2(z_1 − z_0) mod q`, binary search in 452 sorted intervals | GPU | all |
| positions 2..8, distinctness, tags, arrangements, keys | C | ≈ 113·2^−31 ≈ 2^−24.2 at level 80 |
| witness, interpreter, persist | C | once |

## 7.2 Job buffer and kernel shape

7,374 u32 words (`src/gpujob.h`), read-only storage buffer:

| Words | Content |
|---|---|
| 0, 1 | layout version (1), interval count (452) |
| 2..9 | nonce key `k` — **secret** |
| 10..53, 54..97, 98..141 | hash descriptors: `hashOutputs`, `z_0`, `z_1` |
| 142.. | 452 interval lows, then 452 highs, 8 words each — **secret** |

- **Descriptor:** SHA-256 midstate before the block holding the inserted 32
  bytes, tail block count (1–2), byte offset, padded tail blocks.
- **Intervals:** for each of the 226 signed scalars `u`, `[u − hi, u − lo]`
  and `[u + lo, u + hi]` with the D₁ window. Disjoint, ascending, no wrap.
- **Shape** = offset and block count of the three descriptors; depends only
  on output sizes. `kernelSource(shape)` in `ts/kernel.ts` fixes the
  placement in the WGSL. One P2WPKH payment: `42/2 53/2 3/1`; + P2WPKH
  change: `9/1 53/2 3/1`.
- **Output:** up to 1,024 candidate counters per dispatch plus the hit
  count; overflow redoes the range in smaller dispatches.

Adreno rules (Galaxy S25 Ultra):

| Rule | Why |
|---|---|
| One kernel per shape | run-time placement: 6.5 M tries/s; per shape: 66–72 M |
| No module-scope vars, mutable arrays, dynamic local indexing | gave wrong hashes in `search` |
| A non-foldable branch on a job word around each second block | 7 compressions in one chain crash the shader compiler |

## 7.3 Rules

- **Every candidate is re-checked** from its counter (§6.2–§6.5). Missing
  position 1 is a GPU fault (`PQSB_GPU_MISMATCH`).
- **Secrets in memory only** (WASM heap, GPU buffers); never disk, logs,
  IndexedDB, main thread or console. Wiped and destroyed on finish, cancel, error.
- **No checkpoint:** a stopped search restarts with a new `k` (§5.3).
- **Foreground only:** a hidden WebView is throttled and pauses the search.
- **CPU fallback:** N workers, each its own WASM instance and `k`; no shared
  counters; the first hit wins, the rest are terminated.
- **Dispatch:** counters in order; two dispatches in flight, ≈ 100 ms each.

## 7.4 Self-test and faults

Before every search, on the kernel of the spend's shape (fixed test keys, level 64, fixed `k`):

| # | Test |
|---|---|
| 1 | SHA-256 known answer |
| 2 | Probe: 64 counters' `d_1`, match flag and an interval-table digest vs the core |
| 3 | Exact hit list over 4,096 counters (≈ 10 hits) vs the core |

During the search: the probe again at start and every 30 s; a candidate the
core rejects at position 1, or far fewer candidates than expected (below a
quarter once 40 are expected), is a fault. Any fault ends the GPU search
(`GPU_FAULT`); the client restarts on CPU workers with new keys.
`ts/tests/service.test.ts` simulates three faults.
