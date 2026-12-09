# Quantum Vault — PQSB-segwit specification (lock with tags over groups)

Status: draft v0.2 (2026-12-09). Experimental, unaudited.

## 0. Provenance

- **Sources:** the paper *Practical Quantum Safe Bitcoin: Introspection Signatures* (Espresso Systems, Dec 2026, §7 as revised), the docs of the EspressoSystems/PQSB repository, public Bitcoin mainnet transactions and, since 2026-12-09, the upstream Python `pqai-btc-everything/implementation-app/qsb2/p2wsh_tags.py` at commit `3580b12`.
- **History.** v0.1 of this spec was clean-room, because upstream had no license, and built the earlier lock with pins (9 positions, 79 commitments, 4 pins). Upstream is MIT since 2026-12-07, and it replaced that lock on 2026-12-08. On 2026-12-09 we dropped the clean-room rule and moved to the new lock.
- **What follows upstream:** the script layout, the schedule of tag checks and lookups, the signer's choice of tags and the count of arrangements (§4, §6.2, §6.3). `src/pool.c` and `src/script.c` are C written here from that Python's logic; no upstream file is included. See `NOTICE`.
- **What is ours:** the key derivation (§3), the nonce (§5.3), the C core, the GPU filter and the worker.
- **Held against upstream by vectors (§10),** not by shared code: a whole spend made by the upstream Python and 2,000 of its pool decisions.
- **Cryptographic parameters are not ours to tune.** We use the published layout so the paper's bounds apply. Any other layout requires a new security analysis.
- **The earlier lock is no longer built.** Its secrets used another HKDF salt (§3.1), so no opening is shared between the two locks. A vault of the earlier lock cannot be spent by this core; none was funded outside regtest.

## 0.1 Implementation architecture

| Layer | Language | Runs in | Responsibility |
|---|---|---|---|
| `pqsb-core/src` | C99 | WASM (WebView), host `gcc` for tests | key derivation, script, tx + BIP143 digests, search state, hit decision, witness, script interpreter |
| `pqsb-core/ts/kernel.ts` | WGSL, generated per transaction shape (§7.2) | WebGPU compute (WebView) | **filter only:** nonce → digests → position-1 distance test |
| `pqsb-core/ts` | TypeScript | Web Worker | WASM loader, GPU dispatch, CPU-worker fallback, progress |
| App | TS / Vue | WebView | UTXOs, fees, broadcast, DB, UI (existing services) |

- **Audited libraries only for primitives.** Nothing below is hand-written:

| Primitive | Library | Version | License |
|---|---|---|---|
| secp256k1 keys, ECDSA sign (RFC6979, low-s), ECDSA verify, scalar ops mod q (`seckey_tweak_add/mul/negate`), point ops | `bitcoin-core/secp256k1` | v0.8.0 (submodule) | MIT |
| SHA-256, RIPEMD-160, HMAC, HKDF (RFC 5869), zeroize | Mbed TLS LTS | v3.6.8 (submodule) | Apache-2.0 |

- **Our own code** is limited to protocol glue: serialization, script assembly, the pool and tag rules, the interpreter for the opcodes of §4, and the search loop.
- **The GPU kernel is untrusted.** No audited WGSL SHA-256 exists, so the kernel only proposes candidate nonces. The C core recomputes every candidate from scratch with the audited libraries (§6.2–6.5). A faulty GPU can only waste time, never produce an invalid or weaker spend.
- **GPU self-test before every search (§7.4):** a SHA-256 known answer, probe counters compared with the core, and an exact list of position-1 hits. Fall back to CPU workers if any fails.
- **Same C sources** can later be built for Android NDK / iOS if WebView performance is insufficient.

## 0.2 Worker boundary (app ⇄ pqsb worker)

The app knows nothing about scripts, tags, nonces or digests. It runs one dedicated Web Worker (`@blockvault-ai/pqsb`), which hosts the WASM core and the GPU. The app passes only what follows.

| Request | App sends | Worker returns |
|---|---|---|
| `selftest` | optional `outputs[]` of the spend being prepared | `{ ok, gpu: { available, reason? } }` |
| `createVault` | `vaultKey` (32 B, §3.1), `level`, `network` | `{ scriptPubKey }`; the client library adds the bech32 `address` |
| `estimateSpend` | `level`, `outputs[]` | `{ weight, vsize }`: the largest the spend can be |
| `spendVault` | `vaultKey`, `level`, `network`, `fundingTx` (raw bytes), `vout`, `outputs[] {scriptPubKey, value}`, `maxFee`, `backend` | progress events, then `{ tx, txid, weight, vsize, tries, backend }` |
| `cancel` | – | `{ cancelled }` |

Rules:

- **Only secret crossing the boundary:** `vaultKey`, the 32-byte private key at `m/9393'/coin'/v'` (§3.1). The mnemonic never leaves the app. The app zeroizes its copy after `postMessage` with a transferable `ArrayBuffer`.
- **Levels 64 and 72 are refused unless the request names a test network.** The worker checks it, not only the UI.
- **Fee sanity:** a signature spent on a wrong fee cannot be redone, so the core refuses the request before any secret is derived unless all of this holds (§0.3):
  - the outputs are below the UTXO value, and the fee is at most the caller's `maxFee`;
  - the fee is between 1 and 2,000 sat/vB on the largest possible size. Below 1 the spend may not relay; above 2,000 a change output is probably missing.
- **Funding check (in the core):** the app passes the raw funding transaction and the output index, never a txid or a value. The core computes the txid, reads the value, and requires that output to pay this vault (`PQSB_ERR_FUNDING` otherwise). BIP143 signs the input value: a wrong value yields a spend every node rejects, after the openings have been shown.
- **Warm-up.** `selftest` with the outputs of the spend being prepared compiles and tests the GPU kernel for their sizes (§7.2), so `spendVault` does not wait for the shader compiler. The app calls it when the confirmation screen opens.
- **Backends.** The client asks for `webgpu` first. On `GPU_UNAVAILABLE` or `GPU_FAULT` it starts N workers with `backend: 'wasm'` and takes the first result (§7.3).
- **A zero `vaultKey` is refused.** It is a wiped buffer, and it would create a vault anyone can derive.
- **The witness script stays inside the worker** until the spend is returned: `createVault` returns only the address, the scriptPubKey and the script hash (§9.3).
- **Inside the worker:** the 113 scalars, the ordinary key and the GPU buffers are derived and live only in the WASM heap and the GPU. They are wiped on completion, cancel, error and `terminate()`.
- **Outputs are final.** The app chooses payment, change and fee; the worker appends only the nonce output (§5.3) and never changes values.
- **Never re-sign.** The worker is stateless; the app persists `{txHex, txid}` before broadcast (§9). A second `spendVault` for a vault with a persisted spend is refused by the app layer.
- **Progress events** carry only `{ tries, ratePerSec, elapsedMs, backend: 'webgpu' | 'wasm' }`. No secret and no nonce.
- **Transport:** `postMessage` with structured, versioned messages `{ v: 1, id, type, payload }`. Errors are `{ v: 1, id, error: { code, message } }`.

## 0.3 C API (`include/pqsb.h`)

The WASM module (`build/wasm/pqsb.mjs` + `pqsb.wasm`) exports exactly these calls. It holds one spend session; one WASM instance per worker.

| Call | Does |
|---|---|
| `pqsb_selftest()` | KATs of every primitive, constants against libsecp256k1, random source. Cached; everything else fails until it passes. |
| `pqsb_vault_script_pubkey(key, level, network, spk)` | The vault's P2WSH scriptPubKey. Nothing else leaves. |
| `pqsb_estimate_spend(level, outputs, len, weight)` | Largest weight for these outputs (ordinary signature of 72 bytes, every witness number one byte). Level 80 with one P2WPKH payment gives 4,889 WU. |
| `pqsb_spend_begin(key, level, network, funding_tx, funding_len, prev_vout, outputs, len, max_fee)` | Validates, reads txid and value from the funding transaction, then derives the keys and draws the nonce key. |
| `pqsb_spend_search(count)` | Next `count` nonces on the CPU: 1 found, 0 not yet, < 0 error. |
| `pqsb_spend_check(counter)` | One GPU candidate, recomputed from scratch. Same results, plus `PQSB_GPU_MISMATCH` when the counter does not match position 1. |
| `pqsb_spend_gpu_job(job, cap_words)` | The job buffer of the GPU filter for this session (§7.2). Secret. |
| `pqsb_spend_gpu_probe(counter, count, records)` | Compares what the kernel computed for `count` counters with the core's own values (§7.4). |
| `pqsb_gpu_selftest_begin(outputs, len)` | A session with fixed test keys and these outputs, so its job has the shape of the coming spend. |
| `pqsb_gpu_selftest_expect(start, count, hits, n)` | Compares the kernel's position-1 hits over a counter range with the core's exact list. |
| `pqsb_spend_tries()` | Nonces evaluated by the core in this session. |
| `pqsb_spend_result(tx, cap, len, txid, weight)` | The signed transaction, its txid (display order) and exact weight. |
| `pqsb_spend_end()` | Wipes the session. |

- **Outputs** are passed in Bitcoin serialization (8-byte LE value, 1-byte length, script), 1 to 3 of them. The core appends the nonce output.
- **Refused outputs** (`PQSB_ERR_OUTPUT`): anything but P2PKH, P2SH, P2WPKH, P2WSH or P2TR; a value below the dust limit of its type; an `OP_RETURN`; the vault's own script (§5.1).
- **Refused levels** (`PQSB_ERR_LEVEL`): 64 and 72 on mainnet, and any unknown level or network.
- **State** (`PQSB_ERR_STATE`): one session at a time. After a hit, `search` and `check` are closed: the first accepted spend is the one released (§6.2 step 6).
- **On a hit** the scalars, the search tables and the nonce key are wiped at once; only the finished spend remains until `pqsb_spend_end()`. Any error wipes the whole session.
- **Randomness** is `getentropy()`, which is `crypto.getRandomValues` in the WASM build. It feeds the nonce key and the blinding of the libsecp256k1 context.

## 1. Scope

- One construction: **PQSB-segwit with tags over groups** (paper §7). It is a P2WSH output, its spend is standard and relays through the normal mempool.
- One layout: h = 8 positions, N = 113 commitments, 3 tags over groups of 3, 2 and 2 positions, one free position, and a cap of 1 arrangement. Upstream names it schedule `AllBlCllllf`, joins `422`.
- Levels are set only by the first position's length D₁:

| Level (bits) | D₁ | D₂..D₈ | Expected nonces | Allowed on |
|---|---|---|---|---|
| 64 | 58 | 59 | 2^11.46 | regtest only |
| 72 | 57 | 59 | 2^19.46 | regtest only |
| **80** | **56** | **59** | **2^27.46** | **mainnet default** |
| 88 | 55 | 59 | 2^35.46 | mainnet, opt-in (desktop-class hardware) |

- Measured (`tools/tries_stats.mjs`, 1,500 fresh vaults at level 64): mean 2^11.41 tries per spend.
- Not covered: PQSB-legacy, the earlier lock with pins, upstream's 9-position variants and its level 96. The GPU is used only as a filter (§7); there is no stand-alone GPU solver.

## 2. Notation and constants

- secp256k1 has field prime `p`, group order `q`, generator `G`.
- `κ = (q + 1) / 2 = 2⁻¹ mod q`.
- `R = κ·G`, and `r = x(R) mod q`. Verified value:
  `r = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63`. It is 166 bits, so its DER integer payload is 21 bytes and its top byte is < 0x80.
- `HASH160(x) = RIPEMD160(SHA256(x))`.
- `|x|` is the absolute value of x taken in the symmetric range `[-(q-1)/2, (q-1)/2]`.
- Digest integer: `z = int_be(sighash32) mod q`. This is how ECDSA reads a 32-byte hash.
- Positions are 1-indexed, `ℓ = 1..8`. Groups are A = {7, 2, 1}, B = {6, 3}, C = {5, 4}; position 8 is in no group (§4.2).

### 2.1 Length windows

`D` is the total `OP_SIZE` of a short signature `T`: DER framing (6 bytes) + r (21 bytes) + t payload + 1 sighash byte, i.e. `D = 7 + 21 + b`. So `b = D − 28` is the payload length of `t` in bytes.

- Exact payload of `b` bytes, as a positive minimal DER integer: `t ∈ [lo_b, hi_b]` with `lo_b = 2^(8b−9)` and `hi_b = 2^(8b−1) − 1`.
- `L = hi_b` at b = 31 (D = 59) is the largest window: `L = 2^247 − 1`.

| D | b | lo_b | hi_b |
|---|---|---|---|
| 55 | 27 | 2^207 | 2^215 − 1 |
| 56 | 28 | 2^215 | 2^223 − 1 |
| 57 | 29 | 2^223 | 2^231 − 1 |
| 58 | 30 | 2^231 | 2^239 − 1 |
| 59 | 31 | 2^239 | 2^247 − 1 |

## 3. Key material (BlockVault-specific)

Everything is derived deterministically from the wallet mnemonic, so vaults can be recovered from the seed.

### 3.1 Vault root

- Path: `m/9393'/coin'/v'` (BIP32 from the BIP39 seed), where `v` is the vault index (0, 1, 2, …) and `coin` is 0 on mainnet and 1 on test networks. Every step is hardened.
- `ikm = privkey(m/9393'/coin'/v')`, 32 bytes. Its public key and any xpub on this path are never computed or exported.
- `prk = HKDF-Extract(SHA-256, salt = "BlockVault/PQSB-segwit-tags/v1/level/" + level, ikm)`, with `level` in decimal (64, 72, 80, 88).
  - **One lock, one set of secrets.** The paper's key is single-use, and openings shared by two locks weaken both. The level is part of the salt, so the four levels of one vault key share no opening and no ordinary key.
  - The earlier lock with pins used the salt `BlockVault/PQSB-segwit/v1/level/…`, so it shares nothing with this one either.
- `expand(label, len) = HKDF-Expand(prk, info = label, len)`, where labels are ASCII.
- **Rejection sampling, never modular reduction.** `draw(label, bound)` returns the first `x = int_be(expand(label + "/" + k, 32))` for `k = 0, 1, 2, …` that satisfies the bound, with the top bits masked to the bound's bit length first. Every derived value is uniform and no bignum division is needed.
- The app derives `ikm` with its existing BIP32 code and passes only those 32 bytes to the worker (§0.2).
- **Seed entropy bounds the at-rest security.** The paper's secrets are fresh with min-entropy close to 256 bits; ours come from the mnemonic. With a 12-word seed the at-rest bound is 128 bits classically instead of the paper's ~150. **12-word seeds are accepted** (decision 2026-12-06): 128 bits is far above every in-flight level (§9.3).

### 3.2 Ordinary key

`k_ord = draw("ordinary", 1 ≤ x < q)` (no mask), and `P_ord = k_ord·G` (compressed, 33 bytes).

### 3.3 Secret scalars s₁..s₁₁₃

Every ± window must be disjoint from every other one, including across the `q/2` wrap. The paper asks for scalars in disjoint cells with more than 2^200 values each; the cell construction below is ours (N = 113):

1. Usable range: `U = [L + 1, (q − 1)/2 − L]`. Every value in it is a low-s scalar.
2. Cell width: `w = floor(|U| / N)`. Cell `k` (0-based) is `[U.lo + k·w, U.lo + (k+1)·w − 1]`.
3. Each value is drawn at least `L` away from its cell edges, inside `[cell.lo + L, cell.hi − L]`.
   - Adjacent scalars are then ≥ 2L + 1 apart, and `s` and `−s` are ≥ 4L + 1 apart.
   - `w ≈ 2^248.18`, so the draw interval `w − 2L` has about 2^245 values, well above 2^200. The self-test asserts `w − 2L > 2^200`.
4. Secret cell order: a permutation `π` of `0..112` by Fisher–Yates. For `i = 112 … 1`: `k = draw("perm/" + i, x ≤ i)` on the low byte of the draw, masked to the bit length of `i`, then swap `π[i]` and `π[k]`.
5. Value: `s_j = cell(π(j−1)).lo + L + x`, with `x = draw("scalar/" + j, x < w − 2L)`, for `j = 1..113`.
6. The constants `L`, `U.lo`, `w` and `w − 2L` are precomputed and re-checked at start-up with libsecp256k1 scalar operations (`pqsb_selftest`).
7. Self-check after derivation:
   - sort all 226 values `±s_j`;
   - assert every gap is > 2L and every `s_j ≤ (q−1)/2`;
   - abort if any check fails.

### 3.4 Openings, commitments, tags

- Opening: `Σ_j = DER(r, s_j) || 0x01`. This is always exactly 60 bytes: `30 39 02 15 <r:21> 02 20 <s_j:32> 01` (DER body 57 bytes).
  - `s_j ∈ [2^248 − 1, 2^255)`, so its minimal DER payload is exactly its 32-byte big-endian form: top byte < 0x80, and a `00` top byte only when the next byte is ≥ 0x80. Assert this.
  - The public mainnet openings and the upstream vector (§10) have this exact header.
- Commitment: `C_j = HASH160(Σ_j)` (20 bytes).
- Tag: `tag_j = SHA256(Σ_j)` (32 bytes). Note that `C_j = RIPEMD160(tag_j)`.

### 3.5 Script order

The commitments are pushed as `<C_113> … <C_1>`, so `C_1` is on top. The pool index `j−1` (0-based depth from the top of the pool) refers to `C_j`. The secret cell order (§3.3.4) keeps the script order unrelated to scalar magnitude.

## 4. Witness script (2,686 bytes, 201 counted ops)

The builder generates every stack depth by simulating the stack (`src/script.c`) and fails unless the result has exactly these byte and op counts. Minimal pushes: 0 as `OP_0`, 1..16 as `OP_1..OP_16`, 17..127 as a 1-byte push, 128..255 as a 2-byte push. Depths are 0-based from the top.

```
<C_113> ... <C_1>                                  # pool, 113 × 21 bytes
# 11 events in the order of §4.2
#   tag check of a group:
<depth> OP_ROLL   (once per position of the group)  # fetch the group's witness numbers
OP_3DUP OP_SUB OP_SUB        (group of 3)           # joined number, the numbers stay as copies
OP_2DUP OP_SUB OP_ABS        (group of 2)
OP_ROLL                                             # take the tag's commitment out of the pool
<depth> OP_ROLL OP_RIPEMD160 OP_EQUALVERIFY         # the witness tag is its RIPEMD160 preimage
#   lookup of a position (its number is on top; the free position fetches it first):
OP_ROLL                                             # take the commitment out of the pool
<depth> OP_PICK OP_HASH160 OP_EQUALVERIFY           # opening Σ_ℓ matches it
OP_2DROP × 51                                       # drop the 102 unused commitments
# ECDSA blocks ℓ = 1..8
OP_OVER OP_3 OP_PICK OP_CHECKSIGVERIFY              # (Σ, A) at context ℓ-1
OP_3 OP_PICK OP_SIZE <D_ℓ> OP_EQUALVERIFY           # |T| == D_ℓ
OP_OVER OP_CHECKSIGVERIFY                           # (T, B) at context ℓ-1
OP_CODESEPARATOR
OP_CHECKSIGVERIFY                                   # (Σ, B) at context ℓ
OP_CHECKSIGVERIFY                                   # (T, A) at context ℓ
<P_ord> OP_CHECKSIG                                 # ordinary signature at context 8
```

The script is byte for byte the one upstream's `script_of()` builds (§10).

### 4.1 Resource counts (must assert)

| Part | Bytes | Counted ops |
|---|---|---|
| 113 commitment pushes | 2,373 | 0 |
| 3 tag checks + 8 lookups | 107 | 61 |
| 51 × OP_2DROP | 51 | 51 |
| 8 ECDSA blocks | 120 | 88 |
| `<P_ord>` + OP_CHECKSIG | 35 | 1 |
| **Total** | **2,686** | **201** |

The script uses all 201 operations Bitcoin allows.

### 4.2 Schedule and joins

Positions are tied in three groups. A group's witness numbers are fetched once, joined into one number that selects the group's tag commitment, and kept as copies above the pool for the group's lookups.

| Group | Positions (copy 0 first) | Joined number |
|---|---|---|
| A | 7, 2, 1 | `w₇ − w₂ + w₁` |
| B | 6, 3 | `\|w₆ − w₃\|` |
| C | 5, 4 | `\|w₅ − w₄\|` |

Events in script order (schedule `AllBlCllllf`); `above` is the number of copies left above the pool when the event takes its commitment:

| # | Event | Above |
|---|---|---|
| 1 | tag check A | 3 |
| 2 | lookup position 1 | 2 |
| 3 | lookup position 2 | 1 |
| 4 | tag check B | 3 |
| 5 | lookup position 3 | 2 |
| 6 | tag check C | 4 |
| 7 | lookup position 4 | 3 |
| 8 | lookup position 5 | 2 |
| 9 | lookup position 6 | 1 |
| 10 | lookup position 7 | 0 |
| 11 | lookup position 8 (free) | 0 |

- **Witness number of a position:** `w_ℓ = depth of its commitment in the pool when it is taken + above`. So `w − depth` is `(2, 1, 2, 3, 2, 1, 0, 0)` for positions 1..8.
- **A tag check accepts** when `joined number − above` is the pool depth of the commitment the tag opens.
- The largest number is 116, so every number is one byte, or the empty vector for 0.

### 4.3 Witness stack (45 items incl. script)

Listed bottom → top, i.e. in serialization order:

```
sig_ord
tag_A  tag_B  tag_C
position 8 … position 1:   T_ℓ  A_ℓ  Σ_ℓ  B_ℓ  w_ℓ
witnessScript
```

- `w_ℓ` is a **minimal script number**: 0 is the empty vector; 1..116 is one byte.
- `T_ℓ` is exactly `D_ℓ` bytes, `Σ_ℓ` is 60 bytes, `A_ℓ` and `B_ℓ` are compressed keys (33 bytes), a tag is 32 bytes, and `sig_ord` is ≤ 72 bytes.
- Every item is ≤ 80 bytes, which meets standard P2WSH policy.

### 4.4 Script picks (selection semantics)

- **Pool:** the ordered list of remaining commitments, top first.
- **Lookup of position ℓ:** removes the entry at pool depth `w_ℓ − above` (the selected entry `e_ℓ`).
- **Tag check of a group:** removes the entry at pool depth `joined number − above` (the tag entry), opened by its tag `SHA256(Σ)`.
- **End of the events:** 11 entries have been removed and 102 remain.
- **The script accepts only if:** every `e_ℓ` is opened by `Σ_ℓ`, every tag entry by its tag, and all ECDSA blocks pass.
- `pqsb_pool_run` (`src/pool.c`) is this rule on commitment indices; it reads no secret.

### 4.5 Address

P2WSH: `scriptPubKey = OP_0 <SHA256(witnessScript)>`, encoded as a bech32 `bc1q…` address (62 characters).

## 5. Transaction template and digests

### 5.1 Spend transaction

- **Header and input:**
  - version 2;
  - exactly 1 input, the vault outpoint;
  - `nSequence = 0xfffffffd`, `nLockTime = 0` in the default nonce mode (§5.3).
- **Outputs, in this order:**
  1. Payment (any standard type, value ≥ dust).
  2. Optional change. Allowed destinations: the user's ordinary wallet, or a **new** vault `v' ≠ v`. Never the same vault.
  3. Nonce output: value 0, `scriptPubKey = OP_RETURN <32-byte nonce>`, i.e. `6a 20 <ρ>`. Default mode only.
- **One signature per vault, ever.**
  - Never build a second, different spend of a vault.
  - The signed transaction is persisted before broadcast. Retries rebroadcast the same bytes.
  - No RBF or fee bumping by re-signing. Choose the fee before signing; default to the "fastest" estimate.

### 5.2 Digests z₀..z₈ (BIP143, SIGHASH_ALL)

- `z_k` is the BIP143 sighash with `scriptCode = witnessScript[after the k-th OP_CODESEPARATOR …]`, serialized with its varint length.
  - `z_0` uses the full witness script.
  - The ordinary signature is computed over context 8, so it signs `z_8`.
- Each ECDSA block ℓ checks four pairs:

| Signature | Key | Context | Digest |
|---|---|---|---|
| Σ_ℓ | A_ℓ | before the separator | z_(ℓ−1) |
| T_ℓ | B_ℓ | before the separator | z_(ℓ−1) |
| Σ_ℓ | B_ℓ | after the separator | z_ℓ |
| T_ℓ | A_ℓ | after the separator | z_ℓ |

- Challenge of position ℓ: `d_ℓ = (z_ℓ − z_(ℓ−1)) / κ = 2·(z_ℓ − z_(ℓ−1)) mod q`.

### 5.3 Nonce modes

| Mode | Varies | In proof model | Use |
|---|---|---|---|
| `opreturn` (default) | 32-byte ρ in the last output | **yes, if every try uses a fresh uniform ρ** (paper §4.3, App. D.1) | all real spends |
| `locktime` | `nLockTime ∈ [500,000,000, 500,000,000 + 2^29)`, then `nSequence = 0x80000000 \| k` | no | parsing / vector tests only |

- **What the proof assumes:** a fresh uniform 256-bit nonce per try, and "the failed rounds release nothing, and their nonces stay hidden" (paper §3.4).
- **Why not the locktime.** The revised paper (Remark 3) gives a near-collision attack on PQSB-segwit when the nonce is a predictable locktime: it exceeds the bound by about 15.9, 11.9, 7.9 and 3.9 bits at levels 64, 72, 80 and 88, and "uniform 256-bit OP_RETURN nonces eliminate this attack". The upstream signer still grinds the locktime; we never do. The cost is one more output (43 bytes) and more hashing per try.
- **How ρ is generated (decision 2026-12-06):** `ρ_c = SHA256(k ‖ c)`, where `k` is a random 32-byte nonce key per search and `c` is the try counter as 8 bytes big-endian.
  - The message is 40 bytes, so it is one SHA-256 compression: one more per try than a plain counter, about one in ten.
  - The released ρ reveals neither `k`, nor `c`, nor the nonce of any failed try.
  - The nonces are pseudorandom, not truly uniform as the paper assumes. The gap is the standard assumption that SHA-256 with a secret 256-bit prefix and a fixed-length input is a PRF.
  - `k` comes from the system CSPRNG, is never stored, never leaves the WASM heap and the GPU, and is wiped on a hit, on cancel and on error. A search that stops restarts with a new `k`: the search has no memory.
  - Rejected alternative: `base ⊕ c`. The released ρ would reveal every failed nonce, and each failed nonce tells a little about where the unopened scalars are not. We know no attack from it, but it is outside the proof. The bench kernel (`bench/webgpu`) still uses it and must not be reused for production.
- The nonce output is last, so `hashOutputs` has a fixed midstate and only its tail changes per try.

## 6. Signing (search)

### 6.1 Per-position match (distance predicate)

For position ℓ with challenge `d = d_ℓ` and length window `[lo, hi]` from `D_ℓ`:

1. Find every `(j, e)` with `e ∈ {−1, +1}` such that `t = |d + e·s_j| ∈ [lo, hi]`.
2. Because the windows are disjoint, at most one `j` matches (§3.3). Use a binary search over the sorted `±s_j`.
3. If there is no match, the nonce fails at position ℓ (early reject).

### 6.2 Candidate acceptance for one nonce

1. **Early reject.** Compute `d_1` first: it is the strictest test (D₁ = 56 → hit chance ≈ 2^−31 per entry). Then compute `d_2..d_8` in order and stop at the first miss.
2. **Distinct entries.** Each position yields a matched entry `e_ℓ`, and the 8 entries must be distinct.
3. **Tags.** Choose the tag entry of each group (`pqsb_pool_solve`): entries that are not openings, such that the script's picks of §4.4 succeed. The search tries candidates in the upstream signer's order and takes the first that fits. If no tags fit, drop the candidate.
   - Group C has no other tag check between its own and its last lookup, so it has at most one candidate for each case of which of its lookups sit below the tag. Groups A and B try every entry left that is not an opening.
4. **Arrangement count.** It must be at most the cap, 1 (§6.3). Drop the candidate otherwise.
5. **Keys.** Build `A_ℓ` and `B_ℓ` (§6.4). If either is the point at infinity, drop the candidate (probability ≈ 2^−250).
6. **The release rule is public.** Steps 2–4 read only the commitment indices that the released spend shows. No other filter may depend on the secret scalars, and the first accepted candidate is the one released: never choose among several hits.

Measured on 2,000 random draws of 8 distinct entries (`tests/test_pool.c`), against the upstream Python on the same draws: no tags fit 0.489 (upstream 0.488), kept at cap 1 0.325 (upstream 0.327; the paper's sampled figure is 0.327). Tags and numbers are identical to upstream's on every draw.

### 6.3 Arrangement count (forger's variants)

- **Known to the forger:** the 8 openings and the 3 tags of the released spend.
- **Count:** the ways to place the 8 openings at the 8 positions in any order, and the 3 tags at the 3 groups in any order, such that the script's picks of §4.4 succeed (`pqsb_pool_arrangements`). The spend itself is one of them. An opening's own tag is no use to a forger, since every opening is needed at a position.
- **Release rule:** release only if the count is 1, i.e. the spend is the only arrangement.
- **Cost:** a depth-first search over the 11 events that stops at the first second arrangement. It is cheap and runs only on candidate hits.
- `tests/test_pool.c` checks it against a brute-force count over every order and aim.

### 6.4 Witness construction for position ℓ

With `s = s_(e_ℓ)` and the matched sign `e`, let `z1 = z_(ℓ−1)` and `z0 = z_ℓ`:

- `t = |d_ℓ + e·s|`, and `T_ℓ = DER(r, t) || 0x01` (length is exactly `D_ℓ`).
- `A_ℓ = r⁻¹·(e·s·κ − z1)·G`.
- `B_ℓ = r⁻¹·(−e·s·κ − z0)·G`.
- `Σ_ℓ = opening(e_ℓ)`, the tag of a group is `SHA256(Σ)` of its tag entry, and `w_ℓ` is the witness number of §4.2.
- Finally, sign `z_8` with `k_ord` (RFC6979, low-s) to get `sig_ord || 0x01`.

### 6.5 Mandatory verification before persisting

1. **Script interpreter (C, `verify.c`):**
   - covers exactly the opcodes used;
   - enforces the limits (201 ops, 3,600-byte script, 80-byte items, 100 items);
   - runs full ECDSA checks (BIP66 strict DER, then `secp256k1_ecdsa_verify`, which requires low-s) and minimal-number rules;
   - the witness must pass.
2. **Negative check:** the same witness with the payment output reduced by 1 sat must fail.
3. **Arrangements on the final witness:** read the entries and tags back from the serialized witness, re-run the script's picks, require the released numbers, and recount; the count must be 1.
4. **Persist, then broadcast:** persist `{signedTxHex, txid}` first, then broadcast.

- **All of this is offline.** A signed spend shows the openings, so the first node that sees it counts as the broadcast. Never send it to a third-party node for a "test" before it is persisted.
- **Where it runs:** steps 1–3 are `pqsb_release_check` (`release.c`), called on every hit before the core reports it. A failure wipes the session and returns `PQSB_ERR_VERIFY`; nothing is released.
- **Bitcoin Core is the reference, at test time.** `tools/regtest.sh` funds a vault on regtest, spends it through the public API, and requires `testmempoolaccept` (policy), a mined block (consensus), the same txid and weight, and a rejection of the −1 sat variant. It must pass before any release.
- **Second independent stack, at test time.** `tests/wasm_api.test.mjs` drives the WASM exports and re-verifies the spend with `bitcoinjs-lib` (parsing, txid, weight, the nine BIP143 digests) and `tiny-secp256k1` (all 33 ECDSA checks); every tag and opening has to hash to a commitment of the script.

## 7. GPU filter interface (job contract)

### 7.1 Work split

| Step | Where | Rate per nonce |
|---|---|---|
| nonce `ρ_c` (1 compression), `hashOutputs` with it, then `z_0`, `z_1` (9 compressions in all for a single P2WPKH payment, 8 with a P2WPKH change output) | GPU | every nonce |
| `d_1 = 2(z_1 − z_0) mod q`, search in 452 sorted intervals | GPU | every nonce |
| positions 2..8, distinctness, tags, arrangements, keys | C (WASM) | ≈ 113·2^−31 ≈ 2^−24.2 of nonces at level 80 |
| witness, interpreter, persist | C (WASM) | once |

### 7.2 Job buffer and kernel shape

The core writes one flat buffer of 7,374 u32 words (`src/gpujob.h`), bound as a read-only storage buffer:

| Words | Content |
|---|---|
| 0, 1 | layout version (1), number of intervals (452) |
| 2..9 | nonce key `k`, **secret until the search ends** |
| 10..53, 54..97, 98..141 | hash descriptors of `hashOutputs`, `z_0`, `z_1` |
| 142.. | 452 interval lows, then 452 highs, 8 words each (**secret**) |

- **Hash descriptor:** the SHA-256 midstate just before the block that holds the inserted 32-byte value (the nonce, or `hashOutputs`), the number of tail blocks (1 or 2), the byte offset of the value, and the tail blocks with padding.
- **Intervals:** the values of `d_1` that match position 1. For each of the 226 sorted centres `u` (the signed scalars), `[u − hi, u − lo]` and `[u + lo, u + hi]` with the D₁ window `[lo, hi]`. They are disjoint, ascending and never wrap around `q`, so the kernel does one binary search.
- **Shape.** The offset and block count of the three descriptors depend only on the sizes of the outputs. `ts/kernel.ts` generates the WGSL for one shape (`kernelSource(shape)`): where the value goes is fixed in the source, and the job words are read in place. A single P2WPKH payment is shape `42/2 53/2 3/1`; payment plus P2WPKH change is `9/1 53/2 3/1`.
- **Why per shape (Adreno, measured on a Galaxy S25 Ultra):** a kernel that placed the value at run time ran at 6.5 M tries/s; the shape-specific one runs at 66–72 M. Two more rules the kernel keeps for that driver:
  - no module-scope variables, no mutable arrays, no dynamic index into a local array (they gave wrong hashes in `search`, right ones in `probe`);
  - every hash keeps a branch on a job word around its second block (`if (job[base + 8] == 2u)`), which the compiler cannot fold. Seven compressions in one straight chain crash the Adreno shader compiler.
- Output: a list of candidate counters, capped at 1,024 per dispatch, with the count of hits found. An overflow makes the worker redo the range in smaller dispatches.

### 7.3 Rules

- **C re-checks every candidate** from the counter alone (§6.2–6.5). Candidates are hints, never trusted. A candidate that does not even match position 1 is a GPU fault (`PQSB_GPU_MISMATCH`).
- **Secrets stay in memory only:** WASM heap and GPU buffers. Never write them to disk, logs, IndexedDB, `postMessage` to the main thread, or the console. Zeroize the WASM heap regions and overwrite and destroy the GPU buffers on finish, cancel or error.
- **No checkpoint.** The search has no memory, so a stopped search restarts with a new nonce key (§5.3) and loses nothing. Nonce material is never written to disk.
- **Foreground only:** the search runs while the app is visible with the screen kept on. The WebView is throttled in the background, so a hidden app pauses the search.
- **CPU fallback:** N Web Workers, each with its own WASM instance and its own nonce key, running `pqsb_spend_search`. Independent keys need no counter coordination and no `SharedArrayBuffer`. The first worker to report a hit wins; the others are ended.
- **Dispatch.** Counters are processed in order, so the first accepted spend is the one released. Two dispatches are kept in flight, sized to about 100 ms each from the measured rate.

### 7.4 GPU self-test and faults

Before every search, on the kernel of the spend's own shape (`pqsb_gpu_selftest_begin` with the spend's outputs; fixed public test keys at level 64 and a fixed nonce key):

1. **Known answer:** SHA-256 of a fixed block.
2. **Probe:** for 64 counters the kernel returns `d_1`, its match flag and a digest of the interval table; the core compares them with its own values.
3. **Exact hit list:** the kernel searches 4,096 counters; the core requires exactly its own list of position-1 hits (about ten).

During a search:

- the probe is repeated on the real job at the start and every 30 s;
- a candidate that fails position 1 in the core, or far fewer candidates than expected (below a quarter, once 40 are expected), is a fault.

Any fault ends the GPU search with `GPU_FAULT`; the client continues on CPU workers with new nonce keys. `ts/tests/service.test.ts` simulates three faults: a bogus hit in the self-test, no hits in a search, and a bogus hit in a search.

## 8. Fees and sizes

- **Spend weight:** at most 4,889 WU (1,223 vB) at level 80 with 1 P2WPKH payment output plus the nonce output, no change; each level below adds 1 WU. Bitcoin Core reports 1,223 vB for our regtest spends at levels 64, 72 and 80. The earlier lock was 1,104 vB.
  - P2WSH or P2TR payment: +12 vB.
  - Change output: +31 vB (P2WPKH) or +43 vB (P2WSH).
  - The builder computes the exact size from the serialization. Do not estimate it.
- **Funding:** an ordinary payment to the P2WSH address. Its output is 43 bytes; the fee estimator must count a P2WSH output as 43 vB, not 31.
- **Minimum vault value:** spend fee at the chosen rate + dust (330 sats) + margin. Refuse funding below this in the UI.

## 9. Operational safety rules

1. **Exactly one UTXO per vault, exactly one signature per vault.**
   - Show the address for a single deposit and mark it "funded, do not reuse" once a payment is seen.
   - Extra UTXOs at a vault address are never spent: the paper's bound holds for one released signature only. Anyone can send dust to the address, so extra outputs are shown as locked for good and ignored.
   - Sign only after the funding transaction is confirmed. If the funding is replaced, the signature is spent on an outpoint that no longer exists.
2. **Restore from seed.**
   - Scan vault indices `v = 0..` with a gap limit of 5, via address history.
   - If an address has ever had a spend (confirmed or in mempool), the vault is `spent` and must never be signed again.
   - A restored wallet cannot see a spend that was signed and then dropped from the mempool. Before the first signature after a restore, the user must confirm that no other device ever signed for that vault.
3. **Unspent vs in flight.**
   - Unspent coins: the paper gives about 150 bits (§8.3), because a P2WSH output shows only a hash of the script. This holds only while the witness script, the commitments and `P_ord` stay secret, and only up to the seed's entropy (§3.1). None of them is exported, logged or sent to a server before the spend.
   - A spend in flight carries the level's bound until it is buried, so broadcast promptly and pay the "fastest" fee. A reorg reopens the window.
   - A stuck spend is rebroadcast byte for byte, or bumped by a child transaction (CPFP) from the payment output. It is never re-signed.
   - The lock is secure if either the hash-based construction or ECDSA holds (paper §8.3): a forger needs both the level's work and a forged ordinary signature.
4. **Limits.**
   - The levels are classical bounds on a forger working inside the in-flight window. The paper's scale estimate ("not a proof", given for the earlier lock) is ~1,060 blocks of the network's hashing, about 3,300 BTC of block rewards, at 88 bits.
   - By the same method, **80 bits is about 4 blocks, about 13 BTC** (our calculation, not redone for the revised paper). The UI cap at the default level must stay well below that, and larger amounts use level 88.
   - The paper has "not formally established when a security level is sufficient", and signing time has high variance.

## 10. Test vectors

### 10.1 Upstream vectors for this lock

Made by `tools/tags_vectors.py`, which runs Espresso Systems' Python (`qsb2/p2wsh_tags.py`, commit `3580b12`). The C core shares no code with it.

- **`tests/vectors/tags_spend.hex`:** a whole spend that the upstream code found, signed and serialized. It is level 80's layout at test lengths (59 bytes at every position).
  - `tests/test_upstream.c` rebuilds the script from its commitments byte for byte (2,686 B, 201 ops), passes the witness through our interpreter (33 ECDSA checks), reproduces its tags and numbers with our signer rules, and counts 1 arrangement.
- **`tests/vectors/tags_pool.inc`:** 2,000 random draws of 8 openings out of 113 with upstream's result for each: whether tags fit, which tags and numbers, and the arrangement count.
  - `tests/test_pool.c` requires the same result on every draw.
- **No mainnet vector yet.** We have not tested against a mined spend of this lock.

### 10.2 Bitcoin Core (regtest)

`tools/regtest.sh` with Bitcoin Core 32.1, 2026-12-09: level 64 through the C tool, levels 72 and 80 through the worker stack (WASM core + WebGPU filter). Each run requires `testmempoolaccept`, a mined block, the same txid and weight (vsize 1,223), a refusal of the wrong funding output and a rejection of the −1 sat variant. All pass.

### 10.3 Mainnet spend of the earlier lock (chain data)

Kept as a check of the interpreter, the BIP143 digests and the serializer against a transaction Bitcoin accepted. The lock itself is no longer built here.

- **88-bit lock with pins:**
  - funding `0f48e4ae9a71dc1848fe33c69057a09d33b640bb22e38e91bcf74565cc14266a:11`, 31,614 sats;
  - spend `fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4`, block 978,542.
- **What we observed (mempool.space API, 2026-12-06):**
  - 51 witness items; script 1,985 bytes; weight 4,238; version 2;
  - `nLockTime = 873,553,473`, `nSequence = 0x8000045e` (locktime nonce mode);
  - `T_1` of 55 bytes;
  - one P2WPKH output, 29,494 sats.
- **Tests (`tests/test_mainnet.c`):** the interpreter (`verify.c`) accepts the mined witness, and our serializer reproduces the raw transaction and its txid byte for byte.

## 11. Measurements (2026-12-09)

Level 80, one P2WPKH payment, through the worker (Web Worker + WASM core + WebGPU filter). Every spend was verified in the page by `bitcoinjs-lib` and `tiny-secp256k1`.

| Device | Kernel rate | Warm-up | Spend time (search to signed tx) |
|---|---|---|---|
| Galaxy S25 Ultra (Adreno 8xx), Chrome 158 | 72 M tries/s; 74–76 M with a change output | 0.1–0.6 s | 8 spends: 0.85–7.25 s, mean 4.0 s |
| Desktop RTX 40 (D3D12), VS Code browser | 984 M tries/s | 9.6 s (shader compile, every page load there) | 6 spends: 0.13–0.82 s |

- The 8 phone spends took 1.47 times the expected tries by chance; at 65–70 M tries/s the expected search is about 2.7 s.
- The phone lowers its GPU clock from 1,200 to 832 MHz after about a minute of full load (measured on the earlier lock: 55 → 24–36 M tries/s). Level 80 ends before that; level 88 (2^35.46 tries, about 15–25 minutes at those rates) does not, and was not run on the phone.
- Not measured: iOS, the app's own WebView with this lock, low-end Android GPUs.

## 12. Open items

- External cryptographic review of §3 (our derivation), §6.2–§6.3 (tags and arrangement count) and §5.3 (nonce), before mainnet with real value.
- No mainnet spend of this lock by this core yet; no vector from a mined spend of it (§10.1).
- Paper caveats we inherit, as reported from the revised paper and its repository: the kept fraction (0.327) is sampled, not proved; the Lean development covers the pool rule and the resource counts only in part; the composition and the argument that `OP_ROLL` cannot reach outside the pool are not machine-checked; upstream ran no spend above level 80 with this lock on mainnet. The script does not check the tag length, so tags rely on RIPEMD160 preimage resistance.
- The scale estimate of §9.4 was made for the earlier lock and has to be redone before the UI cap is set.
- Quantum cost of the levels (Grover, about half the bits) is stated by the paper only at rest.
- WASM size: `pqsb.wasm` is about 1.4 MB, mostly libsecp256k1 precomputed tables. A smaller table is a size/speed trade to measure.
- Patent search before release.
- App integration is not started: entity and migration, store and composable, UI, i18n, and the fee estimator's P2WSH output size (§8).
