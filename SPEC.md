# Quantum Vault — PQSB-segwit clean-room specification

Status: draft v0.1 (2026-12-06). Experimental, unaudited.

## 0. Provenance and clean-room rules

- **Sources used to write this spec:** the paper *Practical Quantum Safe Bitcoin: Introspection Signatures* (Espresso Systems, Dec 2026), the prose `.md` docs of the EspressoSystems/PQSB repository, and public Bitcoin mainnet transactions.
- **Sources NOT used:** any source code of that repository (`qsb2/*.py`, `solver/*`, `verifier/*`). The upstream repository has no license, so its code must not be copied, ported or consulted.
- **Implementers read only this spec,** the cited BIPs and public chain data. If something is missing here, the spec writer extends it from the paper and docs.
- **Attribution:** code headers and the UI credit "PQSB-segwit construction by Espresso Systems (paper)". This implementation is independent.
- **Cryptographic parameters are not ours to tune.** We use the paper's published 79-commitment layout so its bounds apply. Any other layout requires a new security analysis.

## 0.1 Implementation architecture

| Layer | Language | Runs in | Responsibility |
|---|---|---|---|
| `pqsb-core/src` | C99 | WASM (WebView), host `gcc` for tests | key derivation, script, tx + BIP143 digests, search state, hit decision, witness, script interpreter |
| `pqsb-core/wgsl` | WGSL | WebGPU compute (WebView) | **filter only:** nonce → digests → position-1 distance test |
| `pqsb-core/ts` | TypeScript | Web Worker | WASM loader, GPU dispatch, CPU-worker fallback, progress |
| App | TS / Vue | WebView | UTXOs, fees, broadcast, DB, UI (existing services) |

- **Audited libraries only for primitives.** Nothing below is hand-written:

| Primitive | Library | Version | License |
|---|---|---|---|
| secp256k1 keys, ECDSA sign (RFC6979, low-s), ECDSA verify, scalar ops mod q (`seckey_tweak_add/mul/negate`), point ops | `bitcoin-core/secp256k1` | v0.8.0 (submodule) | MIT |
| SHA-256, RIPEMD-160, HMAC, HKDF (RFC 5869), zeroize | Mbed TLS LTS | v3.6.8 (submodule) | Apache-2.0 |

- **Our own code** is limited to protocol glue: serialization, script assembly, the pool/pin rules, the interpreter for the opcodes of §4, and the search loop.
- **The GPU kernel is untrusted.** No audited WGSL SHA-256 exists, so the kernel only proposes candidate nonces. The C core recomputes every candidate from scratch with the audited libraries (§6.2–6.5). A faulty GPU can only waste time, never produce an invalid or weaker spend.
- **GPU self-test before every run:** SHA-256 known-answer tests, and a planted-hit job whose expected hit is known. Fall back to CPU workers if either fails.
- **Same C sources** can later be built for Android NDK / iOS if WebView performance is insufficient.

## 0.2 Worker boundary (app ⇄ pqsb worker)

The app knows nothing about scripts, pins, nonces or digests. It runs one dedicated Web Worker (`@blockvault/pqsb`), which hosts the WASM core and the GPU. The app passes only what follows.

| Request | App sends | Worker returns |
|---|---|---|
| `selftest` | – | `{ ok, gpu: { available, kat, rate } }` |
| `createVault` | `vaultKey` (32 B, §3.1), `level`, `network` | `{ address, scriptPubKey }` |
| `estimateSpend` | `level`, `outputs[]` | `{ weight, vsize }`: the largest the spend can be |
| `spendVault` | `vaultKey`, `level`, `network`, `utxo {txid, vout, value}`, `fundingTxHex`, `outputs[] {scriptPubKey, value}`, `maxFee` | progress events, then `{ txHex, txid, weight, vsize, tries }` |
| `cancel` | – | `{ cancelled }` |

Rules:

- **Only secret crossing the boundary:** `vaultKey`, the 32-byte private key at `m/9393'/coin'/v'` (§3.1). The mnemonic never leaves the app. The app zeroizes its copy after `postMessage` with a transferable `ArrayBuffer`.
- **Levels 64 and 72 are refused unless the request names a test network.** The worker checks it, not only the UI.
- **Fee sanity:** a signature spent on a wrong fee cannot be redone, so the core refuses the request before any secret is derived unless all of this holds (§0.3):
  - the outputs are below the UTXO value, and the fee is at most the caller's `maxFee`;
  - the fee is between 1 and 2,000 sat/vB on the largest possible size. Below 1 the spend may not relay; above 2,000 a change output is probably missing.
- **Funding check (TS layer of the worker, pending):** `fundingTxHex` must hash to `utxo.txid`, and its output `vout` must carry exactly `utxo.value` and the vault's scriptPubKey. BIP143 signs the input value: a wrong value yields a spend every node rejects, after the openings have been shown.
- **A zero `vaultKey` is refused.** It is a wiped buffer, and it would create a vault anyone can derive.
- **The witness script stays inside the worker** until the spend is returned: `createVault` returns only the address, the scriptPubKey and the script hash (§9.3).
- **Inside the worker:** the 79 scalars, the ordinary key and the GPU buffers are derived and live only in the WASM heap and the GPU. They are wiped on completion, cancel, error and `terminate()`.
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
| `pqsb_estimate_spend(level, outputs, len, weight)` | Largest weight for these outputs (ordinary signature of 72 bytes, every depth one byte). Level 88 with one P2WPKH payment gives the paper's 4,411 WU. |
| `pqsb_spend_begin(key, level, network, prev_txid, prev_vout, prev_value, outputs, len, max_fee)` | Validates, then derives the keys and draws the nonce key. |
| `pqsb_spend_search(count)` | Next `count` nonces on the CPU: 1 found, 0 not yet, < 0 error. |
| `pqsb_spend_check(counter)` | One GPU candidate, recomputed from scratch. Same results. |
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

- One construction: **PQSB-segwit with pins** (paper §6, App. C). It is a P2WSH output, its spend is standard and relays through the normal mempool.
- One layout: h = 9 positions, N = 79 commitments, c = 4 pins, μ = 120 arrangements.
- Levels are set only by the first position's length D₁:

| Level (bits) | D₁ | D₂..D₉ | Expected nonces | Allowed on |
|---|---|---|---|---|
| 64.09 | 58 | 59 | 2^15.79 | regtest only |
| 72.09 | 57 | 59 | 2^23.79 | regtest only |
| **80.09** | **56** | **59** | **2^31.79** | **mainnet default** |
| 88.09 | 55 | 59 | 2^39.79 | mainnet, opt-in (desktop-class hardware) |

- Not covered: PQSB-legacy and the 91-bit (h = 8, N = 110) lock. The GPU is used only as a filter (§7); there is no stand-alone GPU solver.

## 2. Notation and constants

- secp256k1 has field prime `p`, group order `q`, generator `G`.
- `κ = (q + 1) / 2 = 2⁻¹ mod q`.
- `R = κ·G`, and `r = x(R) mod q`. Verified value:
  `r = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63`. It is 166 bits, so its DER integer payload is 21 bytes and its top byte is < 0x80.
- `HASH160(x) = RIPEMD160(SHA256(x))`.
- `|x|` is the absolute value of x taken in the symmetric range `[-(q-1)/2, (q-1)/2]`.
- Digest integer: `z = int_be(sighash32) mod q`. This is how ECDSA reads a 32-byte hash.
- Positions are 1-indexed, `ℓ = 1..9`. Pinned positions are `ℓ = 1..4`.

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
- `prk = HKDF-Extract(SHA-256, salt = "BlockVault/PQSB-segwit/v1/level/" + level, ikm)`, with `level` in decimal (64, 72, 80, 88).
  - **One lock, one set of secrets.** The paper's key is single-use, and openings shared by two locks weaken both. The level is part of the salt, so the four levels of one vault key share no opening and no ordinary key.
- `expand(label, len) = HKDF-Expand(prk, info = label, len)`, where labels are ASCII.
- **Rejection sampling, never modular reduction.** `draw(label, bound)` returns the first `x = int_be(expand(label + "/" + k, 32))` for `k = 0, 1, 2, …` that satisfies the bound, with the top bits masked to the bound's bit length first. Every derived value is uniform and no bignum division is needed.
- The app derives `ikm` with its existing BIP32 code and passes only those 32 bytes to the worker (§0.2).
- **Seed entropy bounds the at-rest security.** The paper's secrets are fresh with min-entropy close to 256 bits; ours come from the mnemonic. With a 12-word seed the at-rest bound is 128 bits classically instead of the paper's ~150. **12-word seeds are accepted** (decision 2026-12-06): 128 bits is far above every in-flight level (§9.3).

### 3.2 Ordinary key

`k_ord = draw("ordinary", 1 ≤ x < q)` (no mask), and `P_ord = k_ord·G` (compressed, 33 bytes).

### 3.3 Secret scalars s₁..s₇₉

Every ± window must be disjoint from every other one, including across the `q/2` wrap. Use this cell construction:

1. Usable range: `U = [L + 1, (q − 1)/2 − L]`. Every value in it is a low-s scalar.
2. Cell width: `w = floor(|U| / N)`. Cell `k` (0-based) is `[U.lo + k·w, U.lo + (k+1)·w − 1]`.
3. Each value is drawn at least `L` away from its cell edges, inside `[cell.lo + L, cell.hi − L]`.
   - Adjacent scalars are then ≥ 2L + 1 apart, and `s` and `−s` are ≥ 4L + 1 apart.
   - `w ≈ 2^248.70`, so the draw interval `w − 2L ≈ 2^247.3` values, well above 2^200.
4. Secret cell order: a permutation `π` of `0..78` by Fisher–Yates. For `i = 78 … 1`: `k = draw("perm/" + i, x ≤ i)` on the low byte of the draw, masked to the bit length of `i`, then swap `π[i]` and `π[k]`.
5. Value: `s_j = cell(π(j−1)).lo + L + x`, with `x = draw("scalar/" + j, x < w − 2L)`, for `j = 1..79`.
6. The constants `L`, `U.lo`, `w` and `w − 2L` are precomputed and re-checked at start-up with libsecp256k1 scalar operations (`pqsb_selftest`).
7. Self-check after derivation:
   - sort all 158 values `±s_j`;
   - assert every gap is > 2L and every `s_j ≤ (q−1)/2`;
   - abort if any check fails.

### 3.4 Openings, commitments, tags

- Opening: `Σ_j = DER(r, s_j) || 0x01`. This is always exactly 60 bytes: `30 39 02 15 <r:21> 02 20 <s_j:32> 01` (DER body 57 bytes).
  - `s_j ∈ [2^248 − 1, 2^255)`, so its minimal DER payload is exactly its 32-byte big-endian form: top byte < 0x80, and a `00` top byte only when the next byte is ≥ 0x80. Assert this.
  - The public mainnet openings (§10) have this exact header.
- Commitment: `C_j = HASH160(Σ_j)` (20 bytes).
- Tag: `tag_j = SHA256(Σ_j)` (32 bytes). Note that `C_j = RIPEMD160(tag_j)`.

### 3.5 Script order

The commitments are pushed as `<C_79> … <C_1>`, so `C_1` is on top. The pool index `j−1` (0-based depth from the top of the pool) refers to `C_j`. The secret cell order (§3.3.4) keeps the script order unrelated to scalar magnitude.

## 4. Witness script (1,985 bytes, 201 counted ops)

The builder must generate the depths by simulating the stack (§4.4) and assert they equal the formulas below. Minimal pushes: small ints 1..16 as `OP_1..OP_16`, others as a 1-byte push. Depths are 0-based from the top.

```
<C_79> ... <C_1>                                   # pool, 79 × 21 bytes
# pinned positions i = 1..4
<N+2i-2> OP_PICK OP_ROLL                           # copy index, take commitment out
<N+2i>   OP_PICK OP_HASH160 OP_EQUALVERIFY         # opening Σ_i matches it
<N+2i-3> OP_ROLL [<i-1> OP_ADD] OP_ROLL            # index again (+i-1), take the pin commitment
<N+2i+1> OP_ROLL OP_RIPEMD160 OP_EQUALVERIFY       # tag matches pin commitment
# unpinned positions ℓ = 5..9
<N+3ℓ-c-3> OP_ROLL OP_ROLL
<N+3ℓ-c-2> OP_PICK OP_HASH160 OP_EQUALVERIFY
OP_2DROP × 33                                      # drop the 66 unused commitments
# ECDSA blocks ℓ = 1..9
OP_OVER OP_3 OP_PICK OP_CHECKSIGVERIFY             # (Σ, A) at context ℓ-1
OP_3 OP_PICK OP_SIZE <D_ℓ> OP_EQUALVERIFY          # |T| == D_ℓ
OP_OVER OP_CHECKSIGVERIFY                          # (T, B) at context ℓ-1
OP_CODESEPARATOR
OP_CHECKSIGVERIFY                                  # (Σ, B) at context ℓ
OP_CHECKSIGVERIFY                                  # (T, A) at context ℓ
<P_ord> OP_CHECKSIG                                # ordinary signature at context 9
```

`[<i-1> OP_ADD]` is omitted for i = 1. With N = 79, c = 4:

| Step | Depths |
|---|---|
| Pins i = 1..4 | `(79,81,78,82) (81,83,80,84) (83,85,82,86) (85,87,84,88)` |
| Unpinned ℓ = 5..9 | `(87,88) (90,91) (93,94) (96,97) (99,100)` |

These values match the mainnet script in §10.

### 4.1 Resource counts (must assert)

| Part | Bytes | Counted ops |
|---|---|---|
| 79 commitment pushes | 1,659 | 0 |
| 9 selections + 4 pins | 123 | 68 |
| 33 × OP_2DROP | 33 | 33 |
| 9 ECDSA blocks | 135 | 99 |
| `<P_ord>` + OP_CHECKSIG | 35 | 1 |
| **Total** | **1,985** | **201** |

### 4.2 Address

P2WSH: `scriptPubKey = OP_0 <SHA256(witnessScript)>`, encoded as a bech32 `bc1q…` address (62 characters).

### 4.3 Witness stack (51 items incl. script)

Listed bottom → top, i.e. in serialization order:

```
sig_ord
group 9 … group 5:      T_ℓ  A_ℓ  Σ_ℓ  B_ℓ  j_ℓ
group 4 … group 1:  tag_ℓ  T_ℓ  A_ℓ  Σ_ℓ  B_ℓ  j_ℓ
witnessScript
```

- `j_ℓ` is the 0-based pool depth at the time of selection, encoded as a **minimal script number**: depth 0 is the empty vector; 1..78 is one byte.
- `T_ℓ` is exactly `D_ℓ` bytes, `Σ_ℓ` is 60 bytes, `A_ℓ` and `B_ℓ` are compressed keys (33 bytes), `tag` is 32 bytes, and `sig_ord` is ≤ 72 bytes.
- Every item is ≤ 80 bytes, which meets standard P2WSH policy.

### 4.4 Pool rule (selection semantics)

- **Pool:** the ordered list of remaining commitments, top first.
- **Position ℓ:** removes the entry at pool depth `j_ℓ` (the selected entry `e_ℓ`).
- **Pinned position i:** after that removal, also removes the entry now at depth `j_i + (i − 1)`. That is the pin entry `π_i`, opened by its tag.
- **End of the positions:** 13 entries have been removed and 66 remain.
- **The script accepts only if:** every `e_ℓ` is opened by `Σ_ℓ`, every `π_i` by `tag_i`, and all ECDSA blocks pass.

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

### 5.2 Digests z₀..z₉ (BIP143, SIGHASH_ALL)

- `z_k` is the BIP143 sighash with `scriptCode = witnessScript[after the k-th OP_CODESEPARATOR …]`, serialized with its varint length.
  - `z_0` uses the full witness script.
  - The ordinary signature is computed over context 9, so it signs `z_9`.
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
| `locktime` | `nLockTime ∈ [500,000,000, 500,000,000 + 2^29)`, then `nSequence = 0x80000000 \| k` | no (paper Remark 3, "unverified") | parsing / vector tests only |

- **What the proof assumes:** a fresh uniform 256-bit nonce per try, and "the failed rounds release nothing, and their nonces stay hidden" (paper §3.4).
- **How ρ is generated (decision 2026-12-06):** `ρ_c = SHA256(k ‖ c)`, where `k` is a random 32-byte nonce key per search and `c` is the try counter as 8 bytes big-endian.
  - The message is 40 bytes, so it is one SHA-256 compression: one more per try than a plain counter, about one in ten.
  - The released ρ reveals neither `k`, nor `c`, nor the nonce of any failed try.
  - The nonces are pseudorandom, not truly uniform as the paper assumes. The gap is the standard assumption that SHA-256 with a secret 256-bit prefix and a fixed-length input is a PRF.
  - `k` comes from the system CSPRNG, is never stored, never leaves the WASM heap and the GPU, and is wiped on a hit, on cancel and on error. A search that stops restarts with a new `k`: the search has no memory.
  - Rejected alternative: `base ⊕ c`. The released ρ would reveal every failed nonce, about 2.5 bits about the position of each unopened scalar over a level-80 search. We know no attack from it, but it is outside the proof. The bench kernel still uses it and must not be reused for production (§11).
- The nonce output is last, so `hashOutputs` has a fixed midstate and only its tail changes per try.

## 6. Signing (search)

### 6.1 Per-position match (distance predicate)

For position ℓ with challenge `d = d_ℓ` and length window `[lo, hi]` from `D_ℓ`:

1. Find every `(j, e)` with `e ∈ {−1, +1}` such that `t = |d + e·s_j| ∈ [lo, hi]`.
2. Because the windows are disjoint, at most one `j` matches (§3.3). Use a binary search over the sorted `±s_j`.
3. If there is no match, the nonce fails at position ℓ (early reject).

### 6.2 Candidate acceptance for one nonce

1. **Early reject.** Compute `d_1` first: it is the strictest test (D₁ = 56 → hit chance ≈ 2^−31 per entry). Then compute `d_2..d_9` in order and stop at the first miss.
2. **Distinct entries.** Each position yields a matched entry `e_ℓ`, and the 9 entries must be distinct.
3. **Pool feasibility.** Simulate §4.4 with the honest choice. Each pinned position i needs the entry at depth `depth(e_i) + i − 1` after the removal to exist, and that entry must not be any `e_m` for a later position m.
4. **Arrangement count.** It must equal μ = 120 (§6.3). Drop the candidate otherwise (≈5% are dropped).
5. **Keys.** Build `A_ℓ` and `B_ℓ` (§6.4). If either is the point at infinity, drop the candidate (probability ≈ 2^−250).
6. **The release rule is public.** Steps 2–4 read only the commitment indices that the released spend shows. No other filter may depend on the secret scalars, and the first accepted candidate is the one released: never choose among several hits.

Measured over random matches (`tests/test_pool.c`), against the paper: entries distinct 0.622 (exact 0.6233), pool feasible 0.609 (paper's W: 0.6080), 120 arrangements 0.950 (paper's sampled f ≈ 0.95). So about 36% of the nonces that match all nine positions are released.

### 6.3 Arrangement count (forger's variants)

- **Known to the forger:** the 9 opened entries `{e_ℓ}` and the 4 tagged entries `{π_i}`.
- **Count `X`:** the ordered 4-tuples `(o_1..o_4)` of distinct opened entries such that simulating §4.4 with `o_i` at pinned position i makes every pin land on a tagged entry that is still in the pool. Any of the remaining 5 opened entries may go to positions 5..9; their pool depths are free.
- **Arrangements:** `X · 5!`.
- **Release rule:** release only if `X == 1`, i.e. the honest tuple is the only one.
- **Cost:** 9·8·7·6 = 3,024 tuples, each simulated in O(13) steps. This is cheap and runs only on candidate hits.

### 6.4 Witness construction for position ℓ

With `s = s_(e_ℓ)` and the matched sign `e`, let `z1 = z_(ℓ−1)` and `z0 = z_ℓ`:

- `t = |d_ℓ + e·s|`, and `T_ℓ = DER(r, t) || 0x01` (length is exactly `D_ℓ`).
- `A_ℓ = r⁻¹·(e·s·κ − z1)·G`.
- `B_ℓ = r⁻¹·(−e·s·κ − z0)·G`.
- `Σ_ℓ = opening(e_ℓ)`, `tag_i = SHA256(Σ_(π_i))`, and `j_ℓ` is the pool depth.
- Finally, sign `z_9` with `k_ord` (RFC6979, low-s) to get `sig_ord || 0x01`.

### 6.5 Mandatory verification before persisting

1. **Script interpreter (C, `verify.c`):**
   - covers exactly the opcodes used;
   - enforces the limits (201 ops, 3,600-byte script, 80-byte items, 100 items);
   - runs full ECDSA checks (BIP66 strict DER, then `secp256k1_ecdsa_verify`, which requires low-s) and minimal-number rules;
   - the witness must pass.
2. **Negative check:** the same witness with the payment output reduced by 1 sat must fail.
3. **Arrangements on the final witness:** recount from the serialized witness; it must be 120.
4. **Persist, then broadcast:** persist `{signedTxHex, txid}` first, then broadcast.

- **All of this is offline.** A signed spend shows the openings, so the first node that sees it counts as the broadcast. Never send it to a third-party node for a "test" before it is persisted.
- **Where it runs:** steps 1–3 are `pqsb_release_check` (`release.c`), called on every hit before the core reports it. A failure wipes the session and returns `PQSB_ERR_VERIFY`; nothing is released.
- **Bitcoin Core is the reference, at test time.** `tools/regtest.sh` funds a vault on regtest, spends it through the public API, and requires `testmempoolaccept` (policy), a mined block (consensus), the same txid and weight, and a rejection of the −1 sat variant. It must pass before any release.
- **Second independent stack, at test time.** `tests/wasm_api.test.mjs` drives the WASM exports and re-verifies the spend with `bitcoinjs-lib` (parsing, txid, weight, the ten BIP143 digests) and `tiny-secp256k1` (all 37 ECDSA checks).

## 7. GPU filter interface (job contract)

### 7.1 Work split

| Step | Where | Rate per nonce |
|---|---|---|
| nonce `ρ_c` (1 compression), `hashOutputs` with it, then `z_0`, `z_1` (≈ 9 compressions from midstates) | GPU | every nonce |
| `d_1 = 2(z_1 − z_0) mod q`, distance test against 158 signed scalars at D₁ | GPU | every nonce |
| positions 2..9, distinctness, pool, arrangements, keys | C (WASM) | ≈ 79·2^−31 ≈ 2^−24.7 of nonces |
| witness, interpreter, persist | C (WASM) | once |

### 7.2 Job buffers (written by the C core, read by WGSL)

- SHA-256 midstates and tail blocks for `hashOutputs`, `z_0` and `z_1`, with the byte offset of the nonce.
- The nonce key `k` (32 bytes, **secret until the search ends**) and the counter range for this dispatch.
- Sorted signed scalars `±s_j` (**secret**) and the D₁ window `[lo, hi]`.
- `q` as 8 × u32 limbs.
- Output: an append buffer of candidate counters, capped per dispatch.

### 7.3 Rules

- **C re-checks every candidate** from the counter alone (§6.2–6.5). Candidates are hints, never trusted.
- **Secrets stay in memory only:** WASM heap and GPU buffers. Never write them to disk, logs, IndexedDB, `postMessage` to the main thread, or the console. Zeroize the WASM heap regions and overwrite and destroy the GPU buffers on finish, cancel or error.
- **No checkpoint.** The search has no memory, so a stopped search restarts with a new nonce key (§5.3) and loses nothing. Nonce material is never written to disk.
- **Foreground only:** the search runs while the app is visible with the screen kept on. The WebView is throttled in the background, so a hidden app pauses the search.
- **CPU fallback:** N Web Workers, each with its own WASM instance and its own nonce key, running `pqsb_spend_search`. Independent keys need no counter coordination and no `SharedArrayBuffer`. The first worker to report a hit wins; the others are ended.

## 8. Fees and sizes

- **Spend weight:** about 4,412 WU (1,103–1,104 vB) with 1 P2WPKH payment output plus the nonce output, no change. The paper's bound of 4,411 WU (App. C) is for D₁ = 55; each level below adds 1 WU. Bitcoin Core reports 1,104 vB for our regtest spends at levels 64 and 72.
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
   - The levels are classical bounds on a forger working inside the in-flight window. The paper's scale estimate ("not a proof") is ~1,060 blocks of the network's hashing, about 3,300 BTC of block rewards, at 88 bits.
   - By the same method, **80 bits is about 4 blocks, about 13 BTC** (our calculation). The UI cap at the default level must stay well below that, and larger amounts use level 88.
   - The paper has "not formally established when a security level is sufficient", and signing time has high variance.

## 10. Public test vectors (chain data only)

- **88-bit lock with pins:**
  - funding `0f48e4ae9a71dc1848fe33c69057a09d33b640bb22e38e91bcf74565cc14266a:11`, 31,614 sats;
  - spend `fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4`, block 978,542.
- **What we observed (mempool.space API, 2026-12-06):**
  - 51 witness items; script 1,985 bytes; weight 4,238; version 2;
  - `nLockTime = 873,553,473`, `nSequence = 0x8000045e` (locktime nonce mode);
  - item sizes match §4.3, with `T_1` of 55 bytes and the top index `0x4c` (76);
  - decoded script depths match §4 exactly;
  - one P2WPKH output, 29,494 sats.
- **Tests (`tests/test_mainnet.c`):**
  1. Parse the spend.
  2. Rebuild the script from its 79 commitments and `P_ord`: the bytes must be identical and its hash must equal the funding output.
  3. The interpreter (`verify.c`) accepts the witness, and all 37 ECDSA relations hold.
  4. Our pool rule reproduces the released depths and pins, and the arrangement count is 120.
  5. Mutations must be rejected: amount −1 sat, two tags swapped, an index moved, `A` and `B` exchanged, a `T` padded by one byte.
  6. Our serializer reproduces the raw transaction byte for byte, and our txid matches.
- **Second public vector (no pins):** spend `aa73b4816285c47069c989753a756c0afe24924a7140fd4456d8c1459e3bc8b7`. Use it for parser robustness only; that layout is not built.

## 11. Open items

- External cryptographic review of §3 (our derivation) and §6.3 (arrangement count), before mainnet with real value.
- The production WGSL kernel is not written yet. The bench kernel uses `base ⊕ c`, not the nonce of §5.3, and has no job export from the C core.
- The TS worker is not written yet; it owes the funding check of §0.2.
- WASM size: `pqsb.wasm` is 1.38 MB, mostly libsecp256k1 precomputed tables. A smaller table is a size/speed trade to measure.
- Paper caveats we inherit: f is only sampled; App. C (pins) is not machine-checked nor independently reviewed; the Lean proofs do not cover the tag chains; levels 64 and 72 are marked open upstream; the script does not check the tag length, so pins rely on RIPEMD160 preimage resistance.
- Quantum cost of the levels (Grover, about half the bits) is stated by the paper only for 91 bits and at rest.
- Patent search before release.
- License request to Espresso Systems is pending (GitHub issue #3 asks for MIT/Apache).
- On-device rate measurements on Android and iOS, to set the level/time table shown to users.
