# 6. Signing (search)

> **Paper / upstream:** the match predicate, the signer's tag choice and the
> release only at cap 1 (§7). **Ours:** the C implementation, the order of
> checks and the verification before release.

## 6.1 Per-position match

For position ℓ, challenge `d = d_ℓ`, window `[lo, hi]` from `D_ℓ`:

1. Find `(j, e)`, `e ∈ {−1, +1}`, with `t = |d + e·s_j| ∈ [lo, hi]`.
2. Windows are disjoint (§3.3): at most one `j` matches; binary search over sorted `±s_j`.
3. No match: the nonce fails at ℓ.

## 6.2 Accepting one nonce

| # | Step | Drop the candidate when |
|---|---|---|
| 1 | `d_1` first (D₁ = 56: ≈ 2^−31 per entry), then `d_2..d_8`, stop at the first miss | a position misses |
| 2 | Matched entries `e_1..e_8` | not all distinct |
| 3 | Tags (`pqsb_pool_solve`): non-opening entries so the picks of §4.4 succeed, tried in upstream's order, first fit | no tags fit |
| 4 | Arrangement count (§6.3) | > 1 |
| 5 | Keys `A_ℓ`, `B_ℓ` (§6.4) | point at infinity (≈ 2^−250) |
| 6 | **Public release rule:** steps 2–4 read only indices the spend shows; the first accepted candidate is released, never a choice among hits | – |

- Group C has no other tag check between its own and its last lookup, so it
  has at most one candidate per case of which lookups sit below the tag;
  groups A and B try every non-opening entry left.
- Measured on 2,000 draws of 8 distinct entries vs upstream on the same
  draws (`tests/test_pool.c`): no tags fit 0.489 (upstream 0.488), kept at
  cap 1 0.325 (upstream 0.327; paper 0.327, sampled). Same tags and numbers
  on every draw.

## 6.3 Arrangement count

- **Forger knows:** the 8 openings and 3 tags of the spend.
- **Count:** placements of the 8 openings at the 8 positions and the 3 tags
  at the 3 groups, in any order, for which the picks of §4.4 succeed
  (`pqsb_pool_arrangements`). The spend is one of them.
- **Release only at 1.** Depth-first over the 11 events, stops at the second
  arrangement; runs only on candidate hits. Checked against brute force in
  `tests/test_pool.c`.

## 6.4 Witness of position ℓ

With `s = s_(e_ℓ)`, sign `e`, `z1 = z_(ℓ−1)`, `z0 = z_ℓ`:

| Item | Value |
|---|---|
| `T_ℓ` | `DER(r, t) ‖ 0x01`, `t = \|d_ℓ + e·s\|`, length exactly `D_ℓ` |
| `A_ℓ` | `r⁻¹·(e·s·κ − z1)·G` |
| `B_ℓ` | `r⁻¹·(−e·s·κ − z0)·G` |
| `Σ_ℓ` | opening of `e_ℓ` |
| group tag | `SHA256(Σ)` of its tag entry |
| `w_ℓ` | witness number (§4.2) |
| `sig_ord` | `k_ord` over `z_8` (RFC6979, low-s) `‖ 0x01` |

## 6.5 Verification before release (`pqsb_release_check`)

| # | Check |
|---|---|
| 1 | Interpreter (`verify.c`): the used opcodes; 201 ops, 3,600-byte script, 80-byte items, 100 items; BIP66 DER + `secp256k1_ecdsa_verify` (low-s); minimal numbers. The witness must pass |
| 2 | Same witness with the payment −1 sat must fail |
| 3 | Read entries and tags back from the serialized witness, re-run the picks, recount: must be 1 |
| 4 | Caller persists, then broadcasts |

- Any failure wipes the session (`PQSB_ERR_VERIFY`); nothing is released.
- **Offline only:** the first node that sees a spend counts as the
  broadcast. Never send it anywhere "to test" before it is persisted.
- At test time, two independent judges: Bitcoin Core (`tools/regtest.sh`)
  and `bitcoinjs-lib` + `tiny-secp256k1` (`tests/wasm_api.test.mjs`) (§10).
