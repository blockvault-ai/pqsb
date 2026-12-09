# 3. Key material

> **Paper:** secret scalars in disjoint cells with more than 2^200 values
> each, fresh and single-use. **Ours:** everything below, derived
> deterministically from the wallet seed so vaults restore from it.

## 3.1 Vault root

| Step | Definition |
|---|---|
| Path | `m/9393'/coin'/v'` (BIP32 from the BIP39 seed); `v` = vault index, `coin` = 0 mainnet, 1 test networks; all hardened |
| `ikm` | `privkey(m/9393'/coin'/v')`, 32 bytes. No public key or xpub of this path is computed |
| `prk` | `HKDF-Extract(SHA-256, salt = "BlockVault/PQSB-segwit-tags/v1/level/" + level, ikm)`, level in decimal |
| `expand(label, n)` | `HKDF-Expand(prk, info = label, n)`, ASCII labels |
| `draw(label, bound)` | first `x = int_be(expand(label + "/" + k, 32))`, `k = 0, 1, …`, masked to the bound's bit length, that meets the bound. **Rejection sampling, never `mod`** |

- **One lock, one set of secrets.** The level is in the salt, so the levels
  of one key share no opening and no ordinary key. The earlier lock used
  `BlockVault/PQSB-segwit/v1/level/…` and shares nothing either.
- The caller derives `ikm` and passes only those 32 bytes (§0.2).
- **Seed entropy bounds the at-rest level:** 128 bits with a 12-word seed
  (paper: ≈ 150, §8.3). Accepted 2026-12-06: far above every in-flight level.

## 3.2 Ordinary key

`k_ord = draw("ordinary", 1 ≤ x < q)` (no mask); `P_ord = k_ord·G`, compressed.

## 3.3 Secret scalars s₁..s₁₁₃

Every ± window must be disjoint from every other, across the `q/2` wrap too.

| # | Step |
|---|---|
| 1 | Usable range `U = [L + 1, (q − 1)/2 − L]` (all low-s) |
| 2 | Cell width `w = floor(\|U\| / 113)`; cell `k` = `[U.lo + k·w, U.lo + (k+1)·w − 1]` |
| 3 | Draw inside `[cell.lo + L, cell.hi − L]`: neighbours ≥ 2L + 1 apart, `s` and `−s` ≥ 4L + 1. `w ≈ 2^248.18`, so `w − 2L ≈ 2^245 > 2^200` (asserted) |
| 4 | Secret cell order `π` by Fisher–Yates: `i = 112 … 1`, `k = draw("perm/" + i, x ≤ i)`, swap `π[i]`, `π[k]` |
| 5 | `s_j = cell(π(j−1)).lo + L + draw("scalar/" + j, x < w − 2L)`, `j = 1..113` |
| 6 | `L`, `U.lo`, `w`, `w − 2L` precomputed, re-checked by `pqsb_selftest` |
| 7 | Self-check: sort the 226 values `±s_j`; every gap > 2L, every `s_j ≤ (q−1)/2`; abort otherwise |

## 3.4 Openings, commitments, tags

| Item | Definition | Size |
|---|---|---|
| Opening `Σ_j` | `DER(r, s_j) ‖ 0x01` = `30 39 02 15 <r> 02 20 <s_j> 01` | 60 B |
| Commitment `C_j` | `HASH160(Σ_j)` | 20 B |
| Tag `tag_j` | `SHA256(Σ_j)`, so `C_j = RIPEMD160(tag_j)` | 32 B |

`s_j ∈ [2^248 − 1, 2^255)`, so its minimal DER payload is its 32-byte form
(asserted). Mainnet openings and the upstream vector have this header.

## 3.5 Script order

Pushed as `<C_113> … <C_1>`: `C_1` on top, pool index `j−1` is `C_j`. The
secret cell order (step 4) keeps script order unrelated to magnitude.
