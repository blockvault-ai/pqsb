# 5. Transaction and digests

## 5.1 Spend transaction

| Field | Value |
|---|---|
| version | 2 |
| inputs | exactly 1: the vault outpoint, `nSequence = 0xfffffffd` |
| `nLockTime` | 0 |
| output 1 | payment, any standard type, ≥ dust |
| output 2 (optional) | change: an ordinary wallet address or a **new** vault, never this one |
| last output | nonce: value 0, `6a 20 <ρ>` (`OP_RETURN` 32 bytes) |

**One signature per vault, ever.** Persist before broadcast; retries resend
the same bytes; no RBF (§9).

## 5.2 Digests z₀..z₈ (BIP143, SIGHASH_ALL)

`z_k` uses `scriptCode = witnessScript` after the k-th `OP_CODESEPARATOR`
(`z_0` the full script). The ordinary signature signs `z_8`.

| Signature | Key | Context | Digest |
|---|---|---|---|
| Σ_ℓ | A_ℓ | before the separator | z_(ℓ−1) |
| T_ℓ | B_ℓ | before the separator | z_(ℓ−1) |
| Σ_ℓ | B_ℓ | after the separator | z_ℓ |
| T_ℓ | A_ℓ | after the separator | z_ℓ |

Challenge of position ℓ: `d_ℓ = (z_ℓ − z_(ℓ−1)) / κ = 2·(z_ℓ − z_(ℓ−1)) mod q`.

## 5.3 Nonce

> **Paper:** a fresh uniform 256-bit nonce per try, and failed tries release
> nothing (§4.3, App. D.1, §3.4). Remark 3: a predictable locktime nonce
> loses 15.9 / 11.9 / 7.9 / 3.9 bits at levels 64 / 72 / 80 / 88; "uniform
> 256-bit OP_RETURN nonces eliminate this attack". **Ours:** a PRF nonce in
> the last output. Upstream's signer grinds the locktime; we never do.

`ρ_c = SHA256(k ‖ be64(c))`, `k` = 32 random bytes per search, `c` = try counter.

| Property | Value |
|---|---|
| Cost | one compression per try (40-byte message), ≈ 1 in 10 of the per-try work |
| Hides | `k`, `c` and every failed nonce |
| Gap to the paper | pseudorandom, not uniform: assumes SHA-256 with a secret 256-bit prefix is a PRF |
| `k` | from the system CSPRNG; never stored; only in the WASM heap and GPU; wiped on hit, cancel, error. A stopped search restarts with a new `k` |
| Extra size | one output, 43 bytes |

| Mode | Varies | In the proof | Use |
|---|---|---|---|
| `opreturn` (default) | ρ in the last output | yes, with fresh uniform ρ | all real spends |
| `locktime` | `nLockTime ∈ [5·10⁸, 5·10⁸ + 2^29)`, then `nSequence = 0x80000000 \| k` | no | parsing tests only |

- Rejected: `base ⊕ c` reveals every failed nonce (outside the proof). The
  bench kernel in `bench/webgpu` still uses it and must not be reused.
- The nonce output is last, so `hashOutputs` has a fixed midstate.
