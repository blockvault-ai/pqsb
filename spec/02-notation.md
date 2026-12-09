# 2. Notation and constants

| Symbol | Value |
|---|---|
| `p`, `q`, `G` | secp256k1 field prime, group order, generator |
| `κ` | `(q + 1) / 2 = 2⁻¹ mod q` |
| `R`, `r` | `R = κ·G`, `r = x(R) mod q = 0x3b78ce563f89a0ed9414f5aa28ad0d96d6795f9c63` (166 bits: 21-byte DER payload, top byte < 0x80) |
| `HASH160(x)` | `RIPEMD160(SHA256(x))` |
| `\|x\|` | absolute value in the symmetric range `[-(q-1)/2, (q-1)/2]` |
| `z` | `int_be(sighash32) mod q`, as ECDSA reads a hash |
| `ℓ` | position, `1..8` |
| Groups | A = {7, 2, 1}, B = {6, 3}, C = {5, 4}; position 8 free (§4.2) |

## 2.1 Length windows

`D` is the `OP_SIZE` of a short signature `T`: DER framing (6) + `r` (21) +
`t` payload `b` + sighash byte (1), so `D = 28 + b`.

- A positive minimal DER integer of exactly `b` bytes: `t ∈ [lo_b, hi_b]`,
  `lo_b = 2^(8b−9)`, `hi_b = 2^(8b−1) − 1`.
- `L = hi_31 = 2^247 − 1` (D = 59) is the largest window.

| D | b | lo_b | hi_b |
|---|---|---|---|
| 55 | 27 | 2^207 | 2^215 − 1 |
| 56 | 28 | 2^215 | 2^223 − 1 |
| 57 | 29 | 2^223 | 2^231 − 1 |
| 58 | 30 | 2^231 | 2^239 − 1 |
| 59 | 31 | 2^239 | 2^247 − 1 |
