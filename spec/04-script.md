# 4. Witness script (2,686 bytes, 201 ops)

> **Paper / upstream:** layout and schedule (§7, `script_of()`). **Ours:** the
> builder in `src/script.c`, which simulates the stack for every depth and
> fails unless the counts below match. The output equals upstream's byte for
> byte (§10).

Minimal pushes: 0 `OP_0`, 1..16 `OP_1..OP_16`, 17..127 one byte, 128..255
two bytes. Depths are 0-based from the top.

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

## 4.1 Resource counts (asserted)

| Part | Bytes | Ops |
|---|---|---|
| 113 commitment pushes | 2,373 | 0 |
| 3 tag checks + 8 lookups | 107 | 61 |
| 51 × `OP_2DROP` | 51 | 51 |
| 8 ECDSA blocks | 120 | 88 |
| `<P_ord> OP_CHECKSIG` | 35 | 1 |
| **Total** | **2,686** | **201** (the consensus maximum) |

## 4.2 Schedule and joins

A group's witness numbers are fetched once, joined into the number that
selects its tag commitment, and kept as copies for its lookups.

| Group | Positions (copy 0 first) | Joined number |
|---|---|---|
| A | 7, 2, 1 | `w₇ − w₂ + w₁` |
| B | 6, 3 | `\|w₆ − w₃\|` |
| C | 5, 4 | `\|w₅ − w₄\|` |

Events (schedule `AllBlCllllf`); `above` = copies left above the pool:

| # | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| Event | tag A | pos 1 | pos 2 | tag B | pos 3 | tag C | pos 4 | pos 5 | pos 6 | pos 7 | pos 8 (free) |
| Above | 3 | 2 | 1 | 3 | 2 | 4 | 3 | 2 | 1 | 0 | 0 |

- `w_ℓ` = pool depth of its commitment when taken + `above`, so `w − depth`
  is `(2, 1, 2, 3, 2, 1, 0, 0)` for positions 1..8.
- A tag check accepts when `joined − above` is the depth of the commitment
  its tag opens.
- Largest number 116: every number is one byte (empty vector for 0).

## 4.3 Witness stack (45 items)

Bottom → top (serialization order):

```
sig_ord
tag_A  tag_B  tag_C
position 8 … position 1:   T_ℓ  A_ℓ  Σ_ℓ  B_ℓ  w_ℓ
witnessScript
```

| Item | Size |
|---|---|
| `T_ℓ` | exactly `D_ℓ` |
| `Σ_ℓ` | 60 |
| `A_ℓ`, `B_ℓ` | 33 (compressed) |
| tag | 32 |
| `sig_ord` | ≤ 72 |
| `w_ℓ` | minimal script number: empty or 1 byte |

Every item ≤ 80 bytes (standard P2WSH policy).

## 4.4 Script picks

- **Pool:** remaining commitments, top first.
- **Lookup ℓ:** removes the entry at depth `w_ℓ − above` (`e_ℓ`).
- **Tag check:** removes the entry at depth `joined − above`, opened by `SHA256(Σ)`.
- After the 11 events, 102 entries remain.
- **Accepts only if** every `e_ℓ` is opened by `Σ_ℓ`, every tag entry by its
  tag, and all ECDSA blocks pass.
- `pqsb_pool_run` (`src/pool.c`) is this rule on indices; it reads no secret.

## 4.5 Address

`scriptPubKey = OP_0 <SHA256(witnessScript)>`, bech32 `bc1q…` (62 chars).
