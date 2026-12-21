# pqsb specification

PQSB-segwit with tags over groups, as built by this repository.
Status: **v1.0 (2026-12-21)**. In production at [BlockVault](https://blockvault.ai)
(Quantum Vaults, Bitcoin mainnet).

## Sources

| Source | What we take from it |
|---|---|
| **Paper:** *Practical Quantum Safe Bitcoin: Introspection Signatures*, Espresso Systems, Dec 2026 (revised). [EspressoSystems/PQSB](https://github.com/EspressoSystems/PQSB), `Paper/introspection-pqsb.pdf` | The construction, its layout, its security bounds and their assumptions |
| **Upstream code:** `pqai-btc-everything/implementation-app/qsb2/p2wsh_tags.py`, commit `3580b12` (MIT) | Script layout, tag schedule, signer's choice of tags, arrangement count. Ported to C, not copied ([NOTICE](../NOTICE)) |
| **Bitcoin:** BIP32, BIP39, BIP66, BIP143, Bitcoin Core 32.1 policy | Keys, DER, digests, relay rules |

The paper is the reference for **why** the lock is secure. This folder says
**exactly what we build**, where we follow the paper and where we add our own
choices. [01-construction.md](01-construction.md) maps one to the other.

## Contents

| § | File | Covers |
|---|---|---|
| 0 | [00-architecture.md](00-architecture.md) | Layers, worker boundary, C API |
| 1 | [01-construction.md](01-construction.md) | The paper's construction and how we use it; levels |
| 2 | [02-notation.md](02-notation.md) | Constants, length windows |
| 3 | [03-keys.md](03-keys.md) | Vault key, HKDF, scalars, openings, commitments |
| 4 | [04-script.md](04-script.md) | Witness script, schedule, witness stack, address |
| 5 | [05-transaction.md](05-transaction.md) | Spend template, BIP143 digests, nonce |
| 6 | [06-signing.md](06-signing.md) | Search, acceptance, arrangements, witness, release checks |
| 7 | [07-gpu.md](07-gpu.md) | GPU filter: job buffer, kernel shape, self-test |
| 8 | [08-fees.md](08-fees.md) | Weights and fees |
| 9 | [09-operations.md](09-operations.md) | One spend per vault, restore, limits |
| 10 | [10-vectors.md](10-vectors.md) | Test vectors and Bitcoin Core checks |
| 11 | [11-measurements.md](11-measurements.md) | Device measurements |
| 12 | [12-roadmap.md](12-roadmap.md) | Roadmap and assumptions inherited from the paper |

Section numbers are stable: code comments cite them as `SPEC.md 3.1`, which
is §3.1 in `03-keys.md`.

## Reading order

- **Integrating the package:** 00, 09, 08.
- **Reviewing the cryptography:** 01, 02, 03, 05.3, 06, 12.
- **Reviewing the GPU path:** 07, 06.2, 06.5.

## Conventions

- **MUST / never** mark rules the code enforces; a test or a check is named next to each.
- Numbers are exact unless marked ≈; byte sizes are serialized sizes.
- "Paper §x" cites the revised paper; "upstream" is the Python above.
