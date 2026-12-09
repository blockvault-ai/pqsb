# 1. Construction: the paper and how we use it

## 1.1 The idea in one paragraph

A P2WSH script checks ECDSA signatures with a fixed nonce point `R`, so a
signature's size depends on the transaction digest. The script requires
signatures of exact short sizes at 8 positions. Producing them takes a
search over transaction nonces, and it needs secret scalars that only the
owner knows; a quantum attacker who breaks ECDSA still has to redo that
search after seeing the spend. The released spend opens 8 of 113 hidden
commitments, and the script's picks (tags over groups) leave a forger a
single way to reuse them. The level, in bits, is the classical work a forger
needs while the spend is unconfirmed.

## 1.2 Paper → this spec

| Concept | Paper | We do | Here |
|---|---|---|---|
| Lock with tags over groups: h = 8, N = 113, groups {7,2,1} {6,3} {5,4}, position 8 free, cap 1 | §7 | Exactly this layout; no tuning | §1.4, §4 |
| Length windows per level (D₁ = 56 at 80 bits, D₂..₈ = 59) | §7 | Same lengths | §1.4, §2.1 |
| Secret scalars in disjoint cells, > 2^200 values each | construction | Our cell layout and HKDF derivation from the wallet seed | §3 |
| Uniform 256-bit nonce per try; failed tries stay hidden | §4.3, App. D.1, §3.4 | `ρ_c = SHA256(k ‖ c)`: a PRF instead of truly uniform | §5.3 |
| Locktime nonce loses 15.9 / 11.9 / 7.9 / 3.9 bits at 64 / 72 / 80 / 88 | Remark 3 | Never used for real spends | §5.3 |
| Signer's choice of tags, arrangement count, release only at cap | §7, upstream | Ported to C; checked on 2,000 upstream draws | §6.2, §6.3, §10 |
| At rest ≈ 150 bits; secure if either the hash construction or ECDSA holds | §8.3 | Holds only while script and keys stay secret, and up to the seed's entropy | §3.1, §9.3 |
| GPU solver | upstream grinds locktime on GPU | GPU is an untrusted filter; the C core decides | §7 |

## 1.3 What is ours, and what we refuse

- **Ours:** key derivation (§3), the PRF nonce (§5.3), the C core, the GPU
  filter (§7), the worker and its API (§0).
- **Refused:** any other layout (it would need a new security analysis), the
  locktime nonce, choosing among several hits (§6.2 step 6), re-signing (§9).
- **Not covered:** PQSB-legacy, the earlier lock with pins, upstream's
  9-position variants, level 96.

## 1.4 Levels

Only the first position's length `D₁` changes with the level.

| Level (bits) | D₁ | D₂..D₈ | Expected tries | Allowed on |
|---|---|---|---|---|
| 64 | 58 | 59 | 2^11.46 | test networks |
| 72 | 57 | 59 | 2^19.46 | test networks |
| **80** | **56** | **59** | **2^27.46** | **mainnet default** |
| 88 | 55 | 59 | 2^35.46 | mainnet, opt-in (desktop GPU) |

- Measured (`tools/tries_stats.mjs`, 1,500 vaults at level 64): mean 2^11.41.
- Upstream names the layout schedule `AllBlCllllf`, joins `422`.

## 1.5 History

- v0.1 was clean-room (upstream had no license) and built the earlier lock
  with pins (9 positions, 79 commitments, 4 pins).
- Upstream became MIT on 2026-12-07 and replaced that lock on 2026-12-08;
  v0.2 follows the new lock.
- The earlier lock used another HKDF salt (§3.1), so the two share no
  opening. None of its vaults was funded outside regtest.
