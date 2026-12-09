# 10. Test vectors

## 10.1 Upstream vectors (this lock)

Made by `tools/tags_vectors.py` with upstream `qsb2/p2wsh_tags.py` at `3580b12`.
The C core shares no code with it.

| Vector | Checked by | Requires |
|---|---|---|
| `tests/vectors/tags_spend.hex`: a whole spend found and signed by upstream (level 80 layout, 59 bytes at every position) | `tests/test_upstream.c` | same script from its commitments (2,686 B, 201 ops), witness passes our interpreter (33 ECDSA checks), same tags and numbers, 1 arrangement |
| `tests/vectors/tags_pool.inc`: 2,000 draws of 8 of 113 openings with upstream's result | `tests/test_pool.c` | same fit, tags, numbers and count on every draw |

No mined spend of this lock exists yet to test against.

## 10.2 Bitcoin Core (regtest)

`tools/regtest.sh`, Bitcoin Core 32.1 (2026-12-09): level 64 via the C tool,
72 and 80 via the worker stack. Each run requires `testmempoolaccept`, a
mined block, the same txid and weight (1,223 vB), refusal of a wrong funding
output and rejection of the −1 sat variant. All pass; CI runs level 64.

## 10.3 Mainnet spend of the earlier lock

A check of the interpreter, BIP143 digests and serializer against a
transaction Bitcoin accepted (the lock itself is no longer built).

| Field | Value |
|---|---|
| Funding | `0f48e4ae9a71dc1848fe33c69057a09d33b640bb22e38e91bcf74565cc14266a:11`, 31,614 sat |
| Spend | `fa160ab0659890d7d6945f63fd84448b074f1592d476b4fed931254778cd57b4`, block 978,542 |
| Shape | 51 witness items, 1,985-byte script, weight 4,238, `T_1` 55 bytes, one P2WPKH output (29,494 sat) |
| Nonce | `nLockTime = 873,553,473`, `nSequence = 0x8000045e` (locktime mode) |

`tests/test_mainnet.c`: our interpreter accepts the mined witness; our
serializer reproduces the raw transaction and txid byte for byte.
