# 9. Operational safety

> **Paper:** the bound holds for one released signature; at rest ≈ 150 bits,
> and the lock holds if either the hash construction or ECDSA does (§8.3).
> **Ours:** the rules a wallet must follow for that to be true.

## 9.1 One deposit, one signature

- Show the address for a single deposit; mark it "funded, do not reuse".
- Extra outputs at a vault address are **never spent**: anyone can send
  dust there. Show them as locked for good.
- Sign only after the funding is confirmed: a replaced funding wastes the
  signature on an outpoint that does not exist.
- Persist the signed spend before broadcast; resend the same bytes.

## 9.2 Restore from seed

- Scan `v = 0..` with a gap limit of 5, by address history.
- An address with any spend (confirmed or in mempool) is `spent`: never sign again.
- A spend signed and then dropped from the mempool is invisible after a
  restore: before the first signature, the user confirms no other device signed.

## 9.3 At rest vs in flight

| State | Bound | Holds while |
|---|---|---|
| Unspent | ≈ 150 bits (paper), ≤ seed entropy (§3.1) | script, commitments and `P_ord` stay secret: never exported, logged or sent |
| In flight | the level (64–88 bits) | until buried: broadcast at once, "fastest" fee; a reorg reopens the window |
| Stuck | – | rebroadcast byte for byte, or CPFP from the payment output; **never re-sign** |

## 9.4 Limits

- Levels are classical bounds on a forger inside the in-flight window.
- Paper's scale estimate ("not a proof", for the earlier lock): 88 bits ≈
  1,060 blocks of network hashing ≈ 3,300 BTC of rewards.
- Same method (ours, not redone for the revised paper): **80 bits ≈ 4 blocks
  ≈ 13 BTC**. Cap amounts at level 80 well below that; use 88 above.
- The paper has "not formally established when a security level is
  sufficient"; signing time has high variance.
