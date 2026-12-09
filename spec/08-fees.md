# 8. Fees and sizes

| Spend | Weight / vsize |
|---|---|
| Level 80, one P2WPKH payment + nonce output | ≤ 4,889 WU / **1,223 vB** (Bitcoin Core agrees at 64, 72, 80) |
| Each level below 80 | +1 WU |
| P2WSH or P2TR payment | +12 vB |
| Change output | +31 vB (P2WPKH), +43 vB (P2WSH) |
| Earlier lock with pins | 1,104 vB |

- The builder computes the exact size from the serialization; never estimate it.
- **Funding** is an ordinary payment; its P2WSH output is 43 vB, not 31.
- **Minimum vault value:** spend fee at the chosen rate + dust (330 sat) +
  margin. Refuse smaller deposits.
