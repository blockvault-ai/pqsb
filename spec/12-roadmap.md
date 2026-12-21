# 12. Roadmap

| Item | Status |
|---|---|
| Mainnet spends of this lock by this core | done: BlockVault Quantum Vaults, Bitcoin mainnet |
| A §10 test vector from a mainnet spend | planned |
| External cryptographic review of §3 (derivation), §5.3 (nonce), §6.2–§6.3 (tags, arrangements) | planned |
| Scale estimate of §9.4 redone for the revised paper | planned |
| Quantum cost of in-flight levels (the paper states Grover only at rest) | planned |
| WASM size (≈ 1.4 MB, mostly libsecp256k1 tables): size/speed trade | planned |

Assumptions we inherit from the paper:

- the kept fraction (0.327) is sampled, not proved;
- the Lean development covers the pool rule and resource counts only in
  part; the composition and "`OP_ROLL` cannot reach outside the pool" are
  not machine-checked;
- upstream ran no mainnet spend above level 80 with this lock;
- the script does not check tag length: tags rely on RIPEMD160 preimage
  resistance.
