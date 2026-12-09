# 12. Open items

| Item | Blocks |
|---|---|
| External cryptographic review of §3 (derivation), §5.3 (nonce), §6.2–§6.3 (tags, arrangements) | real value |
| A mainnet spend of this lock by this core, and a vector from it | real value |
| Scale estimate of §9.4 redone for the revised paper | the UI cap at level 80 |
| Patent search | release |
| Quantum cost of in-flight levels (the paper states Grover only at rest) | – |
| WASM size (≈ 1.4 MB, mostly libsecp256k1 tables): size/speed trade | – |

Paper caveats we inherit:

- the kept fraction (0.327) is sampled, not proved;
- the Lean development covers the pool rule and resource counts only in
  part; the composition and "`OP_ROLL` cannot reach outside the pool" are
  not machine-checked;
- upstream ran no mainnet spend above level 80 with this lock;
- the script does not check tag length: tags rely on RIPEMD160 preimage
  resistance.
