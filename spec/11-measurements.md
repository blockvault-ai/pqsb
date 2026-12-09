# 11. Measurements (2026-12-09)

Level 80, one P2WPKH payment, Web Worker + WASM core + WebGPU filter; every
spend verified in the page with `bitcoinjs-lib` and `tiny-secp256k1`.

| Device | Kernel rate | Warm-up | Spend time |
|---|---|---|---|
| Galaxy S25 Ultra (Adreno 8xx), Chrome 158 | 72 M tries/s (74–76 M with change) | 0.1–0.6 s | 8 spends: 0.85–7.25 s, mean 4.0 s |
| Desktop RTX 40 (D3D12), Chromium | 984 M tries/s | 9.6 s (shader compile) | 6 spends: 0.13–0.82 s |
| x86-64 CPU, WASM, 1 worker | ≈ 0.39 M tries/s | – | ≈ 8 min expected |

- The phone sample took 1.47× the expected tries by chance; expected ≈ 2.7 s.
- The phone drops its GPU clock 1,200 → 832 MHz after ≈ 1 min of full load
  (earlier lock: 55 → 24–36 M/s). Level 80 ends first; level 88 (≈ 15–25 min
  there) was not run on the phone.
- Not measured: iOS, the app WebView with this lock, low-end Android GPUs.
