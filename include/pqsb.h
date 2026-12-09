/*
 * pqsb-core: Quantum Vault (PQSB-segwit) for BlockVault.
 *
 * Independent implementation of the PQSB-segwit lock with tags over groups
 * of "Practical Quantum Safe Bitcoin" (Espresso Systems, 2026). The script
 * layout and the pool rules follow Espresso Systems' PQSB (MIT, see NOTICE).
 * See SPEC.md. Experimental and unaudited.
 *
 * This header is the whole surface the worker uses (SPEC.md 0.2). The
 * module holds one spend session at a time and is not thread-safe: one
 * WASM instance per worker.
 */
#ifndef PQSB_PUBLIC_H
#define PQSB_PUBLIC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __EMSCRIPTEN__
#include <emscripten/emscripten.h>
#define PQSB_API EMSCRIPTEN_KEEPALIVE
#else
#define PQSB_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define PQSB_OK 0
#define PQSB_ERR_INTERNAL (-1)
#define PQSB_ERR_SELFTEST (-2)
#define PQSB_ERR_PARAM (-3)
/* A built spend failed its own verification. Nothing was released. */
#define PQSB_ERR_VERIFY (-4)
/* Call out of order, e.g. a second begin, or a result before a hit. */
#define PQSB_ERR_STATE (-5)
/* Level unknown, or a regtest-only level (64, 72) on mainnet. */
#define PQSB_ERR_LEVEL (-6)
/* Output list malformed, non-standard, below dust, or paying the same vault. */
#define PQSB_ERR_OUTPUT (-7)
/* Outputs exceed the input, or the fee is outside the allowed range. */
#define PQSB_ERR_FEE (-8)
#define PQSB_ERR_RANDOM (-9)
/* The GPU filter disagreed with the core. Stop using the GPU. */
#define PQSB_ERR_GPU (-10)
/* Funding transaction malformed, or its output is not this vault. */
#define PQSB_ERR_FUNDING (-11)

/* pqsb_spend_check: the proposed counter does not even match position 1. */
#define PQSB_GPU_MISMATCH 2

#define PQSB_NETWORK_MAINNET 0u
#define PQSB_NETWORK_TEST 1u

#define PQSB_VAULT_KEY_LEN 32
#define PQSB_SCRIPT_PUBKEY_LEN 34
#define PQSB_TXID_LEN 32
/* Enough for any spend this module builds. */
#define PQSB_TX_MAX 5120

/* GPU filter (SPEC.md 7): job buffer size, probe record size, probe counters. */
#define PQSB_GPU_JOB_WORDS 7374
#define PQSB_GPU_PROBE_WORDS 10
#define PQSB_GPU_PROBE_MAX 64u
#define PQSB_GPU_EXPECT_MAX 65536u
/* Counters from here up are used only by probes, never by a search. */
#define PQSB_GPU_PROBE_BASE 0x8000000000000000ull

/* Fee rate limits of a spend, in sat/vB, on its largest possible size. */
#define PQSB_FEE_RATE_MIN 1u
#define PQSB_FEE_RATE_MAX 2000u

/*
 * Known-answer tests of every primitive, the protocol constants against
 * libsecp256k1, and the system random source. Runs once; later calls
 * return the cached result. Every other call fails until it has passed.
 */
PQSB_API int pqsb_selftest(void);

/*
 * P2WSH scriptPubKey (OP_0 <32-byte hash>) of the vault for this key and
 * level. The witness script itself is never returned before the spend.
 * vault_key: 32 bytes, the private key at m/9393'/coin'/v' (SPEC.md 3.1).
 */
PQSB_API int pqsb_vault_script_pubkey(const uint8_t *vault_key, uint32_t level, uint32_t network,
                                      uint8_t *script_pubkey);

/*
 * Largest weight (BIP141) a spend with these outputs can have at this
 * level. vsize = (weight + 3) / 4.
 * outputs: 1 to 3 outputs in Bitcoin serialization, concatenated
 * (8-byte LE value, 1-byte script length, script). The nonce output is
 * added by the module and must not be included.
 */
PQSB_API int pqsb_estimate_spend(uint32_t level, const uint8_t *outputs, uint32_t outputs_len,
                                 uint32_t *weight);

/*
 * Starts the one and only spend of a vault. Validates everything before
 * any secret is derived:
 *   - outputs: standard types only (P2PKH, P2SH, P2WPKH, P2WSH, P2TR), at
 *     or above dust, never the vault's own script;
 *   - fee = funded value - sum(outputs): at most max_fee, and between
 *     PQSB_FEE_RATE_MIN and PQSB_FEE_RATE_MAX sat/vB.
 * funding_tx: the raw transaction that funded the vault (legacy or segwit
 * serialization). The core hashes it to the txid and reads the value of
 * output prev_vout from it; that output must pay this vault. No txid or
 * value is taken from the caller: a wrong value would yield a spend the
 * network rejects, and a vault cannot be signed again.
 */
PQSB_API int pqsb_spend_begin(const uint8_t *vault_key, uint32_t level, uint32_t network,
                              const uint8_t *funding_tx, uint32_t funding_len, uint32_t prev_vout,
                              const uint8_t *outputs, uint32_t outputs_len, uint64_t max_fee);

/*
 * Tries the next `count` nonces on the CPU. Returns 1 when a spend was
 * found and verified, 0 when not yet, < 0 on error (the session is wiped).
 */
PQSB_API int pqsb_spend_search(uint32_t count);

/*
 * Re-evaluates one nonce counter proposed by the GPU filter, from scratch.
 * 1 = a spend was found and verified; 0 = a real candidate, rejected at a
 * later step; PQSB_GPU_MISMATCH = position 1 does not match, so the GPU
 * proposed a wrong counter and must not be trusted further; < 0 = error.
 * Check candidates in ascending counter order and stop at the first 1.
 */
PQSB_API int pqsb_spend_check(uint64_t counter);

/*
 * GPU filter support. The GPU only proposes counters; these calls let the
 * worker feed it and catch a faulty one. All need a session in progress.
 *
 * pqsb_spend_gpu_job: writes the job buffer (PQSB_GPU_JOB_WORDS words). It
 * holds the nonce key and the secret interval table: upload it to the GPU
 * straight from this memory, then wipe it.
 */
PQSB_API int pqsb_spend_gpu_job(uint32_t *job, uint32_t cap_words);

/*
 * Compares the kernel's probe output for `count` counters from `counter`
 * (PQSB_GPU_PROBE_WORDS words each: d_1 as 8 words, the match flag, and in
 * the first record the table digest) with the core's own values.
 * counter must be at or above PQSB_GPU_PROBE_BASE. PQSB_OK or PQSB_ERR_GPU.
 */
PQSB_API int pqsb_spend_gpu_probe(uint64_t counter, uint32_t count, const uint32_t *records);

/*
 * Self-test session: fixed public test keys at level 64, a fixed nonce key
 * and a fixed funding outpoint, so the kernel's hits are reproducible. It
 * can build a job and answer probe and expect calls, and nothing else: no
 * search, no check, no result. End it with pqsb_spend_end().
 *
 * outputs: the outputs of the spend that will be searched next, in the
 * format of pqsb_spend_begin. The kernel source depends on where the nonce
 * falls in the hashed outputs, which their sizes decide; with the same
 * outputs the self-test runs the very kernel the spend will use.
 */
PQSB_API int pqsb_gpu_selftest_begin(const uint8_t *outputs, uint32_t outputs_len);

/*
 * Self-test session only: the kernel's hit list for counters
 * [start, start + count) must be exactly the counters whose position 1
 * matches. hits holds n_hits pairs (high word, low word), in any order.
 */
PQSB_API int pqsb_gpu_selftest_expect(uint64_t start, uint32_t count, const uint32_t *hits,
                                      uint32_t n_hits);

/* Nonces evaluated by this module in the current session (CPU and checks). */
PQSB_API uint64_t pqsb_spend_tries(void);

/*
 * After a 1 from search or check: the signed transaction, its txid in
 * display order, and its exact weight. Persist it before broadcasting.
 * tx must hold PQSB_TX_MAX bytes.
 */
PQSB_API int pqsb_spend_result(uint8_t *tx, uint32_t tx_cap, uint32_t *tx_len, uint8_t *txid,
                               uint32_t *weight);

/* Wipes the session. Safe to call at any time, including after an error. */
PQSB_API void pqsb_spend_end(void);

#ifdef __cplusplus
}
#endif

#endif
