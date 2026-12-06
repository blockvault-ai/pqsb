/*
 * pqsb-core: Quantum Vault (PQSB-segwit) for BlockVault.
 *
 * Independent clean-room implementation of the PQSB-segwit construction
 * described in "Practical Quantum Safe Bitcoin" (Espresso Systems, 2026).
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

#define PQSB_NETWORK_MAINNET 0u
#define PQSB_NETWORK_TEST 1u

#define PQSB_VAULT_KEY_LEN 32
#define PQSB_SCRIPT_PUBKEY_LEN 34
#define PQSB_TXID_LEN 32
/* Enough for any spend this module builds. */
#define PQSB_TX_MAX 4608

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
 *   - fee = prev_value - sum(outputs): at most max_fee, and between
 *     PQSB_FEE_RATE_MIN and PQSB_FEE_RATE_MAX sat/vB.
 * prev_txid: 32 bytes in display order (as shown by explorers).
 * The caller must pass the exact value of the funded output: a wrong value
 * yields a spend the network rejects, and the vault cannot be signed again.
 */
PQSB_API int pqsb_spend_begin(const uint8_t *vault_key, uint32_t level, uint32_t network,
                              const uint8_t *prev_txid, uint32_t prev_vout, uint64_t prev_value,
                              const uint8_t *outputs, uint32_t outputs_len, uint64_t max_fee);

/*
 * Tries the next `count` nonces on the CPU. Returns 1 when a spend was
 * found and verified, 0 when not yet, < 0 on error (the session is wiped).
 */
PQSB_API int pqsb_spend_search(uint32_t count);

/*
 * Re-evaluates one nonce counter proposed by the GPU filter, from scratch.
 * Same return values as pqsb_spend_search. Check candidates in ascending
 * counter order and stop at the first 1.
 */
PQSB_API int pqsb_spend_check(uint64_t counter);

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
