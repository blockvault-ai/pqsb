/*
 * Nonce search decision and witness construction (SPEC.md 6).
 * This is the trusted path: every GPU candidate is re-evaluated here
 * from the nonce alone before anything is signed.
 */
#ifndef PQSB_SEARCH_H
#define PQSB_SEARCH_H

#include <stddef.h>
#include <stdint.h>

#include <secp256k1.h>

#include "keys.h"
#include "params.h"
#include "script.h"
#include "tx.h"

#define PQSB_SIGNED_VALUES (2 * PQSB_N)
/* The ordinary signature, a tag for each group, five items for each position, the script. */
#define PQSB_WITNESS_ITEMS (1 + PQSB_GROUPS + 5 * PQSB_H + 1)
#define PQSB_SIG_MAX 73

typedef struct {
    uint8_t entry;
    int8_t sign;
    uint8_t t[32];
} pqsb_match;

typedef struct {
    uint8_t nonce[PQSB_NONCE_LEN];
    /* z_0..z_8 reduced mod q */
    uint8_t z[PQSB_H + 1][32];
    pqsb_match m[PQSB_H];
    /* Witness number of each position, and the commitment each group's tag opens. */
    uint8_t number[PQSB_H];
    uint8_t tag[PQSB_GROUPS];
} pqsb_candidate;

typedef struct {
    uint64_t tries;
    uint64_t pos1;
    uint64_t all_positions;
    uint64_t distinct;
    /* Tags fit the matched entries. */
    uint64_t tagged;
    uint64_t accepted;
} pqsb_search_stats;

typedef struct {
    const pqsb_vault_keys *keys;
    pqsb_script script;
    uint8_t lengths[PQSB_H];
    pqsb_tx tx;
    pqsb_digest_plan plan;
    /* u = -e * s_j mod q, sorted ascending; a match is |d - u| in the window. */
    uint8_t u[PQSB_SIGNED_VALUES][32];
    uint8_t u_entry[PQSB_SIGNED_VALUES];
    int8_t u_sign[PQSB_SIGNED_VALUES];
    uint8_t lo[PQSB_H][32];
    uint8_t hi[PQSB_H][32];
    pqsb_search_stats stats;
} pqsb_search;

/*
 * tx: the spend template, last output = nonce output (SPEC.md 5.1).
 * keys must outlive the search; their level selects D_1 (SPEC.md 1).
 */
int pqsb_search_init(pqsb_search *s, const pqsb_vault_keys *keys, const pqsb_tx *tx);

/* Window [lo, hi] of t for an OP_SIZE of D in 55..59 (SPEC.md 2.1). */
int pqsb_length_window(uint8_t d, uint8_t lo[32], uint8_t hi[32]);

/* DER(r, t) || SIGHASH_ALL; fails unless it is exactly D bytes (SPEC.md 6.4). */
int pqsb_short_sig(const uint8_t t[32], uint8_t d, uint8_t *out);

/* Position 1 did not match: the result of almost every try. */
#define PQSB_SEARCH_MISS 2

/*
 * 1 = accepted (c filled), 0 = position 1 matched but the nonce was rejected
 * later (c wiped), PQSB_SEARCH_MISS = position 1 did not match, < 0 = error.
 */
int pqsb_search_try(pqsb_search *s, const uint8_t nonce[PQSB_NONCE_LEN], pqsb_candidate *c);

/*
 * Only what the GPU filter computes: the challenge d_1 of this nonce, and
 * whether position 1 matches (1 / 0, < 0 on error). Counts no try.
 */
int pqsb_search_position1(const pqsb_search *s, const uint8_t nonce[PQSB_NONCE_LEN], uint8_t d[32]);

void pqsb_search_free(pqsb_search *s);

/* Everything needed to serialize the signed spend; holds no secret scalar. */
typedef struct {
    pqsb_tx tx;
    uint8_t script[PQSB_SCRIPT_LEN];
    uint8_t sig_ord[PQSB_SIG_MAX];
    size_t sig_ord_len;
    uint8_t t[PQSB_H][PQSB_D_REST];
    uint8_t t_len[PQSB_H];
    uint8_t a[PQSB_H][PQSB_PUBKEY_LEN];
    uint8_t b[PQSB_H][PQSB_PUBKEY_LEN];
    uint8_t sigma[PQSB_H][PQSB_OPENING_LEN];
    uint8_t tag[PQSB_GROUPS][PQSB_TAG_LEN];
    uint8_t number[PQSB_H];
} pqsb_spend;

/*
 * SPEC.md 6.4. Returns PQSB_ERR_PARAM when a derived key is the point at
 * infinity (probability ~2^-250): the caller keeps searching.
 */
int pqsb_search_build_spend(const secp256k1_context *ctx, const pqsb_search *s,
                            const pqsb_candidate *c, pqsb_spend *out);

/* Witness items, bottom to top (SPEC.md 4.3). Items point into sp. */
size_t pqsb_spend_items(const pqsb_spend *sp, pqsb_item items[PQSB_WITNESS_ITEMS]);

#endif
