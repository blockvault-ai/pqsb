/*
 * Vault key material of SPEC.md 3: ordinary key, 113 secret scalars,
 * openings, commitments and tags, all derived from the 32-byte vault key.
 * Every field is secret until the spend is broadcast; wipe after use.
 */
#ifndef PQSB_KEYS_H
#define PQSB_KEYS_H

#include <stdint.h>

#include <secp256k1.h>

#include "params.h"

typedef struct {
    /* Security level the secrets are bound to (SPEC.md 3.1). */
    unsigned level;
    uint8_t k_ord[32];
    uint8_t p_ord[PQSB_PUBKEY_LEN];
    /* Index j-1 holds s_j / Sigma_j / C_j / tag_j (SPEC.md 3.5). */
    uint8_t s[PQSB_N][32];
    uint8_t opening[PQSB_N][PQSB_OPENING_LEN];
    uint8_t commitment[PQSB_N][PQSB_COMMIT_LEN];
    uint8_t tag[PQSB_N][PQSB_TAG_LEN];
} pqsb_vault_keys;

/*
 * Derive all key material from ikm = privkey(m/9393'/coin'/v') for one level
 * (64, 72, 80, 88). Each level gets unrelated secrets, so two locks never
 * share an opening. Runs the 3.3.7 self-check.
 */
int pqsb_keys_derive(const secp256k1_context *ctx, const uint8_t ikm[32], unsigned level,
                     pqsb_vault_keys *out);

void pqsb_keys_wipe(pqsb_vault_keys *keys);

/* Re-check the precomputed L, U.lo and w (SPEC.md 3.3.6). */
int pqsb_keys_selftest(void);

/* 2^247 - 1, the half-width of every window (SPEC.md 2.1). */
extern const uint8_t PQSB_L[32];

#endif
