/*
 * Witness script of the PQSB-segwit lock with tags over groups (SPEC.md 4).
 * The script is the one script_of() of Espresso Systems' qsb2/p2wsh_tags.py
 * (MIT, see NOTICE) builds for the schedule AllBlCllllf with joins 422.
 */
#ifndef PQSB_SCRIPT_H
#define PQSB_SCRIPT_H

#include <stddef.h>
#include <stdint.h>

#include "params.h"

typedef struct {
    uint8_t bytes[PQSB_SCRIPT_MAX];
    size_t len;
    /* Offset just after the k-th OP_CODESEPARATOR, k = 1..H, at index k-1. */
    size_t codesep_end[PQSB_H];
    unsigned ops;
} pqsb_script;

/*
 * commitments[0] is C_1, the top of the pool (pushed last).
 * lengths[l] is the exact OP_SIZE of T at position l+1.
 * Fails if the result does not have the published byte and op counts.
 */
int pqsb_script_build(const uint8_t commitments[PQSB_N][PQSB_COMMIT_LEN],
                      const uint8_t lengths[PQSB_H],
                      const uint8_t ordinary_pubkey[PQSB_PUBKEY_LEN],
                      pqsb_script *out);

/* scriptCode of context k (SPEC.md 5.2): k = 0 is the whole script. */
int pqsb_script_code(const pqsb_script *s, unsigned k, const uint8_t **code, size_t *len);

/* T lengths D_1..D_8 for a security level in bits (64, 72, 80, 88; SPEC.md 1). */
int pqsb_level_lengths(unsigned level, uint8_t lengths[PQSB_H]);

/* P2WSH scriptPubKey: OP_0 <SHA256(script)>, 34 bytes. */
int pqsb_script_pubkey(const pqsb_script *s, uint8_t out[34]);

#endif
