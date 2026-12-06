/*
 * Layout of the 79-commitment PQSB-segwit lock (SPEC.md 1 and 4).
 * These are the paper's published parameters; do not change them.
 */
#ifndef PQSB_PARAMS_H
#define PQSB_PARAMS_H

#define PQSB_N 79
#define PQSB_H 9
#define PQSB_C 4
#define PQSB_MU 120

#define PQSB_SCRIPT_LEN 1985
#define PQSB_SCRIPT_OPS 201
#define PQSB_SCRIPT_MAX 2048

#define PQSB_OPENING_LEN 60
#define PQSB_PUBKEY_LEN 33
#define PQSB_TAG_LEN 32
#define PQSB_COMMIT_LEN 20

/* Length of T at positions 2..9 (SPEC.md 1). */
#define PQSB_D_REST 59

#endif
