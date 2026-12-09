/*
 * Layout of the PQSB-segwit lock with tags over groups (SPEC.md 1 and 4):
 * schedule AllBlCllllf, joins 422, 113 commitments, cap 1. These are the
 * published parameters of levels 64, 72, 80 and 88; do not change them.
 */
#ifndef PQSB_PARAMS_H
#define PQSB_PARAMS_H

#define PQSB_N 113
#define PQSB_H 8
#define PQSB_GROUPS 3
/* The most arrangements a released spend may leave a forger. */
#define PQSB_CAP 1

#define PQSB_SCRIPT_LEN 2686
#define PQSB_SCRIPT_OPS 201
#define PQSB_SCRIPT_MAX 2816

#define PQSB_OPENING_LEN 60
#define PQSB_PUBKEY_LEN 33
#define PQSB_TAG_LEN 32
#define PQSB_COMMIT_LEN 20

/* Length of T at positions 2..8 (SPEC.md 1). */
#define PQSB_D_REST 59

#endif
