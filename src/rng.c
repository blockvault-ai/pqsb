/* getentropy() is not in C99; glibc and Emscripten declare it under this macro. */
#define _DEFAULT_SOURCE

#include "rng.h"

#include <string.h>
#include <unistd.h>

#include "hash.h"
#include "pqsb.h"

#define RANDOM_MAX 256

int pqsb_random(uint8_t *out, size_t len) {
    if (len == 0 || len > RANDOM_MAX || getentropy(out, len) != 0) {
        return PQSB_ERR_RANDOM;
    }
    return PQSB_OK;
}

int pqsb_random_selftest(void) {
    uint8_t a[32];
    uint8_t b[32];
    uint8_t acc = 0;
    size_t i;
    int ok;

    if (pqsb_random(a, sizeof a) != PQSB_OK || pqsb_random(b, sizeof b) != PQSB_OK) {
        return 0;
    }
    for (i = 0; i < sizeof a; i++) {
        acc |= a[i];
    }
    ok = acc != 0 && memcmp(a, b, sizeof a) != 0;
    pqsb_zeroize(a, sizeof a);
    pqsb_zeroize(b, sizeof b);
    return ok;
}
