#include "modq.h"

#include <string.h>

#include "constants.h"
#include "u256.h"

void pqsb_modq_reduce(uint8_t x[32]) {
    if (pqsb_u256_cmp(x, PQSB_Q) >= 0) {
        (void)pqsb_u256_sub(x, x, PQSB_Q);
    }
}

void pqsb_modq_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    unsigned carry = pqsb_u256_add(out, a, b);
    if (carry != 0 || pqsb_u256_cmp(out, PQSB_Q) >= 0) {
        (void)pqsb_u256_sub(out, out, PQSB_Q);
    }
}

void pqsb_modq_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    if (pqsb_u256_sub(out, a, b) != 0) {
        (void)pqsb_u256_add(out, out, PQSB_Q);
    }
}

int pqsb_modq_is_zero(const uint8_t x[32]) {
    uint8_t acc = 0;
    size_t i;
    for (i = 0; i < 32; i++) {
        acc |= x[i];
    }
    return acc == 0;
}

void pqsb_modq_neg(uint8_t out[32], const uint8_t a[32]) {
    if (pqsb_modq_is_zero(a)) {
        memset(out, 0, 32);
        return;
    }
    (void)pqsb_u256_sub(out, PQSB_Q, a);
}

void pqsb_modq_abs(uint8_t out[32], const uint8_t x[32]) {
    /* (q - 1)/2 = kappa - 1, so x > (q - 1)/2 <=> x >= kappa */
    if (pqsb_u256_cmp(x, PQSB_KAPPA) >= 0) {
        (void)pqsb_u256_sub(out, PQSB_Q, x);
        return;
    }
    if (out != x) {
        memcpy(out, x, 32);
    }
}
