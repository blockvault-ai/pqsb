#include "u256.h"

#include <string.h>

unsigned pqsb_u256_add(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    unsigned carry = 0;
    int i;
    for (i = 31; i >= 0; i--) {
        unsigned sum = (unsigned)a[i] + (unsigned)b[i] + carry;
        out[i] = (uint8_t)(sum & 0xffu);
        carry = sum >> 8;
    }
    return carry;
}

unsigned pqsb_u256_sub(uint8_t out[32], const uint8_t a[32], const uint8_t b[32]) {
    unsigned borrow = 0;
    int i;
    for (i = 31; i >= 0; i--) {
        unsigned diff = (unsigned)a[i] + 0x100u - (unsigned)b[i] - borrow;
        out[i] = (uint8_t)(diff & 0xffu);
        borrow = (diff >> 8) ^ 1u;
    }
    return borrow;
}

uint32_t pqsb_u256_mul_u32(uint8_t out[32], const uint8_t a[32], uint32_t m) {
    uint64_t carry = 0;
    int i;
    for (i = 31; i >= 0; i--) {
        uint64_t prod = (uint64_t)a[i] * m + carry;
        out[i] = (uint8_t)(prod & 0xffu);
        carry = prod >> 8;
    }
    return (uint32_t)carry;
}

int pqsb_u256_cmp(const uint8_t a[32], const uint8_t b[32]) {
    int i;
    for (i = 0; i < 32; i++) {
        if (a[i] != b[i]) {
            return a[i] < b[i] ? -1 : 1;
        }
    }
    return 0;
}

void pqsb_u256_from_u32(uint8_t out[32], uint32_t v) {
    memset(out, 0, 32);
    out[28] = (uint8_t)(v >> 24);
    out[29] = (uint8_t)(v >> 16);
    out[30] = (uint8_t)(v >> 8);
    out[31] = (uint8_t)v;
}
