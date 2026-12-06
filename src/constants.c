#include "constants.h"

#include <string.h>

#include <secp256k1.h>

#include "hash.h"
#include "keys.h"
#include "pqsb.h"
#include "u256.h"

const uint8_t PQSB_Q[32] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfe,
    0xba, 0xae, 0xdc, 0xe6, 0xaf, 0x48, 0xa0, 0x3b, 0xbf, 0xd2, 0x5e, 0x8c, 0xd0, 0x36, 0x41, 0x41,
};

const uint8_t PQSB_KAPPA[32] = {
    0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0x5d, 0x57, 0x6e, 0x73, 0x57, 0xa4, 0x50, 0x1d, 0xdf, 0xe9, 0x2f, 0x46, 0x68, 0x1b, 0x20, 0xa1,
};

const uint8_t PQSB_R[32] = {
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x3b, 0x78, 0xce, 0x56, 0x3f,
    0x89, 0xa0, 0xed, 0x94, 0x14, 0xf5, 0xaa, 0x28, 0xad, 0x0d, 0x96, 0xd6, 0x79, 0x5f, 0x9c, 0x63,
};

const uint8_t PQSB_R_INV[32] = {
    0x8e, 0xb3, 0xea, 0xf1, 0x83, 0x36, 0x6f, 0x8d, 0xec, 0x87, 0x5d, 0x3d, 0x1a, 0x86, 0xc3, 0x67,
    0xb7, 0x5c, 0xa8, 0x4a, 0x06, 0xfe, 0xbf, 0xc7, 0xbd, 0x1b, 0x54, 0x29, 0x81, 0x39, 0x9a, 0x44,
};

static int hex_equal(const uint8_t *got, const char *hex, size_t len) {
    static const char digits[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < len; i++) {
        if (hex[2 * i] != digits[got[i] >> 4] || hex[2 * i + 1] != digits[got[i] & 0x0f]) {
            return 0;
        }
    }
    return hex[2 * len] == '\0';
}

static int selftest_hashes(void) {
    static const uint8_t abc[3] = {'a', 'b', 'c'};
    uint8_t out[42];

    if (pqsb_sha256(abc, sizeof abc, out) != PQSB_OK ||
        !hex_equal(out, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", 32)) {
        return 0;
    }
    if (pqsb_ripemd160(abc, sizeof abc, out) != PQSB_OK ||
        !hex_equal(out, "8eb208f7e05d987a9b044a8e98c6b087f15a0bfc", 20)) {
        return 0;
    }

    /* RFC 5869, test case 1 */
    {
        uint8_t ikm[22];
        static const uint8_t salt[13] = {0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
                                         0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c};
        static const uint8_t info[10] = {0xf0, 0xf1, 0xf2, 0xf3, 0xf4,
                                         0xf5, 0xf6, 0xf7, 0xf8, 0xf9};
        memset(ikm, 0x0b, sizeof ikm);
        if (pqsb_hkdf_sha256(salt, sizeof salt, ikm, sizeof ikm, info, sizeof info, out, 42) != PQSB_OK ||
            !hex_equal(out,
                       "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf"
                       "34007208d5b887185865",
                       42)) {
            return 0;
        }
    }
    return 1;
}

static int selftest_constants(void) {
    static const uint8_t one[32] = {
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    };
    secp256k1_context *ctx = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
    secp256k1_pubkey point;
    uint8_t ser[33];
    uint8_t scalar[32];
    size_t ser_len = sizeof ser;
    int ok = 0;

    if (ctx == NULL) {
        return 0;
    }

    /* x(kappa * G) must equal r. x < q here, so no reduction is involved. */
    if (secp256k1_ec_pubkey_create(ctx, &point, PQSB_KAPPA) &&
        secp256k1_ec_pubkey_serialize(ctx, ser, &ser_len, &point, SECP256K1_EC_COMPRESSED) &&
        memcmp(ser + 1, PQSB_R, 32) == 0) {
        ok = 1;
    }

    /* 2 * kappa == 1 mod q */
    memcpy(scalar, PQSB_KAPPA, 32);
    if (ok && !(secp256k1_ec_seckey_tweak_add(ctx, scalar, PQSB_KAPPA) && memcmp(scalar, one, 32) == 0)) {
        ok = 0;
    }

    /* q == 2 kappa - 1; libsecp256k1 rejects q as a scalar and accepts q - 1 */
    if (ok) {
        uint8_t twice[32];
        uint8_t q_minus_1[32];
        (void)pqsb_u256_add(twice, PQSB_KAPPA, PQSB_KAPPA);
        (void)pqsb_u256_sub(twice, twice, one);
        (void)pqsb_u256_sub(q_minus_1, PQSB_Q, one);
        if (pqsb_u256_cmp(twice, PQSB_Q) != 0 || secp256k1_ec_seckey_verify(ctx, PQSB_Q) ||
            !secp256k1_ec_seckey_verify(ctx, q_minus_1)) {
            ok = 0;
        }
    }

    /* r * r^-1 == 1 mod q */
    memcpy(scalar, PQSB_R, 32);
    if (ok && !(secp256k1_ec_seckey_tweak_mul(ctx, scalar, PQSB_R_INV) && memcmp(scalar, one, 32) == 0)) {
        ok = 0;
    }

    secp256k1_context_destroy(ctx);
    return ok;
}

int pqsb_core_selftest(void) {
    if (!selftest_hashes() || !selftest_constants() || !pqsb_keys_selftest()) {
        return PQSB_ERR_SELFTEST;
    }
    return PQSB_OK;
}
