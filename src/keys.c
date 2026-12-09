#include "keys.h"

#include <stdio.h>
#include <string.h>

#include "constants.h"
#include "hash.h"
#include "pqsb.h"
#include "script.h"
#include "u256.h"

#define DRAW_MAX_TRIES 256u
#define LABEL_MAX 32
#define SALT_MAX 48

static const char SALT_FORMAT[] = "BlockVault/PQSB-segwit-tags/v1/level/%u";

const uint8_t PQSB_L[32] = {
    0x00, 0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
};

/* U.lo = L + 1 = 2^247 */
static const uint8_t U_LO[32] = {
    0x00, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
};

/* w = floor(|U| / N), |U| = (q - 1)/2 - 2L */
static const uint8_t CELL_W[32] = {
    0x01, 0x1f, 0xb7, 0x81, 0x21, 0xfb, 0x78, 0x12, 0x1f, 0xb7, 0x81, 0x21, 0xfb, 0x78, 0x12, 0x1f,
    0xb6, 0x10, 0xa1, 0xd3, 0xb6, 0x03, 0xb8, 0x36, 0xa2, 0xd4, 0xc0, 0xfc, 0x17, 0x93, 0x7f, 0x27,
};

static uint8_t smear(uint8_t v) {
    unsigned m = v;
    m |= m >> 1;
    m |= m >> 2;
    m |= m >> 4;
    return (uint8_t)m;
}

/* (q - 1) / 2 = kappa - 1 */
static void half_order(uint8_t out[32]) {
    uint8_t one[32];
    pqsb_u256_from_u32(one, 1);
    (void)pqsb_u256_sub(out, PQSB_KAPPA, one);
}

static int expand_label(const uint8_t prk[32], const char *label, unsigned k, uint8_t out[32]) {
    char info[LABEL_MAX];
    int n = snprintf(info, sizeof info, "%s/%u", label, k);
    if (n <= 0 || (size_t)n >= sizeof info) {
        return PQSB_ERR_INTERNAL;
    }
    return pqsb_hkdf_expand(prk, (const uint8_t *)info, (size_t)n, out, 32);
}

static int draw_ordinary(const secp256k1_context *ctx, const uint8_t prk[32], uint8_t out[32]) {
    unsigned k;
    for (k = 0; k < DRAW_MAX_TRIES; k++) {
        if (expand_label(prk, "ordinary", k, out) != PQSB_OK) {
            return PQSB_ERR_INTERNAL;
        }
        if (secp256k1_ec_seckey_verify(ctx, out)) {
            return PQSB_OK;
        }
    }
    return PQSB_ERR_INTERNAL;
}

/* x < bound, with bound's top bits as the mask (SPEC.md 3.1). bound > 0. */
static int draw_below(const uint8_t prk[32], const char *label, const uint8_t bound[32],
                      uint8_t out[32]) {
    size_t top = 0;
    uint8_t mask;
    unsigned k;

    while (top < 32 && bound[top] == 0) {
        top++;
    }
    if (top == 32) {
        return PQSB_ERR_INTERNAL;
    }
    mask = smear(bound[top]);

    for (k = 0; k < DRAW_MAX_TRIES; k++) {
        if (expand_label(prk, label, k, out) != PQSB_OK) {
            return PQSB_ERR_INTERNAL;
        }
        memset(out, 0, top);
        out[top] &= mask;
        if (pqsb_u256_cmp(out, bound) < 0) {
            return PQSB_OK;
        }
    }
    return PQSB_ERR_INTERNAL;
}

/* x <= i from the low byte of the draw (SPEC.md 3.3.4). 1 <= i <= 127. */
static int draw_index(const uint8_t prk[32], unsigned i, unsigned *out) {
    char label[LABEL_MAX];
    uint8_t buf[32];
    uint8_t mask = smear((uint8_t)i);
    unsigned k;
    int n = snprintf(label, sizeof label, "perm/%u", i);
    int rc = PQSB_ERR_INTERNAL;

    if (n <= 0 || (size_t)n >= sizeof label) {
        return PQSB_ERR_INTERNAL;
    }
    for (k = 0; k < DRAW_MAX_TRIES; k++) {
        unsigned x;
        if (expand_label(prk, label, k, buf) != PQSB_OK) {
            break;
        }
        x = (unsigned)(buf[31] & mask);
        if (x <= i) {
            *out = x;
            rc = PQSB_OK;
            break;
        }
    }
    pqsb_zeroize(buf, sizeof buf);
    return rc;
}

/* 32-byte big-endian s is exactly its own minimal positive DER payload. */
static int der_payload_is_32(const uint8_t s[32]) {
    return s[0] < 0x80 && !(s[0] == 0 && s[1] < 0x80);
}

static void write_opening(const uint8_t s[32], uint8_t out[PQSB_OPENING_LEN]) {
    out[0] = 0x30;
    out[1] = 0x39;
    out[2] = 0x02;
    out[3] = PQSB_R_DER_LEN;
    memcpy(out + 4, PQSB_R + 32 - PQSB_R_DER_LEN, PQSB_R_DER_LEN);
    out[25] = 0x02;
    out[26] = 0x20;
    memcpy(out + 27, s, 32);
    out[59] = 0x01;
}

/*
 * SPEC.md 3.3.7: the 2N values +-s_j are pairwise more than 2L apart,
 * including across 0 (2 s_min > 2L) and across q/2 (q - 2 s_max > 2L).
 */
static int separation_check(const pqsb_vault_keys *keys) {
    uint8_t order[PQSB_N];
    uint8_t two_l[32];
    uint8_t max_s[32];
    uint8_t gap[32];
    size_t i;
    int ok = 1;

    for (i = 0; i < PQSB_N; i++) {
        order[i] = (uint8_t)i;
    }
    for (i = 1; i < PQSB_N; i++) {
        uint8_t cur = order[i];
        size_t j = i;
        while (j > 0 && pqsb_u256_cmp(keys->s[order[j - 1]], keys->s[cur]) > 0) {
            order[j] = order[j - 1];
            j--;
        }
        order[j] = cur;
    }

    (void)pqsb_u256_add(two_l, PQSB_L, PQSB_L);
    half_order(max_s);
    (void)pqsb_u256_sub(max_s, max_s, PQSB_L);

    if (pqsb_u256_cmp(keys->s[order[0]], PQSB_L) <= 0 ||
        pqsb_u256_cmp(keys->s[order[PQSB_N - 1]], max_s) > 0) {
        ok = 0;
    }
    for (i = 0; ok && i + 1 < PQSB_N; i++) {
        if (pqsb_u256_sub(gap, keys->s[order[i + 1]], keys->s[order[i]]) != 0 ||
            pqsb_u256_cmp(gap, two_l) <= 0) {
            ok = 0;
        }
    }
    for (i = 0; ok && i < PQSB_N; i++) {
        ok = der_payload_is_32(keys->s[i]);
    }

    pqsb_zeroize(order, sizeof order);
    pqsb_zeroize(gap, sizeof gap);
    return ok;
}

static int derive_scalars(const uint8_t prk[32], pqsb_vault_keys *out) {
    uint8_t perm[PQSB_N];
    uint8_t span[32];
    uint8_t x[32];
    char label[LABEL_MAX];
    unsigned i;
    int rc = PQSB_OK;

    for (i = 0; i < PQSB_N; i++) {
        perm[i] = (uint8_t)i;
    }
    for (i = PQSB_N - 1; rc == PQSB_OK && i >= 1; i--) {
        unsigned k = 0;
        rc = draw_index(prk, i, &k);
        if (rc == PQSB_OK) {
            uint8_t tmp = perm[i];
            perm[i] = perm[k];
            perm[k] = tmp;
        }
    }

    /* span = w - 2L, the size of every draw interval */
    (void)pqsb_u256_sub(span, CELL_W, PQSB_L);
    (void)pqsb_u256_sub(span, span, PQSB_L);

    for (i = 0; rc == PQSB_OK && i < PQSB_N; i++) {
        uint8_t *s = out->s[i];
        int n = snprintf(label, sizeof label, "scalar/%u", i + 1);
        if (n <= 0 || (size_t)n >= sizeof label) {
            rc = PQSB_ERR_INTERNAL;
            break;
        }
        rc = draw_below(prk, label, span, x);
        if (rc != PQSB_OK) {
            break;
        }
        /* s_j = U.lo + pi(j-1) * w + L + x; no step may carry out of 256 bits. */
        if (pqsb_u256_mul_u32(s, CELL_W, perm[i]) != 0 ||
            pqsb_u256_add(s, s, U_LO) != 0 ||
            pqsb_u256_add(s, s, PQSB_L) != 0 ||
            pqsb_u256_add(s, s, x) != 0) {
            rc = PQSB_ERR_INTERNAL;
        }
    }

    pqsb_zeroize(perm, sizeof perm);
    pqsb_zeroize(x, sizeof x);
    return rc;
}

static int derive_public_parts(pqsb_vault_keys *out) {
    size_t j;
    for (j = 0; j < PQSB_N; j++) {
        write_opening(out->s[j], out->opening[j]);
        if (pqsb_sha256(out->opening[j], PQSB_OPENING_LEN, out->tag[j]) != PQSB_OK ||
            pqsb_ripemd160(out->tag[j], PQSB_TAG_LEN, out->commitment[j]) != PQSB_OK) {
            return PQSB_ERR_INTERNAL;
        }
    }
    return PQSB_OK;
}

int pqsb_keys_derive(const secp256k1_context *ctx, const uint8_t ikm[32], unsigned level,
                     pqsb_vault_keys *out) {
    uint8_t prk[32];
    uint8_t lengths[PQSB_H];
    char salt[SALT_MAX];
    secp256k1_pubkey point;
    size_t ser_len = PQSB_PUBKEY_LEN;
    int salt_len;
    int rc;

    memset(out, 0, sizeof *out);
    if (pqsb_level_lengths(level, lengths) != PQSB_OK) {
        return PQSB_ERR_PARAM;
    }
    salt_len = snprintf(salt, sizeof salt, SALT_FORMAT, level);
    if (salt_len <= 0 || (size_t)salt_len >= sizeof salt) {
        return PQSB_ERR_INTERNAL;
    }
    out->level = level;
    rc = pqsb_hkdf_extract((const uint8_t *)salt, (size_t)salt_len, ikm, 32, prk);
    if (rc == PQSB_OK) {
        rc = draw_ordinary(ctx, prk, out->k_ord);
    }
    if (rc == PQSB_OK &&
        !(secp256k1_ec_pubkey_create(ctx, &point, out->k_ord) &&
          secp256k1_ec_pubkey_serialize(ctx, out->p_ord, &ser_len, &point, SECP256K1_EC_COMPRESSED))) {
        rc = PQSB_ERR_INTERNAL;
    }
    if (rc == PQSB_OK) {
        rc = derive_scalars(prk, out);
    }
    if (rc == PQSB_OK && !separation_check(out)) {
        rc = PQSB_ERR_SELFTEST;
    }
    if (rc == PQSB_OK) {
        rc = derive_public_parts(out);
    }

    pqsb_zeroize(prk, sizeof prk);
    pqsb_zeroize(&point, sizeof point);
    if (rc != PQSB_OK) {
        pqsb_keys_wipe(out);
    }
    return rc;
}

void pqsb_keys_wipe(pqsb_vault_keys *keys) {
    pqsb_zeroize(keys, sizeof *keys);
}

int pqsb_keys_selftest(void) {
    uint8_t one[32];
    uint8_t usable[32];
    uint8_t covered[32];
    uint8_t rest[32];
    uint8_t n_cells[32];
    uint8_t floor[32] = {0};

    /* U.lo == L + 1 */
    pqsb_u256_from_u32(one, 1);
    if (pqsb_u256_add(rest, PQSB_L, one) != 0 || pqsb_u256_cmp(rest, U_LO) != 0) {
        return 0;
    }
    /* L == 2^247 - 1 */
    if (PQSB_L[0] != 0x00 || PQSB_L[1] != 0x7f) {
        return 0;
    }

    /* |U| = (q - 1)/2 - 2L; w = floor(|U| / N) <=> 0 <= |U| - N*w < N */
    half_order(usable);
    if (pqsb_u256_sub(usable, usable, PQSB_L) != 0 || pqsb_u256_sub(usable, usable, PQSB_L) != 0) {
        return 0;
    }
    pqsb_u256_from_u32(n_cells, PQSB_N);
    if (pqsb_u256_mul_u32(covered, CELL_W, PQSB_N) != 0 ||
        pqsb_u256_sub(rest, usable, covered) != 0 ||
        pqsb_u256_cmp(rest, n_cells) >= 0) {
        return 0;
    }

    /* w - 2L > 2^200 (SPEC.md 3.3.3): every scalar has more than 2^200 values */
    floor[6] = 0x01;
    if (pqsb_u256_sub(rest, CELL_W, PQSB_L) != 0 || pqsb_u256_sub(rest, rest, PQSB_L) != 0 ||
        pqsb_u256_cmp(rest, floor) <= 0) {
        return 0;
    }
    return 1;
}
