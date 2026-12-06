#include "hash.h"

#include <mbedtls/hkdf.h>
#include <mbedtls/md.h>
#include <mbedtls/platform_util.h>
#include <mbedtls/ripemd160.h>
#include <mbedtls/sha256.h>

#include "pqsb.h"

int pqsb_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    if (mbedtls_sha256(data, len, out, 0) != 0) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

int pqsb_sha256d(const uint8_t *data, size_t len, uint8_t out[32]) {
    uint8_t inner[32];
    int rc = pqsb_sha256(data, len, inner);
    if (rc == PQSB_OK) {
        rc = pqsb_sha256(inner, sizeof inner, out);
    }
    pqsb_zeroize(inner, sizeof inner);
    return rc;
}

int pqsb_ripemd160(const uint8_t *data, size_t len, uint8_t out[20]) {
    if (mbedtls_ripemd160(data, len, out) != 0) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

int pqsb_hash160(const uint8_t *data, size_t len, uint8_t out[20]) {
    uint8_t inner[32];
    int rc = pqsb_sha256(data, len, inner);
    if (rc == PQSB_OK) {
        rc = pqsb_ripemd160(inner, sizeof inner, out);
    }
    pqsb_zeroize(inner, sizeof inner);
    return rc;
}

int pqsb_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL) {
        return PQSB_ERR_INTERNAL;
    }
    if (mbedtls_hkdf(md, salt, salt_len, ikm, ikm_len, info, info_len, out, out_len) != 0) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

int pqsb_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len, uint8_t prk[32]) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL || mbedtls_hkdf_extract(md, salt, salt_len, ikm, ikm_len, prk) != 0) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

int pqsb_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len) {
    const mbedtls_md_info_t *md = mbedtls_md_info_from_type(MBEDTLS_MD_SHA256);
    if (md == NULL || mbedtls_hkdf_expand(md, prk, 32, info, info_len, out, out_len) != 0) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

void pqsb_zeroize(void *buf, size_t len) {
    mbedtls_platform_zeroize(buf, len);
}
