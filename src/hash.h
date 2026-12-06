/*
 * Thin wrappers over Mbed TLS hash primitives (SPEC.md 0.1).
 * No hashing logic lives here, only fixed-size call sites.
 */
#ifndef PQSB_HASH_H
#define PQSB_HASH_H

#include <stddef.h>
#include <stdint.h>

int pqsb_sha256(const uint8_t *data, size_t len, uint8_t out[32]);

/* SHA256(SHA256(data)), the Bitcoin transaction digest. */
int pqsb_sha256d(const uint8_t *data, size_t len, uint8_t out[32]);

int pqsb_ripemd160(const uint8_t *data, size_t len, uint8_t out[20]);

/* RIPEMD160(SHA256(data)), the commitment hash of SPEC.md 3.4. */
int pqsb_hash160(const uint8_t *data, size_t len, uint8_t out[20]);

/* HKDF-SHA256 (RFC 5869), SPEC.md 3.1. */
int pqsb_hkdf_sha256(const uint8_t *salt, size_t salt_len,
                     const uint8_t *ikm, size_t ikm_len,
                     const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len);

/* HKDF-Extract and HKDF-Expand with SHA-256, for one PRK and many labels. */
int pqsb_hkdf_extract(const uint8_t *salt, size_t salt_len,
                      const uint8_t *ikm, size_t ikm_len, uint8_t prk[32]);
int pqsb_hkdf_expand(const uint8_t prk[32], const uint8_t *info, size_t info_len,
                     uint8_t *out, size_t out_len);

void pqsb_zeroize(void *buf, size_t len);

#endif
