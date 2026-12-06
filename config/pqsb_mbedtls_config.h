/*
 * Minimal Mbed TLS configuration for pqsb-core.
 * Only the hash primitives required by SPEC.md are enabled.
 */
#ifndef PQSB_MBEDTLS_CONFIG_H
#define PQSB_MBEDTLS_CONFIG_H

#define MBEDTLS_SHA256_C
#define MBEDTLS_RIPEMD160_C
#define MBEDTLS_MD_C
#define MBEDTLS_HKDF_C

#endif
