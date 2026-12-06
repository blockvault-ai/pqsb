/*
 * Test-only parser for serialized Bitcoin transactions (segwit or legacy).
 * Used to load public mainnet vectors; not part of the library.
 */
#ifndef PQSB_TXPARSE_H
#define PQSB_TXPARSE_H

#include <stddef.h>
#include <stdint.h>

#define TP_MAX_IO 32
#define TP_MAX_WIT 64

typedef struct {
    const uint8_t *data;
    size_t len;
} tp_slice;

typedef struct {
    uint8_t txid[32];
    uint32_t vout;
    uint32_t sequence;
    size_t n_wit;
    tp_slice wit[TP_MAX_WIT];
} tp_in;

typedef struct {
    uint64_t value;
    tp_slice script;
} tp_out;

typedef struct {
    uint32_t version;
    size_t n_in;
    tp_in in[TP_MAX_IO];
    size_t n_out;
    tp_out out[TP_MAX_IO];
    uint32_t locktime;
} tp_tx;

/* Decodes hex into buf; returns the byte length or 0 on error. */
size_t tp_hex_decode(const char *hex, uint8_t *buf, size_t cap);

/* Parses raw; slices point into raw. Returns 1 on success. */
int tp_parse(const uint8_t *raw, size_t len, tp_tx *tx);

#endif
