/*
 * Bounded byte writer. Every write is checked; an overflow latches
 * `overflow` and further writes are ignored, so callers check once.
 */
#ifndef PQSB_BUF_H
#define PQSB_BUF_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t *data;
    size_t cap;
    size_t len;
    int overflow;
} pqsb_buf;

void pqsb_buf_init(pqsb_buf *b, uint8_t *data, size_t cap);

/* Counts bytes without storing them: len is the size the writes would take. */
void pqsb_buf_init_count(pqsb_buf *b);
void pqsb_buf_put(pqsb_buf *b, const uint8_t *src, size_t n);
void pqsb_buf_u8(pqsb_buf *b, uint8_t v);
void pqsb_buf_u32le(pqsb_buf *b, uint32_t v);
void pqsb_buf_u64le(pqsb_buf *b, uint64_t v);

/* Bitcoin CompactSize. */
void pqsb_buf_varint(pqsb_buf *b, uint64_t v);

#endif
