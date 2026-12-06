#include "buf.h"

#include <string.h>

void pqsb_buf_init(pqsb_buf *b, uint8_t *data, size_t cap) {
    b->data = data;
    b->cap = cap;
    b->len = 0;
    b->overflow = 0;
}

void pqsb_buf_init_count(pqsb_buf *b) {
    b->data = NULL;
    b->cap = (size_t)-1;
    b->len = 0;
    b->overflow = 0;
}

void pqsb_buf_put(pqsb_buf *b, const uint8_t *src, size_t n) {
    if (b->overflow || n > b->cap - b->len) {
        b->overflow = 1;
        return;
    }
    if (n > 0 && b->data != NULL) {
        memcpy(b->data + b->len, src, n);
    }
    b->len += n;
}

void pqsb_buf_u8(pqsb_buf *b, uint8_t v) {
    pqsb_buf_put(b, &v, 1);
}

void pqsb_buf_u32le(pqsb_buf *b, uint32_t v) {
    uint8_t t[4];
    t[0] = (uint8_t)(v & 0xff);
    t[1] = (uint8_t)((v >> 8) & 0xff);
    t[2] = (uint8_t)((v >> 16) & 0xff);
    t[3] = (uint8_t)((v >> 24) & 0xff);
    pqsb_buf_put(b, t, sizeof t);
}

void pqsb_buf_u64le(pqsb_buf *b, uint64_t v) {
    uint8_t t[8];
    int i;
    for (i = 0; i < 8; i++) {
        t[i] = (uint8_t)((v >> (8 * i)) & 0xff);
    }
    pqsb_buf_put(b, t, sizeof t);
}

void pqsb_buf_varint(pqsb_buf *b, uint64_t v) {
    if (v < 0xfd) {
        pqsb_buf_u8(b, (uint8_t)v);
    } else if (v <= 0xffff) {
        pqsb_buf_u8(b, 0xfd);
        pqsb_buf_u8(b, (uint8_t)(v & 0xff));
        pqsb_buf_u8(b, (uint8_t)(v >> 8));
    } else if (v <= 0xffffffffu) {
        pqsb_buf_u8(b, 0xfe);
        pqsb_buf_u32le(b, (uint32_t)v);
    } else {
        pqsb_buf_u8(b, 0xff);
        pqsb_buf_u64le(b, v);
    }
}
