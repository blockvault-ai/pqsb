#include "script.h"

#include <string.h>

#include "buf.h"
#include "hash.h"
#include "pqsb.h"

enum {
    OP_2DROP = 0x6d,
    OP_OVER = 0x78,
    OP_PICK = 0x79,
    OP_ROLL = 0x7a,
    OP_SIZE = 0x82,
    OP_EQUALVERIFY = 0x88,
    OP_ADD = 0x93,
    OP_RIPEMD160 = 0xa6,
    OP_HASH160 = 0xa9,
    OP_CODESEPARATOR = 0xab,
    OP_CHECKSIG = 0xac,
    OP_CHECKSIGVERIFY = 0xad,
};

typedef struct {
    pqsb_buf buf;
    unsigned ops;
} writer;

/* Opcodes above OP_16 count towards the 201-operation limit. */
static void op(writer *w, uint8_t opcode) {
    pqsb_buf_u8(&w->buf, opcode);
    w->ops++;
}

/* Minimal push of a small positive number (BIP62 / MINIMALDATA). */
static void num(writer *w, unsigned n) {
    if (n >= 1 && n <= 16) {
        pqsb_buf_u8(&w->buf, (uint8_t)(0x50 + n));
    } else if (n >= 17 && n <= 0x7f) {
        pqsb_buf_u8(&w->buf, 0x01);
        pqsb_buf_u8(&w->buf, (uint8_t)n);
    } else {
        w->buf.overflow = 1;
    }
}

static void push(writer *w, const uint8_t *data, size_t len) {
    if (len == 0 || len > 75) {
        w->buf.overflow = 1;
        return;
    }
    pqsb_buf_u8(&w->buf, (uint8_t)len);
    pqsb_buf_put(&w->buf, data, len);
}

int pqsb_script_build(const uint8_t commitments[PQSB_N][PQSB_COMMIT_LEN],
                      const uint8_t lengths[PQSB_H],
                      const uint8_t ordinary_pubkey[PQSB_PUBKEY_LEN],
                      pqsb_script *out) {
    writer w;
    unsigned i;
    unsigned l;
    const unsigned n = PQSB_N;
    const unsigned c = PQSB_C;

    memset(out, 0, sizeof *out);
    pqsb_buf_init(&w.buf, out->bytes, sizeof out->bytes);
    w.ops = 0;

    for (i = PQSB_N; i > 0; i--) {
        push(&w, commitments[i - 1], PQSB_COMMIT_LEN);
    }

    /* Pinned positions i = 1..c */
    for (i = 1; i <= c; i++) {
        num(&w, n + 2 * i - 2);
        op(&w, OP_PICK);
        op(&w, OP_ROLL);
        num(&w, n + 2 * i);
        op(&w, OP_PICK);
        op(&w, OP_HASH160);
        op(&w, OP_EQUALVERIFY);
        num(&w, n + 2 * i - 3);
        op(&w, OP_ROLL);
        if (i > 1) {
            num(&w, i - 1);
            op(&w, OP_ADD);
        }
        op(&w, OP_ROLL);
        num(&w, n + 2 * i + 1);
        op(&w, OP_ROLL);
        op(&w, OP_RIPEMD160);
        op(&w, OP_EQUALVERIFY);
    }

    /* Unpinned positions l = c+1..h */
    for (l = c + 1; l <= PQSB_H; l++) {
        num(&w, n + 3 * l - c - 3);
        op(&w, OP_ROLL);
        op(&w, OP_ROLL);
        num(&w, n + 3 * l - c - 2);
        op(&w, OP_PICK);
        op(&w, OP_HASH160);
        op(&w, OP_EQUALVERIFY);
    }

    for (i = 0; i < (PQSB_N - PQSB_H - PQSB_C) / 2; i++) {
        op(&w, OP_2DROP);
    }

    /* ECDSA blocks l = 1..h */
    for (l = 0; l < PQSB_H; l++) {
        op(&w, OP_OVER);
        num(&w, 3);
        op(&w, OP_PICK);
        op(&w, OP_CHECKSIGVERIFY);
        num(&w, 3);
        op(&w, OP_PICK);
        op(&w, OP_SIZE);
        num(&w, lengths[l]);
        op(&w, OP_EQUALVERIFY);
        op(&w, OP_OVER);
        op(&w, OP_CHECKSIGVERIFY);
        op(&w, OP_CODESEPARATOR);
        out->codesep_end[l] = w.buf.len;
        op(&w, OP_CHECKSIGVERIFY);
        op(&w, OP_CHECKSIGVERIFY);
    }

    push(&w, ordinary_pubkey, PQSB_PUBKEY_LEN);
    op(&w, OP_CHECKSIG);

    out->len = w.buf.len;
    out->ops = w.ops;
    if (w.buf.overflow || out->len != PQSB_SCRIPT_LEN || out->ops != PQSB_SCRIPT_OPS) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

int pqsb_script_code(const pqsb_script *s, unsigned k, const uint8_t **code, size_t *len) {
    size_t start;
    if (k > PQSB_H) {
        return PQSB_ERR_INTERNAL;
    }
    start = (k == 0) ? 0 : s->codesep_end[k - 1];
    *code = s->bytes + start;
    *len = s->len - start;
    return PQSB_OK;
}

int pqsb_level_lengths(unsigned level, uint8_t lengths[PQSB_H]) {
    unsigned l;
    uint8_t d1;
    switch (level) {
    case 64: d1 = 58; break;
    case 72: d1 = 57; break;
    case 80: d1 = 56; break;
    case 88: d1 = 55; break;
    default: return PQSB_ERR_PARAM;
    }
    lengths[0] = d1;
    for (l = 1; l < PQSB_H; l++) {
        lengths[l] = PQSB_D_REST;
    }
    return PQSB_OK;
}

int pqsb_script_pubkey(const pqsb_script *s, uint8_t out[34]) {
    out[0] = 0x00;
    out[1] = 0x20;
    return pqsb_sha256(s->bytes, s->len, out + 2);
}
