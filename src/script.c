#include "script.h"

#include <string.h>

#include "buf.h"
#include "hash.h"
#include "pool.h"
#include "pqsb.h"

enum {
    OP_2DROP = 0x6d,
    OP_2DUP = 0x6e,
    OP_3DUP = 0x6f,
    OP_OVER = 0x78,
    OP_PICK = 0x79,
    OP_ROLL = 0x7a,
    OP_SIZE = 0x82,
    OP_EQUALVERIFY = 0x88,
    OP_ABS = 0x90,
    OP_SUB = 0x94,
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

/* Minimal push of a number in 0..255 (BIP62 / MINIMALDATA). */
static void num(writer *w, size_t n) {
    if (n == 0) {
        pqsb_buf_u8(&w->buf, 0x00);
    } else if (n <= 16) {
        pqsb_buf_u8(&w->buf, (uint8_t)(0x50 + n));
    } else if (n <= 0x7f) {
        pqsb_buf_u8(&w->buf, 0x01);
        pqsb_buf_u8(&w->buf, (uint8_t)n);
    } else if (n <= 0xff) {
        /* The sign bit of the low byte is set: a zero byte keeps the number positive. */
        pqsb_buf_u8(&w->buf, 0x02);
        pqsb_buf_u8(&w->buf, (uint8_t)n);
        pqsb_buf_u8(&w->buf, 0x00);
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

/* Witness items under the pool that the tag checks and lookups reach (SPEC.md 4.3). */
typedef enum {
    ITEM_TAG = 0,
    ITEM_T,
    ITEM_A,
    ITEM_OPENING,
    ITEM_B,
    ITEM_NUMBER
} item_kind;

#define ITEMS_BELOW (PQSB_GROUPS + 5 * PQSB_H)
#define LABEL(kind, index) ((uint8_t)(((unsigned)(kind) << 4) | (unsigned)(index)))

/* The stack as the script sees it while it takes commitments out of the pool. */
typedef struct {
    /* Bottom first: a tag for each group, then T A opening B number for each position, the last first. */
    uint8_t below[ITEMS_BELOW];
    size_t below_len;
    size_t pool;
    /* Items above the pool: a group's copies of its numbers, and what an event works on. */
    size_t top;
} stack_model;

static void model_init(stack_model *m) {
    unsigned g;
    unsigned l;
    m->below_len = 0;
    for (g = 0; g < PQSB_GROUPS; g++) {
        m->below[m->below_len++] = LABEL(ITEM_TAG, g);
    }
    for (l = PQSB_H; l > 0; l--) {
        m->below[m->below_len++] = LABEL(ITEM_T, l - 1);
        m->below[m->below_len++] = LABEL(ITEM_A, l - 1);
        m->below[m->below_len++] = LABEL(ITEM_OPENING, l - 1);
        m->below[m->below_len++] = LABEL(ITEM_B, l - 1);
        m->below[m->below_len++] = LABEL(ITEM_NUMBER, l - 1);
    }
    m->pool = PQSB_N;
    m->top = 0;
}

static size_t model_find(const stack_model *m, uint8_t label) {
    size_t i;
    for (i = 0; i < m->below_len; i++) {
        if (m->below[i] == label) {
            break;
        }
    }
    return i;
}

/* Pushes the stack depth of an item under the pool; an item already consumed poisons the script. */
static void depth_of(writer *w, const stack_model *m, uint8_t label) {
    size_t at = model_find(m, label);
    if (at == m->below_len) {
        w->buf.overflow = 1;
        return;
    }
    num(w, m->top + m->pool + m->below_len - 1 - at);
}

static void model_remove(stack_model *m, uint8_t label) {
    size_t at = model_find(m, label);
    size_t i;
    if (at == m->below_len) {
        return;
    }
    for (i = at; i + 1 < m->below_len; i++) {
        m->below[i] = m->below[i + 1];
    }
    m->below_len--;
}

/* Moves a position's witness number to the top of the stack. */
static void fetch_number(writer *w, stack_model *m, unsigned position) {
    depth_of(w, m, LABEL(ITEM_NUMBER, position));
    op(w, OP_ROLL);
    model_remove(m, LABEL(ITEM_NUMBER, position));
    m->top++;
}

/*
 * A group's tag check: its numbers are fetched once and kept as copies for
 * its lookups, the joined number takes a commitment out of the pool, and
 * the witness tag has to be that commitment's RIPEMD160 preimage.
 */
static void tag_check(writer *w, stack_model *m, unsigned group) {
    unsigned q;
    for (q = 0; q < PQSB_GROUP_SIZE[group]; q++) {
        fetch_number(w, m, PQSB_GROUP_POSITION[group][q]);
    }
    if (PQSB_GROUP_SIZE[group] == 3) {
        /* w0 - (w1 - w2) */
        op(w, OP_3DUP);
        op(w, OP_SUB);
        op(w, OP_SUB);
    } else {
        /* |w0 - w1| */
        op(w, OP_2DUP);
        op(w, OP_SUB);
        op(w, OP_ABS);
    }
    m->top++;
    op(w, OP_ROLL);
    m->pool--;
    depth_of(w, m, LABEL(ITEM_TAG, group));
    op(w, OP_ROLL);
    op(w, OP_RIPEMD160);
    op(w, OP_EQUALVERIFY);
    model_remove(m, LABEL(ITEM_TAG, group));
    m->top--;
}

/* A position takes its commitment with the number on top, and its opening has to hash to it. */
static void lookup(writer *w, stack_model *m, unsigned position) {
    op(w, OP_ROLL);
    m->pool--;
    depth_of(w, m, LABEL(ITEM_OPENING, position));
    op(w, OP_PICK);
    op(w, OP_HASH160);
    op(w, OP_EQUALVERIFY);
    m->top--;
}

int pqsb_script_build(const uint8_t commitments[PQSB_N][PQSB_COMMIT_LEN],
                      const uint8_t lengths[PQSB_H],
                      const uint8_t ordinary_pubkey[PQSB_PUBKEY_LEN],
                      pqsb_script *out) {
    writer w;
    stack_model m;
    unsigned i;
    unsigned l;

    memset(out, 0, sizeof *out);
    pqsb_buf_init(&w.buf, out->bytes, sizeof out->bytes);
    w.ops = 0;
    model_init(&m);

    for (i = PQSB_N; i > 0; i--) {
        push(&w, commitments[i - 1], PQSB_COMMIT_LEN);
    }

    /* Tag checks and lookups in the order of the schedule (SPEC.md 4.2). */
    for (i = 0; i < PQSB_EVENT_COUNT; i++) {
        const pqsb_event *ev = &PQSB_EVENTS[i];
        if (ev->type == PQSB_EVENT_TAG) {
            tag_check(&w, &m, ev->group);
            continue;
        }
        if (ev->type == PQSB_EVENT_FREE) {
            fetch_number(&w, &m, ev->position);
        }
        lookup(&w, &m, ev->position);
    }

    /* Every copy is used up, and an even number of commitments is left to drop. */
    if (m.top != 0 || m.pool != PQSB_N - PQSB_H - PQSB_GROUPS || m.pool % 2 != 0) {
        w.buf.overflow = 1;
    }
    for (i = 0; i < m.pool / 2; i++) {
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
