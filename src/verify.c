#include "verify.h"

#include <string.h>

#include "hash.h"
#include "pqsb.h"

#define STACK_CAP 256
#define ELEM_MAX 80
#define WITNESS_ITEMS_MAX 100
#define SCRIPT_SIZE_MAX 3600
#define OPS_MAX 201
#define NUM_MAX_LEN 4

enum {
    OP_0 = 0x00,
    OP_PUSH_MAX = 0x4b,
    OP_1 = 0x51,
    OP_16 = 0x60,
    OP_2DROP = 0x6d,
    OP_2DUP = 0x6e,
    OP_3DUP = 0x6f,
    OP_OVER = 0x78,
    OP_PICK = 0x79,
    OP_ROLL = 0x7a,
    OP_SIZE = 0x82,
    OP_EQUALVERIFY = 0x88,
    OP_ABS = 0x90,
    OP_ADD = 0x93,
    OP_SUB = 0x94,
    OP_RIPEMD160 = 0xa6,
    OP_HASH160 = 0xa9,
    OP_CODESEPARATOR = 0xab,
    OP_CHECKSIG = 0xac,
    OP_CHECKSIGVERIFY = 0xad,
};

typedef struct {
    uint8_t data[ELEM_MAX];
    size_t len;
} elem;

typedef struct {
    const secp256k1_context *ctx;
    const pqsb_tx *tx;
    const uint8_t *script;
    size_t script_len;
    size_t code_start;
    uint8_t hash_outputs[32];
    elem st[STACK_CAP];
    size_t size;
} vm;

static int push(vm *m, const uint8_t *data, size_t len) {
    if (m->size >= STACK_CAP || len > ELEM_MAX) {
        return 0;
    }
    if (len > 0) {
        memcpy(m->st[m->size].data, data, len);
    }
    m->st[m->size].len = len;
    m->size++;
    return 1;
}

static int pop(vm *m, elem *out) {
    if (m->size == 0) {
        return 0;
    }
    m->size--;
    *out = m->st[m->size];
    return 1;
}

/* CScriptNum with MINIMALDATA, at most 4 bytes. */
static int num_decode(const elem *e, int64_t *out) {
    int64_t v = 0;
    size_t i;
    if (e->len > NUM_MAX_LEN) {
        return 0;
    }
    if (e->len > 0 && (e->data[e->len - 1] & 0x7f) == 0 &&
        (e->len == 1 || (e->data[e->len - 2] & 0x80) == 0)) {
        return 0;
    }
    for (i = 0; i < e->len; i++) {
        v |= (int64_t)e->data[i] << (8 * i);
    }
    if (e->len > 0 && (e->data[e->len - 1] & 0x80) != 0) {
        v &= ~((int64_t)0x80 << (8 * (e->len - 1)));
        v = -v;
    }
    *out = v;
    return 1;
}

static int push_num(vm *m, int64_t v) {
    uint8_t buf[9];
    size_t len = 0;
    int neg = v < 0;
    uint64_t a = (uint64_t)(neg ? -v : v);
    while (a != 0) {
        buf[len++] = (uint8_t)(a & 0xffu);
        a >>= 8;
    }
    if (len > 0 && (buf[len - 1] & 0x80) != 0) {
        buf[len++] = (uint8_t)(neg ? 0x80 : 0x00);
    } else if (len > 0 && neg) {
        buf[len - 1] |= 0x80;
    }
    return push(m, buf, len);
}

/* BIP66 strict DER, plus SIGHASH_ALL as the only accepted hash type. */
static int sig_encoding_ok(const elem *s) {
    const uint8_t *g = s->data;
    size_t size = s->len;
    size_t len_r;
    size_t len_s;
    if (size < 9 || size > 73 || g[size - 1] != PQSB_SIGHASH_ALL) {
        return 0;
    }
    if (g[0] != 0x30 || g[1] != size - 3 || g[2] != 0x02) {
        return 0;
    }
    len_r = g[3];
    if (len_r == 0 || 5 + len_r >= size) {
        return 0;
    }
    len_s = g[5 + len_r];
    if (len_s == 0 || len_r + len_s + 7 != size || g[4 + len_r] != 0x02) {
        return 0;
    }
    if ((g[4] & 0x80) != 0 || (len_r > 1 && g[4] == 0 && (g[5] & 0x80) == 0)) {
        return 0;
    }
    if ((g[6 + len_r] & 0x80) != 0 || (len_s > 1 && g[6 + len_r] == 0 && (g[7 + len_r] & 0x80) == 0)) {
        return 0;
    }
    return 1;
}

/* Returns 1 valid, 0 invalid-but-empty (pushes false), -1 script error. */
static int checksig(vm *m, const elem *sig, const elem *key) {
    secp256k1_ecdsa_signature parsed;
    secp256k1_pubkey pub;
    uint8_t digest[32];

    if (key->len != 33 || (key->data[0] != 0x02 && key->data[0] != 0x03)) {
        return -1;
    }
    if (sig->len == 0) {
        return 0;
    }
    if (!sig_encoding_ok(sig) ||
        !secp256k1_ecdsa_signature_parse_der(m->ctx, &parsed, sig->data, sig->len - 1)) {
        return -1;
    }
    /* LOW_S: normalize returns 1 when the input had a high s. */
    if (secp256k1_ecdsa_signature_normalize(m->ctx, NULL, &parsed)) {
        return -1;
    }
    if (!secp256k1_ec_pubkey_parse(m->ctx, &pub, key->data, key->len) ||
        pqsb_tx_sighash(m->tx, m->hash_outputs, m->script + m->code_start,
                        m->script_len - m->code_start, PQSB_SIGHASH_ALL, digest) != PQSB_OK) {
        return -1;
    }
    /* NULLFAIL: a non-empty signature that fails is a script error. */
    return secp256k1_ecdsa_verify(m->ctx, &parsed, digest, &pub) ? 1 : -1;
}

static int pick_roll(vm *m, int roll) {
    elem n;
    int64_t depth;
    size_t idx;
    elem picked;
    if (!pop(m, &n) || !num_decode(&n, &depth) || depth < 0 || (uint64_t)depth >= m->size) {
        return 0;
    }
    idx = m->size - 1 - (size_t)depth;
    picked = m->st[idx];
    if (roll) {
        memmove(&m->st[idx], &m->st[idx + 1], (m->size - idx - 1) * sizeof(elem));
        m->size--;
    }
    return push(m, picked.data, picked.len);
}

/* Copies the top `count` elements, in order, onto the stack. */
static int dup_top(vm *m, size_t count) {
    size_t base;
    size_t i;
    if (m->size < count) {
        return 0;
    }
    base = m->size - count;
    for (i = 0; i < count; i++) {
        if (!push(m, m->st[base + i].data, m->st[base + i].len)) {
            return 0;
        }
    }
    return 1;
}

static int step(vm *m, uint8_t opcode, size_t pc_after) {
    elem a;
    elem b;
    uint8_t h[32];
    int64_t x;
    int64_t y;
    int rc;

    switch (opcode) {
    case OP_2DROP:
        return pop(m, &a) && pop(m, &b);
    case OP_2DUP:
        return dup_top(m, 2);
    case OP_3DUP:
        return dup_top(m, 3);
    case OP_OVER:
        if (m->size < 2) {
            return 0;
        }
        a = m->st[m->size - 2];
        return push(m, a.data, a.len);
    case OP_PICK:
        return pick_roll(m, 0);
    case OP_ROLL:
        return pick_roll(m, 1);
    case OP_SIZE:
        if (m->size < 1) {
            return 0;
        }
        return push_num(m, (int64_t)m->st[m->size - 1].len);
    case OP_EQUALVERIFY:
        return pop(m, &a) && pop(m, &b) && a.len == b.len && memcmp(a.data, b.data, a.len) == 0;
    case OP_ADD:
        if (!pop(m, &b) || !pop(m, &a) || !num_decode(&a, &x) || !num_decode(&b, &y)) {
            return 0;
        }
        return push_num(m, x + y);
    case OP_SUB:
        if (!pop(m, &b) || !pop(m, &a) || !num_decode(&a, &x) || !num_decode(&b, &y)) {
            return 0;
        }
        return push_num(m, x - y);
    case OP_ABS:
        if (!pop(m, &a) || !num_decode(&a, &x)) {
            return 0;
        }
        if (x < 0) {
            x = -x;
        }
        return push_num(m, x);
    case OP_RIPEMD160:
        return pop(m, &a) && pqsb_ripemd160(a.data, a.len, h) == PQSB_OK && push(m, h, 20);
    case OP_HASH160:
        return pop(m, &a) && pqsb_hash160(a.data, a.len, h) == PQSB_OK && push(m, h, 20);
    case OP_CODESEPARATOR:
        m->code_start = pc_after;
        return 1;
    case OP_CHECKSIG:
    case OP_CHECKSIGVERIFY:
        if (!pop(m, &b) || !pop(m, &a)) {
            return 0;
        }
        rc = checksig(m, &a, &b);
        if (rc < 0) {
            return 0;
        }
        if (opcode == OP_CHECKSIGVERIFY) {
            return rc == 1;
        }
        h[0] = 1;
        return push(m, h, (size_t)rc);
    default:
        return 0;
    }
}

static int run(vm *m) {
    size_t pc = 0;
    unsigned ops = 0;
    while (pc < m->script_len) {
        uint8_t opcode = m->script[pc++];
        if (opcode == OP_0) {
            if (!push(m, NULL, 0)) {
                return 0;
            }
        } else if (opcode <= OP_PUSH_MAX) {
            /* MINIMALDATA: a 1-byte push of 1..16 or 0x81 must use OP_N / OP_1NEGATE. */
            if (pc + opcode > m->script_len ||
                (opcode == 1 && ((m->script[pc] >= 1 && m->script[pc] <= 16) || m->script[pc] == 0x81)) ||
                !push(m, m->script + pc, opcode)) {
                return 0;
            }
            pc += opcode;
        } else if (opcode >= OP_1 && opcode <= OP_16) {
            if (!push_num(m, (int64_t)(opcode - OP_1 + 1))) {
                return 0;
            }
        } else {
            if (++ops > OPS_MAX || !step(m, opcode, pc)) {
                return 0;
            }
        }
    }
    return 1;
}

int pqsb_verify_spend(const secp256k1_context *ctx, const pqsb_tx *tx,
                      const pqsb_item *witness, size_t n_wit, const uint8_t script_pubkey[34]) {
    static vm m;
    uint8_t h[32];
    size_t i;
    int ok;

    if (n_wit < 2 || n_wit - 1 > WITNESS_ITEMS_MAX) {
        return PQSB_ERR_VERIFY;
    }
    memset(&m, 0, sizeof m);
    m.ctx = ctx;
    m.tx = tx;
    m.script = witness[n_wit - 1].data;
    m.script_len = witness[n_wit - 1].len;

    ok = m.script_len <= SCRIPT_SIZE_MAX && script_pubkey[0] == 0x00 && script_pubkey[1] == 0x20 &&
         pqsb_sha256(m.script, m.script_len, h) == PQSB_OK && memcmp(h, script_pubkey + 2, 32) == 0 &&
         pqsb_tx_hash_outputs(tx, m.hash_outputs) == PQSB_OK;
    for (i = 0; ok && i + 1 < n_wit; i++) {
        ok = push(&m, witness[i].data, witness[i].len);
    }

    /* CLEANSTACK: exactly one element left, and it is true. */
    ok = ok && run(&m) && m.size == 1 && m.st[0].len == 1 && m.st[0].data[0] == 1;

    /* The machine held the openings; wipe it on every path. */
    pqsb_zeroize(&m, sizeof m);
    return ok ? PQSB_OK : PQSB_ERR_VERIFY;
}
