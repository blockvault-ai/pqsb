#include "search.h"

#include <string.h>

#include "constants.h"
#include "hash.h"
#include "modq.h"
#include "pqsb.h"
#include "u256.h"

#define POOL_NONE 0xffu

/* Window [lo_b, hi_b] of t for an OP_SIZE of D (SPEC.md 2.1): b = D - 28. */
static int length_window(uint8_t d, uint8_t lo[32], uint8_t hi[32]) {
    size_t b;
    size_t i;
    if (d < 55 || d > PQSB_D_REST) {
        return PQSB_ERR_PARAM;
    }
    b = (size_t)d - 28;
    memset(lo, 0, 32);
    memset(hi, 0, 32);
    lo[33 - b] = 0x80;
    hi[32 - b] = 0x7f;
    for (i = 33 - b; i < 32; i++) {
        hi[i] = 0xff;
    }
    return PQSB_OK;
}

static void build_table(pqsb_search *s) {
    size_t n = 0;
    size_t i;
    for (i = 0; i < PQSB_N; i++) {
        /* e = +1: u = -s; e = -1: u = s */
        pqsb_modq_neg(s->u[n], s->keys->s[i]);
        s->u_entry[n] = (uint8_t)i;
        s->u_sign[n] = 1;
        n++;
        memcpy(s->u[n], s->keys->s[i], 32);
        s->u_entry[n] = (uint8_t)i;
        s->u_sign[n] = -1;
        n++;
    }
    for (i = 1; i < PQSB_SIGNED_VALUES; i++) {
        uint8_t key[32];
        uint8_t entry = s->u_entry[i];
        int8_t sign = s->u_sign[i];
        size_t j = i;
        memcpy(key, s->u[i], 32);
        while (j > 0 && pqsb_u256_cmp(s->u[j - 1], key) > 0) {
            memcpy(s->u[j], s->u[j - 1], 32);
            s->u_entry[j] = s->u_entry[j - 1];
            s->u_sign[j] = s->u_sign[j - 1];
            j--;
        }
        memcpy(s->u[j], key, 32);
        s->u_entry[j] = entry;
        s->u_sign[j] = sign;
        pqsb_zeroize(key, sizeof key);
    }
}

int pqsb_search_init(pqsb_search *s, const pqsb_vault_keys *keys, unsigned level, const pqsb_tx *tx) {
    unsigned l;
    int rc;

    memset(s, 0, sizeof *s);
    s->keys = keys;
    s->tx = *tx;
    rc = pqsb_level_lengths(level, s->lengths);
    if (rc == PQSB_OK) {
        rc = pqsb_script_build(keys->commitment, s->lengths, keys->p_ord, &s->script);
    }
    for (l = 0; rc == PQSB_OK && l < PQSB_H; l++) {
        rc = length_window(s->lengths[l], s->lo[l], s->hi[l]);
    }
    if (rc == PQSB_OK) {
        rc = pqsb_plan_init(&s->plan, &s->tx, &s->script);
    }
    if (rc == PQSB_OK) {
        build_table(s);
    }
    return rc;
}

void pqsb_search_free(pqsb_search *s) {
    pqsb_plan_free(&s->plan);
    pqsb_zeroize(s, sizeof *s);
}

static int try_match(const pqsb_search *s, size_t idx, unsigned l, const uint8_t d[32], pqsb_match *m) {
    uint8_t t[32];
    pqsb_modq_sub(t, d, s->u[idx]);
    pqsb_modq_abs(t, t);
    if (pqsb_u256_cmp(t, s->lo[l]) < 0 || pqsb_u256_cmp(t, s->hi[l]) > 0) {
        return 0;
    }
    m->entry = s->u_entry[idx];
    m->sign = s->u_sign[idx];
    memcpy(m->t, t, 32);
    return 1;
}

/*
 * SPEC.md 6.1. The u values are more than 2L apart on the circle mod q and
 * hi <= L, so only the circular predecessor or successor of d can match.
 */
static int match_position(const pqsb_search *s, unsigned l, const uint8_t d[32], pqsb_match *m) {
    size_t lo = 0;
    size_t hi = PQSB_SIGNED_VALUES;
    size_t succ;
    size_t pred;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (pqsb_u256_cmp(s->u[mid], d) < 0) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    succ = (lo == PQSB_SIGNED_VALUES) ? 0 : lo;
    pred = (lo == 0) ? PQSB_SIGNED_VALUES - 1 : lo - 1;
    return try_match(s, succ, l, d, m) || try_match(s, pred, l, d, m);
}

typedef struct {
    uint8_t e[PQSB_N];
    size_t size;
} pool;

static void pool_init(pool *p) {
    size_t i;
    for (i = 0; i < PQSB_N; i++) {
        p->e[i] = (uint8_t)i;
    }
    p->size = PQSB_N;
}

static size_t pool_find(const pool *p, uint8_t entry) {
    size_t i;
    for (i = 0; i < p->size; i++) {
        if (p->e[i] == entry) {
            return i;
        }
    }
    return POOL_NONE;
}

static uint8_t pool_take(pool *p, size_t depth) {
    uint8_t v = p->e[depth];
    memmove(p->e + depth, p->e + depth + 1, p->size - depth - 1);
    p->size--;
    return v;
}

/* SPEC.md 4.4 with the honest choice; fills depths and pins. */
static int pool_honest(const pqsb_candidate *c, uint8_t depth[PQSB_H], uint8_t pin[PQSB_C]) {
    pool p;
    unsigned l;
    pool_init(&p);
    for (l = 0; l < PQSB_H; l++) {
        size_t d = pool_find(&p, c->m[l].entry);
        if (d == POOL_NONE) {
            return 0;
        }
        (void)pool_take(&p, d);
        depth[l] = (uint8_t)d;
        if (l < PQSB_C) {
            size_t pd = d + l;
            if (pd >= p.size) {
                return 0;
            }
            pin[l] = pool_take(&p, pd);
        }
    }
    return 1;
}

static int is_tagged(const uint8_t pin[PQSB_C], uint8_t entry) {
    unsigned i;
    for (i = 0; i < PQSB_C; i++) {
        if (pin[i] == entry) {
            return 1;
        }
    }
    return 0;
}

/* One forger tuple (o_1..o_4): do all four pins land on tagged entries? */
static int tuple_lands(const uint8_t tuple[PQSB_C], const uint8_t pin[PQSB_C]) {
    pool p;
    unsigned i;
    pool_init(&p);
    for (i = 0; i < PQSB_C; i++) {
        size_t d = pool_find(&p, tuple[i]);
        size_t pd;
        if (d == POOL_NONE) {
            return 0;
        }
        (void)pool_take(&p, d);
        pd = d + i;
        if (pd >= p.size || !is_tagged(pin, p.e[pd])) {
            return 0;
        }
        (void)pool_take(&p, pd);
    }
    return 1;
}

/* SPEC.md 6.3: number X of ordered pinned tuples a forger could use. */
static unsigned arrangement_count(const pqsb_candidate *c) {
    uint8_t opened[PQSB_H];
    uint8_t tuple[PQSB_C];
    unsigned a, b, x, y;
    unsigned count = 0;
    for (a = 0; a < PQSB_H; a++) {
        opened[a] = c->m[a].entry;
    }
    for (a = 0; a < PQSB_H; a++) {
        for (b = 0; b < PQSB_H; b++) {
            if (b == a) {
                continue;
            }
            for (x = 0; x < PQSB_H; x++) {
                if (x == a || x == b) {
                    continue;
                }
                for (y = 0; y < PQSB_H; y++) {
                    if (y == a || y == b || y == x) {
                        continue;
                    }
                    tuple[0] = opened[a];
                    tuple[1] = opened[b];
                    tuple[2] = opened[x];
                    tuple[3] = opened[y];
                    count += (unsigned)tuple_lands(tuple, c->pin);
                }
            }
        }
    }
    return count;
}

static int entries_distinct(const pqsb_candidate *c) {
    unsigned a, b;
    for (a = 0; a < PQSB_H; a++) {
        for (b = a + 1; b < PQSB_H; b++) {
            if (c->m[a].entry == c->m[b].entry) {
                return 0;
            }
        }
    }
    return 1;
}

static int context_digest(const pqsb_search *s, const uint8_t hash_outputs[32], unsigned k, uint8_t z[32]) {
    if (pqsb_plan_digest(&s->plan, hash_outputs, k, z) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }
    pqsb_modq_reduce(z);
    return PQSB_OK;
}

int pqsb_search_try(pqsb_search *s, const uint8_t nonce[PQSB_NONCE_LEN], pqsb_candidate *c) {
    uint8_t hash_outputs[32];
    uint8_t d[32];
    unsigned l;

    s->stats.tries++;
    memcpy(c->nonce, nonce, PQSB_NONCE_LEN);
    if (pqsb_plan_hash_outputs(&s->plan, nonce, hash_outputs) != PQSB_OK ||
        context_digest(s, hash_outputs, 0, c->z[0]) != PQSB_OK) {
        return PQSB_ERR_INTERNAL;
    }

    /* Positions in order; position 1 is the strict filter (SPEC.md 6.2.1). */
    for (l = 1; l <= PQSB_H; l++) {
        if (context_digest(s, hash_outputs, l, c->z[l]) != PQSB_OK) {
            return PQSB_ERR_INTERNAL;
        }
        pqsb_modq_sub(d, c->z[l], c->z[l - 1]);
        pqsb_modq_add(d, d, d);
        if (!match_position(s, l - 1, d, &c->m[l - 1])) {
            return 0;
        }
        if (l == 1) {
            s->stats.pos1++;
        }
    }
    s->stats.all_positions++;

    if (!entries_distinct(c)) {
        return 0;
    }
    s->stats.distinct++;
    if (!pool_honest(c, c->depth, c->pin)) {
        return 0;
    }
    s->stats.pool++;
    if (arrangement_count(c) != 1) {
        return 0;
    }
    s->stats.accepted++;
    return 1;
}

/* DER(r, t) || SIGHASH_ALL with exactly D bytes (SPEC.md 6.4). */
static int write_short_sig(const uint8_t t[32], uint8_t d, uint8_t *out) {
    size_t b = (size_t)d - 28;
    size_t i;
    const uint8_t *payload = t + 32 - b;
    for (i = 0; i < 32 - b; i++) {
        if (t[i] != 0) {
            return PQSB_ERR_INTERNAL;
        }
    }
    if (payload[0] >= 0x80 || (payload[0] == 0 && payload[1] < 0x80)) {
        return PQSB_ERR_INTERNAL;
    }
    out[0] = 0x30;
    out[1] = (uint8_t)(d - 3);
    out[2] = 0x02;
    out[3] = PQSB_R_DER_LEN;
    memcpy(out + 4, PQSB_R + 32 - PQSB_R_DER_LEN, PQSB_R_DER_LEN);
    out[25] = 0x02;
    out[26] = (uint8_t)b;
    memcpy(out + 27, payload, b);
    out[27 + b] = PQSB_SIGHASH_ALL;
    return PQSB_OK;
}

/* key = r^-1 * scalar * G; PQSB_ERR_PARAM if scalar == 0. */
static int key_from_scalar(const secp256k1_context *ctx, uint8_t scalar[32], uint8_t out[PQSB_PUBKEY_LEN]) {
    secp256k1_pubkey p;
    size_t len = PQSB_PUBKEY_LEN;
    if (pqsb_modq_is_zero(scalar)) {
        return PQSB_ERR_PARAM;
    }
    if (!secp256k1_ec_seckey_tweak_mul(ctx, scalar, PQSB_R_INV) ||
        !secp256k1_ec_pubkey_create(ctx, &p, scalar) ||
        !secp256k1_ec_pubkey_serialize(ctx, out, &len, &p, SECP256K1_EC_COMPRESSED)) {
        return PQSB_ERR_INTERNAL;
    }
    return PQSB_OK;
}

static int build_position(const secp256k1_context *ctx, const pqsb_search *s, const pqsb_candidate *c,
                          unsigned l, pqsb_spend *out) {
    const pqsb_match *m = &c->m[l];
    uint8_t esk[32];
    uint8_t scalar[32];
    int rc;

    /* e * s * kappa */
    memcpy(esk, s->keys->s[m->entry], 32);
    if (!secp256k1_ec_seckey_tweak_mul(ctx, esk, PQSB_KAPPA) ||
        (m->sign < 0 && !secp256k1_ec_seckey_negate(ctx, esk))) {
        pqsb_zeroize(esk, sizeof esk);
        return PQSB_ERR_INTERNAL;
    }

    /* A = r^-1 (e s kappa - z_(l-1)) G,  B = r^-1 (-e s kappa - z_l) G */
    pqsb_modq_sub(scalar, esk, c->z[l]);
    rc = key_from_scalar(ctx, scalar, out->a[l]);
    if (rc == PQSB_OK) {
        pqsb_modq_neg(scalar, esk);
        pqsb_modq_sub(scalar, scalar, c->z[l + 1]);
        rc = key_from_scalar(ctx, scalar, out->b[l]);
    }
    if (rc == PQSB_OK) {
        out->t_len[l] = s->lengths[l];
        rc = write_short_sig(m->t, s->lengths[l], out->t[l]);
    }
    memcpy(out->sigma[l], s->keys->opening[m->entry], PQSB_OPENING_LEN);
    out->depth[l] = c->depth[l];
    pqsb_zeroize(esk, sizeof esk);
    pqsb_zeroize(scalar, sizeof scalar);
    return rc;
}

int pqsb_search_build_spend(const secp256k1_context *ctx, const pqsb_search *s,
                            const pqsb_candidate *c, pqsb_spend *out) {
    secp256k1_ecdsa_signature sig;
    size_t sig_len = PQSB_SIG_MAX - 1;
    unsigned l;
    int rc = PQSB_OK;

    memset(out, 0, sizeof *out);
    out->tx = s->tx;
    pqsb_tx_set_nonce_output(&out->tx, out->tx.n_out - 1, c->nonce);
    memcpy(out->script, s->script.bytes, PQSB_SCRIPT_LEN);

    for (l = 0; rc == PQSB_OK && l < PQSB_H; l++) {
        rc = build_position(ctx, s, c, l, out);
    }
    for (l = 0; rc == PQSB_OK && l < PQSB_C; l++) {
        memcpy(out->tag[l], s->keys->tag[c->pin[l]], PQSB_TAG_LEN);
    }

    /* Ordinary signature over z_9 (RFC 6979, low-s). */
    if (rc == PQSB_OK &&
        !(secp256k1_ecdsa_sign(ctx, &sig, c->z[PQSB_H], s->keys->k_ord, NULL, NULL) &&
          secp256k1_ecdsa_signature_serialize_der(ctx, out->sig_ord, &sig_len, &sig))) {
        rc = PQSB_ERR_INTERNAL;
    }
    if (rc == PQSB_OK) {
        out->sig_ord[sig_len] = PQSB_SIGHASH_ALL;
        out->sig_ord_len = sig_len + 1;
    } else {
        pqsb_zeroize(out, sizeof *out);
    }
    return rc;
}

static void item(pqsb_item *it, const uint8_t *data, size_t len) {
    it->data = data;
    it->len = len;
}

size_t pqsb_spend_items(const pqsb_spend *sp, pqsb_item items[PQSB_WITNESS_ITEMS]) {
    size_t n = 0;
    unsigned l;
    item(&items[n++], sp->sig_ord, sp->sig_ord_len);
    for (l = PQSB_H; l >= 1; l--) {
        unsigned i = l - 1;
        if (l <= PQSB_C) {
            item(&items[n++], sp->tag[i], PQSB_TAG_LEN);
        }
        item(&items[n++], sp->t[i], sp->t_len[i]);
        item(&items[n++], sp->a[i], PQSB_PUBKEY_LEN);
        item(&items[n++], sp->sigma[i], PQSB_OPENING_LEN);
        item(&items[n++], sp->b[i], PQSB_PUBKEY_LEN);
        /* Minimal script number: depth 0 is the empty vector. */
        item(&items[n++], &sp->depth[i], sp->depth[i] == 0 ? 0 : 1);
    }
    item(&items[n++], sp->script, PQSB_SCRIPT_LEN);
    return n;
}
