#include "pool.h"

#include <stddef.h>
#include <string.h>

#define POOL_NONE ((size_t)-1)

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

int pqsb_pool_honest(const uint8_t entry[PQSB_H], uint8_t depth[PQSB_H], uint8_t pin[PQSB_C]) {
    pool p;
    unsigned l;
    pool_init(&p);
    for (l = 0; l < PQSB_H; l++) {
        size_t d = pool_find(&p, entry[l]);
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

/*
 * Depth-first over the pinned positions: place an unused opened entry at
 * position i, require its pin to land on a tagged entry still in the pool,
 * then recurse. A tuple is cut at its first pin that misses, so almost all
 * of the 9*8*7*6 tuples are never expanded.
 */
static unsigned count_from(const pool *before, unsigned i, unsigned used,
                           const uint8_t entry[PQSB_H], const uint8_t pin[PQSB_C]) {
    unsigned count = 0;
    unsigned a;
    if (i == PQSB_C) {
        return 1;
    }
    for (a = 0; a < PQSB_H; a++) {
        pool p;
        size_t d;
        size_t pd;
        if ((used >> a) & 1u) {
            continue;
        }
        p = *before;
        d = pool_find(&p, entry[a]);
        if (d == POOL_NONE) {
            continue;
        }
        (void)pool_take(&p, d);
        pd = d + i;
        if (pd >= p.size || !is_tagged(pin, p.e[pd])) {
            continue;
        }
        (void)pool_take(&p, pd);
        count += count_from(&p, i + 1, used | (1u << a), entry, pin);
    }
    return count;
}

unsigned pqsb_pool_pinned_tuples(const uint8_t entry[PQSB_H], const uint8_t pin[PQSB_C]) {
    pool p;
    pool_init(&p);
    return count_from(&p, 0, 0, entry, pin);
}
