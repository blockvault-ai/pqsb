#include "pool.h"

#include <stddef.h>

#define POOL_NONE ((size_t)-1)

const pqsb_event PQSB_EVENTS[PQSB_EVENT_COUNT] = {
    {PQSB_EVENT_TAG, 0, 0, 3, 0},
    {PQSB_EVENT_LOOKUP, 0, 2, 2, 0},
    {PQSB_EVENT_LOOKUP, 0, 1, 1, 1},
    {PQSB_EVENT_TAG, 1, 0, 3, 0},
    {PQSB_EVENT_LOOKUP, 1, 1, 2, 2},
    {PQSB_EVENT_TAG, 2, 0, 4, 0},
    {PQSB_EVENT_LOOKUP, 2, 1, 3, 3},
    {PQSB_EVENT_LOOKUP, 2, 0, 2, 4},
    {PQSB_EVENT_LOOKUP, 1, 0, 1, 5},
    {PQSB_EVENT_LOOKUP, 0, 0, 0, 6},
    {PQSB_EVENT_FREE, 0, 0, 0, 7},
};

const uint8_t PQSB_GROUP_SIZE[PQSB_GROUPS] = {3, 2, 2};
const uint8_t PQSB_GROUP_POSITION[PQSB_GROUPS][PQSB_GROUP_MAX] = {{6, 1, 0}, {5, 2, 0}, {4, 3, 0}};

/* Commitments left on the stack, C_1 side first: e[0] is nearest the top. */
typedef struct {
    uint8_t e[PQSB_N];
    size_t size;
} pool;

typedef struct {
    pool left;
    /* Depth of each group's tag among the commitments left when it was taken. */
    int rank[PQSB_GROUPS];
    int number[PQSB_H];
    uint8_t tag[PQSB_GROUPS];
} picks;

static void picks_init(picks *s) {
    size_t i;
    for (i = 0; i < PQSB_N; i++) {
        s->left.e[i] = (uint8_t)i;
    }
    s->left.size = PQSB_N;
    for (i = 0; i < PQSB_GROUPS; i++) {
        s->rank[i] = 0;
        s->tag[i] = 0;
    }
    for (i = 0; i < PQSB_H; i++) {
        s->number[i] = 0;
    }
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

static void pool_take(pool *p, size_t depth) {
    size_t i;
    for (i = depth; i + 1 < p->size; i++) {
        p->e[i] = p->e[i + 1];
    }
    p->size--;
}

static unsigned tag_event(unsigned group) {
    unsigned i;
    for (i = 0; i < PQSB_EVENT_COUNT; i++) {
        if (PQSB_EVENTS[i].type == PQSB_EVENT_TAG && PQSB_EVENTS[i].group == group) {
            break;
        }
    }
    return i;
}

static unsigned last_lookup(unsigned group) {
    unsigned last = 0;
    unsigned i;
    for (i = 0; i < PQSB_EVENT_COUNT; i++) {
        if (PQSB_EVENTS[i].type == PQSB_EVENT_LOOKUP && PQSB_EVENTS[i].group == group) {
            last = i;
        }
    }
    return last;
}

/* No other group's tag is checked between this group's tag and its last lookup. */
static int is_inner(unsigned group) {
    unsigned i;
    for (i = tag_event(group) + 1; i < last_lookup(group); i++) {
        if (PQSB_EVENTS[i].type == PQSB_EVENT_TAG) {
            return 0;
        }
    }
    return 1;
}

/* Joins of SPEC.md 4.2 over the numbers of a group's copies: three give w0 - w1 + w2, two |w0 - w1|. */
static int join(unsigned group, const int v[PQSB_GROUP_MAX]) {
    int difference;
    if (PQSB_GROUP_SIZE[group] == 3) {
        return v[0] - v[1] + v[2];
    }
    difference = v[0] - v[1];
    if (difference < 0) {
        return -difference;
    }
    return difference;
}

/* The group's joined number points at the commitment its tag check took. */
static int group_joins(const picks *s, unsigned group) {
    int v[PQSB_GROUP_MAX] = {0, 0, 0};
    unsigned q;
    for (q = 0; q < PQSB_GROUP_SIZE[group]; q++) {
        v[q] = s->number[PQSB_GROUP_POSITION[group][q]];
    }
    return join(group, v) - (int)PQSB_EVENTS[tag_event(group)].above == s->rank[group];
}

static int take_tag(picks *s, unsigned i, uint8_t entry) {
    const pqsb_event *ev = &PQSB_EVENTS[i];
    size_t depth = pool_find(&s->left, entry);
    if (depth == POOL_NONE) {
        return 0;
    }
    s->rank[ev->group] = (int)depth;
    s->tag[ev->group] = entry;
    pool_take(&s->left, depth);
    return 1;
}

/* 0 when the entry is gone from the pool, or when it ends a group whose join misses its tag. */
static int take_lookup(picks *s, unsigned i, uint8_t entry) {
    const pqsb_event *ev = &PQSB_EVENTS[i];
    size_t depth = pool_find(&s->left, entry);
    if (depth == POOL_NONE) {
        return 0;
    }
    s->number[ev->position] = (int)depth + (int)ev->above;
    pool_take(&s->left, depth);
    if (ev->type == PQSB_EVENT_LOOKUP && i == last_lookup(ev->group)) {
        return group_joins(s, ev->group);
    }
    return 1;
}

static void export_numbers(const picks *s, uint8_t number[PQSB_H]) {
    unsigned l;
    for (l = 0; l < PQSB_H; l++) {
        number[l] = (uint8_t)s->number[l];
    }
}

int pqsb_pool_run(const uint8_t entry[PQSB_H], const uint8_t tag[PQSB_GROUPS], uint8_t number[PQSB_H]) {
    picks s;
    unsigned i;
    picks_init(&s);
    for (i = 0; i < PQSB_EVENT_COUNT; i++) {
        const pqsb_event *ev = &PQSB_EVENTS[i];
        int taken;
        if (ev->type == PQSB_EVENT_TAG) {
            taken = take_tag(&s, i, tag[ev->group]);
        } else {
            taken = take_lookup(&s, i, entry[ev->position]);
        }
        if (!taken) {
            return 0;
        }
    }
    export_numbers(&s, number);
    return 1;
}

static int is_opened(const uint8_t entry[PQSB_H], uint8_t candidate) {
    unsigned l;
    for (l = 0; l < PQSB_H; l++) {
        if (entry[l] == candidate) {
            return 1;
        }
    }
    return 0;
}

/*
 * Entries the tag of an inner group can be. Its lookups all come before any
 * other tag check, so their depths are known up to the one place each moves
 * when the tag is taken from above it: every case of which lookups move
 * gives one joined number, and so at most one entry.
 */
static size_t inner_candidates(const picks *s, unsigned i, const uint8_t entry[PQSB_H],
                               uint8_t out[PQSB_N]) {
    const pqsb_event *ev = &PQSB_EVENTS[i];
    const unsigned group = ev->group;
    const unsigned size = PQSB_GROUP_SIZE[group];
    pool ahead = s->left;
    int depth[PQSB_GROUP_MAX] = {0, 0, 0};
    int above[PQSB_GROUP_MAX] = {0, 0, 0};
    uint8_t opened[PQSB_GROUP_MAX] = {0, 0, 0};
    size_t count = 0;
    unsigned moved;
    unsigned k;

    for (k = i + 1; k <= last_lookup(group); k++) {
        const pqsb_event *next = &PQSB_EVENTS[k];
        uint8_t wanted = entry[next->position];
        size_t d = pool_find(&ahead, wanted);
        if (d == POOL_NONE) {
            return 0;
        }
        if (next->type == PQSB_EVENT_LOOKUP) {
            depth[next->copy] = (int)d;
            above[next->copy] = (int)next->above;
            opened[next->copy] = wanted;
        }
        pool_take(&ahead, d);
    }

    for (moved = 0; moved < (1u << size); moved++) {
        int v[PQSB_GROUP_MAX] = {0, 0, 0};
        int joined;
        uint8_t candidate;
        int fits = 1;
        unsigned q;
        for (q = 0; q < size; q++) {
            v[q] = depth[q] - (int)((moved >> q) & 1u) + above[q];
        }
        joined = join(group, v) - (int)ev->above;
        if (joined < 0 || (size_t)joined >= s->left.size) {
            continue;
        }
        candidate = s->left.e[joined];
        if (is_opened(entry, candidate)) {
            continue;
        }
        /* The pool is in index order: the tag is above a lookup's entry exactly when it is smaller. */
        for (q = 0; q < size; q++) {
            if ((candidate < opened[q]) != (((moved >> q) & 1u) != 0)) {
                fits = 0;
            }
        }
        if (fits) {
            out[count++] = candidate;
        }
    }
    return count;
}

/* A group with another tag check before its last lookup: every entry left that is not an opening. */
static size_t outer_candidates(const picks *s, const uint8_t entry[PQSB_H], uint8_t out[PQSB_N]) {
    size_t count = 0;
    size_t d;
    for (d = 0; d < s->left.size; d++) {
        if (!is_opened(entry, s->left.e[d])) {
            out[count++] = s->left.e[d];
        }
    }
    return count;
}

/* The first tags that fit, in the order the upstream signer tries them. */
static int solve_from(unsigned i, const picks *before, const uint8_t entry[PQSB_H], picks *found) {
    const pqsb_event *ev;
    picks s;

    if (i == PQSB_EVENT_COUNT) {
        *found = *before;
        return 1;
    }
    ev = &PQSB_EVENTS[i];
    if (ev->type == PQSB_EVENT_TAG) {
        uint8_t candidate[PQSB_N];
        size_t count;
        size_t c;
        if (is_inner(ev->group)) {
            count = inner_candidates(before, i, entry, candidate);
        } else {
            count = outer_candidates(before, entry, candidate);
        }
        for (c = 0; c < count; c++) {
            s = *before;
            if (take_tag(&s, i, candidate[c]) && solve_from(i + 1, &s, entry, found)) {
                return 1;
            }
        }
        return 0;
    }
    s = *before;
    return take_lookup(&s, i, entry[ev->position]) && solve_from(i + 1, &s, entry, found);
}

int pqsb_pool_solve(const uint8_t entry[PQSB_H], uint8_t tag[PQSB_GROUPS], uint8_t number[PQSB_H]) {
    picks start;
    picks found;
    unsigned g;
    picks_init(&start);
    if (!solve_from(0, &start, entry, &found)) {
        return 0;
    }
    for (g = 0; g < PQSB_GROUPS; g++) {
        tag[g] = found.tag[g];
    }
    export_numbers(&found, number);
    return 1;
}

typedef struct {
    const uint8_t *entry;
    const uint8_t *tag;
    unsigned cap;
    unsigned found;
} arrangement_count;

/*
 * What a forger can do with one spend: its openings at the positions in any
 * order, and its tags aimed at the groups in any order. An opening's own
 * tag is no use to it, since every opening is needed at a position.
 */
static void count_from(unsigned i, const picks *before, unsigned used_entries, unsigned used_tags,
                       arrangement_count *count) {
    const pqsb_event *ev;
    picks s;
    unsigned a;

    if (count->found > count->cap) {
        return;
    }
    if (i == PQSB_EVENT_COUNT) {
        count->found++;
        return;
    }
    ev = &PQSB_EVENTS[i];
    if (ev->type == PQSB_EVENT_TAG) {
        for (a = 0; a < PQSB_GROUPS; a++) {
            if ((used_tags >> a) & 1u) {
                continue;
            }
            s = *before;
            if (take_tag(&s, i, count->tag[a])) {
                count_from(i + 1, &s, used_entries, used_tags | (1u << a), count);
            }
        }
        return;
    }
    for (a = 0; a < PQSB_H; a++) {
        if ((used_entries >> a) & 1u) {
            continue;
        }
        s = *before;
        if (take_lookup(&s, i, count->entry[a])) {
            count_from(i + 1, &s, used_entries | (1u << a), used_tags, count);
        }
    }
}

unsigned pqsb_pool_arrangements(const uint8_t entry[PQSB_H], const uint8_t tag[PQSB_GROUPS], unsigned cap) {
    arrangement_count count;
    picks start;
    count.entry = entry;
    count.tag = tag;
    count.cap = cap;
    count.found = 0;
    picks_init(&start);
    count_from(0, &start, 0, 0, &count);
    return count.found;
}
