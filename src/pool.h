/*
 * Layout, pool and tag rules on commitment indices only (SPEC.md 4.2, 4.4,
 * 6.3). No secret enters here: indices are public once a spend is released,
 * so the same code checks our spends and spends made by other software.
 *
 * The rules follow qsb2/p2wsh_tags.py of Espresso Systems' PQSB (MIT, see
 * NOTICE): events(), run(), solve_tags() and arrangements().
 */
#ifndef PQSB_POOL_H
#define PQSB_POOL_H

#include <stdint.h>

#include "params.h"

#define PQSB_EVENT_COUNT 11
#define PQSB_GROUP_MAX 3

typedef enum {
    /* A group's numbers are fetched and joined; the joined number takes the tag's commitment. */
    PQSB_EVENT_TAG = 0,
    /* A position of a group takes its commitment with the group's copy on top. */
    PQSB_EVENT_LOOKUP,
    /* A position in no group takes its commitment with a number of its own. */
    PQSB_EVENT_FREE
} pqsb_event_type;

typedef struct {
    uint8_t type;
    uint8_t group;
    /* Which of the group's copies a lookup uses. */
    uint8_t copy;
    /* Copies left above the pool when the event takes its commitment. */
    uint8_t above;
    /* 0-based position of a lookup. */
    uint8_t position;
} pqsb_event;

/* Schedule AllBlCllllf in the order the script runs it. */
extern const pqsb_event PQSB_EVENTS[PQSB_EVENT_COUNT];

/* Positions tied by each group, copy 0 first, and how many. */
extern const uint8_t PQSB_GROUP_SIZE[PQSB_GROUPS];
extern const uint8_t PQSB_GROUP_POSITION[PQSB_GROUPS][PQSB_GROUP_MAX];

/*
 * The signer. entry[l] is the 0-based commitment index matched at position
 * l + 1. Returns 1 and fills the tag entry of each group and the witness
 * number of each position, or 0 when no tags fit these entries.
 */
int pqsb_pool_solve(const uint8_t entry[PQSB_H], uint8_t tag[PQSB_GROUPS], uint8_t number[PQSB_H]);

/*
 * The script's picks for these entries and tag entries. Returns 1 and fills
 * the witness numbers when every entry is in the pool when it is wanted and
 * every group's joined number points at its tag; 0 otherwise.
 */
int pqsb_pool_run(const uint8_t entry[PQSB_H], const uint8_t tag[PQSB_GROUPS], uint8_t number[PQSB_H]);

/*
 * Orders of these openings and aims of these tags that the script accepts,
 * counted up to cap + 1. The spend itself is one of them. Release a spend
 * only when the count is at most PQSB_CAP.
 */
unsigned pqsb_pool_arrangements(const uint8_t entry[PQSB_H], const uint8_t tag[PQSB_GROUPS], unsigned cap);

#endif
