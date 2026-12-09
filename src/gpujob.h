/*
 * Job buffer of the GPU filter (SPEC.md 7.2): everything the WGSL kernel
 * needs to compute the challenge d_1 of a nonce counter and test position 1.
 * It is a flat array of u32 words, bound as one read-only storage buffer.
 * The nonce key and the interval table are secret.
 *
 * Layout, in words (ts/kernel.ts mirrors these offsets):
 *
 *   0          layout version
 *   1          number of intervals NI (452)
 *   2..9       nonce key, 8 big-endian words
 *   10..53     hash descriptor of hashOutputs   (value inserted: the nonce)
 *   54..97     hash descriptor of z_0           (value inserted: hashOutputs)
 *   98..141    hash descriptor of z_1           (value inserted: hashOutputs)
 *   142..      NI interval lows, then NI interval highs, 8 words each
 *
 * A hash descriptor is a SHA-256 state taken just before the block that
 * holds the 32-byte value, plus the 1 or 2 remaining blocks as a template:
 *
 *   +0..7      midstate
 *   +8         number of tail blocks (1 or 2)
 *   +9         byte offset of the value inside the tail (0..63)
 *   +12..43    tail words, padding included, zero where the value goes
 *
 * The hash is SHA256(SHA256(...)): compress the tail from the midstate, then
 * hash the 32-byte result once more.
 *
 * The intervals are the values of d_1 that match position 1: for each of
 * the 226 sorted centres u, [u - hi, u - lo] and [u + lo, u + hi]. They are
 * disjoint, ascending, and never wrap around q.
 */
#ifndef PQSB_GPUJOB_H
#define PQSB_GPUJOB_H

#include <stdint.h>

#include "search.h"

#define PQSB_GPU_LAYOUT_VERSION 1u
#define PQSB_GPU_INTERVALS (2 * PQSB_SIGNED_VALUES)

#define PQSB_GPU_OFF_VERSION 0
#define PQSB_GPU_OFF_INTERVALS 1
#define PQSB_GPU_OFF_NONCE_KEY 2
#define PQSB_GPU_OFF_OUTPUTS 10
#define PQSB_GPU_OFF_Z0 54
#define PQSB_GPU_OFF_Z1 98
#define PQSB_GPU_OFF_TABLE 142

#define PQSB_GPU_HASH_WORDS 44
#define PQSB_GPU_HASH_MID 0
#define PQSB_GPU_HASH_BLOCKS 8
#define PQSB_GPU_HASH_INSERT 9
#define PQSB_GPU_HASH_TAIL 12
#define PQSB_GPU_TAIL_WORDS 32

#define PQSB_GPU_WORDS (PQSB_GPU_OFF_TABLE + 16 * PQSB_GPU_INTERVALS)

/*
 * Fills job[PQSB_GPU_WORDS]. Each hash descriptor is checked against the
 * reference digest path before returning, so a layout error cannot leave
 * the core. The caller wipes the buffer after uploading it.
 */
int pqsb_gpu_job_build(const pqsb_search *s, const uint8_t nonce_key[PQSB_NONCE_KEY_LEN], uint32_t *job);

/* FNV-1a over the table words: lets the kernel prove it sees the same table. */
uint32_t pqsb_gpu_table_digest(const uint32_t *job);

#endif
