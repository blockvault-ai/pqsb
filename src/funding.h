/*
 * The funded output, read from the funding transaction itself.
 *
 * BIP143 signs the value of the spent output. A caller-supplied value that
 * is wrong would give a spend every node rejects, after the openings were
 * shown, and a vault can be signed only once. So the core never trusts a
 * value or a txid: it takes the raw funding transaction, hashes it to the
 * txid, and reads the value and the script of the output it will spend.
 */
#ifndef PQSB_FUNDING_H
#define PQSB_FUNDING_H

#include <stddef.h>
#include <stdint.h>

typedef struct {
    /* SHA256d of the transaction without witness data, in serialization order. */
    uint8_t txid[32];
    uint64_t value;
    const uint8_t *script;
    size_t script_len;
} pqsb_funding_output;

/*
 * Parses a serialized transaction (legacy or segwit) and returns its output
 * `vout`. Every length is bounds-checked and the whole buffer must be
 * consumed. out->script points into tx. PQSB_OK or PQSB_ERR_FUNDING.
 */
int pqsb_funding_read(const uint8_t *tx, size_t len, uint32_t vout, pqsb_funding_output *out);

#endif
