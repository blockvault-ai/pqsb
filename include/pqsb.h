/*
 * pqsb-core: Quantum Vault (PQSB-segwit) for BlockVault.
 *
 * Independent clean-room implementation of the PQSB-segwit construction
 * described in "Practical Quantum Safe Bitcoin" (Espresso Systems, 2026).
 * See SPEC.md. Experimental and unaudited.
 */
#ifndef PQSB_PUBLIC_H
#define PQSB_PUBLIC_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PQSB_OK 0
#define PQSB_ERR_INTERNAL (-1)
#define PQSB_ERR_SELFTEST (-2)
#define PQSB_ERR_PARAM (-3)

/*
 * Runs known-answer tests of every primitive and checks the protocol
 * constants (kappa, r, r^-1) against libsecp256k1.
 * Must pass before any key or transaction is produced.
 */
int pqsb_selftest(void);

#ifdef __cplusplus
}
#endif

#endif
