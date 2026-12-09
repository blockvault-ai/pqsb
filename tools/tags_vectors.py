"""Test vectors for the lock with tags over groups, taken from the upstream implementation.

    python3 tools/tags_vectors.py <PQSB checkout>/pqai-btc-everything/implementation-app [draws]

Runs Espresso Systems' Python (qsb2/p2wsh_tags.py, MIT) and records what it gives, so that the C core is held
against an implementation it shares no code with:

    tests/vectors/tags_spend.hex   a whole spend of the level-80 layout at test lengths (59 bytes at every
                                   position), found, signed and serialized by the upstream code; it spends
                                   output 0 of the txid aa..aa, worth AMOUNT satoshis.
    tests/vectors/tags_pool.inc    random draws of 8 openings out of 113: the tags and witness numbers the
                                   upstream signer picks, and how many arrangements the spend leaves a forger.

The vectors are committed; this tool is only needed to make them again.
"""

from __future__ import annotations

import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "tests", "vectors")
LEVEL = 80
AMOUNT = 100_000
PAID = 99_000
COUNT_CAP = 6
SEED = 113


def spend_vector(tags, tx_module) -> str:
    lock = tags.TagLock.level(LEVEL, test=True)
    tx = tx_module.Tx(2, 0)
    tx.inputs.append(tx_module.Input("aa" * 32, 0, 0xFFFFFFFD))
    tx.outputs.append((PAID, b"\x00\x14" + bytes(20)))
    solution, tries = lock.search(tx, AMOUNT)
    witness = lock.witness(tx, AMOUNT, solution)
    assert lock.left == 1, "the level-80 layout releases a spend with one arrangement only"
    signed = tx_module.Tx(2, tx.locktime)
    signed.inputs.append(tx_module.Input(tx.inputs[0].txid, 0, tx.inputs[0].sequence, witness=witness))
    signed.outputs = tx.outputs
    print(f"spend: {tries} tries, {len(witness)} witness items, script {len(lock.script)} bytes, {lock.ops()} operations")
    return signed.serialize().hex()


def pool_vectors(tags, draws: int) -> list[str]:
    _, count, schedule, joins, _ = tags.LEVELS[LEVEL]
    rng = random.Random(SEED)
    rows = []
    histogram: dict[int, int] = {}
    for _ in range(draws):
        entries = tuple(rng.sample(range(count), 8))
        solved = tags.solve_tags(count, schedule, joins, entries)
        if solved:
            chosen, numbers = solved
            picked = [chosen[group] for group in sorted(chosen)]
            left = tags.arrangements(count, schedule, joins, list(entries), picked, COUNT_CAP)
        else:
            picked, numbers, left = [0, 0, 0], [0] * 8, 0
        histogram[left] = histogram.get(left, 0) + 1
        fields = (
            "{" + ", ".join(map(str, entries)) + "}",
            "{" + ", ".join(map(str, picked)) + "}",
            "{" + ", ".join(map(str, numbers)) + "}",
            str(left),
        )
        rows.append("    {" + ", ".join(fields) + "},")
    print(f"pool: {draws} draws, arrangements left -> draws: {dict(sorted(histogram.items()))}")
    return rows


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(__doc__)
    sys.path.insert(0, sys.argv[1])
    from qsb2 import p2wsh_tags as tags
    from qsb2 import tx as tx_module

    draws = int(sys.argv[2]) if len(sys.argv) > 2 else 400
    with open(os.path.join(VECTORS, "tags_spend.hex"), "w", encoding="ascii") as out:
        out.write(spend_vector(tags, tx_module))
    header = [
        "/*",
        " * Made by tools/tags_vectors.py from the upstream Python (qsb2/p2wsh_tags.py): do not edit.",
        f" * random.Random({SEED}) draws of 8 entries out of 113 (0-based), layout AllBlCllllf 422.",
        " * {entries by position, tag entry by group, witness numbers by position, arrangements left};",
        f" * arrangements are counted up to {COUNT_CAP + 1}, and 0 means that no tags fit.",
        " */",
    ]
    with open(os.path.join(VECTORS, "tags_pool.inc"), "w", encoding="ascii") as out:
        out.write("\n".join(header + pool_vectors(tags, draws)) + "\n")


if __name__ == "__main__":
    main()
