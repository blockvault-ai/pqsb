"""Independent reference of SPEC.md 3 (vault key derivation), Python big ints.

Used only to produce the known-answer vector checked by tests/test_keys.c.
It shares no code with the C core: HKDF is built from hmac, arithmetic is
native Python integers. Usage: python3 tools/keys_ref.py
"""

from __future__ import annotations

import hashlib
import hmac

Q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
R = 0x3B78CE563F89A0ED9414F5AA28AD0D96D6795F9C63
N = 113
L = 2**247 - 1
U_LO = L + 1
U_HI = (Q - 1) // 2 - L
W = (U_HI - U_LO + 1) // N
SALT_PREFIX = "BlockVault/PQSB-segwit-tags/v1/level/"
MAX_TRIES = 256


def hkdf_extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha256).digest()


def hkdf_expand(prk: bytes, info: bytes, length: int = 32) -> bytes:
    block = b""
    okm = b""
    counter = 1
    while len(okm) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha256).digest()
        okm += block
        counter += 1
    return okm[:length]


def expand(prk: bytes, label: str, k: int) -> bytes:
    return hkdf_expand(prk, f"{label}/{k}".encode("ascii"))


def draw_ordinary(prk: bytes) -> int:
    for k in range(MAX_TRIES):
        x = int.from_bytes(expand(prk, "ordinary", k), "big")
        if 1 <= x < Q:
            return x
    raise RuntimeError("draw failed")


def draw_below(prk: bytes, label: str, bound: int) -> int:
    mask = (1 << bound.bit_length()) - 1
    for k in range(MAX_TRIES):
        x = int.from_bytes(expand(prk, label, k), "big") & mask
        if x < bound:
            return x
    raise RuntimeError("draw failed")


def draw_index(prk: bytes, i: int) -> int:
    mask = (1 << i.bit_length()) - 1
    for k in range(MAX_TRIES):
        x = expand(prk, f"perm/{i}", k)[31] & mask
        if x <= i:
            return x
    raise RuntimeError("draw failed")


def opening(s: int) -> bytes:
    body = b"\x02\x15" + R.to_bytes(21, "big") + b"\x02\x20" + s.to_bytes(32, "big")
    return b"\x30" + bytes([len(body)]) + body + b"\x01"


def derive(ikm: bytes, level: int) -> tuple[int, list[int], list[int]]:
    prk = hkdf_extract(f"{SALT_PREFIX}{level}".encode("ascii"), ikm)
    k_ord = draw_ordinary(prk)
    perm = list(range(N))
    for i in range(N - 1, 0, -1):
        k = draw_index(prk, i)
        perm[i], perm[k] = perm[k], perm[i]
    scalars = []
    for j in range(1, N + 1):
        x = draw_below(prk, f"scalar/{j}", W - 2 * L)
        scalars.append(U_LO + perm[j - 1] * W + L + x)
    return k_ord, perm, scalars


def check_separation(scalars: list[int]) -> None:
    """All 2N windows of radius L around +-s_j are pairwise disjoint mod q."""
    centres = sorted([s for s in scalars] + [Q - s for s in scalars])
    for a, b in zip(centres, centres[1:]):
        assert b - a > 2 * L
    assert centres[0] + Q - centres[-1] > 2 * L
    assert all(L < s <= (Q - 1) // 2 - L for s in scalars)


def main() -> None:
    ikm = bytes(range(32))
    level = 80
    k_ord, perm, scalars = derive(ikm, level)
    check_separation(scalars)
    assert derive(ikm, 88)[2] != scalars
    all_s = b"".join(s.to_bytes(32, "big") for s in scalars)
    all_open = b"".join(opening(s) for s in scalars)
    assert all(len(opening(s)) == 60 for s in scalars)
    assert W - 2 * L > 2**200
    print("cell w  ", f"{W:064x}")
    print("k_ord   ", f"{k_ord:064x}")
    print("perm[0..7]", perm[:8])
    print("s_1     ", f"{scalars[0]:064x}")
    print(f"s_{N}   ", f"{scalars[-1]:064x}")
    print(f"sha256(s_1..s_{N})       ", hashlib.sha256(all_s).hexdigest())
    print(f"sha256(opening_1..{N})   ", hashlib.sha256(all_open).hexdigest())


if __name__ == "__main__":
    main()
