"""Shamir Secret Sharing over GF(2^8) (AES polynomial 0x11B) — the 'SSS' in ABEERSSS.

Splits a secret byte-string into n shares; any t reconstruct it, and any t-1
shares are statistically independent of the secret (information-theoretic,
so no computer, quantum or AI, can learn anything from t-1 shares).
"""
import os

import numpy as np

_EXP = np.zeros(512, dtype=np.uint8)
_LOG = np.zeros(256, dtype=np.int32)
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x ^= (_x << 1) ^ (0x11B if _x & 0x80 else 0)  # multiply by generator 3
    _x &= 0xFF
_EXP[255:510] = _EXP[:255]


def _mul(a, b):
    a = np.asarray(a, dtype=np.int32); b = np.asarray(b, dtype=np.int32)
    r = _EXP[(_LOG[a] + _LOG[b]) % 255]
    return np.where((a == 0) | (b == 0), 0, r).astype(np.uint8)


def _inv(a: int) -> int:
    if a == 0:
        raise ZeroDivisionError
    return int(_EXP[(255 - _LOG[a]) % 255])


def split(secret: bytes, n: int, t: int) -> list[tuple[int, bytes]]:
    if not (1 <= t <= n <= 255):
        raise ValueError("need 1 <= t <= n <= 255")
    s = np.frombuffer(secret, dtype=np.uint8)
    coeffs = [s] + [np.frombuffer(os.urandom(len(secret)), dtype=np.uint8) for _ in range(t - 1)]
    shares = []
    for x in range(1, n + 1):
        y = np.zeros_like(s)
        for c in reversed(coeffs):  # Horner
            y = _mul(y, x) ^ c
        shares.append((x, y.tobytes()))
    return shares


def combine(shares: list[tuple[int, bytes]]) -> bytes:
    xs = [x for x, _ in shares]
    if len(set(xs)) != len(xs):
        raise ValueError("duplicate share index")
    acc = np.zeros(len(shares[0][1]), dtype=np.uint8)
    for j, (xj, yj) in enumerate(shares):
        num, den = 1, 1
        for m, xm in enumerate(xs):
            if m != j:
                num = int(_mul(num, xm)); den = int(_mul(den, xj ^ xm))
        lj = int(_mul(num, _inv(den)))
        acc ^= _mul(np.frombuffer(yj, dtype=np.uint8), lj)
    return acc.tobytes()
