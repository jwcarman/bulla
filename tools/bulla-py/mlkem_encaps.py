#
# Copyright © 2026 James Carman
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#

"""FIPS 203 ``ML-KEM.Encaps_internal(ek, m)`` in pure Python, for reproducing test vectors only.

``cryptography`` encapsulates with its own randomness and does not accept ``m``, so the reseal
check needs this to turn a vector's recorded ``kem-m.N`` into the slot's ``kemct``. It is slow,
not constant-time, and never used to open anything; the decoder decapsulates with
``cryptography``. Algorithm numbers refer to FIPS 203.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Final

Q: Final = 3329
N: Final = 256


@dataclass(frozen=True)
class Params:
    k: int
    eta1: int
    eta2: int
    du: int
    dv: int


PARAMS: Final = {
    "ML-KEM-768-SHA256": Params(k=3, eta1=2, eta2=2, du=10, dv=4),
    "ML-KEM-1024-SHA256": Params(k=4, eta1=2, eta2=2, du=11, dv=5),
    "ML-KEM-1024-SHA384": Params(k=4, eta1=2, eta2=2, du=11, dv=5),
}


def _bitrev7(i: int) -> int:
    return int(f"{i:07b}"[::-1], 2)


ZETAS: Final = [pow(17, _bitrev7(i), Q) for i in range(128)]
GAMMAS: Final = [pow(17, 2 * _bitrev7(i) + 1, Q) for i in range(128)]

Poly = list[int]


def _bytes_to_bits(data: bytes) -> list[int]:
    return [(byte >> j) & 1 for byte in data for j in range(8)]


def _byte_encode(f: Poly, d: int) -> bytes:
    """Algorithm 5."""
    bits = [(a >> j) & 1 for a in f for j in range(d)]
    return bytes(sum(bits[8 * i + j] << j for j in range(8)) for i in range(len(bits) // 8))


def _byte_decode(data: bytes, d: int) -> Poly:
    """Algorithm 6."""
    bits = _bytes_to_bits(data)
    m = 2**d if d < 12 else Q
    return [sum(bits[i * d + j] << j for j in range(d)) % m for i in range(N)]


def _compress(x: int, d: int) -> int:
    return ((x << d) + Q // 2) // Q % (1 << d)


def _decompress(y: int, d: int) -> int:
    return (y * Q + (1 << (d - 1))) >> d


def _sample_ntt(seed: bytes) -> Poly:
    """Algorithm 7, reading SHAKE128 output in 3-byte groups."""
    stream_len = 840
    stream = hashlib.shake_128(seed).digest(stream_len)
    a: Poly = []
    pos = 0
    while len(a) < N:
        if pos + 3 > stream_len:
            stream_len *= 2
            stream = hashlib.shake_128(seed).digest(stream_len)
        c0, c1, c2 = stream[pos], stream[pos + 1], stream[pos + 2]
        pos += 3
        d1 = c0 + 256 * (c1 % 16)
        d2 = c1 // 16 + 16 * c2
        if d1 < Q:
            a.append(d1)
        if d2 < Q and len(a) < N:
            a.append(d2)
    return a


def _sample_cbd(data: bytes, eta: int) -> Poly:
    """Algorithm 8."""
    bits = _bytes_to_bits(data)
    out: Poly = []
    for i in range(N):
        x = sum(bits[2 * i * eta + j] for j in range(eta))
        y = sum(bits[2 * i * eta + eta + j] for j in range(eta))
        out.append((x - y) % Q)
    return out


def _prf(eta: int, s: bytes, b: int) -> bytes:
    return hashlib.shake_256(s + bytes([b])).digest(64 * eta)


def _ntt(f: Poly) -> Poly:
    """Algorithm 9."""
    f = list(f)
    i = 1
    length = 128
    while length >= 2:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i += 1
            for j in range(start, start + length):
                t = zeta * f[j + length] % Q
                f[j + length] = (f[j] - t) % Q
                f[j] = (f[j] + t) % Q
        length //= 2
    return f


def _ntt_inv(f: Poly) -> Poly:
    """Algorithm 10."""
    f = list(f)
    i = 127
    length = 2
    while length <= 128:
        for start in range(0, N, 2 * length):
            zeta = ZETAS[i]
            i -= 1
            for j in range(start, start + length):
                t = f[j]
                f[j] = (t + f[j + length]) % Q
                f[j + length] = zeta * (f[j + length] - t) % Q
        length *= 2
    return [x * 3303 % Q for x in f]


def _multiply_ntts(f: Poly, g: Poly) -> Poly:
    """Algorithms 11 and 12."""
    h: Poly = [0] * N
    for i in range(128):
        a0, a1, b0, b1 = f[2 * i], f[2 * i + 1], g[2 * i], g[2 * i + 1]
        h[2 * i] = (a0 * b0 + a1 * b1 * GAMMAS[i]) % Q
        h[2 * i + 1] = (a0 * b1 + a1 * b0) % Q
    return h


def _add(f: Poly, g: Poly) -> Poly:
    return [(a + b) % Q for a, b in zip(f, g, strict=True)]


def _kpke_encrypt(p: Params, ek: bytes, m: bytes, r: bytes) -> bytes:
    """Algorithm 14."""
    k = p.k
    t_hat = [_byte_decode(ek[384 * i : 384 * (i + 1)], 12) for i in range(k)]
    rho = ek[384 * k :]
    a_hat = [[_sample_ntt(rho + bytes([j, i])) for j in range(k)] for i in range(k)]
    counter = 0
    y: list[Poly] = []
    for _ in range(k):
        y.append(_sample_cbd(_prf(p.eta1, r, counter), p.eta1))
        counter += 1
    e1: list[Poly] = []
    for _ in range(k):
        e1.append(_sample_cbd(_prf(p.eta2, r, counter), p.eta2))
        counter += 1
    e2 = _sample_cbd(_prf(p.eta2, r, counter), p.eta2)
    y_hat = [_ntt(v) for v in y]

    u: list[Poly] = []
    for i in range(k):
        acc: Poly = [0] * N
        for j in range(k):
            acc = _add(acc, _multiply_ntts(a_hat[j][i], y_hat[j]))  # Â transposed
        u.append(_add(_ntt_inv(acc), e1[i]))
    mu = [_decompress(bit, 1) for bit in _byte_decode(m, 1)]
    acc = [0] * N
    for j in range(k):
        acc = _add(acc, _multiply_ntts(t_hat[j], y_hat[j]))
    v = _add(_add(_ntt_inv(acc), e2), mu)

    c1 = b"".join(_byte_encode([_compress(x, p.du) for x in poly], p.du) for poly in u)
    c2 = _byte_encode([_compress(x, p.dv) for x in v], p.dv)
    return c1 + c2


def encaps_internal(alg: str, ek: bytes, m: bytes) -> tuple[bytes, bytes]:
    """Algorithm 17: return ``(shared secret K, ciphertext c)``."""
    if len(m) != 32:
        raise ValueError("m must be 32 bytes")
    p = PARAMS[alg]
    g = hashlib.sha3_512(m + hashlib.sha3_256(ek).digest()).digest()
    shared_secret, r = g[:32], g[32:]
    return shared_secret, _kpke_encrypt(p, ek, m, r)
