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

"""A deterministic sealer, used only to reproduce the ``reproduce = true`` test vectors.

Every random value (DEK, nonce prefix, signature salt, LOCAL salts, ML-KEM ``m``) is an input,
so sealing must give the vector's bytes exactly. It follows the §6.4 seal order: derive ``encKey``
and ``commit``, wrap one slot per sealing key, serialize the header, compute ``hdrMac``, seal the
frames and, when signing, sign over the header and every frame and append the encrypted
signature as the trailer (§9).
"""

from __future__ import annotations

from collections.abc import Callable, Sequence
from dataclasses import dataclass

from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

import bulla_decode as bd
import mlkem_encaps

# The data ciphers' seal direction (the decoder only needs open).
_SEAL: dict[str, Callable[[bytes, bytes, bytes, bytes], bytes]] = {
    "AES-256-GCM-SHA256": lambda key, nonce, pt, aad: AESGCM(key).encrypt(nonce, pt, aad),
    "ChaCha20-Poly1305-SHA256": lambda key, nonce, pt, aad: ChaCha20Poly1305(key).encrypt(
        nonce, pt, aad
    ),
    "AES-256-GCM-SHA384": lambda key, nonce, pt, aad: AESGCM(key).encrypt(nonce, pt, aad),
}


@dataclass(frozen=True)
class SlotEntropy:
    """The random input of one slot: a LOCAL ``salt`` or an ML-KEM ``m``."""

    salt: bytes | None = None
    kem_m: bytes | None = None


@dataclass(frozen=True)
class Signing:
    """The signer: ``sign`` receives ``sigInput`` and returns the signature, at most
    ``max_signature_length`` bytes."""

    sig_alg: str
    sid: str
    sig_salt: bytes
    max_signature_length: int
    sign: Callable[[bytes], bytes]


@dataclass(frozen=True)
class Sealed:
    header: bytes  # the §6.2 header (inside the container's bytes32)
    body: bytes  # the frames, then the trailer when signed

    def attached(self) -> bytes:
        return (
            bd.MAGIC
            + bd.u8(bd.HEADER_VERSION)
            + bd.u8(bd.FORM_ATTACHED)
            + bd.u32(len(self.header))
            + self.header
            + self.body
        )

    def detached_header(self) -> bytes:
        return (
            bd.MAGIC
            + bd.u8(bd.HEADER_VERSION)
            + bd.u8(bd.FORM_DETACHED_HEADER)
            + bd.u32(len(self.header))
            + self.header
        )

    def detached_body(self) -> bytes:
        return bd.MAGIC + bd.u8(bd.DATA_VERSION) + bd.u8(bd.FORM_DETACHED_BODY) + self.body


def seal(
    plaintext: bytes,
    ctx_bytes: bytes,
    *,
    enc: str,
    frame_size: int,
    keys: Sequence[bd.KeyConfig],
    slot_entropy: Sequence[SlotEntropy],
    dek: bytes,
    nonce_prefix: bytes,
    signing: Signing | None,
    deployment: str | None,
) -> Sealed:
    cipher = bd.DATA_CIPHERS[enc]
    commit = bd.commitment(dek, enc)
    data_raw = (
        bd.u8(bd.DATA_VERSION)
        + bd.str8(enc.encode("ascii"))
        + bd.u32(frame_size)
        + nonce_prefix
        + bd.str8(commit)
    )
    data = bd.DataSection(bd.DATA_VERSION, enc, frame_size, nonce_prefix, commit, data_raw)

    signature_section = bd.u8(0)
    if signing is not None:
        if deployment is None:
            raise ValueError("signing needs a deployment")
        signature_section = (
            bd.u8(1)
            + bd.str8(signing.sig_alg.encode("ascii"))
            + bd.str8(signing.sid.encode("utf-8"))
            + signing.sig_salt
            + bd.u16(bd.enc_sig_length(signing.max_signature_length))
        )

    slots = b"".join(
        _wrap_slot(data, key, entropy, dek) for key, entropy in zip(keys, slot_entropy, strict=True)
    )
    before_mac = data_raw + bd.u8(len(keys)) + slots + signature_section
    header = before_mac + bd.str8(bd.header_mac(dek, enc, before_mac, ctx_bytes))
    frames = _frames(data, cipher, enc, dek, plaintext)
    if signing is None or deployment is None:
        return Sealed(header, frames)

    message = bd.sig_input(
        deployment, signing.sig_alg, signing.sid, data, ctx_bytes, bd.body_hash(enc, frames)
    )
    sig_plain = bd.pad_signature(signing.sign(message), signing.max_signature_length)
    sig_key, sig_nonce = bd.sig_key_and_nonce(dek, enc, signing.sig_salt)
    trailer = AESGCM(sig_key).encrypt(
        sig_nonce, sig_plain, bd.sig_box_aad(signing.sig_alg, signing.sid)
    )
    return Sealed(header, frames + trailer)


def _wrap_slot(data: bd.DataSection, key: bd.KeyConfig, entropy: SlotEntropy, dek: bytes) -> bytes:
    if key.alg in bd.LOCAL_ALGS:
        if key.secret is None or entropy.salt is None:
            raise ValueError("LOCAL needs a master key and a salt")
        fields = (("salt", entropy.salt),)
        kwk = bd.local_kwk(key.alg, key.secret, entropy.salt)
    else:
        if key.public_key is None or entropy.kem_m is None:
            raise ValueError("ML-KEM needs a public key and m")
        shared_secret, kemct = mlkem_encaps.encaps_internal(key.alg, key.public_key, entropy.kem_m)
        fields = (("kemct", kemct),)
        kwk = bd.mlkem_kwk(key.alg, shared_secret, key.public_key, kemct)

    field_bytes = bd.u8(len(fields)) + b"".join(
        bd.str8(name.encode("ascii")) + bd.bytes16(value) for name, value in fields
    )
    slot = bd.Slot(key.alg, key.kid, "", fields, field_bytes, b"")  # built-ins: no keyVersion
    wrap_key, wrap_nonce = bd.wrap_key_and_nonce(kwk, data, slot)
    ek = AESGCM(wrap_key).encrypt(wrap_nonce, dek, bd.slot_aad(data, slot))
    return (
        bd.str8(key.alg.encode("ascii"))
        + bd.str16(key.kid.encode("utf-8"))
        + bd.str8(b"")
        + field_bytes
        + ek
    )


def _frames(
    data: bd.DataSection, cipher: bd.DataCipher, enc: str, dek: bytes, plaintext: bytes
) -> bytes:
    enc_key = bd.data_key(dek, enc, cipher.key_length)
    aad = bd.data_aad(data)
    size = data.frame_size
    # frames of exactly frameSize; the final frame holds 1..frameSize bytes; empty = one empty frame
    count = max(1, -(-len(plaintext) // size))
    out = bytearray()
    for index in range(count):
        chunk = plaintext[index * size : (index + 1) * size]
        nonce = bd.frame_nonce(data.nonce_prefix, index, index == count - 1, cipher.nonce_length)
        out += _SEAL[enc](enc_key, nonce, chunk, aad)
    return bytes(out)
