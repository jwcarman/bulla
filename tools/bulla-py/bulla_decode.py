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

"""An independent decoder for the Bulla envelope format (headerVersion 1, dataVersion 1).

Written from the format specification alone (docs/superpowers/specs/2026-12-12-bulla-design.md,
§6 and §9, plus the algorithm SPI design for cipher and signature details), never from the Java
sources. Section numbers in comments refer to the design spec.

The entry points are :func:`open_envelope` (returns the plaintext) and :func:`open_detailed`
(also returns the writer and the key that opened it). Every failure while opening raises
:class:`OpenError` with one generic message; a bad configuration raises :class:`ConfigError`.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Final

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------------------------
# Constants (§6, §6.1, §6.2)
# ---------------------------------------------------------------------------------------------

MAGIC: Final = bytes([0x89, 0x42, 0x55, 0x4C])
TEXT_PREFIX: Final = b"bulla1."
HEADER_VERSION: Final = 1
DATA_VERSION: Final = 1
FORM_ATTACHED: Final = 0
FORM_DETACHED_HEADER: Final = 1
FORM_DETACHED_BODY: Final = 2

MAX_HEADER_BYTES: Final = 512 * 1024
MAX_SLOTS: Final = 8
MAX_FIELDS: Final = 16
MAX_FIELD_VALUE_BYTES: Final = 65535  # the bytes16 maximum
MAX_KID_BYTES: Final = 2048
MIN_FRAME_SIZE: Final = 4096
MAX_FRAME_SIZE: Final = 4_194_304
MAX_FRAMES: Final = 2**32

NONCE_PREFIX_LEN: Final = 7
EK_LEN: Final = 48
SIG_SALT_LEN: Final = 32
DEK_LEN: Final = 32
KWK_LEN: Final = 32

MAX_CONTEXT_BYTES: Final = 4096
MAX_CONTEXT_ENTRIES: Final = 32

GENERIC_MESSAGE: Final = "envelope could not be opened"


# ---------------------------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------------------------


class OpenError(Exception):
    """The envelope could not be opened. Always the same message, never a cause.

    ``stage`` names the check that refused the envelope, using the ``fails-at`` names of
    docs/format/vectors.md. It exists so the conformance tests can cross-check the Java
    implementation; a production decoder must not expose which check failed (§2 anti-goals).
    """

    def __init__(self, stage: str) -> None:
        super().__init__(GENERIC_MESSAGE)
        self.stage = stage


class ConfigError(ValueError):
    """The configuration passed to the decoder is invalid (mirrors BullaConfigurationException)."""


class _RefusedError(Exception):
    """Internal: a check refused the input. Always converted to :class:`OpenError`."""


# ---------------------------------------------------------------------------------------------
# Encoding primitives (§6 "Primitives", "Labels")
# ---------------------------------------------------------------------------------------------


def u8(value: int) -> bytes:
    return value.to_bytes(1, "big")


def u16(value: int) -> bytes:
    return value.to_bytes(2, "big")


def u32(value: int) -> bytes:
    return value.to_bytes(4, "big")


def str8(value: bytes) -> bytes:
    """``u8`` length + bytes (callers pass already-encoded UTF-8)."""
    return u8(len(value)) + value


def str16(value: bytes) -> bytes:
    return u16(len(value)) + value


def bytes16(value: bytes) -> bytes:
    return u16(len(value)) + value


def label(name: str) -> bytes:
    """``label(x) = str8("bulla/" ‖ x)``."""
    return str8(("bulla/" + name).encode("ascii"))


def suite_hash(enc: str) -> str:
    """The data cipher suite's hash H (§6.4), as the cipher declares it. It is also the length
    of ``commit`` and ``hdrMac``."""
    return DATA_CIPHERS[enc].hash


def suite_hash_len(enc: str) -> int:
    return hashlib.new(suite_hash(enc)).digest_size


_HKDF_HASHES: Final[Mapping[str, Callable[[], hashes.HashAlgorithm]]] = {
    "sha256": hashes.SHA256,
    "sha384": hashes.SHA384,
}


def hkdf_with(hash_name: str, ikm: bytes, info: bytes, length: int) -> bytes:
    """HKDF over a suite's declared hash (a hashlib name), no salt (§6.4). There is no default:
    a name other than ``sha256`` or ``sha384`` is a ValueError."""
    algorithm = _HKDF_HASHES.get(hash_name)
    if algorithm is None:
        raise ValueError(f"no HKDF for hash {hash_name!r}")
    return HKDF(algorithm=algorithm(), length=length, salt=None, info=info).derive(ikm)


def hkdf_suite(enc: str, ikm: bytes, info: bytes, length: int) -> bytes:
    """HKDF over the data suite's hash H, no salt (§6.4)."""
    return hkdf_with(suite_hash(enc), ikm, info, length)


# ---------------------------------------------------------------------------------------------
# Reader
# ---------------------------------------------------------------------------------------------


class _Reader:
    """Bounds-checked big-endian reader. Every malformed read raises :class:`_RefusedError`."""

    def __init__(self, data: bytes) -> None:
        self._data = data
        self.pos = 0

    def remaining(self) -> int:
        return len(self._data) - self.pos

    def take(self, n: int) -> bytes:
        if n < 0 or n > self.remaining():
            raise _RefusedError("truncated")
        out = self._data[self.pos : self.pos + n]
        self.pos += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return int.from_bytes(self.take(2), "big")

    def u32(self) -> int:
        return int.from_bytes(self.take(4), "big")

    def str8_raw(self) -> bytes:
        return self.take(self.u8())

    def str16_raw(self) -> bytes:
        return self.take(self.u16())

    def bytes16(self) -> bytes:
        return self.take(self.u16())

    def rest(self) -> bytes:
        return self.take(self.remaining())


def _identifier(raw: bytes) -> str:
    """Identifiers (``enc``, ``alg``, field names, ``sigAlg``) are ASCII (§6.2)."""
    try:
        return raw.decode("ascii")
    except UnicodeDecodeError as e:
        raise _RefusedError("non-ASCII identifier") from e


def _utf8(raw: bytes) -> str:
    """Strict UTF-8: Python's codec refuses overlongs and encoded surrogates (§6 "Strings")."""
    try:
        return raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError as e:
        raise _RefusedError("invalid UTF-8") from e


# ---------------------------------------------------------------------------------------------
# Header model and parser (§6.2)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DataSection:
    data_version: int
    enc: str
    frame_size: int
    nonce_prefix: bytes
    commit: bytes
    # exactly as stored: u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ bytes8(commit)
    raw: bytes


@dataclass(frozen=True)
class Slot:
    alg: str
    kid: str
    key_version: str
    fields: tuple[tuple[str, bytes], ...]
    field_bytes: bytes  # exactly as stored: u8 fieldCount ‖ (str8(name) ‖ bytes16(value))*
    ek: bytes

    def field_value(self, name: str) -> bytes:
        for field_name, value in self.fields:
            if field_name == name:
                return value
        raise _RefusedError("missing field")


@dataclass(frozen=True)
class SignatureSection:
    sig_alg: str
    sid: str
    sig_salt: bytes
    enc_sig_length: int  # the trailer after the final frame holds encSig (§9)


@dataclass(frozen=True)
class Header:
    data: DataSection
    slots: tuple[Slot, ...]
    signature: SignatureSection | None
    bytes_before_mac: bytes
    mac: bytes


def parse_header(header: bytes) -> Header:
    """Parse the §6.2 grammar with every limit; the input must be consumed exactly."""
    if len(header) > MAX_HEADER_BYTES:
        raise _RefusedError("header size")
    reader = _Reader(header)

    data_start = reader.pos
    data_version = reader.u8()
    if data_version != DATA_VERSION:
        raise _RefusedError("dataVersion")
    enc = _identifier(reader.str8_raw())
    frame_size = reader.u32()
    if not MIN_FRAME_SIZE <= frame_size <= MAX_FRAME_SIZE:
        raise _RefusedError("frameSize")
    nonce_prefix = reader.take(NONCE_PREFIX_LEN)
    commit = reader.str8_raw()  # bytes8: its length is checked against the suite on open
    data = DataSection(
        data_version, enc, frame_size, nonce_prefix, commit, header[data_start : reader.pos]
    )

    slot_count = reader.u8()
    if not 1 <= slot_count <= MAX_SLOTS:
        raise _RefusedError("slotCount")
    slots: list[Slot] = []
    seen: set[tuple[str, str]] = set()
    for _ in range(slot_count):
        slot = _parse_slot(reader, header)
        if (slot.alg, slot.kid) in seen:
            raise _RefusedError("duplicate slot")
        seen.add((slot.alg, slot.kid))
        slots.append(slot)

    present = reader.u8()
    signature: SignatureSection | None
    if present == 0:
        signature = None
    elif present == 1:
        sig_alg = _identifier(reader.str8_raw())
        sid = _utf8(reader.str8_raw())
        sig_salt = reader.take(SIG_SALT_LEN)
        enc_sig_length = reader.u16()
        signature = SignatureSection(sig_alg, sid, sig_salt, enc_sig_length)
    else:
        raise _RefusedError("present")

    before_mac = header[: reader.pos]
    mac = reader.str8_raw()  # bytes8, not part of bytes_before_mac
    if reader.remaining() != 0:
        raise _RefusedError("trailing header bytes")
    return Header(data, tuple(slots), signature, before_mac, mac)


def _parse_slot(reader: _Reader, header: bytes) -> Slot:
    alg = _identifier(reader.str8_raw())
    kid_raw = reader.str16_raw()
    if len(kid_raw) > MAX_KID_BYTES:
        raise _RefusedError("kid length")
    kid = _utf8(kid_raw)
    key_version = _utf8(reader.str8_raw())

    fields_start = reader.pos
    field_count = reader.u8()
    if field_count > MAX_FIELDS:
        raise _RefusedError("fieldCount")
    fields: list[tuple[str, bytes]] = []
    previous: bytes | None = None
    for _ in range(field_count):
        name_raw = reader.str8_raw()
        name = _identifier(name_raw)
        # sorted by name bytewise, no duplicates: strictly increasing
        if previous is not None and not previous < name_raw:
            raise _RefusedError("fields not sorted or duplicated")
        previous = name_raw
        value = reader.bytes16()
        if len(value) > MAX_FIELD_VALUE_BYTES:
            raise _RefusedError("field value length")
        fields.append((name, value))
    field_bytes = header[fields_start : reader.pos]
    ek = reader.take(EK_LEN)
    return Slot(alg, kid, key_version, tuple(fields), field_bytes, ek)


# ---------------------------------------------------------------------------------------------
# Containers and text form (§6.1)
# ---------------------------------------------------------------------------------------------


def encode_text_form(container: bytes) -> bytes:
    """``bulla1.`` + unpadded base64url of any container."""
    return TEXT_PREFIX + base64.urlsafe_b64encode(container).rstrip(b"=")


def decode_text_form(text: bytes) -> bytes:
    """Strict ``bulla1.`` + unpadded base64url: decode, re-encode, require equality."""
    if not text.startswith(TEXT_PREFIX):
        raise _RefusedError("text prefix")
    encoded = text[len(TEXT_PREFIX) :]
    try:
        padded = encoded + b"=" * (-len(encoded) % 4)
        raw = base64.b64decode(padded, altchars=b"-_", validate=True)
    except ValueError as e:  # binascii.Error is a ValueError
        raise _RefusedError("base64") from e
    if encode_text_form(raw) != text:
        raise _RefusedError("non-canonical text form")
    return raw


def _binary(data: bytes) -> bytes:
    return decode_text_form(data) if data.startswith(TEXT_PREFIX) else data


def _split_containers(envelope: bytes, body: bytes | None) -> tuple[bytes, bytes, int | None]:
    """Return (header bytes, body bytes, detached body's dataVersion or None)."""
    reader = _Reader(_binary(envelope))
    if reader.take(4) != MAGIC:
        raise _RefusedError("magic")
    if reader.u8() != HEADER_VERSION:
        raise _RefusedError("headerVersion")
    form = reader.u8()
    header_len = reader.u32()
    if header_len > MAX_HEADER_BYTES:
        raise _RefusedError("header length")
    header = reader.take(header_len)

    if body is None:
        if form != FORM_ATTACHED:
            raise _RefusedError("form")
        return header, reader.rest(), None

    if form != FORM_DETACHED_HEADER:
        raise _RefusedError("form")
    if reader.remaining() != 0:
        raise _RefusedError("bytes after detached header")
    body_reader = _Reader(_binary(body))
    if body_reader.take(4) != MAGIC:
        raise _RefusedError("body magic")
    body_data_version = body_reader.u8()
    if body_data_version != DATA_VERSION:
        raise _RefusedError("body dataVersion")
    if body_reader.u8() != FORM_DETACHED_BODY:
        raise _RefusedError("body form")
    return header, body_reader.rest(), body_data_version


# ---------------------------------------------------------------------------------------------
# Context (§6.3): the caller supplies ctxBytes; check they are canonical
# ---------------------------------------------------------------------------------------------


def check_context(ctx_bytes: bytes) -> None:
    if len(ctx_bytes) > MAX_CONTEXT_BYTES:
        raise _RefusedError("context too long")
    reader = _Reader(ctx_bytes)
    if reader.u8() != 1:
        raise _RefusedError("ctxVersion")
    count = reader.u16()
    if count > MAX_CONTEXT_ENTRIES:
        raise _RefusedError("context entries")
    previous: bytes | None = None
    for _ in range(count):
        key = reader.str16_raw()
        _utf8(key)
        _utf8(reader.str16_raw())
        if not key or (previous is not None and not previous < key):
            raise _RefusedError("context keys empty, unsorted or duplicated")
        previous = key
    if reader.remaining() != 0:
        raise _RefusedError("trailing context bytes")


# ---------------------------------------------------------------------------------------------
# Algorithms: data ciphers (§6.6), signature schemes (§9), key wrappers (§7.3)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class DataCipher:
    hash: str  # the suite's hash H, a hashlib name
    key_length: int
    nonce_length: int
    tag_length: int
    open: Callable[[bytes, bytes, bytes, bytes], bytes]  # (key, nonce, ciphertext, aad)


def _aes_gcm_open(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def _chacha_open(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes) -> bytes:
    return ChaCha20Poly1305(key).decrypt(nonce, ciphertext, aad)


DATA_CIPHERS: Final[Mapping[str, DataCipher]] = {
    "AES-256-GCM-SHA256": DataCipher("sha256", 32, 12, 16, _aes_gcm_open),
    "ChaCha20-Poly1305-SHA256": DataCipher("sha256", 32, 12, 16, _chacha_open),
    "AES-256-GCM-SHA384": DataCipher("sha384", 32, 12, 16, _aes_gcm_open),
}

MlDsaPublicKey = mldsa.MLDSA44PublicKey | mldsa.MLDSA65PublicKey | mldsa.MLDSA87PublicKey


@dataclass(frozen=True)
class SignatureScheme:
    max_signature_length: int
    load_public_key: Callable[[bytes], MlDsaPublicKey]


# FIPS 204 signature sizes; pure ML-DSA with an empty context string.
SIGNATURE_SCHEMES: Final[Mapping[str, SignatureScheme]] = {
    "ML-DSA-44": SignatureScheme(2420, mldsa.MLDSA44PublicKey.from_public_bytes),
    "ML-DSA-65": SignatureScheme(3309, mldsa.MLDSA65PublicKey.from_public_bytes),
    "ML-DSA-87": SignatureScheme(4627, mldsa.MLDSA87PublicKey.from_public_bytes),
}

LOCAL: Final = "LOCAL-HKDF-SHA256"
LOCAL_384: Final = "LOCAL-HKDF-SHA384"
ML_KEM_768: Final = "ML-KEM-768-SHA256"
ML_KEM_1024: Final = "ML-KEM-1024-SHA256"
ML_KEM_1024_384: Final = "ML-KEM-1024-SHA384"
LOCAL_ALGS: Final = frozenset({LOCAL, LOCAL_384})

# The hash each slot suite declares (§6.4): it drives the KWK derivation and the slot's wrap.
KEY_HASH: Final[Mapping[str, str]] = {
    LOCAL: "sha256",
    LOCAL_384: "sha384",
    ML_KEM_768: "sha256",
    ML_KEM_1024: "sha256",
    ML_KEM_1024_384: "sha384",
}

# Exact field set and lengths per key alg (§7.3).
KEY_FIELDS: Final[Mapping[str, Mapping[str, int]]] = {
    LOCAL: {"salt": 32},
    LOCAL_384: {"salt": 32},
    ML_KEM_768: {"kemct": 1088},
    ML_KEM_1024: {"kemct": 1568},
    ML_KEM_1024_384: {"kemct": 1568},
}

ML_KEM_PUBLIC_KEY_LENGTH: Final[Mapping[str, int]] = {
    ML_KEM_768: 1184,
    ML_KEM_1024: 1568,
    ML_KEM_1024_384: 1568,
}

MlKemPrivateKey = mlkem.MLKEM768PrivateKey | mlkem.MLKEM1024PrivateKey


def local_kwk(alg: str, master_key: bytes, salt: bytes) -> bytes:
    """LOCAL: ``KWK = HKDF-H(ikm = masterKey, salt, info = label(key1/local))``, H the suite's
    hash."""
    algorithm = _HKDF_HASHES[KEY_HASH[alg]]()
    info = label("key1/local")
    return HKDF(algorithm=algorithm, length=KWK_LEN, salt=salt, info=info).derive(master_key)


def mlkem_kwk(alg: str, shared_secret: bytes, public_key: bytes, kemct: bytes) -> bytes:
    """ML-KEM: ``KWK = HKDF-H(ikm = sharedSecret, info = label(key1/mlkem) ‖ str8(alg)
    ‖ H(ekRaw) ‖ bytes16(kemct))``, H the suite's hash."""
    hash_name = KEY_HASH[alg]
    key_digest = hashlib.new(hash_name, public_key).digest()
    info = label("key1/mlkem") + str8(alg.encode("ascii")) + key_digest + bytes16(kemct)
    return hkdf_with(hash_name, shared_secret, info, KWK_LEN)


# ---------------------------------------------------------------------------------------------
# Configuration (§8; the .vec key.N.* / signer.N.* fields)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class KeyConfig:
    name: str
    alg: str
    kid: str
    signatures_required: bool
    secret: bytes | None = None
    public_key: bytes | None = None
    private_key: MlKemPrivateKey | None = None

    @staticmethod
    def from_dict(entry: Mapping[str, object]) -> KeyConfig:
        """Accepts the ``key.N.*`` names of the .vec files: name, alg, kid, signatures, secret,
        public-key, private-key (key material as bytes)."""
        name = _text(entry, "name")
        alg = _text(entry, "alg")
        kid = _text(entry, "kid")
        if alg not in KEY_FIELDS:
            raise ConfigError(f"key {name}: unknown alg")
        default = "optional" if alg in LOCAL_ALGS else "required"
        policy = entry.get("signatures", default)
        if policy not in ("required", "optional"):
            raise ConfigError(f"key {name}: signatures must be required or optional")
        if alg in LOCAL_ALGS:
            secret = _key_bytes(entry, "secret", name)
            if len(secret) != 32:
                raise ConfigError(f"key {name}: master key must be exactly 32 bytes")
            return KeyConfig(name, alg, kid, policy == "required", secret=secret)
        public_key = _key_bytes(entry, "public-key", name)
        if len(public_key) != ML_KEM_PUBLIC_KEY_LENGTH[alg]:
            raise ConfigError(f"key {name}: wrong public key length")
        private_key: MlKemPrivateKey | None = None
        if entry.get("private-key") is not None:
            seed = _key_bytes(entry, "private-key", name)
            loader = mlkem.MLKEM768PrivateKey if alg == ML_KEM_768 else mlkem.MLKEM1024PrivateKey
            try:
                private_key = loader.from_seed_bytes(seed)
            except ValueError as e:
                raise ConfigError(f"key {name}: invalid private key seed") from e
            if private_key.public_key().public_bytes_raw() != public_key:
                raise ConfigError(f"key {name}: private key does not match public key")
        return KeyConfig(
            name, alg, kid, policy == "required", public_key=public_key, private_key=private_key
        )


@dataclass(frozen=True)
class SignerConfig:
    name: str
    sid: str
    alg: str
    verifier: MlDsaPublicKey

    @staticmethod
    def from_dict(entry: Mapping[str, object]) -> SignerConfig:
        """Accepts the ``signer.N.*`` names: name, sid, alg, public-key."""
        name = _text(entry, "name")
        alg = _text(entry, "alg")
        scheme = SIGNATURE_SCHEMES.get(alg)
        if scheme is None:
            raise ConfigError(f"signer {name}: unknown alg")
        try:
            verifier = scheme.load_public_key(_key_bytes(entry, "public-key", name))
        except ValueError as e:
            raise ConfigError(f"signer {name}: invalid public key") from e
        return SignerConfig(name, _text(entry, "sid"), alg, verifier)


@dataclass(frozen=True)
class Forbid:
    """The ``forbid`` lists of §8: keys by ``kid``, signers by ``sid``."""

    kids: frozenset[str] = frozenset()
    algs: frozenset[str] = frozenset()  # key algs and signature algs, one namespace
    ciphers: frozenset[str] = frozenset()
    sids: frozenset[str] = frozenset()


def _text(entry: Mapping[str, object], key: str) -> str:
    value = entry.get(key)
    if not isinstance(value, str):
        raise ConfigError(f"missing {key}")
    return value


def _key_bytes(entry: Mapping[str, object], key: str, name: str) -> bytes:
    value = entry.get(key)
    if not isinstance(value, bytes | bytearray):
        raise ConfigError(f"{name}: {key} must be bytes")
    return bytes(value)


@dataclass(frozen=True)
class Config:
    keys: tuple[KeyConfig, ...]
    signers: tuple[SignerConfig, ...]
    deployment: str | None
    forbid: Forbid = field(default_factory=Forbid)

    @staticmethod
    def build(
        keys: Iterable[Mapping[str, object]],
        signers: Iterable[Mapping[str, object]],
        deployment: str | None,
        forbid: Forbid | None = None,
    ) -> Config:
        key_configs = tuple(KeyConfig.from_dict(k) for k in keys)
        signer_configs = tuple(SignerConfig.from_dict(s) for s in signers)
        if len({(k.alg, k.kid) for k in key_configs}) != len(key_configs):
            raise ConfigError("two keys with the same (alg, kid)")
        if len({s.sid for s in signer_configs}) != len(signer_configs):
            raise ConfigError("two signers with the same sid")
        if signer_configs and deployment is None:
            raise ConfigError("deployment is required when signers are configured")
        return Config(key_configs, signer_configs, deployment, forbid or Forbid())

    def key_for(self, slot: Slot) -> KeyConfig | None:
        for key in self.keys:
            if key.alg == slot.alg and key.kid == slot.kid:
                return key
        return None

    def signer_for(self, sid: str) -> SignerConfig | None:
        for signer in self.signers:
            if signer.sid == sid:
                return signer
        return None


# ---------------------------------------------------------------------------------------------
# Derivations (§6.4, §9)
# ---------------------------------------------------------------------------------------------


def slot_id(data: DataSection, slot: Slot) -> bytes:
    """``label(key1/slot) ‖ u8 headerVersion ‖ dataSection ‖ str8(alg) ‖ str16(kid)``."""
    return (
        label("key1/slot")
        + u8(HEADER_VERSION)
        + data.raw
        + str8(slot.alg.encode("ascii"))
        + str16(slot.kid.encode("utf-8"))
    )


def slot_aad(data: DataSection, slot: Slot) -> bytes:
    """``slotId ‖ str8(keyVersion) ‖ fieldBytes``."""
    return slot_id(data, slot) + str8(slot.key_version.encode("utf-8")) + slot.field_bytes


def wrap_key_and_nonce(kwk: bytes, data: DataSection, slot: Slot) -> tuple[bytes, bytes]:
    """``wrapKey ‖ wrapNonce = HKDF-H(KWK, info = label(key1/wrap) ‖ H(slotId), L = 44)``, H the
    slot suite's declared hash."""
    hash_name = KEY_HASH[slot.alg]
    digest = hashlib.new(hash_name, slot_id(data, slot)).digest()
    okm = hkdf_with(hash_name, kwk, label("key1/wrap") + digest, 44)
    return okm[:32], okm[32:]


def commitment(dek: bytes, enc: str) -> bytes:
    info = label("data1/commit") + str8(enc.encode("ascii"))
    return hkdf_suite(enc, dek, info, suite_hash_len(enc))


def data_key(dek: bytes, enc: str, key_length: int) -> bytes:
    return hkdf_suite(enc, dek, label("data1/enc") + str8(enc.encode("ascii")), key_length)


def header_mac(dek: bytes, enc: str, bytes_before_mac: bytes, ctx_bytes: bytes) -> bytes:
    hdr_key = hkdf_suite(enc, dek, label("key1/header"), suite_hash_len(enc))
    message = label("key1/header") + u8(HEADER_VERSION) + bytes_before_mac + bytes16(ctx_bytes)
    return hmac.new(hdr_key, message, suite_hash(enc)).digest()


def data_aad(data: DataSection) -> bytes:
    """``label(data1/frame) ‖ dataSection``, where dataSection is the stored
    ``u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ bytes8(commit)``."""
    return label("data1/frame") + data.raw


def frame_nonce(nonce_prefix: bytes, index: int, last: bool, nonce_length: int) -> bytes:
    """``noncePrefix(7) ‖ u32 i ‖ u8 last ‖ 0^(n-12)`` (§6.5)."""
    return nonce_prefix + u32(index) + u8(1 if last else 0) + bytes(nonce_length - 12)


def sig_key_and_nonce(dek: bytes, enc: str, sig_salt: bytes) -> tuple[bytes, bytes]:
    """``sigKey ‖ sigNonce = HKDF-H(DEK, info = label(sig1/enc) ‖ sigSalt, L = 44)``."""
    okm = hkdf_suite(enc, dek, label("sig1/enc") + sig_salt, 44)
    return okm[:32], okm[32:]


def sig_box_aad(sig_alg: str, sid: str) -> bytes:
    return label("sig1/enc") + str8(sig_alg.encode("ascii")) + str8(sid.encode("utf-8"))


def body_hash(enc: str, frames: bytes) -> bytes:
    """``bodyHash = H(label(sig1/body) ‖ every frame as stored)`` (§9)."""
    return hashlib.new(suite_hash(enc), label("sig1/body") + frames).digest()


def sig_input(
    deployment: str,
    sig_alg: str,
    sid: str,
    data: DataSection,
    ctx_bytes: bytes,
    frames_hash: bytes,
) -> bytes:
    """``label(sig1) ‖ str8(deployment) ‖ str8(sigAlg) ‖ str8(sid) ‖ dataSection
    ‖ bytes16(ctxBytes) ‖ bodyHash`` (§9)."""
    return (
        label("sig1")
        + str8(deployment.encode("utf-8"))
        + str8(sig_alg.encode("ascii"))
        + str8(sid.encode("utf-8"))
        + data.raw
        + bytes16(ctx_bytes)
        + frames_hash
    )


def enc_sig_length(max_signature_length: int) -> int:
    """``encSigLength = 2 + maxSignatureLength + 16``: the padded plaintext and its tag (§9)."""
    return 2 + max_signature_length + 16


def pad_signature(signature: bytes, max_signature_length: int) -> bytes:
    """``sigPlain = u16 sigLength ‖ sig ‖ zero padding`` up to ``2 + maxSignatureLength``."""
    if len(signature) > max_signature_length:
        raise ValueError("signature longer than the scheme's maximum")
    return u16(len(signature)) + signature + bytes(max_signature_length - len(signature))


def unpad_signature(sig_plain: bytes, max_signature_length: int) -> bytes:
    """Reverse :func:`pad_signature`; refuse a length beyond the maximum or non-zero padding."""
    sig_length = int.from_bytes(sig_plain[:2], "big")
    if len(sig_plain) != 2 + max_signature_length or sig_length > max_signature_length:
        raise _RefusedError("sigLength")
    if any(sig_plain[2 + sig_length :]):
        raise _RefusedError("signature padding")
    return sig_plain[2 : 2 + sig_length]


# ---------------------------------------------------------------------------------------------
# Open (§6.4 open order)
# ---------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Writer:
    sid: str
    sig_alg: str


@dataclass(frozen=True)
class Opened:
    plaintext: bytes
    writer: Writer | None  # None = unsigned
    key_name: str  # the configured key whose slot opened the envelope
    signature: bytes | None  # the decrypted signature (public information; for reproduction)


class _Stage:
    """Tracks the current open stage so any failure is attributed to it."""

    def __init__(self) -> None:
        self.name = "container"


def open_envelope(
    envelope: bytes,
    context: bytes,
    keys: list[dict[str, object]],
    signers: list[dict[str, object]],
    deployment: str | None,
    *,
    body: bytes | None = None,
    forbid: Forbid | None = None,
) -> bytes:
    """Open an envelope and return its plaintext, or raise :class:`OpenError`.

    ``envelope`` is an attached envelope, or with ``body`` a detached header; either may be in
    text form. ``context`` is ``ctxBytes`` (§6.3). ``keys`` and ``signers`` use the ``.vec``
    field names (see :meth:`KeyConfig.from_dict`, :meth:`SignerConfig.from_dict`).
    """
    config = Config.build(keys, signers, deployment, forbid)
    return open_detailed(config, envelope, context, body=body).plaintext


def open_detailed(
    config: Config, envelope: bytes, context: bytes, *, body: bytes | None = None
) -> Opened:
    """Open an envelope under ``config``. Every failure, of any kind, is an :class:`OpenError`."""
    stage = _Stage()
    # Fail closed: whatever went wrong, the caller learns only "refused". The OpenError is raised
    # outside any except block, so it carries neither a cause nor a context.
    with contextlib.suppress(Exception):
        return _open(config, envelope, body, context, stage)
    raise OpenError(stage.name)


def _open(
    config: Config, envelope: bytes, body_in: bytes | None, ctx_bytes: bytes, stage: _Stage
) -> Opened:
    stage.name = "context"
    check_context(ctx_bytes)

    stage.name = "container"
    header_bytes, body, body_data_version = _split_containers(envelope, body_in)

    stage.name = "parse"
    header = parse_header(header_bytes)
    data = header.data

    stage.name = "container"
    # the header is authoritative: a detached body's dataVersion must equal it (§6.1)
    if body_data_version is not None and body_data_version != data.data_version:
        raise _RefusedError("detached body dataVersion")

    stage.name = "policy"
    cipher = _allowed_cipher(config, data.enc)

    stage.name = "parse"
    # commit and hdrMac are exactly as long as the cipher's hash, before any slot is tried (§6.2)
    length = suite_hash_len(data.enc)
    if len(data.commit) != length or len(header.mac) != length:
        raise _RefusedError("commit or hdrMac length")

    stage.name = "policy"
    signer = _allowed_signer(config, header.signature)
    candidates = [
        (slot, key) for slot in header.slots if (key := _allowed_key(config, slot)) is not None
    ]
    if not candidates:
        raise _RefusedError("no usable slot")

    dek, key = _unwrap_first(data, candidates, stage)

    stage.name = "header-mac"
    if not hmac.compare_digest(
        header_mac(dek, data.enc, header.bytes_before_mac, ctx_bytes), header.mac
    ):
        raise _RefusedError("header MAC")

    stage.name = "commit"
    if not hmac.compare_digest(commitment(dek, data.enc), data.commit):
        raise _RefusedError("commit")

    section = header.signature
    if section is None or signer is None:
        stage.name = "policy"
        if key.signatures_required:
            raise _RefusedError("unsigned under required")
        stage.name = "frames"
        plaintext = _open_frames(data, cipher, data_key(dek, data.enc, cipher.key_length), body)
        return Opened(plaintext, None, key.name, None)

    # signed: the last encSigLength bytes of the body are the trailer, after the final frame
    stage.name = "frames"
    if len(body) < section.enc_sig_length:
        raise _RefusedError("body shorter than the trailer")
    frames = body[: len(body) - section.enc_sig_length]
    trailer = body[len(body) - section.enc_sig_length :]
    plaintext = _open_frames(data, cipher, data_key(dek, data.enc, cipher.key_length), frames)

    stage.name = "signature"
    signature = _check_signature(config, header, section, signer, dek, ctx_bytes, frames, trailer)
    return Opened(plaintext, Writer(section.sid, section.sig_alg), key.name, signature)


def _allowed_cipher(config: Config, enc: str) -> DataCipher:
    cipher = DATA_CIPHERS.get(enc)
    if cipher is None or enc in config.forbid.ciphers:
        raise _RefusedError("cipher not enabled or forbidden")
    return cipher


def _allowed_signer(config: Config, section: SignatureSection | None) -> SignerConfig | None:
    """Inv. 6: a header naming an unconfigured or forbidden signer is refused before any
    backend call. The scheme comes from configuration: the header's sigAlg must equal it (§8),
    and encSigLength must be exactly that scheme's 2 + maxSignatureLength + 16 (§9)."""
    if section is None:
        return None
    signer = config.signer_for(section.sid)
    if (
        signer is None
        or section.sid in config.forbid.sids
        or section.sig_alg != signer.alg
        or signer.alg in config.forbid.algs
    ):
        raise _RefusedError("signer not configured or forbidden")
    max_length = SIGNATURE_SCHEMES[signer.alg].max_signature_length
    if section.enc_sig_length != enc_sig_length(max_length):
        raise _RefusedError("encSigLength")
    return signer


def _allowed_key(config: Config, slot: Slot) -> KeyConfig | None:
    key = config.key_for(slot)
    if key is None or key.kid in config.forbid.kids or key.alg in config.forbid.algs:
        return None
    return key


def _unwrap_first(
    data: DataSection, candidates: list[tuple[Slot, KeyConfig]], stage: _Stage
) -> tuple[bytes, KeyConfig]:
    """Try usable slots in header order; the first that unwraps a DEK wins (§6.2)."""
    last_stage = "slot-unwrap"
    for slot, key in candidates:
        try:
            return _unwrap(data, slot, key, stage), key
        except Exception:  # a slot that fails for any reason falls through to the next
            last_stage = stage.name
    stage.name = last_stage
    raise _RefusedError("no slot unwrapped")


def _unwrap(data: DataSection, slot: Slot, key: KeyConfig, stage: _Stage) -> bytes:
    stage.name = "fields"
    # the parser already refused duplicate names, so a dict comparison checks the exact set
    if {name: len(value) for name, value in slot.fields} != KEY_FIELDS[key.alg]:
        raise _RefusedError("fields")

    stage.name = "slot-unwrap"
    try:
        kwk = _recover_kwk(slot, key)
        wrap_key, wrap_nonce = wrap_key_and_nonce(kwk, data, slot)
        dek = AESGCM(wrap_key).decrypt(wrap_nonce, slot.ek, slot_aad(data, slot))
    except (InvalidTag, ValueError) as e:
        raise _RefusedError("slot unwrap") from e
    if len(dek) != DEK_LEN:
        raise _RefusedError("DEK length")
    return dek


def _recover_kwk(slot: Slot, key: KeyConfig) -> bytes:
    if key.alg in LOCAL_ALGS:
        if key.secret is None:
            raise _RefusedError("no master key")
        return local_kwk(key.alg, key.secret, slot.field_value("salt"))
    if key.private_key is None or key.public_key is None:
        raise _RefusedError("writer-only key cannot open")
    kemct = slot.field_value("kemct")
    shared_secret = key.private_key.decapsulate(kemct)
    return mlkem_kwk(key.alg, shared_secret, key.public_key, kemct)


def _check_signature(
    config: Config,
    header: Header,
    section: SignatureSection,
    signer: SignerConfig,
    dek: bytes,
    ctx_bytes: bytes,
    frames: bytes,
    trailer: bytes,
) -> bytes:
    """Decrypt the trailer, unpad it and verify the signature over the header and every frame
    (§9). The caller attributes any failure to the ``signature`` stage."""
    sig_key, sig_nonce = sig_key_and_nonce(dek, header.data.enc, section.sig_salt)
    try:
        sig_plain = AESGCM(sig_key).decrypt(
            sig_nonce, trailer, sig_box_aad(section.sig_alg, section.sid)
        )
    except InvalidTag as e:
        raise _RefusedError("signature box") from e
    signature = unpad_signature(sig_plain, SIGNATURE_SCHEMES[signer.alg].max_signature_length)
    if config.deployment is None:
        raise _RefusedError("no deployment")
    message = sig_input(
        config.deployment,
        section.sig_alg,
        section.sid,
        header.data,
        ctx_bytes,
        body_hash(header.data.enc, frames),
    )
    try:
        signer.verifier.verify(signature, message)  # pure ML-DSA, empty context string
    except InvalidSignature as e:
        raise _RefusedError("signature") from e
    return signature


def _open_frames(data: DataSection, cipher: DataCipher, enc_key: bytes, body: bytes) -> bytes:
    """STREAM frames (§6.5): every non-final frame is exactly frameSize + tag; the final frame is
    the one that ends the input and holds 1..frameSize bytes, or 0 bytes only as frame 0."""
    aad = data_aad(data)
    full = data.frame_size + cipher.tag_length
    plaintext = bytearray()
    offset = 0
    index = 0
    while True:
        if index >= MAX_FRAMES:
            raise _RefusedError("too many frames")
        remaining = len(body) - offset
        last = remaining <= full  # look ahead: a frame that reaches the end of input is final
        if last:
            if remaining < cipher.tag_length:
                raise _RefusedError("missing or short final frame")
            if remaining == cipher.tag_length and index != 0:
                raise _RefusedError("empty final frame after frame 0")
        size = remaining if last else full
        nonce = frame_nonce(data.nonce_prefix, index, last, cipher.nonce_length)
        try:
            plaintext += cipher.open(enc_key, nonce, body[offset : offset + size], aad)
        except InvalidTag as e:
            raise _RefusedError("frame") from e
        offset += size
        index += 1
        if last:
            return bytes(plaintext)
