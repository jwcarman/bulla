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

"""Runs the independent decoder over every published test vector (docs/format/vectors.md).

- every ``open`` vector opens to ``plaintext``, with the writer ``seal.signer`` names;
- every ``fail`` vector is refused, and the refusing stage is compared with ``fails-at``;
- every ``reproduce = true`` vector is sealed again from its recorded random values and must
  give the stored bytes exactly.
"""

from __future__ import annotations

import os
import re
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric import mlkem

import bulla_decode as bd
import bulla_seal
import mlkem_encaps

ROOT = Path(__file__).resolve().parents[2]
VECTOR_DIR = ROOT / "bulla-core/src/test/resources/vectors"
MODULE_VECTOR_DIR = ROOT / "bulla-bouncycastle/src/test/resources/vectors"

# Algorithms of bulla-bouncycastle that `cryptography` 51 cannot do. The decoder does not
# hand-roll them; a vector that needs one is skipped with the reason.
UNSUPPORTED = {
    "SLH-DSA-": "cryptography has no SLH-DSA",
    "X-WING-": "cryptography has no X-Wing (it has ML-KEM and X25519, but not the combiner)",
    "HQC-": "cryptography has no HQC",
}

_KEY = re.compile(r"[a-z0-9][a-z0-9.-]*")
_HEX = re.compile(r"(?:[0-9a-f]{2})*")
_HEX_FIELDS = frozenset(
    {
        "plaintext",
        "context",
        "envelope",
        "header",
        "body",
        "dek",
        "nonce-prefix",
        "sig-salt",
        "sig-rnd",
    }
)


@dataclass(frozen=True)
class Vector:
    path: Path
    fields: Mapping[str, str]

    @property
    def name(self) -> str:
        return self.fields["name"]

    def text(self, key: str, default: str | None = None) -> str:
        value = self.fields.get(key, default)
        if value is None:
            raise KeyError(f"{self.name}: missing {key}")
        return value

    def hex(self, key: str) -> bytes:
        return bytes.fromhex(self.text(key))

    def has(self, key: str) -> bool:
        return key in self.fields

    def items(self, prefix: str) -> list[dict[str, object]]:
        """``key.N.*`` or ``signer.N.*`` entries, N from 1 with no gaps; key material as bytes."""
        out: list[dict[str, object]] = []
        n = 1
        while self.has(f"{prefix}.{n}.name"):
            entry: dict[str, object] = {}
            for full, value in self.fields.items():
                if full.startswith(f"{prefix}.{n}."):
                    attr = full[len(f"{prefix}.{n}.") :]
                    material = attr in ("secret", "public-key", "private-key")
                    entry[attr] = bytes.fromhex(value) if material else value
            out.append(entry)
            n += 1
        leftovers = [k for k in self.fields if k.startswith(f"{prefix}.{n}.")]
        assert not leftovers, f"{self.name}: gap before {leftovers}"
        return out

    def list(self, key: str) -> list[str]:
        value = self.fields.get(key, "")
        return [item.strip() for item in value.split(",")] if value else []


def parse_vec(path: Path) -> Vector:
    """The .vec syntax of docs/format/vectors.md, checked strictly."""
    fields: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").split("\n"):
        if not line.strip() or line.startswith("#"):
            continue
        key, sep, value = line.partition("=")
        key, value = key.strip(), value.strip()
        assert sep and _KEY.fullmatch(key), f"{path.name}: bad line {line!r}"
        assert key not in fields, f"{path.name}: {key} twice"
        hex_field = key in _HEX_FIELDS or re.fullmatch(r"(salt|kem-m)\.\d+", key)
        assert not hex_field or _HEX.fullmatch(value), f"{path.name}: {key} is not hex"
        fields[key] = value
    vector = Vector(path, fields)
    assert vector.name == path.stem
    return vector


VECTORS = sorted((parse_vec(p) for p in VECTOR_DIR.glob("*.vec")), key=lambda v: v.name)
OPEN = [v for v in VECTORS if v.text("expect") == "open"]
FAIL = [v for v in VECTORS if v.text("expect") == "fail"]
REPRODUCE = [v for v in VECTORS if v.text("reproduce") == "true"]


def unsupported_reason(vector: Vector) -> str | None:
    """Why the decoder cannot open ``vector``: the first algorithm of it that is not supported."""
    for kind in ("key", "signer"):
        for item in vector.items(kind):
            for prefix, reason in UNSUPPORTED.items():
                if str(item["alg"]).startswith(prefix):
                    return reason
    return None


MODULE_VECTORS = sorted(
    (parse_vec(p) for p in MODULE_VECTOR_DIR.glob("*.vec")), key=lambda v: v.name
)


def params(vectors: list[Vector]) -> list[object]:
    """One parameter per vector, named for it."""
    return [pytest.param(v, id=v.name) for v in vectors]


def config_of(vector: Vector) -> bd.Config:
    forbid = bd.Forbid(
        kids=frozenset(vector.list("forbid.kids")),
        algs=frozenset(vector.list("forbid.algs")),
        ciphers=frozenset(vector.list("forbid.ciphers")),
        sids=frozenset(vector.list("forbid.sids")),
    )
    return bd.Config.build(
        vector.items("key"), vector.items("signer"), vector.fields.get("deployment"), forbid
    )


def open_vector(vector: Vector) -> bd.Opened:
    config = config_of(vector)
    context = vector.hex("context")
    if vector.has("envelope"):
        return bd.open_detailed(config, vector.hex("envelope"), context)
    if vector.has("text"):
        return bd.open_detailed(config, vector.text("text").encode("ascii"), context)
    if vector.has("header-text"):
        return bd.open_detailed(
            config,
            vector.text("header-text").encode("ascii"),
            context,
            body=vector.text("body-text").encode("ascii"),
        )
    return bd.open_detailed(config, vector.hex("header"), context, body=vector.hex("body"))


def envelope_and_body(vector: Vector) -> tuple[bytes, bytes | None]:
    """The envelope (or detached header) and detached body, as stored: hex or text form."""
    if vector.has("envelope"):
        return vector.hex("envelope"), None
    if vector.has("text"):
        return vector.text("text").encode("ascii"), None
    if vector.has("header-text"):
        return vector.text("header-text").encode("ascii"), vector.text("body-text").encode("ascii")
    return vector.hex("header"), vector.hex("body")


def test_the_vector_set_is_present() -> None:
    assert len(VECTORS) == len(OPEN) + len(FAIL)
    assert OPEN and FAIL
    # The limit- vectors are forged at a format limit; every other open vector is reproducible.
    assert all(v.text("reproduce") == "true" for v in OPEN if not v.name.startswith("limit-"))
    assert any(v.name.startswith("limit-") for v in OPEN)
    assert not any(v.text("reproduce") == "true" for v in FAIL)
    assert all(v.has("fails-at") for v in FAIL)


@pytest.mark.parametrize("vector", params(MODULE_VECTORS))
def test_module_vector_is_skipped_for_the_algorithm_cryptography_lacks(vector: Vector) -> None:
    reason = unsupported_reason(vector)
    if reason is None:
        assert open_vector(vector).plaintext == vector.hex("plaintext")
    else:
        pytest.skip(reason)


@pytest.mark.parametrize("vector", params(OPEN))
def test_open_vector_opens_to_its_plaintext(vector: Vector) -> None:
    opened = open_vector(vector)
    assert opened.plaintext == vector.hex("plaintext")
    if vector.has("seal.signer"):
        signer = next(s for s in vector.items("signer") if s["name"] == vector.text("seal.signer"))
        assert opened.writer == bd.Writer(str(signer["sid"]), str(signer["alg"]))
    else:
        assert opened.writer is None


@pytest.mark.parametrize("vector", params(OPEN))
def test_open_vector_opens_through_the_simple_entry_point(vector: Vector) -> None:
    envelope, body = envelope_and_body(vector)
    plaintext = bd.open_envelope(
        envelope,
        vector.hex("context"),
        vector.items("key"),
        vector.items("signer"),
        vector.fields.get("deployment"),
        body=body,
    )
    assert plaintext == vector.hex("plaintext")


@pytest.mark.parametrize("vector", FAIL, ids=lambda v: v.name)
def test_fail_vector_is_refused_at_the_expected_stage(vector: Vector) -> None:
    with pytest.raises(bd.OpenError) as refused:
        open_vector(vector)
    assert str(refused.value) == "envelope could not be opened"
    assert refused.value.__cause__ is None
    assert refused.value.__context__ is None
    assert refused.value.stage == vector.text("fails-at")


def _slot_entropy(vector: Vector) -> list[bulla_seal.SlotEntropy]:
    entropy: list[bulla_seal.SlotEntropy] = []
    for n in range(1, len(vector.list("seal.keys")) + 1):
        salt = vector.hex(f"salt.{n}") if vector.has(f"salt.{n}") else None
        kem_m = vector.hex(f"kem-m.{n}") if vector.has(f"kem-m.{n}") else None
        entropy.append(bulla_seal.SlotEntropy(salt=salt, kem_m=kem_m))
    return entropy


@pytest.mark.parametrize("vector", params(REPRODUCE))
def test_reproducible_vector_reseals_to_the_same_bytes(vector: Vector) -> None:
    config = config_of(vector)
    by_name = {k.name: k for k in config.keys}
    keys = [by_name[name] for name in vector.list("seal.keys")]

    signing = None
    if vector.has("seal.signer"):
        # cryptography 51 signs ML-DSA only with fresh randomness (no deterministic or `rnd`
        # input), so the signature itself cannot be regenerated from `sig-rnd`. Reuse the stored
        # signature, which the open above verified against exactly this sigInput.
        assert vector.hex("sig-rnd") == bytes(32)
        opened = open_vector(vector)
        assert opened.signature is not None and opened.writer is not None
        stored_signature = opened.signature
        signing = bulla_seal.Signing(
            opened.writer.sig_alg,
            opened.writer.sid,
            vector.hex("sig-salt"),
            bd.SIGNATURE_SCHEMES[opened.writer.sig_alg].max_signature_length,
            lambda _message: stored_signature,
        )

    sealed = bulla_seal.seal(
        vector.hex("plaintext"),
        vector.hex("context"),
        enc=vector.text("enc"),
        frame_size=int(vector.text("frame-size")),
        keys=keys,
        slot_entropy=_slot_entropy(vector),
        dek=vector.hex("dek"),
        nonce_prefix=vector.hex("nonce-prefix"),
        signing=signing,
        deployment=vector.fields.get("deployment"),
    )
    if vector.has("envelope"):
        assert sealed.attached() == vector.hex("envelope")
    elif vector.has("text"):
        assert bd.encode_text_form(sealed.attached()) == vector.text("text").encode("ascii")
    elif vector.has("header-text"):
        assert bd.encode_text_form(sealed.detached_header()) == vector.text("header-text").encode(
            "ascii"
        )
        assert bd.encode_text_form(sealed.detached_body()) == vector.text("body-text").encode(
            "ascii"
        )
    else:
        assert sealed.detached_header() == vector.hex("header")
        assert sealed.detached_body() == vector.hex("body")


@pytest.mark.parametrize(
    ("alg", "loader"),
    [
        ("ML-KEM-768-SHA256", mlkem.MLKEM768PrivateKey),
        ("ML-KEM-1024-SHA256", mlkem.MLKEM1024PrivateKey),
        ("ML-KEM-1024-SHA384", mlkem.MLKEM1024PrivateKey),
    ],
)
def test_reference_encapsulation_agrees_with_cryptography(
    alg: str, loader: type[mlkem.MLKEM768PrivateKey] | type[mlkem.MLKEM1024PrivateKey]
) -> None:
    private_key = loader.generate()
    ek = private_key.public_key().public_bytes_raw()
    shared_secret, kemct = mlkem_encaps.encaps_internal(alg, ek, os.urandom(32))
    assert private_key.decapsulate(kemct) == shared_secret


def _resized(header: bytes, commit_length: int, mac_length: int) -> bytes:
    """``header`` with ``commit`` and ``hdrMac`` re-encoded at other lengths (bytes8 each)."""
    parsed = bd.parse_header(header)
    data_end = len(parsed.data.raw)
    commit_start = data_end - 1 - len(parsed.data.commit)
    return (
        header[:commit_start]
        + bd.str8(bytes([0x11]) * commit_length)
        + parsed.bytes_before_mac[data_end:]
        + bd.str8(bytes([0x22]) * mac_length)
    )


@pytest.mark.parametrize(("commit_length", "mac_length"), [(48, 48), (48, 32), (32, 48)])
def test_commit_and_mac_parse_at_any_length_and_open_refuses_a_mismatch(
    commit_length: int, mac_length: int
) -> None:
    vector = next(v for v in OPEN if v.has("envelope") and not v.has("seal.signer"))
    envelope = vector.hex("envelope")
    header_length = int.from_bytes(envelope[6:10], "big")
    header = _resized(envelope[10 : 10 + header_length], commit_length, mac_length)

    parsed = bd.parse_header(header)
    assert len(parsed.data.commit) == commit_length
    assert len(parsed.mac) == mac_length

    forged = envelope[:6] + bd.u32(len(header)) + header + envelope[10 + header_length :]
    with pytest.raises(bd.OpenError) as refused:
        bd.open_detailed(config_of(vector), forged, vector.hex("context"))
    assert refused.value.stage == "parse"


def test_hkdf_with_names_its_hash_and_has_no_default() -> None:
    ikm, info = bytes(32), b"info"
    assert bd.hkdf_with("sha384", ikm, info, 48) != bd.hkdf_with("sha256", ikm, info, 48)
    with pytest.raises(ValueError, match="sha512"):
        bd.hkdf_with("sha512", ikm, info, 32)


def test_every_key_alg_names_its_slot_hash() -> None:
    assert set(bd.KEY_HASH) == set(bd.KEY_FIELDS)


def test_an_unknown_slot_alg_is_skipped_and_the_open_refused_cleanly() -> None:
    vector = next(v for v in OPEN if v.has("envelope") and not v.has("seal.signer"))
    envelope = vector.hex("envelope")
    header_length = int.from_bytes(envelope[6:10], "big")
    header = envelope[10 : 10 + header_length]
    parsed = bd.parse_header(header)
    alg_at = len(parsed.data.raw) + 1  # after the data section and slotCount
    old = bd.str8(parsed.slots[0].alg.encode("ascii"))
    assert header[alg_at : alg_at + len(old)] == old
    forged_header = header[:alg_at] + bd.str8(b"UNKNOWN-SHA256") + header[alg_at + len(old) :]
    forged = (
        envelope[:6] + bd.u32(len(forged_header)) + forged_header + envelope[10 + header_length :]
    )

    with pytest.raises(bd.OpenError) as refused:
        bd.open_detailed(config_of(vector), forged, vector.hex("context"))
    assert refused.value.stage == "policy"
