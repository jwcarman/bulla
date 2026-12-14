# bulla-py: an independent decoder for the Bulla format

A second implementation of Bulla's envelope format (`headerVersion` 1, `dataVersion` 1), in
Python with [`cryptography`](https://cryptography.io/). It was written from the
[format specification](../../docs/superpowers/specs/2026-12-12-bulla-design.md) (§6 and §9) and
the [test vector documentation](../../docs/format/vectors.md) alone, without reading the Java
sources. Every published test vector must open (or be refused) here exactly as in Java. A
disagreement is a bug in the specification, not in either implementation.

It is also a compact reference for anyone writing a decoder in another language:
[`bulla_decode.py`](bulla_decode.py) follows the §6.4 open order step by step, and each
derivation cites the spec line it implements.

## Files

| File | What it is |
|---|---|
| `bulla_decode.py` | The decoder: containers and strict text form, the header grammar with every parser limit, the allowlist and `forbid` lists, LOCAL and ML-KEM slots with fall-through, the header MAC, key commitment, signature policy, STREAM frames, and the sign-then-encrypt ML-DSA signature in the trailer after the final frame, which covers the header and a hash of every frame. |
| `bulla_seal.py` | A deterministic sealer that takes every random value as input. Used only to reproduce the `reproduce = true` vectors byte for byte. |
| `mlkem_encaps.py` | FIPS 203 `ML-KEM.Encaps_internal(ek, m)` in pure Python. `cryptography` does not accept the encapsulation randomness `m`, so the reseal check needs this. Test use only: it is not constant-time. |
| `test_vectors.py` | Runs every `.vec` file in `bulla-core/src/test/resources/vectors/`, and skips the ones in `bulla-bouncycastle/src/test/resources/vectors/` with the reasons under "Not supported" below. |

## Running

```shell
python3 -m venv .venv
.venv/bin/pip install --require-hashes -r tools/bulla-py/requirements.txt
.venv/bin/python -m pytest tools/bulla-py
```

`requirements.txt` is generated from `requirements.in` with hashes; the command to regenerate it
is at the top of `requirements.in`. CI runs the same steps (`.github/workflows/python-decoder.yml`).

## What the tests check

- Every `open` vector opens to its `plaintext`, and the writer is the signer `seal.signer` names
  (or unsigned).
- Every `fail` vector raises `OpenError` with the generic message, and with no cause or
  context. The check that refused it must match the vector's `fails-at` exactly.
- Every `reproduce = true` vector is sealed again from its recorded `dek`, `nonce-prefix`,
  `sig-salt`, `salt.N` and `kem-m.N`, and must equal the stored bytes.

One part of the reseal check is not independent. `cryptography` 51 signs ML-DSA only with
fresh randomness and offers no way to pass the FIPS 204 `rnd` value, so it cannot reproduce
signatures from `sig-rnd`. For signed vectors the reseal reuses the stored signature, which
the open has already verified against the same `sigInput`. Everything else in a signed
envelope is still reproduced: the body hash, `sigInput`, the signature padding and box, the
trailer, slots, header MAC and frames.

## Not supported

The `bulla-bouncycastle` algorithms are not decoded here, because `cryptography` 51 lacks the
primitive and this decoder never hand-rolls crypto. Each vector that needs one is skipped:

- `SLH-DSA-*` (FIPS 205): `cryptography` has no SLH-DSA.
- `X-WING-DRAFT-11-SHA256`: `cryptography` has no X-Wing. It has ML-KEM and X25519, but not
  X-Wing's combiner, which would have to be written here.
- `HQC-*-20261012-SHA256`: `cryptography` has no HQC.

## API

```python
import bulla_decode

plaintext = bulla_decode.open_envelope(
    envelope,  # attached envelope, or the detached header (binary or text form)
    context,  # ctxBytes (§6.3)
    keys=[
        {
            "name": "local",
            "alg": "LOCAL-HKDF-SHA256",
            "kid": "local-kid",
            "signatures": "optional",
            "secret": master_key,
        }
    ],
    signers=[],
    deployment=None,
    body=None,  # the detached body, when opening a detached pair
    forbid=None,  # bulla_decode.Forbid(kids=..., algs=..., ciphers=..., sids=...)
)
```

Any failure while opening raises `OpenError("envelope could not be opened")`. An invalid
configuration raises `ConfigError` before anything is opened. `open_detailed` also returns
the writer, the key whose slot opened the envelope, and the decrypted signature.
`OpenError.stage` exists only so the tests can compare against `fails-at`. A production
decoder must not reveal which check failed.
