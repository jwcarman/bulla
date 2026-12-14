# Test vectors

Bulla's byte format ([specification](spec.md), §6) is frozen by a set of published test
vectors. They live in
[`bulla-core/src/test/resources/vectors/`](https://github.com/jwcarman/bulla/tree/main/bulla-core/src/test/resources/vectors),
one `.vec` file per vector, and are part of the format contract: any implementation of
`headerVersion` 1 / `dataVersion` 1 must open every `open` vector to its plaintext and refuse
every `fail` vector. The Java build runs all of them on every build (`VectorTest`), and checks
that the committed files are exactly what the generator writes.

Algorithms from add-on modules have their own vectors beside the module, in the same file
format: [`bulla-bouncycastle/src/test/resources/vectors/`](https://github.com/jwcarman/bulla/tree/main/bulla-bouncycastle/src/test/resources/vectors)
holds an envelope signed with SLH-DSA and ones sealed for an X-Wing key and an HQC-192 key.
They are not reproducible (`reproduce = false`): SLH-DSA signing is hedged, X-Wing and HQC
encapsulation is randomized, and the vectors carry no signer private key.

This page describes the file format precisely enough to write a reader in any language. An
[independent decoder in Python](https://github.com/jwcarman/bulla/tree/main/tools/bulla-py),
written from the specification alone, opens, refuses and reproduces every vector in CI. Its
README describes what it checks, and its source is a compact reference for other
implementations.

## File syntax

- A file is UTF-8 text; in practice every byte is printable ASCII. Lines end with `\n`.
- A line starting with `#` is a comment. Blank lines are ignored.
- Every other line is `key = value`: split at the **first** `=`, then strip all leading and
  trailing whitespace from the key and from the value. A value may be empty (`plaintext =`).
- Keys match `[a-z0-9][a-z0-9.-]*` and appear at most once per file. Field order carries no
  meaning.

Value types used below:

| Type | Rules |
|---|---|
| hex | Lowercase `0-9a-f`, an even number of digits, no separators, no `0x`. May be empty (zero bytes). |
| text | Printable ASCII. |
| int | Decimal. |
| list | Comma-separated text; spaces around each comma are ignored. Absent = empty list. |

## Fields

### Vector

| Field | Type | Meaning |
|---|---|---|
| `name` | text | The vector's name; also the file name without `.vec`. |
| `description` | text | What the vector exercises (informational). |
| `expect` | `open` or `fail` | `open`: must open to `plaintext`. `fail`: must be refused. |
| `fails-at` | text | `fail` vectors only, informational: the first check that refuses the vector in the Java implementation ([below](#fails-at)). |
| `reproduce` | `true` or `false` | `true`: sealing with the recorded random values ([below](#reproducible-vectors)) gives exactly the stored bytes. |
| `plaintext` | hex | For `open`, the exact plaintext. For `fail`, the plaintext of the envelope the tampering started from (informational). |
| `context` | hex | `ctxBytes` (§6.3) to open with, exactly as encoded. A decoder can use these bytes directly; it never needs to build them. |

### The envelope

Exactly one of these forms is present:

| Fields | Form |
|---|---|
| `envelope` (hex) | An attached envelope (§6.1, form 0). |
| `header` and `body` (hex) | A detached header (form 1) and its detached body (form 2), each a complete container including magic, version and form bytes. Open them together. |
| `text` (text) | The text form (`bulla1.` + base64url, §6.1) of an attached envelope. Decode it strictly, then open it. |
| `header-text` and `body-text` (text) | The text forms of a detached header and of its detached body. Decode each strictly, then open them together. |

### Configuration

The configuration a reader opens with. For `fail` vectors this is part of the test: several
classes fail only because of it (a forbidden key, a wrong deployment, a key that requires
signatures).

| Field | Type | Meaning |
|---|---|---|
| `deployment` | text | The deployment name used in the signature input (§9). |
| `enc` | text | The configuration's sealing data cipher. For reproducible vectors it is the envelope's `enc`; otherwise it only makes a valid Java configuration (a decoder reads `enc` from the header). |
| `frame-size` | int | The configuration's sealing frame size; same note as `enc`. |
| `key.N.*` | | Configured key `N`; `N` counts from 1 with no gaps. See [Keys](#keys). |
| `signer.N.*` | | Trusted signer `N`; `N` counts from 1. See [Signers](#signers). |
| `seal.keys` | list | Key names (`key.N.name`) that seal, in slot order. For reproducible vectors, these are exactly the envelope's slots. |
| `seal.signer` | text | Signer name (`signer.N.name`) that signs on seal; absent = unsigned. In an `open` vector it is present exactly when the envelope is signed, by that signer. In a `fail` vector it describes only the configuration, not the envelope: it may be present for an unsigned envelope and absent for a signed one. |
| `forbid.kids` | list | Forbidden key ids (§8). |
| `forbid.algs` | list | Forbidden key algorithm ids. |
| `forbid.ciphers` | list | Forbidden data cipher ids: a reader leaves these out of its allowed ciphers (in Bulla, an `allow.ciphers` list of the other built-ins). |
| `forbid.sids` | list | Forbidden signer ids: a reader leaves these signers out of its configuration (Bulla has no setting for it). |

`seal.keys`, `seal.signer`, `enc` and `frame-size` matter to a decoder only for reproducing a
vector; for opening, ignore them.

### Keys

| Field | Type | Meaning |
|---|---|---|
| `key.N.name` | text | Configuration name. |
| `key.N.alg` | text | `LOCAL-HKDF-SHA256`, `LOCAL-HKDF-SHA384`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256` or `ML-KEM-1024-SHA384`; in `bulla-bouncycastle`'s vectors, also `X-WING-DRAFT-11-SHA256` and `HQC-192-20261012-SHA256`. |
| `key.N.kid` | text | The configured `kid`; a slot is for this key when its `alg` and `kid` equal these bytes. The built-in wrappers report no key version, so every slot they write has an empty `keyVersion` (`str8` of length 0). |
| `key.N.state` | `active` or `decrypt-only` | Whether the key may seal (all vectors use `active`). |
| `key.N.signatures` | `required` or `optional` | The key's signature policy (§9): an envelope opened through this key's slot must be signed when `required`. |
| `key.N.secret` | hex | LOCAL suites only: the 32-byte master key. |
| `key.N.public-key` | hex | ML-KEM only: the raw FIPS 203 encapsulation key `ek` (1184 bytes for 768, 1568 for 1024), the bytes hashed into the KWK derivation (§7.3). For X-Wing, the 1216-byte X-Wing encapsulation key; for HQC-192, the 4514-byte HQC encapsulation key. |
| `key.N.private-key` | hex | ML-KEM only: the 64-byte seed `d ‖ z` of FIPS 203 `ML-KEM.KeyGen_internal(d, z)` (the seed form of the IETF LAMPS ML-KEM private key). Expanding it must give `public-key`. For X-Wing, the 32-byte X-Wing decapsulation key (seed); for HQC, the 32-byte seed `seed_KEM`. Absent for a writer-only key, which can seal but whose slots cannot be opened here. |

### Signers

| Field | Type | Meaning |
|---|---|---|
| `signer.N.name` | text | Configuration name. |
| `signer.N.sid` | text | The signer id written in the header. |
| `signer.N.alg` | text | `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (pure ML-DSA, empty context string). In `bulla-bouncycastle`'s vectors, also an `SLH-DSA-…` id (pure SLH-DSA, empty context string). |
| `signer.N.public-key` | hex | The raw FIPS 204 public key (1312, 1952 or 2592 bytes); for SLH-DSA, the raw FIPS 205 public key `PK.seed ‖ PK.root` (32, 48 or 64 bytes). |
| `signer.N.private-key` | hex | The 32-byte FIPS 204 key-generation seed `ξ`. Needed only to reproduce a signature. |

## Opening a vector

1. Take the envelope from `envelope`, `header` + `body`, `text`, or `header-text` +
   `body-text`.
2. Configure the keys `key.N.*`, the trusted signers `signer.N.*`, the deployment and any
   `forbid.*` lists.
3. Open with `context` as `ctxBytes`, following the open order of §6.4: parse with limits,
   allowlist, check that `commit` and `hdrMac` are as long as the cipher's hash, select a slot, recover the KWK, unwrap the DEK, verify the header MAC, check
   `commit`, refuse an unsigned envelope under a key that requires signatures, then the frames
   (the body minus the last `encSigLength` bytes when signed), then decrypt the trailer, check
   its padding and verify the signature over `sigInput`, which ends with the hash of every
   frame.
4. For `expect = open`: the result must equal `plaintext`, and the writer must be the signer
   named by `seal.signer` (or unsigned when it is absent).
   For `expect = fail`: the open must be refused. The Java implementation refuses every `fail`
   vector with the same generic `EnvelopeOpenException("envelope could not be opened")` and no
   cause; another implementation should likewise not reveal which check failed.

## Reproducible vectors

Every `open` vector except the `limit-` vectors has `reproduce = true` and records each random
value that sealing drew. The `limit-` vectors are forged at a format limit, like the forged
`fail` vectors, and only need to open.
Sealing `plaintext` under `context` with the configuration (`seal.keys`, `seal.signer`, `enc`,
`frame-size`, `deployment`) and these values must reproduce the stored bytes exactly (for a
text-form vector, its text exactly). No `fail`
vector is reproducible: they are edits of sealed envelopes.

| Field | Length | Used as |
|---|---|---|
| `dek` | 32 | The data-encryption key. |
| `nonce-prefix` | 7 | `noncePrefix`. |
| `sig-salt` | 32 | `sigSalt` (§9); present when signed. |
| `sig-rnd` | 32 | The ML-DSA signing randomness `rnd` of FIPS 204 `ML-DSA.Sign_internal`; present when signed. All vectors use all zeros, which is FIPS 204's deterministic variant, so a "deterministic ML-DSA" API reproduces the signatures. |
| `salt.N` | 32 | Slot `N`'s LOCAL `salt` field (`N` counts slots from 1 in header order). |
| `kem-m.N` | 32 | Slot `N`'s ML-KEM encapsulation randomness `m` of FIPS 203 `ML-KEM.Encaps_internal(ek, m)`; the slot's `kemct` and shared secret follow from it. |

Signature verification never needs `sig-rnd`: a reader that cannot sign deterministically can
still open every signed vector.

The Java generator reproduces these values through the JDK, and relies on the JDK drawing the
ML-KEM encapsulation randomness `m` and the ML-DSA signing randomness `rnd` each as a single
32-byte request to its random source. Those are the FIPS 203 and FIPS 204 values themselves, so
another implementation that takes `m` and `rnd` as inputs is unaffected.

## The vectors

### `open`

| Vectors | What they cover |
|---|---|
| `{aes256gcm,chacha20poly1305}-{local,mlkem768,mlkem1024}-{unsigned,signed}-{attached,detached}` (24) | Every built-in `enc` × every core key algorithm × signed (ML-DSA-65, key `required`) or unsigned (key `optional`) × attached or detached. 5000 bytes in 4096-byte frames: one full frame and a final frame of 904 bytes. |
| `aes256gcmsha384-mlkem1024sha384-signed-attached`, `aes256gcm-mlkem1024sha384-unsigned-attached`, `aes256gcmsha384-localsha384-unsigned-attached` | The CNSA 2.0 SHA-384 suites: all SHA-384 with ML-DSA-87, a SHA-384 slot under a SHA-256 data suite, and all SHA-384 with a local key. |
| `empty-plaintext` | Exactly one empty final frame; signed with ML-DSA-44. |
| `exact-multiple-of-frame-size` | 8192 bytes in 4096-byte frames: the final frame is full. |
| `context-none` | `Context.none()`, `ctxBytes = 01 00 00`. |
| `context-utf8-sort` | Context keys U+1F600, U+FF61, `a` and `ab`: sorted by unsigned UTF-8 bytes (U+FF61 before U+1F600, unlike UTF-16 order), a prefix before its extension. |
| `two-slot-local-mlkem768` | One DEK wrapped by two slots, LOCAL then ML-KEM-768; signed with ML-DSA-87. |
| `two-slot-writer-only-mlkem768-local` | ML-KEM-768 then LOCAL, with the ML-KEM key writer-only (no `private-key`): its slot cannot be recovered, so the open falls through to the LOCAL slot. Signed with ML-DSA-65. |
| `text-form-attached` | An attached envelope stored as `text`. |
| `text-form-detached` | A detached pair stored as `header-text` and `body-text`; signed with ML-DSA-65. |
| `limit-large-field` | *Forged.* A second slot, for a `kid` not configured here, whose one field is 21,696 bytes (a FrodoKEM-1344 ciphertext), beside the configured LOCAL slot, with a valid header MAC. A field value may be up to 65535 bytes (§6.2), so it opens; a decoder that keeps a smaller limit refuses it. `reproduce = false`. |

### `fail`

One vector per tamper class of §14. Unless noted, the edit keeps the stored header MAC, as an
attacker without the DEK would. Cases marked *forged* are built by a reader who knows the LOCAL
key: every slot tag and the header MAC are valid, so only the named check can refuse them.

| Vector | Class |
|---|---|
| `tamper-header-frame-size` | Header byte: `frameSize` 4096 → 4097 (it is in `slotId`, so the slot unwrap fails). |
| `tamper-header-nonce-prefix` | Header byte: one bit of `noncePrefix` (in `slotId`; the slot unwrap fails). |
| `tamper-header-kid` | Header byte: the second slot's `kid` (the first slot still unwraps). |
| `tamper-header-field` | Header byte: one bit of the second slot's `kemct`. |
| `tamper-header-present` | Header byte: `present` 1 → 0 (no longer parses). |
| `tamper-frame-reorder` | Frames 0 and 1 swapped. |
| `tamper-frame-drop` | Frame 0 dropped. |
| `tamper-frame-duplicate` | Frame 0 repeated. |
| `tamper-frame-truncate` | Final frame removed. |
| `tamper-frame-bit-flip` | One bit of a frame's ciphertext. |
| `tamper-frame-trailing-bytes` | One byte after the final frame. |
| `tamper-frame-zero-frames` | Empty body. |
| `tamper-frame-short-tail` | Final frame cut to 10 bytes (shorter than a tag). |
| `tamper-frame-empty-final-after-frame-0` | *Forged* frames: two full non-final frames, then an empty final frame 2. |
| `tamper-wrong-context` | Opened with another context. |
| `tamper-detached-splice` | Detached header with another envelope's body. |
| `tamper-detached-body-data-version` | Detached body's `dataVersion` 1 → 2. |
| `tamper-text-form-padding` | The canonical text form with `=` appended. |
| `tamper-text-form-trailing-bits` | The text form of an envelope whose length is not a multiple of 3, with the lowest (padding) bit of its last character set: it decodes to the same bytes but is not canonical. |
| `tamper-unconfigured-kid` | The configured key has a different `kid`. |
| `tamper-forbidden-key` | The envelope's `kid` is forbidden. |
| `tamper-forbidden-alg` | The envelope's key algorithm is forbidden. |
| `tamper-forbidden-cipher` | The envelope's `enc` is forbidden. |
| `tamper-forbidden-signer` | The envelope's `sid` is forbidden. |
| `tamper-unsigned-under-required` | Unsigned envelope, key requires signatures. |
| `tamper-signature-stripped` | Signature section removed, key `optional`. |
| `tamper-signature-added` | Another envelope's signature section added to an unsigned one, key `optional`. |
| `tamper-signature-swapped` | Signature section replaced by another envelope's, key `optional`. |
| `tamper-signature-other-deployment` | Sealed in deployment `other`, opened in `test`: the MAC verifies, the signature does not. |
| `tamper-edited-sig-alg` | `sigAlg` ML-DSA-65 → ML-DSA-44, no longer the configured signer's scheme (refused before any backend call). |
| `tamper-edited-sid` | `sid` edited to one that is not configured (refused before any backend call). |
| `tamper-edited-sid-configured` | `sid` edited to another configured ML-DSA-65 signer: the signer allowlist passes and the header MAC refuses it. |
| `tamper-enc-sig-length` | `encSigLength` one more than the configured scheme's fixed `2 + maxSignatureLength + 16`, with one more trailer byte (refused before any backend call). |
| `tamper-trailer-swapped` | The trailer (`encSig`) replaced by another envelope's, signed by the same signer. |
| `tamper-trailer-bit-flip` | One bit of the trailer flipped. |
| `tamper-trailer-dropped` | The trailer removed: the body ends with the final frame. |
| `tamper-trailer-truncate` | The trailer's last byte removed: the final frame then ends one byte early. |
| `tamper-trailer-extended` | One byte appended after the trailer: the final frame then takes the trailer's first byte. |
| `tamper-trailer-sig-length-too-long` | *Forged*: `sigLength` one more than `maxSignatureLength`, under a valid trailer tag. |
| `tamper-trailer-nonzero-padding` | *Forged*: `sigLength` one less than the signature, so its last byte is non-zero padding, under a valid trailer tag. |
| `tamper-reader-new-body` | *Forged*: a reader re-seals another plaintext of the same length under the same data key, keeping the writer's header and trailer. Every frame is valid; the signature is not. |
| `tamper-reader-tag-preserving` | *Forged*: the first two ciphertext blocks of frame 0 changed so that its GCM tag stays valid (`d` and `d · H`). Every frame authenticates; the body hash, over the whole ciphertext, differs. |
| `tamper-edited-key-version` | Slot `keyVersion` absent → `1`. |
| `tamper-slot-added` | A slot for an unconfigured key appended. |
| `tamper-slot-removed` | Second slot removed. |
| `tamper-slot-reordered` | Slots swapped. |
| `tamper-slot-duplicated` | *Forged*: the configured key's slot twice (same `alg`, `kid`), both valid. |
| `tamper-slot-count-zero` | `slotCount` 0. |
| `tamper-slot-count-nine` | *Forged*: `slotCount` 9, the configured key's slot plus eight more for other `kid`s, all valid. |
| `tamper-garbage-slot-configured-key` | The configured key's slot with a garbage `ek`. |
| `tamper-slot-from-other-envelope` | A valid slot for the same key copied from another envelope. |
| `tamper-commitment-two-headers-one-body` | *Forged* header under another DEK over this body and its `commit`: only the commitment check refuses it. |
| `tamper-local-salt-33-bytes` | *Forged* LOCAL `salt` of 33 bytes (`salt ‖ 00`, which HKDF maps to the same KWK). |
| `tamper-fields-unsorted` | *Forged* slot fields `salt`, `aaa` (not sorted). |
| `tamper-fields-duplicate` | *Forged* slot field `salt` twice. |
| `tamper-fields-unknown` | *Forged* slot fields `extra`, `salt` (unknown field). |

### `fails-at`

Each `fail` vector names the first check that refuses it in the Java implementation. The field
is informational: a conforming decoder must refuse the vector, but need not refuse it at the
same stage (for example, a decoder may check limits in another order). The Java tests do not
assert it, because the stage is not observable through the API.

| Value | Stage (§6.4 open order) |
|---|---|
| `container` | Container or text-form decoding (§6.1): magic, versions, forms, strict text form. |
| `parse` | The header grammar and its limits (§6.2), and `commit` and `hdrMac` lengths against the data cipher's hash, after the cipher allowlist. |
| `policy` | Configuration, at two points in the open order. First, the allowlist before any backend call (invariant 6): unconfigured or forbidden keys, ciphers that are not allowed, and a signer that is not configured, is forbidden, or whose configured scheme is not the header's `sigAlg` or does not give its `encSigLength`. Second, signature policy right after `commit`: an unsigned envelope under a key that requires signatures. |
| `fields` | The key algorithm's exact field set and lengths (§7.3), before any backend call. |
| `slot-unwrap` | The slot AEAD that unwraps the DEK. |
| `header-mac` | The header MAC. |
| `commit` | The key commitment. |
| `frames` | The frames (§6.5), and a signed body shorter than its trailer. |
| `signature` | The trailer, after the last frame: decryption, padding, and verification over the body hash. |
| `context` | Not used by any vector. A decoder that takes `ctxBytes` from its caller (as the Python decoder does) may refuse bytes that are not a canonical §6.3 encoding before anything else; the Java `Context` API cannot build such bytes. |

In `fail` vectors, signer private keys and `seal.*` settings are present only so the Java test
can build a valid configuration; a decoder can ignore them.

## Regenerating

The vectors are generated, never edited by hand. Every random input is derived from the
vector's name and every key from a fixed seed, so generation is deterministic:

```shell
./mvnw -pl bulla-core test -Dgroups=generate -DexcludedGroups=
```

The `generate` tag is excluded from normal builds. Regenerating must produce no diff unless
the vector set itself changed; a change to an existing `open` vector's bytes is a format change.
