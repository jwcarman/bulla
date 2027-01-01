# Security Model and Limits

!!! warning "Not reviewed yet"
    Bulla is pre-1.0, and the design has not yet had the outside cryptographic review
    planned before 1.0. Weigh that before protecting data that matters.

Doing envelope encryption by hand is a minefield. Each of these came up while designing
Bulla, and the library owns all of them so applications don't: binding context so that it
breaks rewrap; GCM nonce limits; AES-KW that can't carry associated data; trusting a KMS
ciphertext blob for metadata; a read cache that skips the context check; truncated streams;
non-key-committing AEADs ("invisible salamanders"); signatures that break on every rewrap;
re-signing that launders forgeries; patient ids leaking into KMS audit logs.

## Guarantees

**One data key per value.** No API seals with a supplied or reused data key.

**A fresh key-wrapping key for every wrap.** Seal, rewrap and re-encrypt each get a new KWK
from the backend. The wrap key is also derived from values unique to the envelope, so even a
backend that wrongly repeats a KWK never repeats a (key, nonce) pair across envelopes. It can
repeat one when the same envelope is rewrapped to the same key; both wraps then encrypt the same
data key, and a slot forged from them is refused by the header MAC.

**Context is bound once, by core,** in a header MAC keyed from the data key. It is never
stored, and never sent to a backend, not even as a hash, so nobody can test guesses of it
without the data key.

**Key commitment.** A header names exactly one data key; the commitment is checked in
constant time before any frame is decrypted. A body stored apart from its header does not say
which header it belongs to: see [One body, two headers](#accepted-limits).

**A writer signature covers the body.** A signed envelope's signature covers its header data,
its context, its deployment and a hash of every encrypted frame as stored. A reader knows the
data key and could write a different body, but any changed byte makes the envelope fail to
open as signed. The signature is checked after the last frame, and nothing from the final
frame is released before it verifies.

**Every header byte is authenticated** by the header MAC, verified right after the data key
is unwrapped and before anything else in the header is trusted. Each slot's AEAD also binds
that slot to the data section, so the slot used to open is checked before the data key is
trusted at all.

**Only configured keys and signers are used.** A header naming anything else is refused
before any backend call, and backends are always called with the configured key identifier,
never header text.

**Decisions use recovered values.** Stale status, the reported key and key version, and any
automation use what was authenticated on open, never header values.

**Truncation and reordering are detected.** Frames carry their number and a last-frame flag
in the nonce; every plaintext has exactly one valid encoding.

**One generic error.** Every authentication failure on open (tampering, wrong context, wrong
key, commitment, an unknown or forbidden key or signer, a cipher that is not allowed, a bad or
missing required signature, truncation) is the same `RefusedException` with the same message.
Parsing, which needs no keys, says what was wrong (malformed input, or a body where a header was
expected), since that reveals nothing secret. Only a retryable
`KeyServiceUnavailableException`, a `KeyUnusableException`, a `ConfigurationException` and
`RejectedWriterException` are distinguishable. The last is thrown only after the value
authenticated in full, header, every frame and the signature, and names its verified writer,
which the caller is entitled to know. An algorithm the security
providers lack is a `ConfigurationException` naming it, at startup or, if it disappears
later, on open, and never reads as tampering. An add-on's report of one reaches you only
when its argument-free availability check confirms it, so an add-on that keeps its SPI's
retention contract (never keeping a call's envelope data beyond the call, as the
`DataCipher`, `KeyWrapper` and `SignatureScheme` Javadoc require) cannot produce one from an
envelope.

**No secrets in output.** Key material, plaintext and context values never appear in
`toString`, logs or exception messages. A `KeyUnusableException` carries the key service's
own exception as its cause; what that says is up to the key service.

**Each algorithm id names its whole suite, hash included.** A slot's algorithm id names
the key layer's suite: its KDF, and the hash its wrapper declares for the slot's wrap and the
bind hash sent to the key service. The data cipher id names the data layer's: the hash its
cipher declares for every derivation from the data key, the header MAC and the signature's
body hash. Every built-in id ends in `-SHA256` or `-SHA384`, the hash it declares. The header's `commit`
and `hdrMac` must be exactly the data hash's length, or the envelope does not open.
Configuration chooses only ids (the data cipher, each key's algorithm, each signer's scheme),
never a hash or KDF on its own. So a CNSA 2.0 suite is a new slot id and a new cipher id,
never a new format version, and the key layer moves to it by rewrap alone
(see the [CNSA 2.0 profile](cnsa.md)).

What format v1 does fix ([spec §6.7](format/spec.md#67-fixed-in-format-v1)):

- the containers and every encoding, and the labels;
- the data framing and frame nonces;
- the 32-byte data key and key-wrapping key;
- AES-256-GCM for the slot wrap and for the signature box;
- the format limits.

**No automation launders data.** The library never signs or endorses data it has not
authenticated, header and body, and never re-signs a value as anyone but its writer. A refresh
verifies the whole body and its signature before it answers, and re-signs only with the identity
that owns the writer's key; a rewrap carries an existing signature over unchanged and never
creates one. A header refreshed without its body carries the signature over unverified, except
when the key that opened it requires signatures and a sealing key does not: then every refresh
but the in-memory one (`refreshHeader`, `refreshBody` and the streamed `refresh`, which write the
new header before they reach the signature) reports `NeedsInMemoryRefresh`, because otherwise
anyone who can make a slot for the first key (any holder of an ML-KEM public
key) could fake a signature, have it moved onto the second key, strip it, and open the result
as unsigned. A forged body that is carried over in any other case still fails under a key that
requires signatures. It would open as unsigned wherever the same key is configured as optional,
so keep a key's signature policy the same in every service that uses it, and refresh headers
stored apart with their bodies before relaxing a key from required to optional. `endorse`, which
is operator-run, verifies an existing signature over the body before it replaces it when its
signer is configured and its algorithm not forbidden, so a reader's re-bodied forgery under a
trusted writer is refused, not re-signed. The one gap is by design: a value signed by a retired
signing key (unknown here, or of a forbidden algorithm) has its signature dropped unread, so the
operator who endorses it does so unchecked.

## Accepted limits

These are documented, deliberate limits of the design.

**Forwarding.** A signature doesn't name the recipient key. A reader of one key can rewrap
the writer's exact envelope, unchanged, onto another configured key in the same deployment,
and it opens there as signed by the writer, as in CMS and in OpenPGP before RFC 9580. Any change to the body,
the context or the deployment makes it fail. Deployments with several tenants or trust
domains should put a tenant or domain entry in the context.

**Former readers.** Anyone who ever held one envelope's data key (a reader whose access was
later revoked; rewrap keeps the data key) can reuse that envelope's genuine slots with a new
body and any context, because the context is bound by the data-key-keyed header MAC, not at
the KMS. That record was already exposed to them. Without a signing key they can't make it
open as signed: under `signatures: required` it does not open, and under `signatures:
optional` it opens as unsigned. Binding the context at the KMS instead was rejected: it would
leak a guessable hash of the context into KMS audit logs.

**One body, two headers.** Whoever seals a value can build one body that opens as different
plaintexts under two headers with different data keys, because the data ciphers don't commit to
their key. Nobody can do this to an envelope that holds its own header, and an outsider can't do it
to a value someone else sealed. If you store bodies apart, don't treat a body, or a hash or
signature of it alone, as identifying a plaintext: cover the header's data section as well.

**Rollback.** An attacker with write access can replace a record's envelope with an older
genuine envelope for the same context. Applications that need freshness put a version in the
context.

**Header-only inventory can be misled.** A header read without keys is authenticated only
on open, so anyone who can edit stored headers can mislead a key-less scan.

**Noisy failures.** An attacker with write access can name configured keys in a header and
cause `KeyUnusable` or unavailable failures for them, but never a decrypt under an
unconfigured key.

**Timing.** Failures before and after a KMS round trip can be told apart by timing, even
though the error is the same.

**Streaming.** A streamed `open` hands plaintext to your lambda frame by frame, each frame
authenticated first. Truncation, and the writer signature, are checked only at the end: every
frame can reach the lambda before then, even under `signatures: required` from someone who holds
only the public key. `open` returns only after both checks pass; if it throws, discard what the
lambda produced. The same holds for what a streamed `refresh` or `endorse` wrote to its output.
Open anything that fits in memory with the in-memory `open`, which verifies everything before it
decodes.

**Empty context.** `Context.none()` makes envelopes interchangeable between records.

## How it is verified

- **Test vectors**: fixed inputs to exact bytes for every cipher, key scheme, signed and
  unsigned, whole envelopes and headers and bodies stored apart, checked in and run in CI, published as the format
  contract.
- **Tamper tests**: every header byte and every frame manipulation expects the identical
  generic exception.
- **An independent decoder**: a small Python implementation, written from the spec alone,
  must open every test vector. Any disagreement is a spec bug.
- **Fuzzing** of the parser and open paths (Jazzer) in CI.
- **An outside cryptographic review** of the byte-level spec before 1.0.

## Verifying a release

Releases are built only from `main` by a GitHub Actions workflow whose actions are pinned
by commit SHA. Each artifact on Maven Central, jars and poms alike, is GPG-signed. Each
GitHub release carries the jars, their `.asc` signatures and a SLSA build provenance
attestation (`bulla-<version>.intoto.jsonl`); provenance covers the jars only. Each module's
CycloneDX SBOM, `<module>-<version>-cyclonedx.json`, is on Maven Central next to its jar and on
the GitHub release. To check a jar:

```bash
gh attestation verify bulla-core-0.3.3.jar --repo jwcarman/bulla   # build provenance
gpg --verify bulla-core-0.3.3.jar.asc bulla-core-0.3.3.jar          # GPG signature
```

See [SECURITY.md](https://github.com/jwcarman/bulla/blob/main/SECURITY.md#verifying-a-release).

## Reporting a vulnerability

Report security issues privately, as described in
[SECURITY.md](https://github.com/jwcarman/bulla/blob/main/SECURITY.md).
