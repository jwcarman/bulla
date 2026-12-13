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

**A fresh key-wrapping key for every wrap.** Seal, rewrap and reencrypt each get a new KWK
from the backend. The wrap key is also derived from values unique to the envelope, so even a
backend that wrongly repeats a KWK never repeats a (key, nonce) pair.

**Context is bound once, by core,** in a header MAC keyed from the data key. It is never
stored, and never sent to a backend, not even as a hash, so nobody can test guesses of it
without the data key.

**Key commitment.** The body is bound to exactly one data key; the commitment is checked in
constant time before any frame is decrypted.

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

**One generic error.** Every authentication or parse failure on open (tampering, wrong
context, wrong key, commitment, an unknown or forbidden key, cipher or signer, a bad or
missing required signature, malformed input) is the same `EnvelopeOpenException` with the
same message. Only a retryable `KeyServiceUnavailableException`, a `KeyUnusableException`
and a `BullaConfigurationException` are distinguishable. An algorithm the security
providers lack is a `BullaConfigurationException` naming it, at startup or, if it disappears
later, on open, and never reads as tampering. An add-on's report of one reaches you only
when its argument-free availability check confirms it, so an add-on that keeps its SPI's
retention contract (never keeping a call's envelope data beyond the call, as the
`DataCipher`, `KeyWrapper` and `SignatureScheme` Javadoc require) cannot produce one from an
envelope.

**No secrets in output.** Key material, plaintext and context values never appear in
`toString`, logs or exception messages.

**No automation launders data.** The library never signs, attests or rewraps data it has
not authenticated.

## Accepted limits

These are documented, deliberate limits of the design.

**Compromised readers.** A reader knows the data key and could write a different body under
a writer's signed header. Signatures stop outsiders and public-key holders, not a
compromised reader.

**Signatures don't name the recipient key.** A reader of one key can rewrap a signed envelope
onto another configured key in the same deployment. Deployments with several tenants or
trust domains should put a tenant or domain entry in the context.

**Former readers.** Anyone who ever held one envelope's data key (a reader whose access was
later revoked; rewrap keeps the data key) can reuse that envelope's genuine slots with a new
body and any context, because the context is bound by the data-key-keyed header MAC, not at
the KMS. That record was already exposed to them. Under `signatures: required` they can't
produce an envelope that opens. Binding the context at the KMS instead was rejected: it would
leak a guessable hash of the context into KMS audit logs.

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

**Streaming.** `opening()` releases plaintext frame by frame, and truncation is detected
only at the end. Don't act on partial output; use `openVerified` for anything that fits in
memory.

**Empty context.** `Context.none()` makes envelopes interchangeable between records.

## How it is verified

- **Test vectors**: fixed inputs to exact bytes for every cipher, key scheme, signed and
  unsigned, attached and detached, checked in and run in CI, published as the format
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
attestation (`bulla-<version>.intoto.jsonl`); provenance covers the jars only. To check a
jar:

```bash
gh attestation verify bulla-core-0.1.0.jar --repo jwcarman/bulla   # build provenance
gpg --verify bulla-core-0.1.0.jar.asc bulla-core-0.1.0.jar          # GPG signature
```

See [SECURITY.md](https://github.com/jwcarman/bulla/blob/main/SECURITY.md#verifying-a-release).

## Reporting a vulnerability

Report security issues privately, as described in
[SECURITY.md](https://github.com/jwcarman/bulla/blob/main/SECURITY.md).
