# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Changes to the envelope byte format are always called out separately, with the format
version they introduce.

## [Unreleased]

### Added

The first release. The byte format is frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1,
readable forever), pinned by the published test vectors; the Java API may change in 0.x minor
releases until 1.0. The design and the code have not been independently audited.

- **Core format and API** (`bulla-core`, no dependencies beyond the JDK): self-describing
  envelopes with AES-256-GCM-SHA256 or ChaCha20-Poly1305-SHA256 data in 64 KiB frames (any valid frame size
  opens), a fresh data key per value, key commitment, context binding through one header MAC, up to 8 key slots per envelope, and
  one generic `EnvelopeOpenException` for every failed check. `Bulla.builder()`, `KeyConfig`,
  `SignerConfig`, allow and forbid lists (`forbid.keys`, `forbid.algs`, `forbid.ciphers`; a
  signer is retired by removing its entry), `decrypt-only` keys and stale reporting on open.
  `KeyConfig.local`, `KeyConfig.mlKem` and `KeyConfig.mlKemWriterOnly` build the common keys
  in one line (`withState`, `withSignatures` adjust them), and `KeyAlgs` holds the key
  algorithm ids beside `Ciphers` and `SignatureSchemes`.
- **Suites named by id, hash included, in both layers:** a data cipher declares the data
  layer's hash (`DataCipher.hash()`, a `SuiteHash`), used for every derivation from the data
  key, the header MAC and the signature's body hash; it sets the length of the header's
  `commit` and `hdrMac` (32 bytes for SHA-256, 48 for SHA-384), and an envelope whose fields
  are any other length does not open. A key wrapper declares its slot suite's hash
  (`KeyWrapper.hash()`), used for the slot's wrap derivation and the bind hash sent to the
  key service. Every id ends in the hash it declares: `AES-256-GCM-SHA256`,
  `ChaCha20-Poly1305-SHA256`, `LOCAL-HKDF-SHA256`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`,
  `AWS-KMS-SHA256` and `OPENBAO-TRANSIT-SHA256`. A CNSA 2.0 suite, planned for 0.2.0, is a
  new slot id and a new cipher id, never a new format version; the key layer moves to it by
  rewrap alone. The spec lists what format v1 fixes (§6.7).
- **Keys:** local keys (`LOCAL-HKDF-SHA256`) and ML-KEM-768/1024 (`ML-KEM-768-SHA256`,
  `ML-KEM-1024-SHA256`, named for the HKDF-SHA256 that derives the key-wrapping key),
  including writer-only keys.
- **Writer signatures:** ML-DSA-44/65/87 over the header and every frame of the body,
  sign-then-encrypt in a trailer after the final frame, kept valid across rewraps, with
  per-key signature policy (required by default for ML-KEM).
- **Streaming:** framed `sealing()` and `opening()` with truncation detection, and
  `openVerified()` for a fully verified buffered read, which returns an `Opened` as `open`
  does. `sealing()` returns a
  `SealingStream`: only its `finish()` writes the final frame and any writer signature.
  Closing it without `finish()` (for example when the value's source throws inside
  try-with-resources) abandons the envelope, so an aborted write never leaves a truncated
  envelope that opens, attached or detached, and is never signed. A failed write, flush or
  finish wipes the held plaintext and the keys at once. An opening stream drops its held
  plaintext on any terminal failure, and its `available()` is 0 once it is closed or has
  failed.
- **Detached and text forms:** header and body stored apart (`sealDetached`,
  `sealingDetached`, `openDetached`, `openingDetached`, `rewrapHeader`), the `bulla1.` text
  form, and `Envelope.header()` to inspect an envelope without keys (names, slot field and signature
  byte lengths; never values; unauthenticated until opened).
- **Maintenance operations:** `rewrap` (data untouched), `recontext`, `reencrypt`, `resign`
  and `attest`. `rewrap`, `rewrapHeader` and `reencrypt` take `RewrapOption` flags
  (`DROP_FOREIGN`, `VERIFY_BODY`) as varargs. Moving unsigned data onto a key that requires
  signatures is `rewrap(attest(...))`.
- **Open-only mode:** `BullaBuilder.openOnly()` and `bulla.open-only: true` configure a
  service that opens envelopes and never seals one, such as an ML-KEM reader holding only
  its writer's ML-DSA public key. No seal setting may be set, no key need be `active`,
  signers need only public keys, and a writer-only key is refused. Every operation that
  produces an envelope, and `Opened.staleness()`, throws `IllegalStateException`.
- **Startup summary:** every successful build logs one `INFO` record on the
  `org.jwcarman.bulla.config` logger with the mode, cipher, each key's role, alg and `kid`,
  public-key fingerprints, signers, forbid lists and non-secret backend details, through the
  new `KeyWrapper.describe` hook, whose default is empty, so a backend that doesn't override
  it never shows its key ids (the built-in backends show the `kid`). It never shows a
  secret, a hash of one, a full ARN or an account id. Names, `sid`s, the deployment and each
  description are quoted, and a description keeps at most 256 code points. Raise the logger's
  level to silence it.
  `KeyWrapper.canOpen(KeyRef)` lets a wrapper mark a writer-only key.
- **Configuration summary model:** `Bulla.configurationSummary()` returns the same redacted
  summary as a `ConfigurationSummary` record (header, keys, signers, restrictions), computed
  once and shared. It holds raw strings; the log escapes and quotes them, and JSON does its
  own escaping. The log is rendered from it, so no view can show what another redacts.
  `KeyWrapper.describe` must be cheap, thread-safe and free of I/O; when it throws, startup
  logs one warning naming the key.
- **Actuator endpoint:** `bulla-autoconfigure` adds a read-only `bulla` actuator endpoint
  that serves the configuration summary as JSON. Its default access is `none`: it needs
  `management.endpoint.bulla.access=read-only` and `bulla` in
  `management.endpoints.web.exposure.include`. Actuator is an optional dependency of
  `bulla-autoconfigure`, and the starter never brings it, so an application without it is
  unaffected. Keep it on the management port or behind Spring Security. The example application turns it on in
  its `demo` profile only.
- **Pluggable algorithms:** the `KeyWrapper`, `DataCipher` and `SignatureScheme` SPIs, by
  `ServiceLoader` or on the builder; add-on ciphers are used only once allowed. A key
  wrapper declares its own capabilities (`sealsWithPublicKey()`, `allowsEquivalents()`), so
  an add-on KEM gets the same `required` signature default and startup warning as ML-KEM.
  Each SPI has a retention contract: an implementation never keeps a call's arguments
  beyond the call, though caches of configuration or of the key service's own state are
  allowed.
  `DataCipher` and `SignatureScheme` are provisional until 0.2.0; `KeyWrapper` is stable.
- **Algorithm availability check:** `DataCipher`, `KeyWrapper` and `SignatureScheme` gain a
  default `checkAvailable()`, which looks the algorithm up and nothing else (no key material,
  no I/O). At startup Bulla checks, once each, the format's own algorithms (HKDF-SHA256,
  HMAC-SHA256, SHA-256, AES-256-GCM), every enabled cipher that is not forbidden, and the alg
  of every configured key and the scheme of every configured signer, forbidden or not. A
  missing one refuses startup with a `BullaConfigurationException` naming it and the fix:
  add the cipher to `forbid.ciphers`, or remove the keys or signers that use the alg. A
  security provider without ChaCha20-Poly1305 (BC-FIPS in approved mode, for one) therefore
  needs `forbid.ciphers: ChaCha20-Poly1305-SHA256`; on a standard JDK nothing changes.
  `BullaConfigurationException` gains a constructor that keeps a cause.
- **AWS KMS** (`bulla-aws-kms`): any number of keys, multi-Region equivalents, `call-as`
  aliases, encryption-context binding.
- **OpenBao Transit** (`bulla-openbao`): token, AppRole and Kubernetes auth, associated-data
  binding.
- **Spring Boot** (`bulla-autoconfigure`, `bulla-spring-boot-starter`): `bulla.*`
  properties bound into one `Bulla` bean, backends on the classpath, failure analysis for
  misspelled properties, audit logging. `bulla-bom` for version alignment.
- **A runnable Spring Boot example** (`examples/spring-boot`, never
  published): access tokens sealed in a database column and bound to their row, key, cipher
  and signer rotation driven by the staleness report, and two OpenBao profiles on a Docker
  Compose dev server: Transit as a key service, and KV as a secrets manager through Spring
  Cloud Vault. No profile has a key in its configuration. Both OpenBao profiles are tested end
  to end against a real OpenBao with Testcontainers.
  With no profile chosen it runs a zero-setup demo: a local key, an ML-KEM-768 key pair and
  an ML-DSA-65 signer generated in memory at startup, a "Try it in 60 seconds" walkthrough
  (envelope inspection, context binding, tampering, restart), and an explorer page that
  draws each envelope's header, slots, signature and frames. The production-shaped
  configuration is the explicit `env` profile.
- **A post-quantum intake example** (`examples/pq-intake`, never published): a write-only
  intake that seals submissions to an ML-KEM-768 public key and signs them with ML-DSA-65,
  and cannot open any of them, and an open-only reader that requires signatures and opens
  only what the intake signed. Each loads its keys from its own OpenBao KV secret through
  Spring Cloud Vault, with a token that can read nothing else. Tested end to end against a
  real OpenBao with Testcontainers, forgers included.
- **Where secrets live** (`docs/secrets.md`): keeping secrets and private keys out of
  configuration with Spring Cloud Vault (OpenBao or Vault KV), Spring Cloud AWS, `configtree:`
  mounted secrets or environment variables, with tested examples. No documentation example
  holds key material any more.
- `OpenBaoLiveTest` runs in every build against an OpenBao container (Testcontainers, test
  scope only), instead of only when `BULLA_OPENBAO_LIVE` is set; `BAO_ADDR` still points it
  at a server of your own. The build now needs Docker.
- **Test vectors** for every cipher, key scheme and form, signed and unsigned, with tamper
  vectors, published as the format contract.
- **An independent Python decoder** (`tools/bulla-py`) that opens every vector from the
  specification alone.
- **Fuzzing** of the parsers and open paths with Jazzer and ClusterFuzzLite.

### Security

- **`rewrap` no longer moves a public-key holder's forgery onto a key that accepts unsigned
  envelopes.** A holder of only an ML-KEM public key could seal a value with a fake signature
  naming a trusted signer. A rewrap carried the signature over unverified, so the service
  wrapped the forger's data key for its own `signatures: optional` key (local or KMS); the
  forger could then strip the signature, recompute the header MAC and have the value open as
  `Unsigned`. Now, when the key that opened a signed envelope requires signatures and a
  sealing key does not, `rewrap` and the `rewrapHeader` that takes the body verify the
  signature over the body first, and a forgery fails with the generic error. The header-only
  `rewrapHeader` refuses that case with `IllegalStateException`. No format change.

### Changed

- **Format change before the freeze: `commit` and `hdrMac` are length-prefixed** (`bytes8`,
  one length byte), so the header parses without knowing the suite. The prefix is part of the
  data section, and so of the slot ids, `dataAAD` and the signature input. Every vector is
  regenerated.
- **Format change before the freeze (`headerVersion` 1 / `dataVersion` 1, redefined): the
  writer signature now covers the body.** It used to cover the header's data section and the
  context but not the frames, so anyone who could open an envelope (every reader, and every
  former reader) could write a new body under a writer's signed header and have it open as
  signed by that writer. The signature input now ends with `bodyHash`, a SHA-256 of every
  frame exactly as stored (ciphertext and tag), and the encrypted signature moved out of the
  header into a trailer after the final frame: `u16 sigLength ‖ sig`, zero-padded to the
  scheme's `maxSignatureLength`, then sealed as before. The header keeps `sigAlg`, `sid` and
  `sigSalt` and now carries `u16 encSigLength` (`2 + maxSignatureLength + 16`), which the
  allowlist checks before any backend call. A `SignatureScheme`'s `maxSignatureLength` is now
  at most 65517 bytes (was 65519). Signed envelopes sealed before this change do not open;
  unsigned ones are byte-identical. Every vector is regenerated, with new trailer and reader
  forgery vectors, and the Python decoder verifies the trailer independently.
  - Streaming: `opening()` holds back the final frame, and the end of the stream, until the
    signature verifies; a single-frame signed value is fully verified before any byte is
    released. Earlier frames are still released as they authenticate, now also under
    `signatures: required` to a holder of only the public key; `open` and `openVerified` are
    unaffected. `sealing()` signs on `SealingStream.finish()`.
  - `rewrap` stays header-only and carries the signature over without verifying it;
    `RewrapOption.VERIFY_BODY` verifies it. `resign` and the re-context of a signed envelope
    now read the body and refuse one the old signature does not cover; `reencrypt` and
    `attest` keep the frames and sign over them.
  - The accepted limits shrink to forwarding (a reader can rewrap the writer's exact content
    onto another configured key) and replay.

- An algorithm missing from the security providers is now a `BullaConfigurationException`
  naming it, on open as at startup, never the generic `EnvelopeOpenException` that reports
  tampering (found by a BC-FIPS spike: a provider without ChaCha20-Poly1305 used to make
  every ChaCha20 envelope look forged). A real authentication failure is still the generic
  error. An add-on's `BullaConfigurationException` on open reaches the caller only when its
  argument-free `checkAvailable()` confirms it (so an add-on that keeps its SPI's retention
  contract cannot make an envelope produce one); otherwise it is still the generic error. A
  stream from `opening()` that hits one rethrows it on every later read.
- `bulla.forbid.algs` and `bulla.forbid.ciphers` entries (`forbidAlg`, `forbidCipher`) must
  have the form of an algorithm id, 1 to 64 characters of `[A-Za-z0-9._+-]`; startup refuses
  any other entry without showing it. Such an entry could never match, so it forbade nothing,
  and a pasted ARN would have reached the startup summary.
- Specification clarified, no format change: a signed envelope whose signer is not
  configured, is forbidden, or whose configured scheme is not the header's `sigAlg` is refused
  before any backend call (invariant 6, §6.4), except by the attest-open of `attest`. The
  core now does this; it used to look the signer up only after the header MAC.
  `attest` verifies the existing signature of a trusted signer before replacing
  it, and refuses with the generic error one whose header `sigAlg` or `encSigLength` is not
  that signer's configured scheme, instead of dropping it unread as a retired signer's.
  Also spelled out: the header limit is the container's `bytes32` header length.
- Format limit raised before the freeze: a slot field value may now be up to 65535 bytes,
  the `bytes16` maximum (it was 16 KiB), so a planned FrodoKEM key wrapper can store a
  FrodoKEM-1344 ciphertext (21,696 bytes) in one field. No envelope that opened before is
  refused now; every published `open` vector is byte-identical, and the new
  `limit-large-field` vector pins the limit.
- Format limit raised before the freeze: a header may now be up to 512 KiB (524288 bytes;
  it was 128 KiB). The declared length is still checked before anything is allocated, and
  `encode` refuses a larger header. No envelope that opened before is refused now, and no
  vector changes.
- Specification clarified, no format change: §6 now names the two inputs that are not
  length-prefixed (`headerBytesBeforeMac` in the header MAC, and the data section's bytes in
  `slotId`, `dataAAD` and `sigInput`) and why that is safe.
- Forbid lists no longer fail open on a typo: a data cipher id under `forbid.algs`, a key or
  signature id under `forbid.ciphers`, or an id that differs from a known one only in case is
  refused at startup, naming the setting and the id. Unknown ids are still allowed.
