# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Changes to the envelope byte format are always called out separately, with the format
version they introduce.

## [Unreleased]

The 0.2.0 notes. The byte format is unchanged, but two key-wrapper ids are renamed (below): a
0.1.0 envelope whose only slots use them doesn't open under 0.2.0.

### Breaking changes

- **`allow.ciphers` is now an exact allowlist, and `forbid.ciphers` is removed.** Unset,
  every built-in cipher is allowed and no add-on is, as before. Set, exactly the listed ciphers
  seal and open, built-ins included, so a built-in added by a later release can't slip in.
  `seal.cipher` must be one of them: naming an add-on there no longer allows it.
  `BullaBuilder.forbidCipher` and `ConfigurationSummary.Restrictions.forbidCiphers` are gone, and
  a configuration that still sets `bulla.forbid.ciphers`, from any property source (environment
  variables and system properties included), fails startup naming the replacement.
  Migration: replace `forbid.ciphers: [X]` with an `allow.ciphers` list of every cipher you
  still need, `seal.cipher` included.
- **Every key-service id now names its cipher.** `AWS-KMS-SHA256` is now
  `AWS-KMS-AES-256-GCM-SHA256`, and `OPENBAO-TRANSIT-SHA256` is split into
  `OPENBAO-AES-256-GCM-SHA256` (an `aes256-gcm96` key) and `OPENBAO-CHACHA20-POLY1305-SHA256`
  (a `chacha20-poly1305` key). The old ids are gone, with no alias. The id is in every slot and
  bound into it, so slots written under an old id don't open under 0.2.0: before upgrading,
  `rewrap` such envelopes under 0.1.0 onto a key whose id 0.2.0 keeps (`LOCAL-HKDF-SHA256`,
  `ML-KEM-*`), then rewrap them onto the new id after. The rule: an id names the step
  distinctive to its key type, plus the declared hash; a key service that wraps the key itself
  has its cipher named; Bulla's own AES-256-GCM slot wrap is never repeated, and custody is
  never in an id. `KeyAlgs.AWS_KMS_SHA256` and `KeyAlgs.OPENBAO_TRANSIT_SHA256` are replaced by
  `AWS_KMS_AES_256_GCM_SHA256`, `OPENBAO_AES_256_GCM_SHA256` and
  `OPENBAO_CHACHA20_POLY1305_SHA256`.
- **Key-wrapper classes have one nested class per id.** `new AwsKmsKeyWrapper(...)` is now
  `new AwsKmsKeyWrapper.Sha256(...)` or `.Sha384(...)`, and `new OpenBaoTransitKeyWrapper(...)`
  is `OpenBaoTransitKeyWrapper.Aes256GcmSha256`, `.Aes256GcmSha384` or `.ChaCha20Poly1305Sha256`
  (the new GCP, Azure and PKCS#11 wrappers follow the same pattern). A Spring bean that replaces
  a default must be of the nested type.
- **OpenBao startup reads the Transit key.** It needs `read` on `<mount>/keys/<key>`, and
  refuses a key whose type is not the one the id names (so `aes128-gcm96` and
  `xchacha20-poly1305` keys are refused), a derived key and a convergent key. A sealed or
  unreachable OpenBao still doesn't stop startup, though an address that doesn't answer delays
  it by up to the connect timeout per key; the check then runs before the key's first call. A
  custom `HttpTransport` now also receives this `GET`, with an empty body.

### Added

- **CNSA 2.0 SHA-384 suites in `bulla-core`**, built on the JDK alone, with no format change:
  - `AES-256-GCM-SHA384` (`Ciphers.AES_256_GCM_SHA384`): AES-256-GCM with every data-layer
    derivation, the header MAC, the commitment and the signature body hash on SHA-384, so
    `commit` and `hdrMac` are 48 bytes;
  - `ML-KEM-1024-SHA384` (`KeyAlgs.ML_KEM_1024_SHA384`): ML-KEM-1024 with its key-wrapping key
    derived by HKDF-SHA384 over `SHA-384(ekRaw)`, and SHA-384 as the slot hash;
  - `LOCAL-HKDF-SHA384` (`KeyAlgs.LOCAL_HKDF_SHA384`): the local master-key suite on
    HKDF-SHA384, with SHA-384 as the slot hash.
- `KeyConfig.local(name, alg, kid, secret)`, which takes the suite; `local(name, kid, secret)`
  still means `LOCAL-HKDF-SHA256`.
- **ML-KEM and ML-DSA private keys held in AWS KMS** (`bulla-aws-kms`), with no new
  algorithm ids and no format change. An `ML-KEM-*` key with `private-key-ref: <KMS key ARN>`
  in place of `private-key` makes ordinary ML-KEM slots and opens them with KMS `Decapsulate`;
  writers seal with the exported public key and need no AWS credentials. An `ML-DSA-*` signer
  with `private-key-ref` signs with KMS `Sign` (`ML_DSA_SHAKE_256`, `EXTERNAL_MU`), and its
  signatures are ordinary ML-DSA, so verifiers need only the public key. Startup decapsulates
  or signs once to check each ARN against its public key. Live tests on
  `BULLA_AWS_MLKEM_ARN` and `BULLA_AWS_MLDSA_ARN`.
- The **`PrivateKeyHolder` SPI** behind it, in `bulla-core`: where a private key named by
  `private-key-ref` lives. `BullaBuilder.privateKeyHolder(...)`, `KeyConfig.mlKemHeld(...)`, and
  `SignerConfig.privateKeyRef()` (the five-argument constructor stays). Spring Boot binds
  `private-key-ref` on keys and signers and registers `PrivateKeyHolder` beans.
- **SHA-384 ids for every key service**, for the CNSA 2.0 profile: `AWS-KMS-AES-256-GCM-SHA384`,
  `GCP-KMS-AES-256-GCM-SHA384`, `AZURE-KV-AES-256-GCM-SHA384`, `OPENBAO-AES-256-GCM-SHA384` and
  `PKCS11-SP800-108-HMAC-SHA384`. Each calls its service as its `-SHA256` sibling does and
  changes only the declared suite hash (slot wrap, slot id and a 48-byte binding hash);
  `PKCS11-SP800-108-HMAC-SHA384` runs the SP 800-108 KDF with HMAC-SHA384 (`CKM_SHA384_HMAC`) and
  keeps the leftmost 256 bits. `allow`/`forbid` settings treat each id separately. No SHA-384 ids
  for X-Wing, HQC or ChaCha20-Poly1305. Live tests cover both ids on AWS, Cloud KMS and Key Vault,
  and Testcontainers OpenBao.
- **`bulla-gcp-kms`: Google Cloud KMS** (`GCP-KMS-AES-256-GCM-SHA256`), with no format change. A Cloud KMS
  symmetric key, named by its crypto key resource name, encrypts each slot's fresh 32-byte
  key-wrapping key with the envelope's binding hash as associated data; `Decrypt` finds the key
  version in the ciphertext, so rotation needs no configuration change. The module also holds
  ML-KEM-768/1024 keys (`Decapsulate`) and ML-DSA signing keys (`AsymmetricSign` with an
  externally computed mu) as `private-key-ref: <crypto key version name>`; a signing key must be
  a `PQ_SIGN_ML_DSA_*_EXTERNAL_MU` version, and a pure one is refused at startup naming the
  algorithm needed. Uses `google-cloud-kms` 2.108.0 over HTTP/JSON with Application Default
  Credentials, without the gRPC transport's runtime or Conscrypt, so TLS is the JDK's. Spring
  Boot contributes the wrapper and holder beans. In `bulla-bom`. Live tests on
  `BULLA_GCP_SYMMETRIC_KEY`, `BULLA_GCP_MLKEM_KEY_VERSION` and `BULLA_GCP_MLDSA_MU_KEY_VERSION`.
- **Held private keys for add-on key wrappers, and X-Wing keys held in Cloud KMS**, with no
  format change. `KeyRef.privateKeyHolder()` carries the `PrivateKeyHolder` core resolves once
  at startup for a key's `private-key-ref` (the four-argument constructor stays), and
  `PrivateKeyHolder.decapsulateHeld` and `checkHeld` give any wrapper the decapsulation and
  startup check the built-in ML-KEM wrappers use. `bulla-bouncycastle`'s
  `X-WING-DRAFT-11-SHA256` accepts `private-key-ref`, and `bulla-gcp-kms` holds Cloud KMS
  `KEM_XWING` key versions (public key in `XWING_RAW_BYTES`). AWS KMS has no X-Wing: its holder
  refuses a non-ML-KEM ciphertext, so an X-Wing key naming an AWS key ARN fails startup. Live
  test on `BULLA_GCP_XWING_KEY_VERSION`.
- **SLH-DSA signing keys held in Cloud KMS**, with no format change. An `SLH-DSA-SHA2-128s`
  signer (`bulla-bouncycastle`) with `private-key-ref: <crypto key version name>` signs with
  `AsymmetricSign` on a pure `PQ_SIGN_SLH_DSA_SHA2_128S` key version, sending the message as
  `data`; verifiers need only the public key. Cloud KMS takes at most 65,536 bytes of `data`, so
  an envelope whose encoded context is over about 64 KB can't be signed this way. Other SLH-DSA
  sets and the pre-hash key are refused at startup. Live tests on `BULLA_GCP_SLHDSA_KEY_VERSION`.
- **ML-DSA signing keys held in OpenBao Transit** (`bulla-openbao`), with no format change. An
  `ML-DSA-*` signer with `private-key-ref: openbao:<address>/<mount>/keys/<key>/versions/<n>`
  signs with Transit `sign` on an `mldsa-*` key (OpenBao 2.7), pinned to that key version; the
  signatures are ordinary pure ML-DSA. OpenBao has no ambient credentials, so `OpenBaoKeyHolder`
  is created with the server's settings (`address`, `namespace`, `auth` and its settings) and
  registered with `privateKeyHolder(...)` or as a Spring bean; it isn't discovered through
  `ServiceLoader`. Startup refuses a Transit key of another type. Tested against Testcontainers
  OpenBao 2.7.3 for all three parameter sets.
- **`bulla-azure-keyvault`: Azure Key Vault** (`AZURE-KV-AES-256-GCM-SHA256`, in place of the
  reserved `AZURE-KV-SHA256`: the id names the mechanism, since one Azure key allows several),
  with no format change. An AES-256 key in a Premium vault (`oct-HSM`) or a Managed HSM, named by
  its URL without a version, encrypts each slot's fresh 32-byte key-wrapping key with `A256GCM`
  and the envelope's binding hash as AAD; the slot keeps the key version, the HSM's IV, the tag
  and the ciphertext, so rotation needs no configuration change. Startup checks only the URL and
  never calls Key Vault. A disabled key (403 `KeyDisabled`) is `KeyUnusableException`, never
  tampering. Uses `azure-security-keyvault-keys` 4.13.2 and `azure-identity` 1.19.1 with
  `DefaultAzureCredential`, over the JDK's HTTP client in place of Netty, with the SDK's local
  cryptography off; needs only `Key Vault Crypto User`. Spring Boot contributes the wrapper bean.
  In `bulla-bom`. Live tests on `BULLA_AZURE_KEY`, `BULLA_AZURE_OLD_VERSION` and
  `BULLA_AZURE_DISABLED_KEY`.
- Test vectors `aes256gcmsha384-mlkem1024sha384-signed-attached` (all SHA-384, signed by
  ML-DSA-87), `aes256gcm-mlkem1024sha384-unsigned-attached` (a SHA-384 slot under a SHA-256
  data suite) and `aes256gcmsha384-localsha384-unsigned-attached` (all SHA-384, local key).
- The Python decoder and reference sealer (`tools/bulla-py`) open and reproduce the SHA-384
  suites and their vectors. It does not open the `bulla-bouncycastle` algorithms, which
  `cryptography` lacks; those vectors are skipped, and its README lists the gaps.
- The [CNSA 2.0 profile](docs/cnsa.md): `AES-256-GCM-SHA384` + `ML-KEM-1024-SHA384` +
  `ML-DSA-87`, with configuration and migration.
- **`bulla-bouncycastle`**, a new module for algorithms the JDK lacks, on Bouncy Castle's
  lightweight API (`bcprov-jdk18on` 1.87). It never registers a JCE provider, and it is in
  `bulla-bom`. A [page](docs/bouncycastle.md) says when to choose each algorithm. It adds no data
  ciphers: Bulla never reuses a nonce under a key, so they would add no security.
- **SLH-DSA signatures (FIPS 205)** in `bulla-bouncycastle`: all 12 parameter sets,
  `SLH-DSA-SHA2-128s` ... `SLH-DSA-SHAKE-256f`, pure with the empty context and hedged signing,
  found through `ServiceLoader`. Keys are base64 in FIPS 205's raw encodings. Tested against
  NIST ACVP sigGen and sigVer vectors, with signatures of up to 49,856 bytes (`-256f`)
  streaming and detached.
- Test vector `aes256gcm-local-signed-slhdsa-sha2-128s-attached`, in
  `bulla-bouncycastle/src/test/resources/vectors/` (not reproducible: signing is hedged).
- **X-Wing hybrid key wrapper** in `bulla-bouncycastle`: `X-WING-DRAFT-11-SHA256`
  (`XWingKeyWrapper.ALG_ID`), ML-KEM-768 + X25519 on Bouncy Castle's X-Wing, pinned to
  draft-connolly-cfrg-xwing-kem-11, whose test vectors it passes. It works like ML-KEM: keys
  are the base64 1216-byte `public-key` and optional 32-byte `private-key` (the seed), a key
  without a private key is writer-only, and signatures are required by default. Each slot
  stores a 1120-byte `kemct`; the KWK is HKDF-SHA256 with ML-KEM's info layout under its own
  label. Test vector `aes256gcm-xwingdraft11-signed-attached`, beside the SLH-DSA one.
  **Provisional** while X-Wing is a draft: the bytes of `X-WING-DRAFT-11-SHA256` never change,
  so its envelopes always open. When the RFC is final, a new id is added: an alias if its bytes
  match, otherwise move with `rewrap`. The draft id keeps opening for a transition period and
  is removed only with notice.
- **HQC key wrappers** in `bulla-bouncycastle`: `HQC-128-20261012-SHA256`,
  `HQC-192-20261012-SHA256` and `HQC-256-20261012-SHA256` (`HqcKeyWrapper.Hqc128.ALG_ID` ...),
  NIST's code-based backup KEM on Bouncy Castle's HQC, pinned to the HQC team's specification of
  2026-10-12, whose known-answer tests it passes. They work like ML-KEM: keys are the base64
  `public-key` (2241 / 4514 / 7237 bytes) and optional 32-byte `private-key` (the seed), a key
  without a private key is writer-only, and signatures are required by default. Each slot
  stores a `kemct` (4433 / 8978 / 14421 bytes); the KWK is HKDF-SHA256 with ML-KEM's info
  layout under its own label. Test vector `aes256gcm-hqc192-20261012-signed-attached`, beside
  the others. **Provisional** until FIPS 207 is final: Bouncy Castle already broke HQC's byte
  format once on the way there, so the ids pin the specification's date, and FIPS 207 is
  expected to change the bytes again (as FIPS 203 did from Kyber), so expect a rewrap. The
  bytes of these ids never change, so their envelopes always open. When FIPS 207 is final, a
  new id is added: an alias if its bytes match, otherwise move with `rewrap`. The draft ids
  keep opening for a transition period and are removed only with notice.
- **`bulla-pkcs11`: keys held in an HSM through PKCS#11** (`PKCS11-SP800-108-HMAC-SHA256`,
  `KeyAlgs.PKCS11_SP800_108_HMAC_SHA256`), with no format change. A 256-bit HMAC key that never
  leaves the HSM derives each slot's key-wrapping key with the NIST SP 800-108 counter-mode KDF
  (HMAC-SHA256, one block), over a 32-byte random `salt` stored in the slot and the envelope's
  binding hash; core wraps the data key under it as for every backend. Settings `library`,
  `slot`, `key-label` and `pin` (a secret, never logged or shown), bound by Spring Boot as typed
  properties. Uses the JDK's own `SunPKCS11` through a private provider instance that is never
  registered globally, and has no dependencies beyond `bulla-core`. Tested against SoftHSM2.

### Changed

- A signer whose private key holder refuses it (`private-key-ref cannot sign with <alg>`) now
  carries the holder's reason as the cause, and a holder that can't reach its key service while
  the signer is made is reported as `private-key-ref could not be checked`.
- A signer whose `alg` is an SLH-DSA id (`SLH-DSA-SHA2-128s` ... `SLH-DSA-SHAKE-256f`) refuses
  startup with `alg <id> needs the module bulla-bouncycastle` when that module is not on the class
  path, instead of `alg <id> is unknown`. So does a key whose `alg` is `X-WING-DRAFT-11-SHA256`
  or an HQC id (`HQC-128-20261012-SHA256` ... `HQC-256-20261012-SHA256`).
- The key-service modules share one time budget: 10 seconds per attempt and 30 seconds per
  call, retries included, so a hung service fails within about 30 seconds and an open falls
  through to the next slot. Google Cloud KMS's default client now has these bounds (it had about
  60 seconds a call, and `Decapsulate` had none); Azure Key Vault retries once instead of 3 times
  (about 21 seconds, from 46); OpenBao now retries once, after 250 milliseconds, on 429, 5xx and
  network or timeout errors (logins too), with a 10-second deadline per request instead of 30.
  AWS KMS already had these bounds.

## [0.1.0] - 2026-12-13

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
  signatures is `rewrap(attest(...))`. When the key that opened a signed envelope requires
  signatures and a sealing key does not, `rewrap` verifies the signature over the body first,
  and the header-only `rewrapHeader` refuses, so a public-key holder's forgery cannot be moved
  onto a key that accepts unsigned envelopes. Keep a key's signature policy the same in every
  service that uses it.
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
  no I/O). At startup Bulla checks, once each, the format's own AES-256-GCM (slot wrap and
  signature box) and SHA-256 (fingerprints and audit digests), every enabled cipher that is not forbidden, and the alg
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
- **Limits:** headers up to 512 KiB, slot field values up to 65535 bytes, up to 8 slots,
  frames of 4 KiB to 4 MiB, signatures up to 65517 bytes; each is checked before anything is
  allocated. Forbid-list entries must look like an algorithm id, and an id in the wrong list
  or differing from a known one only in case refuses startup. An algorithm missing from the
  security providers is a `BullaConfigurationException` naming it, never the generic
  tampering error.

[Unreleased]: https://github.com/jwcarman/bulla/compare/0.1.0...HEAD
[0.1.0]: https://github.com/jwcarman/bulla/releases/tag/0.1.0
