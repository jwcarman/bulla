# Bulla: envelope encryption you can change — design

> **Bulla** (`org.jwcarman.bulla`), named for the Mesopotamian clay envelope (c. 3500 BC):
> tokens sealed inside a clay ball, marked on the outside with what was inside — the first
> self-describing envelope. The format's constants (magic, text prefix, labels, KMS context
> key) use the name; they are protocol constants and never change for a released version,
> even if the library were ever renamed.
> Date: 2026-12-12. Status: draft r2 (Fable review applied), awaiting approval.

## 1. Intent

A crypto-agility "easy button" for James and the people who use his libraries.

Applications encrypt sensitive values (a health record, an access token, a scanned
document) and store them anywhere: a database column, an object store, a file. Over the
life of that data the cryptography around it will change. Algorithms get deprecated or
broken (post-quantum migration is the current example), keys get rotated or compromised,
organizations move between key management services. The library makes each of those a
**configuration change**, never a code change, and makes the cheap ones (anything about
keys) **never require re-encrypting the data**.

It grows out of the ideas in James's talk demo `callibrity/crypto-agility` ("Crypto you can
change"): two-layer envelope encryption, a key-wrapping seam, a data-cipher seam, algorithm
identity stored with the data, rewrap without touching the data. The library is **written
fresh** (that repo is Callibrity's, Apache 2.0) and is James's own project.

### Why a library

Doing this by hand is a minefield. Every one of these came up while designing it: binding
context so that it breaks rewrap; GCM nonce limits; AES-KW that can't carry associated
data; trusting a KMS ciphertext blob for metadata; a read cache that skips the context
check; truncated streams; non-key-committing AEADs ("invisible salamanders"); signatures
that break on every rewrap; re-signing that launders forgeries; patient ids leaking into
KMS audit logs. The library owns all of them so applications don't.

## 2. Goals, non-goals, anti-goals

**Goals**
- Seal and open values of any size (in-memory bytes and streams) with one call.
- Every envelope describes itself: data cipher, key-wrapping scheme, key, key version,
  signer. Readable without keys; everything that matters is authenticated.
- Changing the key-wrapping scheme, key, key version or KMS is a **rewrap**: only the key
  layer changes; the data is never re-encrypted.
- Changing the data cipher is a re-encrypt, supported the same way.
- A policy in configuration says what new data uses, what old data may still use (and is
  flagged stale), and what is refused. Only configured keys and signers are ever used.
- One SPI (`KeyWrapper`). Backends are modules that activate by being on the classpath,
  via Spring Boot auto-configuration, or `ServiceLoader` without Spring.
- A dependency-free core (JDK 25 only).

**Non-goals (v1)**
- CBOM generation. Readable headers make inventory cheap; the library produces no reports.
- Searchable encryption (blind indexes may come later as an opt-in module).
- Parsing KMS ciphertext blobs.
- Creating, rotating or deleting keys in a KMS.
- General-purpose signing, TLS, password hashing, tokenization. (Envelopes carry an
  optional *writer signature*, §9.)
- A read cache of unwrapped keys (it would bypass KMS authorization, revocation and audit).
- JPA, GCP KMS, Azure Key Vault, Vault Transit, a bulk rewrap job: add-on modules after the
  core settles (§12). They use only the public API and SPI.
- Hybrid KEMs (X-Wing): the id is reserved; not in v1 (§7.3).

**Anti-goals** (failure even if it works)
- Third parties registering data ciphers. The list is closed; every id means one thing forever.
- Opening data under a forbidden or unconfigured key, scheme, cipher or signer.
- Changing the byte format without a version bump; ever losing the ability to read an
  envelope a released version wrote.
- Key material, plaintext or context values in `toString`, logs or exception messages.
- Error messages or exception types that reveal *which* authentication check failed.
- Library automation that signs, attests or rewraps data it has not authenticated.

## 3. Concepts

- **DEK (data key):** 32 random bytes generated for exactly one value. Encrypts that value
  (via derived keys, §6.3) and nothing else.
- **KWK (key-wrapping key):** 32 bytes, fresh for every envelope (and every re-context),
  supplied by a `KeyWrapper` backend. Core uses it to wrap the DEK, exactly once.
- **Data layer:** the value, framed and encrypted under keys derived from the DEK.
- **Key layer:** one or more *slots*; each slot holds a backend's protected KWK plus the DEK
  wrapped under that KWK by core. v1 permits exactly one slot.
- **Context:** caller-supplied `Map<String,String>` naming what the value belongs to
  (`table`, `id`, `patient`). Supplied on seal and on open. Bound by core. Never stored,
  never sent to a KMS in clear by default.
- **Policy:** current cipher, key and signer for new data; configured (accepted) keys,
  signers and ciphers for old data; forbidden ones.

## 4. Approaches considered

1. **Build on Google Tink.** Good AEAD, vetted streaming AEAD, `KmsEnvelopeAead`, keysets,
   KMS clients. Rejected as foundation: no rewrap (the KMS key is fixed by configuration),
   no readable per-value metadata, envelope and streaming are separate pieces, no policy or
   stale detection, protobuf and a format we don't control. Google also documents an
   envelope malleability issue with its KMS wrappers (not independently verified). Prior
   art for framing.
2. **AWS Encryption SDK.** Mature format, keyrings, multiple wrapped keys, framing, key
   commitment. Rejected: AWS-centric and heavy; vendor/KEM agility is not its goal. Prior
   art for commitment, framing and multi-slot.
3. **Extend codec-crypto.** Different purpose; AES-KW can't bind context. Rejected.
4. **A new dependency-free library (chosen).** JDK 25 has AES-GCM, ChaCha20-Poly1305,
   HKDF (`KDF`), ML-KEM (`KEM`), ML-DSA, SHA-2/3 (verified on JDK 25.0.5). We control the
   format, which is what must be permanent.

**Context binding** was redesigned after review. The first draft passed the caller context
to each backend (KMS encryption context, local AAD). Rejected because: AWS logs encryption
context in plaintext to CloudTrail and says it must not contain sensitive data (patient
ids would leak); asymmetric KMS keys and some vaults accept no context at all, so the SPI
contract was unimplementable; and binding differed per backend. Now **core binds the
context uniformly** when it wraps the DEK under a backend-supplied KWK (§5, §7).

## 5. Security structure

```
backend (KeyWrapper)                      core
--------------------                      ----
protects/derives KWK  ──KWK──▶  ek = AES-256-GCM(KWK, nonce=0, DEK, AAD = slotAAD)
                                 encKey  = HKDF(DEK, "enc"  ‖ enc)
                                 commit  = HKDF(DEK, "commit" ‖ enc)
                                 frames  = STREAM(encKey, noncePrefix, AAD = dataAAD)
                                 sig     = Sign(signer, sigInput)   (optional, §9)
```

Invariants (enforced by the API, tested):
1. **One DEK per value.** No API seals with a supplied or reused DEK.
2. **One use per KWK.** A KWK wraps exactly one DEK exactly once; hence the fixed zero
   nonce for `ek`. A re-context always gets a fresh KWK. A same-backend fast path
   (§7.4) moves the KWK but never re-encrypts under it.
3. **Context is bound once, by core**, in `slotAAD`. Backends never see it (they may
   receive a hash, §7.2).
4. **The body is bound to exactly one DEK** by `commit` (key commitment) and the frame tags.
   `commit` is checked in constant time before any frame is decrypted.
5. **`alg` and `kid` are bound implicitly**: editing them makes the backend recover a
   different (or no) KWK, so `ek` fails. They are deliberately *not* in `slotAAD`, so a
   same-KMS fast path can move the KWK without touching `ek`.
6. **`keyVersion` is advisory metadata only** (unauthenticated; inventory may be lied to by
   anyone who can edit headers; it never affects security decisions).
7. **Only configured keys and signers are used.** A header naming anything else is refused
   before any backend call. (With "anything not forbidden", an attacker with DB write could
   point an envelope at their own KMS key.)

## 6. Byte format (normative)

Everything in this section is the permanent format, frozen by published test vectors.
Encoding primitives: `u8`, `u16`, `u32` big-endian; `str8` / `str16` = `u8` / `u16` length + UTF-8 bytes;
`bytes16` = `u16` length + bytes; `bytes32` = `u32` length + bytes. Every variable-length
field is length-prefixed everywhere (headers, AAD, HKDF info, signature input).

**Labels** are ASCII `"bulla/v1/<purpose>"`, written as `str8`. The name is baked in
permanently.

### 6.1 Containers

```
Attached envelope:  magic(4) | version u8 = 1 | form u8 = 0 | header bytes32 | body
Detached header:    magic(4) | version u8 = 1 | form u8 = 1 | header bytes32
Detached body:      magic(4) | version u8 = 1 | form u8 = 2 | body
Text form:          "bulla1." + base64url-no-padding(any of the above)
```

`magic` = `0x89 'B' 'U' 'L'` (`89 42 55 4C`). The non-ASCII first byte (as in PNG) keeps
an envelope from being mistaken for text and detects 7-bit-stripping channels. Unknown version or form → refused.
**Every format addition is a version bump**; there is no extension area. Readers support
every version ever released.

### 6.2 Header

```
data section
  enc            str8            e.g. "AES-256-GCM"
  frameSize      u32             within [4 KiB, 4 MiB]; default 64 KiB
  noncePrefix    7 bytes         random per value
  commit         32 bytes
key section
  slotCount      u8              v1: must be 1
  slot:
    alg          str8            e.g. "AWS-KMS", "ML-KEM-768", "LOCAL-HKDF-SHA256"
    kid          str16 (u16 len) canonical key id
    keyVersion   str8            empty = absent; advisory (§5 inv. 6)
    fieldCount   u8              backend fields, sorted by name, unique
    field:       name str8, value bytes16
    ek           48 bytes        AES-256-GCM(KWK, nonce = 0^96, DEK, slotAAD), ciphertext ‖ tag
signature section
  present        u8              0 or 1
  if 1: sigAlg str8, sid str8, sig bytes16
```

Parser limits (refuse beyond): header ≤ 16 KiB; ≤ 16 fields per slot; field value ≤ 8 KiB;
`kid` ≤ 2 KiB; signature ≤ 8 KiB.

### 6.3 Derivations (HKDF-SHA256, no salt unless stated)

```
encKey  = HKDF(ikm = DEK, info = label("enc")    ‖ str8(enc), L = 32)
commit  = HKDF(ikm = DEK, info = label("commit") ‖ str8(enc), L = 32)
ctxBytes  = u16 count ‖ for each entry sorted by key bytes: str16(key) ‖ str16(value)
            (keys unique; ≤ 32 entries; ≤ 4 KiB total; UTF-8; empty map allowed)
slotAAD   = label("dek") ‖ u8 version ‖ str8(enc) ‖ commit ‖ bytes16(ctxBytes)
dataAAD   = label("frame") ‖ u8 version ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ commit
```

`enc` is in `commit` (defence in depth). Context is in `slotAAD` only: every value has its
own DEK, so binding the slot binds the data; and re-contexting (e.g. a patient merge)
stays a key-layer operation.

### 6.4 Frames (STREAM)

- Plaintext is split into frames of exactly `frameSize` bytes, except the final frame
  (0..`frameSize` bytes). **Empty plaintext is one empty final frame; a zero-frame body is
  invalid.**
- Frame *i* nonce = `noncePrefix(7) ‖ u32 i ‖ u8 last` (`last` = 1 for the final frame,
  else 0). Only the prefix is stored. This is the STREAM construction (Hoang, Reyhanitabar,
  Rogaway, Vizár), as in Tink's streaming AEAD.
- Each frame = AEAD(encKey, nonce, plaintext_i, dataAAD) = ciphertext ‖ 16-byte tag.
- The final frame is the one that ends the input; readers look ahead to find it. Trailing
  bytes after a final frame, a missing final frame, or counter overflow (2³² frames ≈
  256 TiB at 64 KiB) → refused.
- Reordering, dropping, duplicating or truncating frames fails authentication.

### 6.5 Ciphers (closed list)

| `enc` | Notes |
|---|---|
| `AES-256-GCM` | Default. |
| `ChaCha20-Poly1305` | Alternative if AES has trouble. |

Adding one is a library release with its own id and test vectors. No SPI.

## 7. Key layer: the `KeyWrapper` SPI

### 7.1 Shape

```java
public interface KeyWrapper {
  String alg();                                   // exactly one alg id per implementation

  NewKwk newKwk(KeyRef key, byte[] contextHash);  // fresh 32-byte KWK + backend fields
  RecoveredKwk recoverKwk(KeyRef key, Fields fields, byte[] contextHash);
}

// optional capability, discovered by instanceof:
public interface SameBackendMove {               // e.g. AWS ReEncrypt; KWK never leaves the KMS
  Fields move(KeyRef from, Fields fields, KeyRef to, byte[] contextHash);
}

record KeyRef(String alg, String kid, Map<String,String> settings) {}   // from configuration
record NewKwk(Kwk kwk, Fields fields, String kid, Optional<String> keyVersion) {}
record RecoveredKwk(Kwk kwk, String kid, Optional<String> keyVersion) {}
```

- `Fields` and `Kwk` are immutable, defensively copied, value-equal types with no key bytes
  in `toString` (not raw `Map<String,byte[]>` / `byte[]`). `Kwk` is wipeable.
- `kid` returned is what the backend actually used; core compares it with the header (or
  the key's configured equivalents, §8) and refuses a mismatch.
- Backends never receive the DEK, the context, or plaintext. Cross-backend moves are core's
  job: recover the old KWK, unwrap the DEK, get a new KWK from the target, wrap again.
- Backends need only "generate/derive a KWK" and "recover a KWK" permissions. AWS needs
  `kms:GenerateDataKey` and `kms:Decrypt` (plus `kms:ReEncrypt*` only if the fast path is
  enabled); **never `kms:Encrypt`**, which would let a writer choose wrapped keys.
- Failures: authentication-type failures → the generic open failure; throttling, timeouts,
  network → retryable infrastructure exception; disabled/deleted keys and missing backends
  → their own exception types (§10).

### 7.2 Context hash

`contextHash = SHA-256(label("ctx") ‖ ctxBytes)`. Backends that support binding (AWS
encryption context) bind it, e.g. `EncryptionContext = {"bulla:ctx": hex(contextHash)}`,
giving defence in depth and a PHI-free CloudTrail correlation id. Backends that can't
ignore it. Clear-text context pairs in KMS audit logs are an explicit opt-in per key
(`audit-context: [table]`), with a documented warning about sensitive values.

### 7.3 v1 implementations

| Module | `alg` | Backend fields | KWK |
|---|---|---|---|
| core | `LOCAL-HKDF-SHA256` | `salt` (32 B random) | `HKDF(ikm = masterKey, salt, info = label("local") ‖ str16(kid))`. Single-use, so no wrap and no nonce. Quantum-safe; for dev and single-app deployments. |
| core | `ML-KEM-768`, `ML-KEM-1024` | `kemct` (1088 / 1568 B) | `HKDF(ikm = sharedSecret, info = label("mlkem") ‖ str8(alg) ‖ str16(kid) ‖ SHA-256(publicKey) ‖ bytes16(kemct))`. The alg id names this whole suite (KEM + HKDF-SHA256 + core's AES-256-GCM DEK wrap); any change is a new id. Writers need only the public key. |
| `bulla-aws-kms` | `AWS-KMS` | `blob` (`CiphertextBlob`) | `GenerateDataKey(KeyId, NumberOfBytes = 32, EncryptionContext = §7.2)`; recover with `Decrypt` **always passing `KeyId`**. Symmetric KMS keys only. `SameBackendMove` via `ReEncrypt`. |

Reserved, not in v1: `X-Wing` (JDK 25 has no arbitrary-length SHAKE256, and the spec is an
individual IETF draft, not an RFC; the id must not point at a moving target).
Later modules: `GCP-KMS`, `AZURE-KV`, `VAULT-TRANSIT`. KEK epochs (amortizing KEM
ciphertexts) are a later optimization.

Approximate key-layer size per envelope: local ~140 B; AWS ~300 B; ML-KEM-768 ~1.2 KB.

## 8. Policy

```yaml
bulla:
  deployment: prod                 # bound into signatures (§9)
  seal:
    cipher: AES-256-GCM
    key: prod-aws
    signer: api-svc                # optional unless the key requires signatures
  keys:                            # complete allowlist: nothing else is ever used
    prod-aws:
      alg: AWS-KMS
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-…
      equivalents: [ arn:aws:kms:us-west-2:111122223333:key/mrk-… ]   # multi-Region replicas
      signatures: optional
    intake-kem:   { alg: ML-KEM-768, public-key: …, private-key: …, signatures: required }
    local-2026:   { alg: LOCAL-HKDF-SHA256, secret: ${BULLA_LOCAL_2026} }
  signers:
    api-svc:      { alg: ML-DSA-65, public-key: …, private-key: … }
  forbid:
    algs: [ ]
    keys: [ local-2025 ]
    ciphers: [ ]
    signers: [ ]
```

- **Allowlist:** `open` resolves the header's (`alg`, `kid`) pair against `keys` (matching
  `kid` or an `equivalent`); no match → refused before any backend call.
- **Current / accepted / forbidden:** `seal` uses current; configured non-forbidden entries
  open and are reported **stale**; forbidden ones are refused even if genuine.
- **Stale** = `enc`, `alg`, `kid` (modulo equivalents), signer or `sigAlg` differs from
  current. `keyVersion` alone never makes data stale. `Opened` says whether a rewrap or a
  re-encrypt is needed.
- Startup validation: current key's backend present; every configured key's backend present
  (else configuration exception); aliases resolved to canonical ARNs; `seal.signer` present
  if the current key requires signatures; warnings for KEM keys set to `signatures:
  optional` (a permanent forgery door for anyone with the public key).

## 9. Writer signatures

**Why.** With a KEM, anyone holding the public key can seal an envelope that opens as
genuine. A writer signature proves which trusted writer sealed it. Optional elsewhere (e.g.
against insiders who can generate data keys).

**Signed content** (ML-DSA-65 default; JDK has ML-DSA):

```
sigInput = label("sig") ‖ str8(deployment) ‖ str8(sigAlg) ‖ str8(sid)
         ‖ u8 version ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ commit ‖ bytes16(ctxBytes)
```

- `commit` binds the DEK and the frames are authenticated under it, so the signature pins
  the data without covering the key layer. **Rewraps (new key, KEM, KMS) keep the
  signature valid.**
- `deployment` stops cross-environment moves (a staging reader rewrapping a staging
  envelope onto a prod key under a shared signer key).
- Everything signed is known before the first frame: streams carry the signature up front
  and readers verify before reading data or unwrapping.
- The context is signed, so a re-context (patient merge) must be re-signed by a trusted
  signer on the service doing it.
- **Accepted limit:** a reader knows the DEK and could write a different body under a
  writer's signed header. Signatures stop outsiders and public-key holders, not a
  compromised reader. Frame-covering signatures are a possible future version.

**Policy per key:** `signatures: required | optional`. Defaults: ML-KEM keys `required`;
local and KMS keys `optional`. Trusted signers are an allowlist (`signers`), forbiddable and
tracked for staleness.

| Key setting | Unsigned | Valid trusted signature | Invalid / unknown / forbidden signer |
|---|---|---|---|
| `required` | refused | opens | refused |
| `optional` | opens | opens | refused |

An optional signature is provenance, not protection: a forger just omits it.

**Result type:** `Opened.writer()` returns a sealed type, `Signed(sid, sigAlg)` or
`Unsigned`, that callers must handle explicitly.

**Re-signing (closes the laundering hole):**
- `resign(env, ctx)` only re-signs an envelope whose *existing* signature verifies under a
  trusted, non-forbidden signer, after authenticating the header (§10). Used to move to a
  new signer or `sigAlg`.
- Signing a previously **unsigned** envelope is a separate operation, `attest(env, ctx,
  reason)`: it asserts provenance established out of band, requires a full successful open,
  is logged (signer, sid, reason, header digest — never content or context), and is
  **never invoked by library automation** (stale handling, add-on modules, bulk jobs).
- Switching a key from `optional` to `required` therefore strands its unsigned envelopes
  until someone deliberately attests them; startup reporting counts them.

## 10. API (shape)

```java
byte[]  env    = envelopes.seal(bytes, ctx);
Opened  opened = envelopes.open(env, ctx);           // fully verified before returning
byte[]  moved  = envelopes.rewrap(env, ctx);          // onto the current key; data untouched
byte[]  moved2 = envelopes.rewrap(env, oldCtx, newCtx);   // re-context; fresh KWK; re-sign if signed
byte[]  fresh  = envelopes.reencrypt(env, ctx);       // stale cipher
byte[]  signed = envelopes.resign(env, ctx);          // §9
byte[]  att    = envelopes.attest(env, ctx, reason);  // §9, deliberate only
Header  h      = Envelope.header(env);                // no keys; advisory view

try (OutputStream out = envelopes.sealing(target, ctx)) { … }
try (InputStream in  = envelopes.opening(source, ctx)) { … }        // see caveat
byte[] all = envelopes.openVerified(source, ctx, maxBytes);         // buffers, verifies, then returns
// detached variants take/return header and body separately; rewrap on a detached
// envelope reads and writes only the header
```

- `rewrap` and `resign` authenticate the **header** before writing anything: recover the
  KWK, unwrap the DEK under the given context, check `commit`, verify any signature. They
  do not read the body (so a detached multi-GB body is never read to change keys);
  `commit` already binds whatever body belongs to this DEK, and the body is checked on
  every open. `reencrypt` and `attest` fully open the envelope, body included.
  `rewrap` uses `SameBackendMove` only when the target is the same backend, no signature
  must change and no re-context is requested; otherwise core recovers the DEK, checks
  `commit`, and wraps under a new KWK.
- **Streaming caveat:** `opening()` releases plaintext frame by frame; truncation is only
  detected at the end. Callers must not act on partial output. `openVerified` is the
  documented default for anything that fits in memory.
- **Exceptions** (this split is permanent API):
  - `EnvelopeOpenException` — generic: tampering, wrong context, wrong key, commitment,
    unknown/forbidden key/cipher/signer, bad or missing required signature, malformed
    input. One message; no indication of which check failed.
  - `KeyServiceUnavailableException` — retryable: throttling, timeouts, network.
  - `KeyUnusableException` — configured key disabled, deleted or access denied.
  - `BullaConfigurationException` — missing backend, invalid configuration.
- **Rollback is not detected:** an attacker with write access can replace a record's
  envelope with an older genuine envelope for the same context. Documented; applications
  needing freshness put a version in the context.

## 11. Modules, Spring Boot, plain Java

- Mirrors codec: `bulla-bom`, `bulla-core`, `bulla-aws-kms`, `bulla-autoconfigure`
  (one `@ConditionalOnClass` auto-configuration per backend module, activating when the
  module and its SDK are on the classpath), `bulla-spring-boot-starter`.
- Without Spring: backends via `ServiceLoader<KeyWrapper>`; keys and policy via a builder.
- `@ConfigurationProperties` binds §8–§9 and runs §8's startup validation.

## 12. Scope and phasing

- **v1:** core (format, both ciphers, framing, attached + detached, commitment, policy,
  local keys, ML-KEM-768/1024, ML-DSA writer signatures, exceptions), AWS KMS (with the
  `ReEncrypt` fast path), autoconfigure, starter, BOM, docs, test vectors.
- **Add-on modules after the core settles:**
  - `bulla-jpa`: seal/open entity fields via lifecycle callbacks (an `AttributeConverter`
    can't see other entity fields). Context from **explicit logical names** in the
    annotation, never table/column names, so schema renames don't strand data. Decide then
    whether stale data is rewrapped on save (reads would cause writes). Requires ids before
    first save.
  - GCP KMS, Azure Key Vault, Vault Transit backends (verify each one's binding semantics;
    those without context support simply ignore `contextHash`).
  - Bulk rewrap/re-encrypt job (never attests).
- **Later, maybe:** multiple slots (dual-KMS migration, disaster recovery, break-glass; the
  format already has `slotCount`), X-Wing, composite ML-DSA + Ed25519 signatures,
  frame-covering signatures, KEK epochs, random access, blind indexes, AES-GCM-SIV.

## 13. Constraints

- Java 25. Spring Boot 4.x. Maven multi-module, `org.jwcarman.bulla`, mirroring codec's
  layout and Maven Central release process.
- Core has no runtime dependencies; `bulla-aws-kms` depends only on AWS SDK for Java v2.
- James's rules: no warning suppression, no star imports, Spotless formatting.

## 14. Verification

- **Test vectors** (fixed DEK, KWK/master keys, prefixes, contexts, signer keys → exact
  bytes) for every `enc` × local `alg` × signed/unsigned, attached and detached; checked in,
  run in CI, published as the format contract. ML-KEM and ML-DSA vectors use
  deterministic test hooks; real operation never accepts injected randomness.
- **Tamper tests**, all expecting the identical `EnvelopeOpenException`: every header byte;
  frame reorder/drop/duplicate/truncate/bit-flip/trailing bytes/zero frames; wrong
  context; header/body splices across detached pairs; two headers over one body with
  different DEKs (commitment); unconfigured `kid`; forbidden alg/key/cipher/signer;
  unsigned under `required`; signature from another `deployment`; edited `sigAlg`/`sid`.
- **Agility tests:** rewrap across local → ML-KEM → AWS keeps data bytes and signatures
  identical; re-context fails to open under the old context and needs re-signing;
  `resign` refuses unsigned or untrusted envelopes; `attest` is the only path for unsigned.
- **AWS:** LocalStack (Testcontainers) for `GenerateDataKey`/`Decrypt`/`ReEncrypt`
  with encryption context; a separately gated real-AWS test (multi-Region equivalents,
  `KeyMaterialId`).
- **Before 1.0:** an outside cryptographic review of **this byte-level spec** (not only the
  code).

## 15. Left to the builder

- Type and method names beyond those listed; internal package structure.
- How streams look ahead for the final frame; buffer sizes.
- Logging (subject to the no-secrets rule).

## 16. To verify before building

- AWS SDK v2 hybrid post-quantum TLS to KMS; enable where available (the KWK crosses it).
- Whether AWS imposes a size limit on encryption context (not found in the docs read).
- LocalStack's `KeyMaterialId` and `ReEncrypt` support.
- Tink's envelope malleability note (cited in §4 as reported, not verified).
- JDK provider behavior for deterministic ML-KEM/ML-DSA in tests.
