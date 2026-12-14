# Bulla — pluggable data ciphers and signature schemes

Status: reviewed draft (independent review 2026-12-13, all findings folded in) ·
amends the v1 design (`2026-12-12-bulla-design.md`, "the spec") before 0.1.0 freezes the
format and API.

## 1. Intent

Bulla already lets key-wrapping schemes plug in through the `KeyWrapper` SPI. Data ciphers
(a closed `Cipher` enum) and writer signatures (hard-wired ML-DSA) do not. A planned
`bulla-bouncycastle` module needs to add ciphers the JDK lacks (AES-256-GCM-SIV,
XChaCha20-Poly1305, AEGIS-256) and signature schemes (SLH-DSA, later FN-DSA) without
touching core. Doing this before 0.1.0 means the first add-on never forces a format or API
break, and the extension contract ships reviewed with the library.

## 2. Goals, non-goals, anti-goals

**Goals**

- Two new SPIs in `org.jwcarman.bulla.spi`: `DataCipher` and `SignatureScheme`, discovered
  through `ServiceLoader` like `KeyWrapper`, with explicit registration on the builder.
- The built-in algorithms (AES-256-GCM-SHA256, ChaCha20-Poly1305-SHA256, ML-DSA-44/65/87, and the existing
  LOCAL/ML-KEM key wrappers) are ordinary implementations of the SPIs.
- The envelope format accommodates any nonce-based AEAD with a 12..32-byte nonce and a
  16..32-byte tag, and any signature up to the `encSig` limit, with byte-identical output
  for today's algorithms.
- **Adding a jar never widens what a service accepts.**

**Non-goals**

- Pluggable primitives inside the format itself. The AES-256-GCM used for slot wrapping
  (`ek`) and the signature box (`encSig`) is fixed per `headerVersion`/`dataVersion` (the
  hashes were later moved into the suites: each cipher and slot id declares its own; main
  spec §6.7), implemented by a private,
  non-pluggable primitive in `internal.crypto`. Cipher configuration (`dataCipher`,
  `forbidCipher`, `allow.ciphers`) affects **the data layer only**.
- Overriding a built-in algorithm (FIPS modules, ACCP, HSMs) in 0.1.0. Built-ins already
  honour JCA provider order. An override path can be added later without breaking anything.
- A public conformance test kit for add-on authors (after 0.1.0, §10).
- Implementing `bulla-bouncycastle`.

**Anti-goals**

- A classpath change that silently enables an algorithm for sealing or opening.
- An SPI that lets an implementation see the DEK, a KWK, other slots or the context, or run
  before the header MAC verifies.
- Any change to the bytes of envelopes sealed with the built-in algorithms.

**Threat model of the extension boundary.** The allow list and registry rules defend
against accidental enablement (a dependency pulled in transitively) and against
attacker-chosen headers naming an algorithm. They do not defend against a hostile jar
running in the same process; nothing in a JVM library can.

## 3. Approaches considered

1. **Keep the enum; add-ons extend a table of JCE transformation names.** Only works for
   algorithms with standard JCE specs (AEGIS has none) and pushes `Security.addProvider`
   side effects into core. Rejected.
2. **Typed SPIs (`DataCipher`, `SignatureScheme`), core-owned built-ins, explicit enablement
   for add-ons** (chosen). Mirrors `KeyWrapper`; implementations may use JCE with a provider
   instance, BouncyCastle's lightweight API, or anything else; core keeps nonces, keys, AAD,
   framing and policy.
3. **One generic `Algorithm` SPI with a kind discriminator.** Kind-dependent methods blur the
   contracts. Rejected.

James delegated the design ("whatever that means for the SPIs, make it happen") and asked
for an independent review. Calls marked *(call)* below were made by the author on review
input and are open to James's correction.

## 4. The SPIs

### 4.1 `DataCipher`

```java
public interface DataCipher {
  String id();                 // header `enc`; see §7 for id rules
  SuiteHash hash();             // the data layer's hash H: SHA_256 or SHA_384
  int keyLength();             // bytes; 32..64
  int nonceLength();           // bytes; 12..32
  int tagLength();             // bytes; 16..32
  byte[] seal(byte[] key, byte[] nonce, byte[] plaintext, byte[] aad);
  byte[] open(byte[] key, byte[] nonce, byte[] ciphertext, byte[] aad)
      throws AuthenticationException;
  default void checkAvailable() {}   // startup lookup of its algorithms (Task 26f)
}
```

`AuthenticationException` is a new, final, checked exception in `spi`, with no message, no
cause and no stack trace (`writableStackTrace = false`).

Normative contract (Javadoc):
- A nonce-based AEAD, secure for **arbitrary distinct nonces, including predictable and
  adjacent ones**, for up to 2^32 messages per key, each up to 4 MiB of plaintext and about
  200 bytes of AAD; empty plaintext with non-empty AAD must work. Schemes that need random or
  unpredictable IVs (CBC composites) or that use the nonce directly as a block counter must
  not be exposed through this SPI. Misuse resistance and key commitment are not required:
  core guarantees nonce uniqueness per key and commits the key itself. (AES-GCM-SIV's
  misuse resistance therefore buys only defence against a core nonce bug.)
- `seal` returns exactly `plaintext.length + tagLength()` bytes; the layout is the cipher's
  own (tag at the end, or SIV-style, both qualify). `open` takes that output and returns
  exactly `ciphertext.length − tagLength()` bytes.
- `open` throws `AuthenticationException` on any authentication failure and on a ciphertext
  shorter than the tag. A key or nonce of the wrong length is a core bug and may be an
  `IllegalArgumentException`.
- **Retention contract:** never keeps a call's arguments (key, nonce, plaintext,
  ciphertext, AAD), or anything derived from them, beyond the call; never logs or mutates
  them. Stateless and thread-safe.
- **Must not register JCE providers globally** (`Security.addProvider`/`insertProviderAt`),
  in constructors, static initialisers or anywhere else; use a provider instance
  (`getInstance(alg, provider)`) or a non-JCE API.
- Lengths are constants of the instance and are checked once at registration
  (out of range → `BullaConfigurationException` naming the id). Ascon-AEAD128 and other
  sub-256-bit-key ciphers are deliberately excluded by `keyLength ≥ 32`.

### 4.2 `SignatureScheme`

The scheme owns key decoding and hands back bound objects, so add-on keys never need a
globally registered `KeyFactory`, and expensive key expansion (SLH-DSA, FN-DSA) happens once.

```java
public interface SignatureScheme {
  String alg();                                    // header `sigAlg`; see §7
  int maxSignatureLength();                        // ≤ 65517 (was 65519; see below)
  Signer signer(byte[] encodedPrivateKey);         // BullaConfigurationException if invalid
  Verifier verifier(byte[] encodedPublicKey);      // BullaConfigurationException if invalid
  default void checkAvailable() {}                 // startup lookup of its algorithms (Task 26f)

  interface Signer { byte[] sign(byte[] message); }
  interface Verifier { boolean verify(byte[] message, byte[] signature); }   // never throws
}
```

Normative contract:
- Signs the exact bytes given: pure mode, no pre-hash chosen by core, empty context string
  for schemes that have one. (`sigInput` is short and already domain-separated by
  `label(sig1)`, `deployment`, `sigAlg` and `sid`.) Randomized or deterministic signing are
  both allowed; signatures are stored encrypted.
- **Stateless schemes only.** Stateful hash-based signatures (LMS, XMSS) must not be
  exposed: a reused one-time key breaks them, and Bulla cannot keep their state.
- The key encodings are defined by the scheme and documented in its Javadoc. Built-in
  ML-DSA: public key = raw FIPS 204 encoding, private key = the 32-byte seed (matching the
  raw FIPS 203 encodings the ML-KEM wrappers already use). *(call)*
- `verify` returns `false` for any malformed signature and never throws. `Signer` and
  `Verifier` are thread-safe and hold no secrets in `toString`.
- **Retention contract:** `sign` and `verify` never keep the message, the signature or
  anything derived from them beyond the call. The decoded key a `Signer` or `Verifier` is
  bound to is configuration, and keeping it, or other configuration, is allowed.
- No self-declared metadata (security level, "post-quantum" flags): policy must not rest on
  claims core cannot verify.

### 4.3 What core keeps, and does not trust

- Core derives `encKey` (now `L = keyLength()`), `commit`, frame nonces, `dataAAD`, frames
  and their order, `sigInput`, the signature box, and every policy decision.
- Core passes fresh copies of key, nonce and AAD on every call and zeroes its key copies.
- Core checks every `seal` output length (`plaintext + tagLength`) and every `open` output
  length, and refuses null. A mismatch on seal is an `IllegalStateException` naming the id,
  so nothing unopenable is ever written; on open it is the generic failure.
- On every open path, **any** exception from `open`, `verify` or the scheme (checked or
  runtime) maps to the generic `EnvelopeOpenException`; a throwing `verify` counts as
  `false`. Exception types must never become an oracle. *(Amended by Task 26f, after the
  BC-FIPS spike, and its follow-up:)* the one exception is a `BullaConfigurationException`
  reporting an algorithm missing from the runtime (a provider without it). It reaches the
  caller only if the add-on's argument-free `checkAvailable()` also throws one, and then as
  that report; otherwise it is the generic failure. The confirmation, together with each
  SPI's retention contract (§4.1, §4.2, and main spec §7.1 for key wrappers: an add-on
  that kept envelope data could throw it from its check), is what makes this safe, not
  the open order: ciphers and schemes run after the header MAC, but key wrappers run
  before it and read attacker-chosen fields (main spec §7.1).
- **Startup availability check** (Task 26f): `checkAvailable()` is called once per enabled,
  non-forbidden cipher, before its self-test, and once per scheme a configured signer
  names, before any key is decoded. It looks algorithms up and does nothing else; a
  `BullaConfigurationException` from it refuses the configuration with its message and a
  remedy (add the cipher to `forbid.ciphers`, or remove the keys or signers that use it),
  a `LinkageError` refuses it as unavailable without its message, and any other exception
  refuses it as a failed check without its message.
- **No cipher or scheme code runs before the header MAC verifies** (already true of the v1
  open order; now an invariant with a test). Key wrappers are the exception: slot
  selection calls them first, on attacker-chosen fields (main spec §7.1).
- Core refuses an `encSig` longer than `maxSignatureLength + 16` before decrypting.
- **Startup self-test** for every enabled add-on cipher: round-trip of a non-empty and an
  empty plaintext, then a flipped ciphertext bit, tag bit, AAD bit and nonce bit must each
  throw `AuthenticationException`. (The realistic bug is an implementation that ignores
  AAD.) Signers keep the sign-then-verify probe; verify-only signers get their key decoded
  and checked at startup too, so a misconfigured reader fails at startup, not on every open.

### 4.4 `KeyWrapper` capabilities (final review, before 0.1.0)

Core never infers a key wrapper's behaviour from its `alg` id, so an add-on wrapper is
treated like a core one. Default methods on `KeyWrapper` declare it:

```java
default boolean sealsWithPublicKey() { return false; } // ML-KEM overrides: true
default boolean allowsEquivalents() { return false; }  // AWS-KMS-AES-256-GCM-SHA256 overrides: true
default boolean canOpen(KeyRef key) { return true; }   // ML-KEM: false without a private key
default String describe(KeyRef key) { return "kid " + key.kid(); } // startup summary text
```

- `sealsWithPublicKey()`: anyone holding public material can seal (a KEM). Such a key's
  signature policy defaults to `REQUIRED` (fail-safe for an add-on KEM such as FrodoKEM),
  and startup warns when it is set to `OPTIONAL`. A key whose wrapper cannot be found fails
  closed to `REQUIRED`.
- `allowsEquivalents()`: the key may list equivalent key ids (AWS multi-Region replicas).
  Equivalents on any other key are refused at startup and never match a slot.
- `canOpen(KeyRef key)` (added with open-only mode, Task 26a; default `true`): whether a
  configured key can recover KWKs here. ML-KEM returns `false` for a key with no private
  key. An open-only configuration refuses such a writer-only key at startup, naming it;
  nothing else consults it. An add-on writer-only key that doesn't override it passes
  startup and fails on open with `KeyUnusableException`, as before.
- `describe(KeyRef key)` (added with the startup summary, Task 26c; default
  `"kid " + key.kid()`): the key's text in the startup summary core logs after a
  successful build. Never secret or derived from a secret. ML-KEM adds a public-key
  fingerprint and `writer-only`; OpenBao the address, mount, key, namespace and auth method;
  AWS KMS replaces the `kid` ARN with its Region and key id, since an ARN names the account.
  It may be called concurrently after the build, must be cheap and must do no I/O. Core
  calls it once per key and keeps its first 256 code points, raw; the log escapes and quotes
  it. A null, empty or throwing result (checked exceptions included) never fails the build;
  a throw logs one warning naming the key, never the exception's message. The same text is
  the key's `description` in `Bulla.configurationSummary()` and the Spring Boot `bulla`
  actuator endpoint (Task 26d).

## 5. Registry and enablement

- One internal `Algorithms` registry holds key wrappers, data ciphers and signature schemes.
  **Built-ins of all three kinds are constructed directly by core**; the core
  `META-INF/services` entries for LOCAL and ML-KEM are removed. *(call: one model for all
  three kinds.)*
- Add-ons come from `ServiceLoader` or explicit builder registration (`keyWrapper`,
  `dataCipher`, `signatureScheme`). An add-on may **not** use a built-in id (refused).
  Explicit registration still settles a conflict between two discovered add-ons.
- **Lazy loading.** `ServiceLoader` providers for data ciphers are loaded only when some
  configuration names a cipher id that is not built-in; signature schemes only when a
  signer names a non-built-in alg; key wrappers only when a key names a non-built-in alg.
  Id conflicts are reported only for ids that configuration actually names. Unused jars on
  the classpath are never instantiated.
- **Enablement:**
  - Data ciphers: built-ins are enabled by default. An add-on cipher is usable for seal or
    open only if named in `allow.ciphers` or as `seal.cipher` *(call: naming it as the seal
    cipher is explicit enough)*. Allowing an id no module provides is a startup error;
    forbidding an unknown id is legal. `forbid` beats `allow`.
  - Signature schemes and key wrappers need no allow list: they are only ever used through
    a configured signer or key, which is already explicit.
- **The scheme used to verify comes from configuration, never the header.** On open, the
  signer is looked up by the header's `sid`; the header's `sigAlg` must equal that signer's
  configured `alg`, else the generic failure. A KEM public-key holder therefore cannot name
  a weaker scheme against a trusted `sid`.
- `forbid.algs` covers key algs and signature algs in one namespace (ids are globally
  unique, §7); documented as such.
- On open, a header naming a cipher that is unknown, not enabled or forbidden fails
  generically. Key-less header inspection (`Envelope.header`) still parses unknown `enc`
  and `sigAlg` names without consulting the registry.

## 6. Format changes (before freeze)

- `enc` and `sigAlg` remain `str8` names; the grammar no longer enumerates them.
- `encKey = HKDF(DEK, info = label(data1/enc) ‖ str8(enc), L = keyLength(enc))`. `info`
  contains `enc`, so keys for different ids are independent.
- **Frame nonce** for a cipher with nonce length `n`:
  `nonce_i = noncePrefix(7) ‖ u32 i ‖ u8 last ‖ 0^(n−12)`.
  For `n = 12` this is exactly today's nonce, so built-in output is byte-identical. Padding
  at the tail (as in Tink's streaming AEAD layout) is sound for any nonce-based AEAD, and
  leaves room for an implementation that wrongly treats the nonce as a counter block.
  Deriving the padding from the DEK would add nothing: it would be constant per envelope,
  and `encKey` is already per DEK.
- **Frame length**: a frame on the wire is `plaintextLength + tagLength(enc)`; framing and
  body-length arithmetic use the cipher's tag length (today `16` is hard-coded in four
  places).
- `encSig`: the signature plus the 16-byte tag must fit `bytes16`, so signatures are at most
  65519 bytes (SLH-DSA's largest is 49,856). The v1 parser text "≤ 64 KiB + 16" is wrong and
  is corrected. *Amended by the footer-signature design (2026-12-13):* `encSig` moved to a
  trailer after the final frame and holds `u16 sigLength ‖ sig ‖ padding`, and the header
  carries its length as a `u16`, so the limit is now 65517 bytes (2 + 65517 + 16 = 65535).
- No change to the `headerVersion` or `dataVersion` values: the format is not yet frozen.

## 7. Algorithm ids

- **An id permanently fixes the algorithm, its parameter set and all of its lengths.** It is
  never reused for anything else.
- Charset `[A-Za-z0-9._+-]`, 1..64 bytes. Ids are unique across all three kinds, and an id
  differing only by case from a registered one is refused.
- Reserved now (the spec gains a table):

  | Kind | Id | Meaning |
  |---|---|---|
  | cipher | `AES-256-GCM-SHA256` | built-in (12-byte nonce, 16-byte tag) |
  | cipher | `ChaCha20-Poly1305-SHA256` | built-in (12, 16) |
  | cipher | `AES-256-GCM-SIV-SHA256` | RFC 8452 (12, 16) |
  | cipher | `XChaCha20-Poly1305-SHA256` | draft-irtf-cfrg-xchacha (24, 16) |
  | cipher | `AEGIS-256-SHA256` | RFC/draft AEGIS-256 with a 32-byte tag (32, 32) |
  | signature | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` | built-in, FIPS 204, pure, empty context |
  | signature | `SLH-DSA-SHA2-128s` … `SLH-DSA-SHAKE-256f` (12 ids) | FIPS 205, pure, empty context |
  | signature | `FN-DSA-512`, `FN-DSA-1024` | reserved for final FIPS 206 only; pre-standard Falcon must use another id |

## 8. Public API changes

- `Cipher` enum is removed; cipher ids are strings. `org.jwcarman.bulla.Ciphers` holds the
  built-in constants. Builder: `sealCipher(String)`, `forbidCipher(String)`,
  `allowCipher(String)`, `dataCipher(DataCipher)`, `signatureScheme(SignatureScheme)`.
- `SignerConfig` carries encoded key bytes (`byte[] publicKey`, `Optional<byte[]>
  privateKey`, defensively copied, `toString` without keys) instead of JCA key objects, so
  Spring properties (base64) and add-on schemes work the same way. Its `alg` is validated by
  the builder against the registry. `SignatureSchemes` holds the built-in ids. *(call)*
- Spring properties (Task 21): `bulla.allow.ciphers`; signer keys as base64.
- `KeyWrapper` gains `sealsWithPublicKey()` and `allowsEquivalents()` (§4.4).
  `KeyConfig.isMlKem()`, `allowsEquivalents()` and `effectiveSignatures()` are removed: they
  keyed on the `alg` id and so got add-on wrappers wrong.

## 9. Testing

- Built-in algorithms keep every existing known-answer test, byte for byte.
- A test-only add-on cipher with a 24-byte nonce and a 32-byte tag proves the tail-padded
  nonce, tag-length framing, `L = keyLength`, the allow gate for seal and open, and the
  startup self-test (including a deliberately AAD-ignoring cipher that must be refused).
- A test-only signature scheme with a large signature proves the 65519 limit (65517 since the
  footer-signature design), the
  `sigAlg`-must-match-configured-signer rule, and the verify-only startup check.
- Hostile-SPI tests: wrong `seal`/`open` lengths, null results, runtime exceptions from
  `open`/`verify` → generic failure with no cause; no add-on call before the header MAC.
- A data-layer `AES-256-GCM-SHA256` that is forbidden leaves slot `ek` and `encSig` bytes unchanged
  (they use the private primitive).
- Registry tests: built-in id claimed by an add-on, two add-ons with one id (only fails when
  named), explicit registration settling it, lazy loading (an unnamed provider is never
  instantiated), allow naming an unknown id, forbid beating allow, case-insensitive clash.
- 100% line and branch coverage; the v1 Sonar rules.

## 10. Left to the builder / later

- Package placement of `Algorithms` (it replaces `KeyWrapperRegistry` in `internal.engine`).
- Hardening worth doing in the same pass if cheap: a real `module-info.java` for
  `bulla-core` that exports only public packages (`org.jwcarman.bulla`, `spi`), and
  `Sealed: true` for internal packages in the manifest.
- Later, additive: offset/length or `ByteBuffer` overloads on `DataCipher`, a
  `classLoader(...)` builder option, an override path for built-ins, and a published
  `bulla-spi-testkit` with abstract conformance tests for add-on authors.

## 11. Sequencing

Task 12 (seal/open) is in flight on the enum. This lands as **Task 12b**, right after Task
12's review and before Task 13 (streaming) builds more on the cipher type. The v1 spec
(§6.2 grammar, §6.4 `encKey`, frames, §8 policy, §9 signatures, §10 API, §11 config) is
amended in the same task, and the ledger rulings that this supersedes (ML-DSA-only signers,
`forbidAlg` on signers) are updated.
