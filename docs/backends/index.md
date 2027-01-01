# Key Backends

A key backend supplies the **key-wrapping key** (KWK) for a [slot](../concepts/slots.md).
Bulla's core does everything else: it derives the wrap key from the KWK, wraps the data
key, binds the slot to its envelope, and verifies the header.

| Backend | `alg` | Module | Fields stored in the slot | Held private keys (`private-key-ref`) |
|---|---|---|---|---|
| [Local keys](local.md) | `LOCAL-HKDF-SHA256`, `LOCAL-HKDF-SHA384` | `bulla-core` | `salt` (32 B) | none |
| [ML-KEM](ml-kem.md) | `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`, `ML-KEM-1024-SHA384` | `bulla-core` | `kemct` (1088 / 1568 B) | accepted: held in AWS KMS or Cloud KMS |
| X-Wing (ML-KEM-768 + X25519, draft-connolly-cfrg-xwing-kem-11; provisional, see below) | `X-WING-DRAFT-11-SHA256` | `bulla-bouncycastle` | `kemct` (1120 B) | accepted: held in Cloud KMS |
| HQC (HQC specification of 2026-10-12; provisional, see below) | `HQC-128-20261012-SHA256`, `HQC-192-20261012-SHA256`, `HQC-256-20261012-SHA256` | `bulla-bouncycastle` | `kemct` (4433 / 8978 / 14421 B) | not accepted |
| [AWS KMS](aws-kms.md) | `AWS-KMS-AES-256-GCM-SHA256`, `AWS-KMS-AES-256-GCM-SHA384` | `bulla-aws-kms` | `blob` (KMS ciphertext) | holds ML-KEM keys and ML-DSA signers |
| [Google Cloud KMS](gcp-kms.md) | `GCP-KMS-AES-256-GCM-SHA256`, `GCP-KMS-AES-256-GCM-SHA384` | `bulla-gcp-kms` | `ciphertext` (Cloud KMS ciphertext) | holds ML-KEM and X-Wing keys, ML-DSA and `SLH-DSA-SHA2-128s` signers |
| [Azure Key Vault](azure-keyvault.md) | `AZURE-KV-AES-256-GCM-SHA256`, `AZURE-KV-AES-256-GCM-SHA384` | `bulla-azure-keyvault` | `version` (32 B), `iv` (12 B), `tag` (16 B), `ciphertext` (32 B) | none (Azure has no post-quantum keys) |
| [OpenBao Transit](openbao.md) | `OPENBAO-AES-256-GCM-SHA256`, `OPENBAO-AES-256-GCM-SHA384`, `OPENBAO-CHACHA20-POLY1305-SHA256` | `bulla-openbao` | `ciphertext` (Transit ciphertext) | holds ML-DSA signers (`OpenBaoKeyHolder`) |
| [PKCS#11 (HSMs)](pkcs11.md) | `PKCS11-SP800-108-HMAC-SHA256`, `PKCS11-SP800-108-HMAC-SHA384` | `bulla-pkcs11` | `salt` (32 B) | none (the HMAC key itself stays in the HSM) |

The `bulla-bouncycastle` rows are covered by [Bouncy Castle Algorithms](../bouncycastle.md),
which says when to choose each. The last column says, for a key algorithm, whether its keys
accept `private-key-ref` and where they can be held, and for a key service, which private keys
its module holds. Signers take `private-key-ref` too: ML-DSA signers held in AWS KMS, Cloud KMS
or OpenBao, and `SLH-DSA-SHA2-128s` signers held in Cloud KMS (see
[Writer signatures](../concepts/signatures.md)). The holders are found
through `ServiceLoader`; OpenBao's uses the [one configured server](openbao.md#the-server).

## How an id is named

An id names the step that is distinctive to its kind of key, and then the suite's declared
hash. A key service that wraps the KWK itself has its cipher named: `AWS-KMS-AES-256-GCM-SHA256`,
`OPENBAO-CHACHA20-POLY1305-SHA256`. A KEM or KDF is named instead: `ML-KEM-768-SHA256`,
`PKCS11-SP800-108-HMAC-SHA256`. Bulla's own AES-256-GCM wrap of the data key under the slot
key is the same for every slot, so no id repeats it. Where the key is kept (custody) is never
in an id: an ML-KEM key held in AWS KMS is still `ML-KEM-768-SHA256`.

The `-SHA384` ids change only the declared hash, which the slot's key derivation, slot id and
binding hash use; the key service is called the same way. They are distinct ids:
[`forbid.algs`](../configuration.md#bullaforbid) and every other id setting treat a `-SHA256`
id and its `-SHA384` sibling separately. They exist for the [CNSA 2.0 profile](../cnsa.md).

Backends activate by being on the classpath, found through `ServiceLoader`. With Spring Boot,
the AWS KMS, Cloud KMS, Azure Key Vault and OpenBao modules also contribute default beans, one
per id, which a bean of the same nested type replaces.

**X-Wing is provisional**: it is still an Internet-Draft. The bytes of
`X-WING-DRAFT-11-SHA256` never change, so its envelopes always open. When the RFC is final, a
new id for the final standard is added: if its bytes match, it is an alias and nothing needs
rewrapping; if not, move with [rewrap](../operations.md#rewrap). The draft id keeps opening for
a transition period and is removed only with notice.

**HQC is provisional**: NIST is still writing it up as FIPS 207. Bouncy Castle already broke
HQC's byte format once on the way there, moving to the HQC team's specification of 2026-10-12,
which is why the ids pin that date; FIPS 207 is expected to change the bytes again, as FIPS 203
did from Kyber, so expect a rewrap. The bytes of the `-20261012-` ids never change, so their
envelopes always open. When FIPS 207 is final, a new id for the final standard is added: if its
bytes match, it is an alias and nothing needs rewrapping; if not, move with
[rewrap](../operations.md#rewrap). The draft ids keep opening for a transition period and are
removed only with notice. HQC works like ML-KEM: a base64 `public-key` (2241 / 4514 / 7237 B),
an optional 32-byte `private-key` (the seed), writer-only without it, and signatures required
by default.

## What backends see

Backends never see the data key, the context or plaintext. Every rewrap, including a move
between backends, is done by core: recover the old KWK, unwrap the data key, check the key
commitment, get a new KWK from the target, wrap again.

Each wrap gets a **fresh** KWK. As defence in depth against a backend that repeats one (a
bug, a cache, a test hook in production), the wrap key is derived from the KWK *and* the
slot's identity, which includes values unique to the envelope, so a repeated KWK never repeats a
(key, nonce) pair across envelopes. Rewrapping one envelope to the same key with a repeated KWK
can: see the [security model](../security.md#guarantees).

## The binding hash

Backends receive a per-envelope **binding hash**: a hash (the suite's own, SHA-256 or SHA-384) over the slot's identity.
Backends that can bind data to a ciphertext (AWS encryption context, OpenBao Transit
associated data) or to a derivation (the PKCS#11 KDF input) do, so the KMS itself also refuses a slot moved to another envelope.
Backends that can't, ignore it; core binds every slot regardless. The value differs for
every envelope, so it links nothing in an audit log, and nothing about the context reaches
a KMS.

## Backends are called with configuration, not header text

The header's `kid` only selects a configured entry. Backends are always called with the
*configured* key identifier (for AWS, the `call-as` ARN), never text read from the header.
A header can therefore only steer failures toward keys that are in your configuration: an
attacker with write access can cause noisy failures for those keys, but never a decrypt
under an unconfigured key.

## Failures

| Exception | Meaning |
|---|---|
| `RefusedException` | Generic: tampering, wrong context, wrong key and many more. One message; nothing says which check failed. |
| `KeyServiceUnavailableException` | Retryable: throttling, timeouts, network errors. On open, Bulla falls through to the next usable slot. |
| `KeyUnusableException` | A configured key is disabled, pending deletion or missing. |
| `ConfigurationException` | Missing backend or invalid configuration, at startup. |

Each KMS backend's page lists exactly how its errors map onto these.

The network key services (AWS KMS, Google Cloud KMS, Azure Key Vault and OpenBao) bound a
service call at about 30 seconds, retries included. The bound is per service call, so the first
use of a key after startup can take longer: OpenBao's may log in and make the key check that
startup deferred before the operation, three calls in all. PKCS#11 has no such bound: a call to a hung
HSM lasts as long as the vendor's PKCS#11 library lets it.

## The `KeyWrapper` SPI

A key backend is one implementation of `org.jwcarman.bulla.spi.KeyWrapper`:

```java
public interface KeyWrapper {
  String alg();                                          // exactly one alg id
  NewKwk newKwk(KeyRef key, BindHash bind);              // fresh 32-byte KWK + backend fields
  RecoveredKwk recoverKwk(KeyRef key, Fields fields, BindHash bind);
  default void validate(KeyRef key) {}                   // startup checks of a configured key
  default void validateFields(Fields fields) {}          // shape checks before any backend call
  default boolean sealsWithPublicKey() { return false; } // a KEM: anyone with the public key seals
  default boolean allowsEquivalents() { return false; }  // keys may list equivalent key ids
  default boolean canOpen(KeyRef key) { return true; }   // false for a writer-only key
  default String describe(KeyRef key) { return ""; }     // configuration summary
}
```

Capabilities are declared by the wrapper, never guessed from its `alg` id, so an add-on is
treated like a built-in. A wrapper whose keys anyone with public material can seal for (a KEM
such as FrodoKEM or X-Wing) returns `true` from `sealsWithPublicKey()`: its keys then default
to `signatures: required`, and startup warns when one is set to `optional`, exactly as for
ML-KEM. A wrapper whose backend knows one key under several ids (as AWS KMS multi-Region keys
do) returns `true` from `allowsEquivalents()`; `equivalents` on any other key are refused at
startup. A wrapper whose keys can't always open (an ML-KEM key with no private key) returns
`false` from `canOpen` for them, and an [open-only](../configuration.md#open-only-services)
configuration refuses such a key. A wrapper may accept `private-key-ref`, as ML-KEM and X-Wing
do: core resolves the key's `PrivateKeyHolder` once at startup and hands it over on
`KeyRef.privateKeyHolder()`, and `PrivateKeyHolder.decapsulateHeld` and `checkHeld` do the
decapsulation and the startup check. `describe` is the key's `description` in the
[startup summary](../operations.md#startup-summary) and the
[actuator endpoint](../spring-boot.md#actuator-endpoint). The default is empty, so a backend
that doesn't override it never shows its key ids; override it to show the `kid` and backend
details that are not secret, leaving out a `kid` that shouldn't be shown in full (AWS KMS does
both). It must never return key material, a credential, a hash of either, or an account id.
Core calls it once per key, possibly from any thread after startup, so it must be cheap and
do no I/O. Core keeps its first 256 code points; the log escapes control and format
characters and quotes it.

Register it with `ServiceLoader` (a `META-INF/services/org.jwcarman.bulla.spi.KeyWrapper`
entry), on the builder with `Bulla.builder().keyWrapper(wrapper)`, or with Spring Boot as a
`KeyWrapper` bean. Third parties can add key backends this way, as the AWS KMS, Google Cloud
KMS, Azure Key Vault, OpenBao and PKCS#11 modules do. The `bulla-bouncycastle` module adds
algorithms the JDK lacks: [SLH-DSA signatures](../concepts/signatures.md#slh-dsa) and the X-Wing
and HQC key wrappers.

Data ciphers and signature schemes plug in the same way, through the `DataCipher` and
`SignatureScheme` SPIs in the same package. The built-in ids (`AES-256-GCM-SHA256`,
`ChaCha20-Poly1305-SHA256`, `ML-DSA-44/65/87`) are fixed forever and can't be replaced, and an add-on
cipher is never used until configuration allows its id: adding a jar never widens what a
service accepts. See [`bulla.allow`](../configuration.md#bullaallow).

!!! note "`DataCipher` is provisional"
    No add-on data cipher ships yet, so the `DataCipher` SPI may change when the first one is
    written. `SignatureScheme` has an add-on implementation, SLH-DSA in `bulla-bouncycastle`,
    and `KeyWrapper` has the backend modules.
