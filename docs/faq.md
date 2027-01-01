# FAQ

## How do you pronounce it?

**BULL-uh** (/ˈbʊl.ə/), like "bull" with an "uh" on the end. The name comes from the
Mesopotamian clay envelope; see [What's in a name?](index.md#whats-in-a-name)

## Can I use it yet?

Bulla is pre-1.0. The byte format is frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1,
readable forever), and the published [test vectors](format/vectors.md) pin it; the Java API
may change in 0.x minor releases until 1.0. The design and the code have not been
independently audited (an outside cryptographic review is planned before 1.0), so weigh that
before protecting data that matters.

## Does changing keys re-encrypt my data?

No. Changing a key, key version, key-wrapping scheme or KMS is a
[rewrap](operations.md#rewrap): only the small key layer is rewritten. Only changing the
**data cipher** re-encrypts.

## Why not Google Tink?

Tink has good primitives, a vetted streaming AEAD and KMS envelope encryption, and Bulla
borrows its framing approach. But as a foundation it lacks what Bulla is for: no rewrap (the
KMS key is fixed by configuration), no readable per-value metadata, envelope and streaming as
separate pieces, no policy or stale detection, and a protobuf format Bulla doesn't control.

## Why not the AWS Encryption SDK?

It is mature and has multiple wrapped keys, framing and key commitment, all of which Bulla
learns from. But it is AWS-centric and heavy, and vendor and KEM agility isn't its goal.

## Which key backend should I start with?

A [local key](backends/local.md) needs nothing but a 32-byte secret. A key service
([AWS KMS](backends/aws-kms.md), [Google Cloud KMS](backends/gcp-kms.md),
[Azure Key Vault](backends/azure-keyvault.md), [OpenBao Transit](backends/openbao.md) or an
[HSM through PKCS#11](backends/pkcs11.md)) keeps the master key out of your application and gives you audit and revocation. Since moving between them is
a rewrap, the first choice isn't permanent.

## Is Bulla post-quantum?

It can be. [ML-KEM](backends/ml-kem.md) keys (FIPS 203) wrap data keys with a post-quantum
KEM, and [writer signatures](concepts/signatures.md) use ML-DSA (FIPS 204), both from JDK 25.
SLH-DSA (FIPS 205), the hash-based post-quantum signature, comes in the
[`bulla-bouncycastle`](concepts/signatures.md#slh-dsa) module, and other schemes can be added
as `SignatureScheme` modules.
Moving existing data onto ML-KEM is a rewrap, done by a refresh (unsigned data is
[endorsed first](operations.md#moving-unsigned-data-onto-a-key-that-requires-signatures)). The data layer uses 256-bit symmetric ciphers.

## Why do ML-KEM keys require signatures?

Anyone with the public key can seal an envelope that opens as genuine. A
[writer signature](concepts/signatures.md) proves that a trusted writer sealed it, header and
body: a public-key holder can't make one, and a reader can't change what was signed.

## Can I add my own cipher?

Yes, through the `DataCipher` SPI, but it is never used until you allow it: name its id in
`bulla.allow.ciphers`, and it must pass a self-test at startup. Listing it there means only
the listed ciphers are allowed, so list any built-in you still need too.
The built-ins, `AES-256-GCM-SHA256`, `AES-256-GCM-SHA384` and `ChaCha20-Poly1305-SHA256`, can't be replaced, and every cipher id
means one thing forever. Key backends and signature schemes are pluggable too, through the
`KeyWrapper` and `SignatureScheme` SPIs. See [Key Backends](backends/index.md#the-keywrapper-spi).

## Why is the data key 32 bytes? Can it be larger?

The data key is fixed at 32 bytes by format version 1, and that fixes its **strength**, 256 bits,
not the size of any key derived from it: HKDF derives the cipher, MAC and commitment keys of
whatever length each cipher needs. Every cipher, key wrapper and standard in scope tops out at
256-bit strength, including the CNSA 2.0 profile, so a larger key would add nothing but parsing
and downgrade surface. If one is ever needed, it will be a new format version, not a setting.

## Does Bulla cache unwrapped keys?

No. A read cache of unwrapped keys would bypass KMS authorization, revocation and audit.

## Does Bulla create or rotate keys in my KMS?

No. Bulla uses keys; creating, rotating and deleting them stays with your KMS tooling.

## Where does the context go? Is it stored?

Nowhere. The [context](concepts/context.md) is never stored and never sent to a KMS. You
supply it again on open, and core checks it in the header MAC.

## Why is every failure the same exception?

So an attacker learns nothing from *which* check failed. Tampering, a wrong context, a wrong
key and a missing signature all look the same. Retryable KMS failures and unusable keys are
the exceptions, because you need to act on them.

## Can I read what protects my data without keys?

Yes: `env.header()` reads cipher, keys, key versions and signer without keys, for
inventory. The result is unauthenticated (it is only checked when the envelope is opened), so
use it to plan rotations, never to make a security decision. See
[Reading a header without keys](operations.md#reading-a-header-without-keys).

## Does it work with Spring Boot? Without it?

Both. The Spring Boot starter auto-configures `Bulla` from `bulla.*` properties, and backends
switch on by being on the classpath. Without Spring, the core has no dependencies beyond the
JDK; backends load through `ServiceLoader` and you configure a builder.

## What about JPA?

[`bulla-hibernate`](hibernate.md) seals `@Sealed` `String` fields of Hibernate entities: the
column holds only an envelope, bound to the row's id and tenant, and a refresh sweep reseals
stale values after a key rotation. Other JPA providers, such as EclipseLink, aren't supported. Google Cloud
KMS and Azure Key Vault are supported: see [Key Backends](backends/index.md).

## Can I search by a sealed value?

No. Every seal uses a fresh data key, so the same value seals to a different envelope each time,
and no query can match it; `bulla-hibernate` [refuses such queries](hibernate.md#queries). Bulla has
no searchable or deterministic mode. Look rows up by something you don't seal, such as their id.

## Can `@Sealed` go on a field that isn't a `String`?

No: any other type is refused at startup. Keep a `String` field and convert in the entity's getter
and setter, or seal the value yourself with a [kind](guides/own-data.md) and its own codec:

```java
import java.time.LocalDate;
import java.util.UUID;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.ValueCodec;

static final ValueCodec<LocalDate> DATE =
    ValueCodec.of(
        date -> ValueCodec.utf8().encode(date.toString()),
        bytes -> LocalDate.parse(ValueCodec.utf8().decode(bytes)));

static final Kind<UUID, LocalDate> BIRTH_DATE =
    Kind.of("acme.patient-birth-date", UUID.class, DATE)
        .contextUuid("patient", id -> id)
        .unsigned();
```

## Can I store passwords with Bulla?

Don't. Bulla encrypts, so whoever holds the key can read every value back. A password only needs
checking, so hash it with a password hash such as Argon2id or bcrypt (Spring Security's
`PasswordEncoder`, for example).

## Does it run on Java 17 or 21?

No. Bulla needs Java 25 or later, and there is no build for earlier versions.

## Will Bulla support more algorithms, such as X-Wing?

Yes, through the `bulla-bouncycastle` add-on module, so the core stays dependency-free. It
ships the SLH-DSA signatures and the X-Wing (ML-KEM-768 + X25519) key wrapper,
`X-WING-DRAFT-11-SHA256`, pinned to draft-connolly-cfrg-xwing-kem-11 and provisional until the
RFC is final (its envelopes always open; see [Key Backends](backends/index.md)), and the HQC key
wrappers, `HQC-128-20261012-SHA256` ... `HQC-256-20261012-SHA256`, pinned to the HQC
specification of 2026-10-12 and provisional until FIPS 207 is final, which is expected to change
their bytes and so need a rewrap (their envelopes always open); KEMs such as FrodoKEM and Classic
McEliece plug in as key wrappers, and FN-DSA as a signature scheme once FIPS 206
is final. Envelopes record their algorithms, so adding one never changes existing data.

Extra data ciphers (AES-GCM-SIV, XChaCha20-Poly1305, AEGIS) are deferred until someone needs
one: every envelope has a fresh data key and counter nonces, so a nonce never repeats and
they would add no security. AEGIS also waits for Bouncy Castle or the JDK to ship it.

## Does it work with HashiCorp Vault?

The OpenBao module uses the Transit API, which Vault shares, so it may work. OpenBao is the
supported and tested target.
