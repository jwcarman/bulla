# FAQ

## How do you pronounce it?

**BULL-uh** (/ˈbʊl.ə/), like "bull" with an "uh" on the end. The name comes from the
Mesopotamian clay envelope; see [What's in a name?](index.md#whats-in-a-name)

## Can I use it yet?

Not for real data. Bulla is in design and early development, with no release yet. Pages
marked **coming with v1** describe API that is still being built.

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

A [local key](backends/local.md) needs nothing but a 32-byte secret. A KMS
([AWS KMS](backends/aws-kms.md) or [OpenBao Transit](backends/openbao.md)) keeps the master
key out of your application and gives you audit and revocation. Since moving between them is
a rewrap, the first choice isn't permanent.

## Is Bulla post-quantum?

It can be. [ML-KEM](backends/ml-kem.md) keys (FIPS 203) wrap data keys with a post-quantum
KEM, and [writer signatures](concepts/signatures.md) use ML-DSA (FIPS 204), both from JDK 25.
Other post-quantum signature schemes (such as SLH-DSA) can be added as `SignatureScheme`
modules.
Moving existing data onto ML-KEM is a rewrap (or, for unsigned data, a
[migrate](operations.md#migrate)). The data layer uses 256-bit symmetric ciphers.

## Why do ML-KEM keys require signatures?

Anyone with the public key can seal an envelope that opens as genuine. A
[writer signature](concepts/signatures.md) proves which trusted writer sealed it.

## Can I add my own cipher?

No. The data-cipher list is closed (`AES-256-GCM`, `ChaCha20-Poly1305`) so that every cipher
id means one thing forever. Key backends, on the other hand, are pluggable through the
`KeyWrapper` SPI.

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

Yes: `Envelope.header(env)` reads cipher, keys, key versions and signer without keys, for
inventory. The result is unauthenticated (it is only checked when the envelope is opened), so
use it to plan rotations, never to make a security decision. See
[Reading a header without keys](operations.md#reading-a-header-without-keys).

## Does it work with Spring Boot? Without it?

Both. The Spring Boot starter auto-configures `Bulla` from `bulla.*` properties, and backends
switch on by being on the classpath. Without Spring, the core has no dependencies beyond the
JDK; backends load through `ServiceLoader` and you configure a builder.

## What about JPA, GCP KMS and Azure Key Vault?

Planned as add-on modules after the core settles, along with a bulk rewrap job.

## Will Bulla support more algorithms, such as X-Wing or SLH-DSA?

Yes, through a planned `bulla-bouncycastle` add-on module, so the core stays
dependency-free. Extra KEMs such as X-Wing (ML-KEM-768 + X25519), HQC, FrodoKEM and
Classic McEliece plug in as key wrappers; extra signatures such as SLH-DSA and FN-DSA come
with it too. Envelopes record their algorithms, so adding one never changes existing data.

## Does it work with HashiCorp Vault?

The OpenBao module uses the Transit API, which Vault shares, so it may work. OpenBao is the
supported and tested target.
