---
hide:
  - navigation
  - toc
---

<div class="jw-hero" markdown>

# ![](assets/logo/bulla-icon.svg){ .bulla-hero__mark } Bulla

<p class="jw-hero__tagline">Envelope encryption you can change.</p>

*Pronounced* **BULL-uh** (/ˈbʊl.ə/), *like "bull" with an "uh" on the end.* · Java 25+ · Spring Boot 4.x (starter only)

<div class="jw-seal" role="img" aria-label="The envelope's magic bytes, 89 42 55 4C, closed by a seal"><span>89</span><span>42</span><span>55</span><span>4C</span><span></span></div>

<p class="jw-hero__actions">
  <a class="md-button md-button--primary" href="getting-started/">Get started</a>
  <a class="md-button" href="https://github.com/jwcarman/bulla">View on GitHub</a>
</p>

</div>

!!! note "Pre-1.0"
    The byte format is frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1, readable
    forever), and the published [test vectors](format/vectors.md) pin it; the Java API may
    change in 0.x minor releases until 1.0. The design and the code have not been
    independently audited; an outside cryptographic review is planned before 1.0. See the
    [format specification](format/spec.md).

Bulla is a crypto-agility library for Java: algorithms, keys, KEMs and key management
services change by configuration, and changing anything about keys never re-encrypts
your data.

## Why

Cryptography around stored data changes over its lifetime: algorithms get deprecated or
broken (post-quantum migration is the current example), keys get rotated or compromised,
and organizations move between key management services. Bulla makes each of those a
configuration change:

- **Every envelope describes itself.** It records its data cipher, key-wrapping scheme,
  key and signer, so old and new data live side by side and inventory needs no keys.
  See [Envelopes](concepts/envelopes.md).
- **Key changes are rewraps.** Moving to a new key, KEM or KMS rewrites only the small
  key layer. A multi-gigabyte value is never re-encrypted to change keys.
  See [Key Rotation](concepts/key-rotation.md).
- **Policy, not code.** Configuration says what new data uses, what old data may still use
  (and is reported stale), and what is refused. See [Configuration](configuration.md).
- **One way in.** A [kind](guides/own-data.md) declares a value's purpose, context, encoding
  and writer once, shared by writer and readers; sealers, openers and refreshers do the rest,
  with four verbs (`seal`, `open`, `refresh`, `endorse`) that are the same in memory and
  [streamed](guides/bytes-and-streams.md). Staleness is reported by default, and
  [keeping values current](guides/keeping-values-current.md) is one call.
- **Safe by default.** A fresh data key per value, key commitment, framed streaming with
  truncation detection, context binding, optional writer signatures for post-quantum KEMs,
  and one generic error for every failed check. See [Security](security.md).

## What's in a name?

A *bulla* (plural *bullae*) is a clay envelope from ancient Mesopotamia and Elam, used from
around 3500 BC at sites such as Uruk and Susa. To record a transaction (say, a delivery of
grain or sheep) people sealed small clay counting tokens inside a hollow clay ball. Before
the clay dried, they pressed marks into the outside showing what was inside, and rolled
their cylinder seals across it to show who had sealed it. Anyone could read the outside;
only breaking the ball open revealed the tokens, and a broken ball couldn't be resealed
without it showing.

Many archaeologists think those marks on the outside of bullae were one of the steps toward
writing itself: once the outside said what was inside, the tokens became optional, and the
marks moved onto flat clay tablets.

That five-thousand-year-old object is this library's design:

| The clay bulla | A Bulla envelope |
|---|---|
| Tokens sealed inside | Your data, encrypted |
| Marks on the outside saying what's inside | A self-describing header: cipher, key-wrapping scheme, key, version |
| The sealer's cylinder seal rolled across it | An optional writer signature |
| Can't be opened and resealed unnoticed | Authenticated encryption: any change by someone without a key is detected |

The word itself is Latin for a bubble or knob. It later named the metal seals attached to
documents, which is how papal decrees came to be called *bulls*.

## Modules

| Module | What it is |
|---|---|
| `bulla-core` | The envelope format, data ciphers (AES-256-GCM-SHA256, AES-256-GCM-SHA384, ChaCha20-Poly1305-SHA256), streaming, policy, local keys, ML-KEM, ML-DSA writer signatures, the [CNSA 2.0 profile](cnsa.md)'s SHA-384 suites, and SPIs for add-on key wrappers, data ciphers, signature schemes and private key holders. No dependencies beyond the JDK. |
| [`bulla-aws-kms`](backends/aws-kms.md) | AWS KMS key wrapping, and ML-KEM and ML-DSA private keys held in AWS KMS. |
| [`bulla-gcp-kms`](backends/gcp-kms.md) | Google Cloud KMS key wrapping, and ML-KEM, X-Wing, ML-DSA and SLH-DSA private keys held in Cloud KMS. |
| [`bulla-azure-keyvault`](backends/azure-keyvault.md) | Azure Key Vault key wrapping, with an AES-256 key in a Premium vault or Managed HSM. |
| [`bulla-openbao`](backends/openbao.md) | OpenBao Transit key wrapping, and ML-DSA private keys held in Transit. |
| [`bulla-pkcs11`](backends/pkcs11.md) | Keys held in an HSM through PKCS#11. |
| [`bulla-autoconfigure`, `bulla-spring-boot-starter`](spring-boot.md) | Spring Boot support: `bulla.*` properties bound into one `Bulla` bean; backends switch on by being on the classpath. |
| [`bulla-bouncycastle`](bouncycastle.md) | The SLH-DSA signature schemes (FIPS 205), the X-Wing hybrid key wrapper (`X-WING-DRAFT-11-SHA256`) and the HQC key wrappers, on Bouncy Castle's lightweight API. |
| [`bulla-hibernate`](hibernate.md) | Sealed Hibernate entity fields: a `@Sealed` `String` field's column holds only an envelope, bound to the row's id and tenant. |
| `bulla-bom` | Version alignment. |

More algorithms in `bulla-bouncycastle` are planned.
