<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/bulla-lockup-dark.svg">
    <img src="docs/assets/logo/bulla-lockup-light.svg" alt="Bulla" width="330">
  </picture>
</p>

# Bulla

*Pronounced* **BULL-uh** (/ˈbʊl.ə/), *like "bull" with an "uh" on the end.*

[![CI](https://github.com/jwcarman/bulla/actions/workflows/maven.yml/badge.svg)](https://github.com/jwcarman/bulla/actions/workflows/maven.yml)
[![CodeQL](https://github.com/jwcarman/bulla/actions/workflows/github-code-scanning/codeql/badge.svg)](https://github.com/jwcarman/bulla/actions/workflows/github-code-scanning/codeql)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/jwcarman/bulla/badge)](https://scorecard.dev/viewer/?uri=github.com/jwcarman/bulla)
[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18085/badge)](https://www.bestpractices.dev/projects/18085)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Java](https://img.shields.io/badge/dynamic/xml?url=https://raw.githubusercontent.com/jwcarman/bulla/main/pom.xml&query=//*[local-name()='maven.compiler.release']/text()&label=Java&color=orange)](https://openjdk.org/)

[![Maintainability Rating](https://sonarcloud.io/api/project_badges/measure?project=jwcarman_bulla&metric=sqale_rating)](https://sonarcloud.io/summary/new_code?id=jwcarman_bulla)
[![Reliability Rating](https://sonarcloud.io/api/project_badges/measure?project=jwcarman_bulla&metric=reliability_rating)](https://sonarcloud.io/summary/new_code?id=jwcarman_bulla)
[![Security Rating](https://sonarcloud.io/api/project_badges/measure?project=jwcarman_bulla&metric=security_rating)](https://sonarcloud.io/summary/new_code?id=jwcarman_bulla)
[![Quality Gate Status](https://sonarcloud.io/api/project_badges/measure?project=jwcarman_bulla&metric=alert_status)](https://sonarcloud.io/summary/new_code?id=jwcarman_bulla)
[![Coverage](https://sonarcloud.io/api/project_badges/measure?project=jwcarman_bulla&metric=coverage)](https://sonarcloud.io/summary/new_code?id=jwcarman_bulla)

**📖 Documentation: [jwcarman.github.io/bulla](https://jwcarman.github.io/bulla/)**

**Envelope encryption you can change.** Bulla is a crypto-agility library for Java:
algorithms, keys, KEMs and key management services change by configuration, and changing
anything about keys never re-encrypts your data.

> [!WARNING]
> Bulla is in development. There is no release yet, and nothing here is ready to
> protect real data. The design is in
> [docs/superpowers/specs/2026-12-12-bulla-design.md](docs/superpowers/specs/2026-12-12-bulla-design.md).

## Why

Cryptography around stored data changes over its lifetime: algorithms get deprecated or
broken (post-quantum migration is the current example), keys get rotated or compromised,
and organizations move between key management services. Bulla makes each of those a
configuration change:

- **Every envelope describes itself.** It records its data cipher, key-wrapping scheme,
  key and signer, so old and new data live side by side and inventory needs no keys.
- **Key changes are rewraps.** Moving to a new key, KEM or KMS rewrites only the small
  key layer. A multi-gigabyte value is never re-encrypted to change keys.
- **Policy, not code.** Configuration says what new data uses, what old data may still use
  (and is reported stale), and what is refused.
- **Safe by default.** A fresh data key per value, key commitment, framed streaming with
  truncation detection, context binding, optional writer signatures for post-quantum KEMs,
  and one generic error for every failed check.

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
| Can't be opened and resealed unnoticed | Authenticated encryption: any change is detected |

The word itself is Latin for a bubble or knob. It later named the metal seals attached to
documents, which is how papal decrees came to be called *bulls*.

## Quick start (Spring Boot)

Add the starter (with the `bulla-bom` imported for the version):

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-spring-boot-starter</artifactId>
</dependency>
```

Configure one key, with its master key from the environment (`openssl rand -base64 32`):

```yaml
bulla:
  keys:
    main:
      alg: LOCAL-HKDF-SHA256
      kid: main-2026                    # stored in every envelope; never change it
      secret: ${BULLA_LOCAL_KEY}        # 32 random bytes, base64, from the environment
```

Inject `Bulla`, and name the record each value belongs to:

```java
byte[] env = bulla.seal(record, Context.of("table", "patients", "id", id));
byte[] rec = bulla.open(env, Context.of("table", "patients", "id", id)).bytes();
```

See [Spring Boot](docs/spring-boot.md) for AWS KMS, OpenBao, signing and policy examples.

## Planned modules

| Module | What it is |
|---|---|
| `bulla-core` | The envelope format, data ciphers (AES-256-GCM, ChaCha20-Poly1305), streaming, policy, local keys, ML-KEM, ML-DSA writer signatures, and SPIs for add-on key wrappers, data ciphers and signature schemes. No dependencies beyond the JDK. |
| [`bulla-aws-kms`](docs/backends/aws-kms.md) | AWS KMS key wrapping: any number of KMS keys, multi-Region equivalents, `call-as` aliases. Depends only on the AWS SDK v2 `kms` client. |
| [`bulla-openbao`](docs/backends/openbao.md) | OpenBao Transit key wrapping (token, AppRole or Kubernetes auth). Depends only on the JDK `HttpClient` and Jackson's streaming `jackson-core`. |
| [`bulla-autoconfigure`, `bulla-spring-boot-starter`](docs/spring-boot.md) | Spring Boot support: `bulla.*` properties bound into one `Bulla` bean; backends switch on by being on the classpath. |
| `bulla-bom` | Version alignment. |

JPA support, further key management services (GCP, Azure) and a `bulla-bouncycastle`
module for algorithms the JDK lacks (X-Wing, HQC and other post-quantum KEMs; SLH-DSA
signatures) are planned as add-on modules.

## Requirements

- Java 25+
- Spring Boot 4.x, only if you use the starter

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md). Report security issues privately, as described in
[SECURITY](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
