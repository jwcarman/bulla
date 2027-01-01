<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/logo/bulla-lockup-dark.svg">
    <img src="docs/assets/logo/bulla-lockup-light.svg" alt="Bulla" width="330">
  </picture>
</p>

# Bulla

*Pronounced* **BULL-uh** (/ˈbʊl.ə/), *like "bull" with an "uh" on the end.*

[![Maven Central](https://img.shields.io/maven-central/v/org.jwcarman.bulla/bulla-core)](https://central.sonatype.com/namespace/org.jwcarman.bulla)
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

**📖 Documentation: [jwcarman.org/bulla](https://jwcarman.org/bulla/)**

**Envelope encryption you can change.** Bulla is a crypto-agility library for Java:
algorithms, keys, KEMs and key management services change by configuration, and changing
anything about keys never re-encrypts your data.

> [!NOTE]
> **Status: pre-1.0.** The byte format is frozen at 0.1.0 (`headerVersion` 1 / `dataVersion`
> 1, readable forever), and the published [test vectors](docs/format/vectors.md) pin it; the
> Java API may change in 0.x minor releases until 1.0. **The design and the code have not been
> independently audited**; an outside cryptographic review is planned before 1.0.
> The API is `org.jwcarman.bulla` (the front door), `org.jwcarman.bulla.config` (settings),
> `org.jwcarman.bulla.error` (exceptions), `org.jwcarman.bulla.refresh` (refresh results and
> stale reads) and `org.jwcarman.bulla.spi` (for backends). Packages under
> `org.jwcarman.bulla.internal.*` are not API: they may change in any release without notice.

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
- **One way in.** A kind declares a value's purpose, context, encoding and writer once, shared
  by writer and readers; sealers, openers and refreshers do the rest, with four verbs (`seal`,
  `open`, `refresh`, `endorse`) that are the same in memory and streamed. Staleness is reported
  by default, and keeping values current is one call.
- **Safe by default.** A fresh data key per value, key commitment, framed streaming with
  truncation detection, context binding, optional writer signatures for post-quantum KEMs,
  and one generic error for every failed check.

## Installation

Import the `bulla-bom` so every Bulla module shares one version, then add the modules you
use. Local keys, ML-KEM and ML-DSA are in `bulla-core`; add a backend module only for a key
management service you use.

Maven:

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.jwcarman.bulla</groupId>
      <artifactId>bulla-bom</artifactId>
      <version>0.3.3</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>

<dependencies>
  <dependency>
    <groupId>org.jwcarman.bulla</groupId>
    <artifactId>bulla-core</artifactId>  <!-- or bulla-spring-boot-starter -->
  </dependency>
</dependencies>
```

Gradle (Kotlin DSL):

```kotlin
dependencies {
    implementation(platform("org.jwcarman.bulla:bulla-bom:0.3.3"))
    implementation("org.jwcarman.bulla:bulla-core") // or bulla-spring-boot-starter
}
```

## Quick start (plain Java)

Declare each kind of value once: what it is (its purpose) and what it belongs to (its
reference). Then seal and open it with one local key. `masterKey` is 32 random bytes in base64
(`openssl rand -base64 32`), from a secret store or the environment (say
`System.getenv("BULLA_LOCAL_KEY")`), never from a literal
([where secrets live](https://jwcarman.org/bulla/secrets/)):

```java
import java.util.UUID;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.config.KeyConfig;

// Declared once: a customer's SSN, bound to the customer it belongs to.
static final Kind<UUID, String> SSN =
    Kind.ofString("acme.customer-ssn", UUID.class).contextUuid("customer", id -> id);

// "main" names the entry (yours to rename); "main-2026" is the kid, stored in every
// envelope: to rotate, add a key with a new kid.
Bulla bulla = Bulla.builder().key(KeyConfig.local("main", "main-2026", masterKey)).build();

String column = bulla.sealer(SSN).seal(customerId, "123-45-6789").text(); // store this
String ssn = bulla.opener(SSN).open(customerId, Envelope.fromText(column)).value();
```

The column holds only the envelope's text. Copied into another customer's row, or opened as a
different kind, it refuses to open. Every failed check is one `RefusedException` with one
message.
See [Getting Started](https://jwcarman.org/bulla/getting-started/) for kinds, ML-KEM
keys, signers and policy.

## Quick start (Spring Boot)

Add `bulla-spring-boot-starter`, and configure one key with its master key from the
environment (or a secrets manager or mounted secret: see
[where secrets live](https://jwcarman.org/bulla/secrets/)):

```yaml
bulla:
  keys:
    main:
      alg: LOCAL-HKDF-SHA256
      kid: main-2026                    # stored in every envelope; to rotate, add a new key
      secret: ${BULLA_LOCAL_KEY}        # 32 random bytes, base64, from the environment
```

Declare each kind of value once: its purpose, the reference it belongs to, the context built
from that reference, and who writes it. Then seal and open through the `Bulla` bean:

```java
static final Kind<Long, String> DIAGNOSIS =
    Kind.ofString("acme.patient-diagnosis", Long.class)
        .contextLong("patient", Long::longValue)
        .unsigned();

Envelope env = bulla.sealer(DIAGNOSIS).seal(patientId, diagnosis);
String opened = bulla.opener(DIAGNOSIS).open(patientId, env).value();
```

Opening reports stale values (sealed under a key or cipher you are moving away from) without
being asked, and `bulla.refresher(DIAGNOSIS).refresh(patientId, env)` brings one up to date in
one call. See [Getting Started](https://jwcarman.org/bulla/getting-started/) for the
whole flow, and [Migrating from 0.2](docs/migrating-from-0.2.md) if you are upgrading.

In a unit test, `TestBulla.create()` from `bulla-test` (test scope) gives an instance with no
configuration and throwaway random keys; `TestBulla.signingAs(identity)` also signs, and
`sealStale` makes stale values for testing a refresh sweep. See
[Testing](https://jwcarman.org/bulla/testing/).

**Coding agents:** [`llms.txt`](llms.txt) indexes the docs, and the Claude Code skill in
[`skills/bulla/SKILL.md`](skills/bulla/SKILL.md) gives an agent the setup, the four operations,
a sweep, the error rules and the mistakes to avoid. Copy the `skills/bulla` directory into your
project's `.claude/skills/`.

See [Spring Boot](docs/spring-boot.md) for AWS KMS, OpenBao, signing and policy examples.
For a runnable application to copy from, with a sealed database column, key rotation and
OpenBao, see the [Spring Boot example](examples/spring-boot/README.md). With Java 25 and
nothing else, it is a post-quantum demo you can try in 60 seconds:

```bash
./mvnw -B install -DskipTests
./mvnw -pl examples/spring-boot spring-boot:run
```

Then follow [Try it in 60 seconds](examples/spring-boot/README.md#try-it-in-60-seconds), or
open <http://localhost:8080/> to explore the envelopes.

For the post-quantum headline, the [post-quantum intake example](examples/pq-intake/README.md)
runs a write-only intake that seals and signs submissions with ML-KEM-768 and ML-DSA-65 and
can't read any of them back, and an open-only reader that opens only content the intake signed,
each with its own keys in OpenBao KV (it needs Docker).

To see crypto agility from a prompt instead, the [CLI example](examples/cli/README.md)
moves a store of records from a local key to ML-KEM-768 and ML-DSA-65, changes the data
cipher, refreshes and retires the old key without stranding a record, and writes a
CycloneDX CBOM; it plays back as a scripted walkthrough too:

```bash
./mvnw -q -pl examples/cli exec:java
```

To watch a service move its keys from OpenBao Transit to an HSM by configuration alone,
rewrapping its records without re-encrypting any data and then stopping OpenBao, the
[agility example](examples/agility/README.md) needs only Docker:

```bash
cd examples/agility
docker compose up --build -d --wait
```

## Modules

| Module | What it is |
|---|---|
| `bulla-core` | The envelope format, data ciphers (AES-256-GCM-SHA256, AES-256-GCM-SHA384, ChaCha20-Poly1305-SHA256), streaming, policy, local keys, ML-KEM, ML-DSA writer signatures, the [CNSA 2.0 profile](docs/cnsa.md)'s SHA-384 suites, and SPIs for add-on key wrappers, data ciphers, signature schemes and private key holders. No dependencies beyond the JDK. |
| [`bulla-aws-kms`](docs/backends/aws-kms.md) | AWS KMS key wrapping: any number of KMS keys, multi-Region equivalents, `call-as` aliases; and ML-KEM and ML-DSA private keys held in AWS KMS. Depends only on the AWS SDK v2 `kms` client. |
| [`bulla-gcp-kms`](docs/backends/gcp-kms.md) | Google Cloud KMS key wrapping, and ML-KEM, X-Wing, ML-DSA and SLH-DSA-SHA2-128s private keys held in Cloud KMS. Depends on Google's `google-cloud-kms` client. |
| [`bulla-azure-keyvault`](docs/backends/azure-keyvault.md) | Azure Key Vault key wrapping: an AES-256 key in a Premium vault or Managed HSM encrypts each slot's key with AES-GCM. Depends on Microsoft's `azure-security-keyvault-keys` and `azure-identity`, over the JDK's HTTP client. |
| [`bulla-openbao`](docs/backends/openbao.md) | OpenBao Transit key wrapping (token, AppRole or Kubernetes auth), and ML-DSA private keys held in Transit. Depends only on the JDK `HttpClient` and Jackson's streaming `jackson-core`. |
| [`bulla-pkcs11`](docs/backends/pkcs11.md) | Keys held in an HSM through PKCS#11: the HSM derives each slot's key-wrapping key (NIST SP 800-108, HMAC-SHA256 or HMAC-SHA384). Uses the JDK's own SunPKCS11, never registered globally; no dependencies beyond `bulla-core`. |
| [`bulla-autoconfigure`, `bulla-spring-boot-starter`](docs/spring-boot.md) | Spring Boot support: `bulla.*` properties bound into one `Bulla` bean; backends switch on by being on the classpath. |
| [`bulla-bouncycastle`](docs/bouncycastle.md) | Algorithms the JDK lacks, on Bouncy Castle's lightweight API (no JCE provider is registered): the 12 SLH-DSA signature schemes (FIPS 205), the X-Wing hybrid key wrapper (`X-WING-DRAFT-11-SHA256`, ML-KEM-768 + X25519) and the HQC key wrappers (`HQC-128-20261012-SHA256` ...). Depends only on `bcprov-jdk18on`. |
| [`bulla-hibernate`](docs/hibernate.md) | Sealed Hibernate entity fields: a `@Sealed` `String` field's column holds only an envelope, bound to the row's id and tenant, sealed on write and opened on load; a refresh sweep and a bindings-file test. Depends on `hibernate-core` 7. |
| `bulla-bom` | Version alignment. |

More algorithms in
`bulla-bouncycastle` (other post-quantum KEMs; FN-DSA signatures) are
planned. Extra data ciphers (AES-GCM-SIV, XChaCha20-Poly1305, AEGIS) are deferred until
someone needs one: every envelope has a fresh data key and counter nonces, so a nonce never
repeats and they would add no security. AEGIS also waits for Bouncy Castle or the JDK to
ship it.

## The format

- [Design and format specification](docs/superpowers/specs/2026-12-12-bulla-design.md):
  §6, the byte format, is normative.
- [Test vectors](docs/format/vectors.md): every vector under
  `bulla-core/src/test/resources/vectors/` opens, or is refused, exactly as recorded.
- [Independent Python decoder](tools/bulla-py/README.md): a second implementation written
  from the specification alone, run against every vector in CI.
- [Documentation site](https://jwcarman.org/bulla/), with the
  [API docs](https://jwcarman.org/bulla/api/).

## Requirements

- Java 25+
- Spring Boot 4.x, only if you use the starter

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

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md). Report security issues privately, as described in
[SECURITY](SECURITY.md).

## License

[Apache License 2.0](LICENSE)
