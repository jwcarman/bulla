# Getting Started

!!! note "Coming with v1"
    Bulla is not released, so the artifacts below are not on Maven Central yet; until
    0.1.0 ships, install them from a clone with `./mvnw install`.

Bulla is meant to be drop-in: add the starter, configure a key, inject `Bulla`. Every
cryptographic choice has a safe default, and nothing unsafe can be configured.

## Requirements

- Java 25+
- Spring Boot 4.x, only if you use the starter

## 1. Add the starter

Import the BOM so every Bulla module shares one version, then add the starter. Add a
backend module only for a key management service you use; local keys and ML-KEM are in
`bulla-core`.

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-spring-boot-starter</artifactId>
</dependency>
<dependency>  <!-- only if using AWS KMS -->
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-aws-kms</artifactId>
</dependency>
```

Backends switch on by being on the classpath: each backend module has its own
auto-configuration that activates when the module and its SDK are present.

## 2. Configure a key

One key is enough. With exactly one configured key, it is the key every new envelope is
sealed with.

```yaml
bulla:
  keys:
    main:
      alg: AWS-KMS
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234
```

Or, with no key management service at all, a local key (a 32-byte master key in base64,
from a secret store or the environment):

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/drop-in.yml"
```

The `kid` is stored in every envelope and never changes; the entry name (`main`) can be
renamed freely. See [Configuration](configuration.md) for everything else.

Startup fails fast with a `BullaConfigurationException` naming the setting at fault, never
at first use.

## 3. Seal and open

Inject `Bulla` and pass a [context](concepts/context.md) naming what the value belongs to,
on seal and again on open:

```java
byte[] env = bulla.seal(record, Context.of("table", "patients", "id", id));
byte[] rec = bulla.open(env, Context.of("table", "patients", "id", id)).bytes();
```

`open` verifies everything (header, key commitment, signature policy and every frame)
before it returns. If anything fails, you get one `EnvelopeOpenException` with one message;
nothing says which check failed.

Values of any size work: streaming variants seal and open without holding the whole value
in memory. See [Operations](operations.md).

[Spring Boot](spring-boot.md) has complete, tested examples for AWS KMS, OpenBao, signing
and allow and forbid lists, and shows how to supply your own beans and route the audit
logger.

## Defaults

| Setting | Default |
|---|---|
| Data cipher | AES-256-GCM |
| Frame size | 64 KiB |
| Sealing keys | The only configured key, when there is exactly one |
| Signatures | Required for ML-KEM keys, optional for local and KMS keys |
| `deployment` | Required only when signers are configured |

There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: those are fixed
by the format or by the cipher's id. Configuration names keys, signers, the seal cipher and
which add-on ciphers to allow.

## Without Spring

Bulla's core has no dependencies beyond the JDK. Without Spring, backends are found with
`ServiceLoader`, and keys and policy are set with a builder (`Bulla.builder()`).
**Coming with v1:** the builder's full API is documented when it ships.
