# Getting Started

Bulla is meant to be drop-in: add the starter, configure a key, inject `Bulla`. Every
cryptographic choice has a safe default, and nothing unsafe can be configured. Not using
Spring? Skip to [Without Spring](#without-spring).

## Requirements

- Java 25+
- Spring Boot 4.x, only if you use the starter

## 1. Add the starter

Import the BOM so every Bulla module shares one version, then add the starter. Add a
backend module only for a key management service you use; local keys and ML-KEM are in
`bulla-core`.

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.jwcarman.bulla</groupId>
      <artifactId>bulla-bom</artifactId>
      <version>0.2.0</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>
```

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

With Gradle, use `implementation(platform("org.jwcarman.bulla:bulla-bom:0.2.0"))` and the
same artifact ids without versions.

Backends switch on by being on the classpath, found through `ServiceLoader`; the key-service
modules (AWS KMS, Google Cloud KMS, Azure Key Vault, OpenBao) also contribute default Spring
beans when the module and its SDK are present.

## 2. Configure a key

One key is enough. With exactly one configured key, it is the key every new envelope is
sealed with.

```yaml
bulla:
  keys:
    main:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234
```

Or, with no key management service at all, a local key: a 32-byte master key in base64
(`openssl rand -base64 32`), from a secret store or the environment, never from a file in
your repository ([Where secrets live](secrets.md) shows the options):

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/drop-in.yml"
```

The `kid` is stored in every envelope and never changes; the entry name (`main`) can be
renamed freely. See [Configuration](configuration.md) for everything else.

Startup fails fast with a `ConfigurationException` naming the setting at fault, never
at first use.

## 3. Seal and open

Inject `Bulla` and pass a [context](concepts/context.md) naming what the value belongs to,
on seal and again on open:

```java
Envelope env = bulla.seal(record, Context.of("table", "patients", "id", id));
byte[] rec = bulla.open(env, Context.of("table", "patients", "id", id)).value();
```

`open` verifies everything (header, key commitment, signature policy and every frame)
before it returns. If anything fails, you get one `RefusedException` with one message;
nothing says which check failed.

Values of any size work: streaming variants seal and open without holding the whole value
in memory. See [Operations](operations.md).

[Spring Boot](spring-boot.md) has complete, tested examples for AWS KMS, OpenBao, signing
and allow and forbid lists, and shows how to supply your own beans and route the audit
logger.

## Defaults

| Setting | Default |
|---|---|
| Data cipher | AES-256-GCM-SHA256 |
| Frame size | 64 KiB |
| Sealing keys | The only configured key, when there is exactly one |
| Signatures | Required for ML-KEM keys (and add-on KEMs), optional for local and KMS keys |
| `deployment` | Required only when signers are configured |

There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: those are fixed
by the format or by the cipher's id. Configuration names keys, signers, the seal cipher and
which add-on ciphers to allow.

## One key per service, one context per record

A common shape for an application that stores encrypted records: one key whose secret comes
from the environment, and a context that names each record by a stable id. The context is
what stops a ciphertext copied into another row from opening there.

```java
byte[] seal(String recordId, byte[] value) {
  return bulla.seal(value, Context.of("record", recordId));
}

byte[] open(String recordId, byte[] envelope) {
  return bulla.open(envelope, Context.of("record", recordId)).value();
}
```

Use a logical name and an id that never changes (a primary key, not a row number), and add a
tenant entry if one deployment serves several tenants. See [Context](concepts/context.md).

For post-quantum protection, make that one key an ML-KEM key instead. Its key pair comes
from the environment too, and because anyone with the public key can seal, ML-KEM keys
require a [writer signature](concepts/signatures.md) by default, so the service also needs
a signer:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/ml-kem-one-key.yml"
```

[Generating keys](backends/ml-kem.md#generating-keys) shows how to make all four values with
the JDK.

## Without Spring

Bulla's core has no dependencies beyond the JDK. Without Spring, add `bulla-core` (and any
backend module), describe each key with a `KeyConfig`, and build a `Bulla` with
`Bulla.builder()`. Backend modules on the classpath are found with `ServiceLoader`.

```java
Bulla bulla =
    Bulla.builder()
        .key(KeyConfig.local("main", "main-2026", System.getenv("BULLA_LOCAL_KEY")))
        .build();

Context ctx = Context.of("record", recordId);
Envelope envelope = bulla.seal(value, ctx);
byte[] opened = bulla.open(envelope, ctx).value();
```

`"main"` is the entry name, yours to rename; `"main-2026"` is the `kid`, stored in every
envelope, so it never changes. An unset variable fails at once, with a
`ConfigurationException` naming the key and the setting, never the value.

The same service on one ML-KEM key, with the signer it needs:

```java
Base64.Decoder base64 = Base64.getDecoder();
Bulla bulla =
    Bulla.builder()
        .deployment("prod")
        .key(
            KeyConfig.mlKem(
                "main",
                KeyAlgs.ML_KEM_768,
                "main-kem-2026",
                System.getenv("BULLA_KEM_PUBLIC_KEY"),
                System.getenv("BULLA_KEM_PRIVATE_KEY")))
        .signer(
            Identity.of(
                "app",
                IdentityKey.signing(
                    "app-2026",
                    SignatureSchemes.ML_DSA_65,
                    base64.decode(System.getenv("BULLA_SIGNER_PUBLIC_KEY")),
                    base64.decode(System.getenv("BULLA_SIGNER_PRIVATE_KEY")))))
        .sealSigner("app")
        .build();
```

`KeyConfig.mlKemWriterOnly(name, alg, kid, publicKey)` makes a key that seals but cannot
open, and `withState(KeyState.DECRYPT_ONLY)` or `withSignatures(SignaturePolicy.OPTIONAL)`
adjust any key. The key algorithm ids are constants on `KeyAlgs`, beside `Ciphers` and
`SignatureSchemes`.

Build a `Bulla` once and share it: it is thread-safe. `build()` validates everything and
throws a `ConfigurationException` naming the setting at fault.

Every `bulla.*` property maps onto one builder method or `KeyConfig` component:

| Property | Builder |
|---|---|
| `bulla.keys.<name>` | `.key(KeyConfig.local(name, kid, secret))`, `.key(KeyConfig.mlKem(name, alg, kid, publicKey, privateKey))`, `.key(KeyConfig.mlKemHeld(name, alg, kid, publicKey, privateKeyRef))`, or for any backend `.key(new KeyConfig(name, alg, kid, state, signatures, equivalents, KeySettings.of(settings)))` |
| `bulla.signers.<name>` | `.signer(Identity.of(name, IdentityKey.signing(sid, alg, publicKey, privateKey)))`, with `IdentityKey.held(sid, alg, publicKey, privateKeyRef)` for `private-key-ref` and one `IdentityKey.verifying(sid, alg, publicKey)` per earlier key |
| `bulla.verifiers.<name>` | `.verifier(Identity.of(name, IdentityKey.verifying(sid, alg, publicKey)))` |
| `bulla.deployment` | `.deployment("prod")` |
| `bulla.seal.keys` | `.sealKeys("main", "dr")` |
| `bulla.seal.signer` | `.sealSigner("app")` |
| `bulla.seal.cipher` | `.sealCipher(Ciphers.CHACHA20_POLY1305)` |
| `bulla.allow.ciphers` | `.allowCipher(id)` |
| `bulla.forbid.keys`, `algs` | `.forbidKid(kid)`, `.forbidAlg(alg)` |

Backend settings (`secret`, `public-key`, `call-as`, `address`, …) go into the key's
`KeySettings` under the same names as in YAML. Identity keys are raw bytes here, not base64.
To pass a backend instance you configured yourself (say, an AWS KMS client with your own
credentials), register it with `.keyWrapper(wrapper)`, and a private key holder with
`.privateKeyHolder(holder)`; see [AWS KMS](backends/aws-kms.md) and
[OpenBao Transit](backends/openbao.md).
