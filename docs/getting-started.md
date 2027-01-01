# Getting Started

Bulla is meant to be drop-in: add the starter, configure a key, declare a kind, inject
`Bulla`. Every cryptographic choice has a safe default, and nothing unsafe can be configured.
Not using Spring? Skip to [Without Spring](#without-spring).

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
      <version>0.3.3</version>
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

With Gradle, use `implementation(platform("org.jwcarman.bulla:bulla-bom:0.3.3"))` and the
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

## 3. Declare a kind

A **kind** says what one kind of value is: its purpose, the reference it belongs to, how it
becomes bytes, the context that binds it to its record, and who writes it. It holds no keys and
does nothing by itself. Declare it once, as a constant:

```java
import java.util.UUID;
import org.jwcarman.bulla.Kind;

record PatientRef(UUID tenantId, UUID patientId) {}

static final Kind<PatientRef, String> DIAGNOSIS =
    Kind.ofString("acme.patient-diagnosis", PatientRef.class)
        .contextUuid("tenant", PatientRef::tenantId)
        .contextUuid("patient", PatientRef::patientId)
        .unsigned();
```

- **The purpose** (`acme.patient-diagnosis`) names the kind of value and goes into the context.
  Write it by hand and never change it once data exists: it is not derived from a class, field
  or column name, so a rename can't break stored values. It must be printable (no spaces), at
  most 128 bytes in UTF-8, and not `raw`.
- **The reference** (`PatientRef`) is what a reader has when it wants the value back: here a
  tenant and an id. The context is built from it, so a value copied into another patient's row
  doesn't open there.
- **The writer.** `.unsigned()` says this service doesn't sign these values, which suits one
  application reading its own data with a local or KMS key. A kind that another service reads
  names its writer with `.writtenBy("acme.billing")` instead; see
  [One writer, other readers](guides/writer-and-readers.md).

## 4. Seal, open and refresh

Inject `Bulla` and create a sealer, an opener and a refresher for the kind. They are immutable
and thread-safe, so create them once, typically as beans:

```java
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Sealer;
import org.springframework.stereotype.Service;

@Service
class DiagnosisStore {

  private final Sealer<PatientRef, String> sealer;
  private final Opener<PatientRef, String> opener;

  DiagnosisStore(Bulla bulla) {
    this.sealer = bulla.sealer(DIAGNOSIS);
    this.opener = bulla.opener(DIAGNOSIS);
  }

  String protect(PatientRef ref, String diagnosis) {
    return sealer.seal(ref, diagnosis).text();               // store this in a text column
  }

  String read(PatientRef ref, String stored) {
    return opener.open(ref, Envelope.fromText(stored)).value();
  }
}
```

`open` verifies everything (header, context, key commitment, signature policy and every frame)
before it decodes anything, and always returns an `Opened<V>`: the value, its `provenance()`
(who wrote it), its `staleness()` and `openedBy()` (the key that opened it). Take `.value()` when
the value is all you need. If anything fails to authenticate, you get one `RefusedException`
with one message; nothing says which check failed. Opening never writes anything back.

Keys change over a value's life, so stored values go **stale**: sealed under a key, cipher or
signing key that is no longer the current one. Opening reports that for you (it is logged by
default, or counted in Micrometer with the starter), and a refresher brings a value up to date
in one call:

```java
import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.refresh.RefreshOutcome;

Refresher<PatientRef> refresher = bulla.refresher(DIAGNOSIS);

if (refresher.refresh(ref, envelope) instanceof RefreshOutcome.Replaced(var fresh, var _)) {
  store.replaceIfUnchanged(ref, envelope, fresh);     // compare-and-set
}
```

`refresh` returns a `RefreshOutcome`: `Current` (nothing was stale), `Replaced` (store the
replacement) or `Blocked` (nothing could be applied). What it couldn't fix is reported to the
stale listener for you.

[Keeping values current](guides/keeping-values-current.md) shows the whole sweep, and
[Your own data](guides/own-data.md) the rest of what a kind can say.

Values of any size work: the same verbs take streams for a byte kind (`Kind.ofBytes`, whose
`ByteSealer` and `ByteOpener` stream), without holding the whole value in memory. See
[Bytes and streams](guides/bytes-and-streams.md).

## 5. Test without configuration

Add `bulla-test` at test scope, and `TestBulla.create()` gives a `Bulla` with no configuration:

```java
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.test.TestBulla; // org.jwcarman.bulla:bulla-test, test scope

TestBulla test = TestBulla.create();
Envelope envelope = test.bulla().sealer(DIAGNOSIS).seal(ref, "flu");
assertThat(test.bulla().opener(DIAGNOSIS).open(ref, envelope).value()).isEqualTo("flu");
```

Its keys are random and live only as long as the kit, so never use it outside tests.
`TestBulla.signingAs("acme.api-svc")` also signs, for `.writtenBy(...)` kinds and `endorse`, and
`sealStale` makes stale values for testing a refresh sweep. [Testing](testing.md) has the rest.

[Spring Boot](spring-boot.md) has complete, tested configuration examples for AWS KMS, OpenBao,
signing and allow and forbid lists, and shows how to supply your own beans and route the audit
logger.

## Defaults

| Setting | Default |
|---|---|
| Data cipher | AES-256-GCM-SHA256 |
| Frame size | 64 KiB |
| Sealing keys | The only configured key, when there is exactly one |
| Signatures | Required for ML-KEM keys (and add-on KEMs), optional for local and KMS keys |
| `deployment` | Required only when signers or verifiers are configured |
| Stale reads | Logged; counted in Micrometer when the starter finds it |

There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: those are fixed
by the format or by the cipher's id. Configuration names keys, signer and verifier identities,
the seal cipher and which add-on ciphers to allow.

## Post-quantum: one ML-KEM key

For post-quantum protection, make the one key an ML-KEM key instead. Its key pair comes from the
environment too, and because anyone with the public key can seal, ML-KEM keys require a
[writer signature](concepts/signatures.md) by default, so the service also needs a signer
identity:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/ml-kem-one-key.yml"
```

The kind then says who writes it, rather than `.unsigned()`, which a key that requires
signatures refuses:

```java
static final Kind<PatientRef, String> DIAGNOSIS =
    Kind.ofString("acme.patient-diagnosis", PatientRef.class)
        .contextUuid("tenant", PatientRef::tenantId)
        .contextUuid("patient", PatientRef::patientId)
        .writtenBy("app");
```

[Generating keys](backends/ml-kem.md#generating-keys) shows how to make all four values with
the JDK.

## Without Spring

Bulla's core has no dependencies beyond the JDK. Without Spring, add `bulla-core` (and any
backend module), describe each key with a `KeyConfig`, and build a `Bulla` with
`Bulla.builder()`. Backend modules on the classpath are found with `ServiceLoader`.

```java
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Sealer;
import org.jwcarman.bulla.config.KeyConfig;

Bulla bulla =
    Bulla.builder()
        .key(KeyConfig.local("main", "main-2026", System.getenv("BULLA_LOCAL_KEY")))
        .build();

Sealer<PatientRef, String> sealer = bulla.sealer(DIAGNOSIS);
Opener<PatientRef, String> opener = bulla.opener(DIAGNOSIS);

Envelope envelope = sealer.seal(ref, diagnosis);
String opened = opener.open(ref, envelope).value();
```

`"main"` is the entry name, yours to rename; `"main-2026"` is the `kid`, stored in every
envelope, so it never changes. An unset variable fails at once, with a
`ConfigurationException` naming the key and the setting, never the value.

The same service on one ML-KEM key, with the signer it needs:

```java
import java.util.Base64;
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyAlgs;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.SignatureSchemes;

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

With this configuration the kind is `.writtenBy("app")`, as above.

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
| `bulla.open-only` | `.openOnly()` |
| `bulla.seal.cipher` | `.sealCipher(Ciphers.CHACHA20_POLY1305)` |
| `bulla.allow.ciphers` | `.allowCipher(id)` |
| `bulla.forbid.keys`, `algs` | `.forbidKid(kid)`, `.forbidAlg(alg)` |
| (a `StaleListener` bean) | `.staleListener(listener)`, or `.staleListener(StaleListener.ignore())` |

Backend settings (`secret`, `public-key`, `call-as`, `address`, …) go into the key's
`KeySettings` under the same names as in YAML. Identity keys are raw bytes here, not base64.
To pass a backend instance you configured yourself (say, an AWS KMS client with your own
credentials), register it with `.keyWrapper(wrapper)`, and a private key holder with
`.privateKeyHolder(holder)`; see [AWS KMS](backends/aws-kms.md) and
[OpenBao Transit](backends/openbao.md).
