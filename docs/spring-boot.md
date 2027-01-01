# Spring Boot

`bulla-spring-boot-starter` binds the `bulla.*` properties into one `Bulla` bean. Add the
starter, configure at least one key, and build sealers, openers and refreshers for your kinds
from the `Bulla` bean.

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.jwcarman.bulla</groupId>
      <artifactId>bulla-bom</artifactId>
      <version>${bulla.version}</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>

<dependencies>
  <dependency>
    <groupId>org.jwcarman.bulla</groupId>
    <artifactId>bulla-spring-boot-starter</artifactId>
  </dependency>
  <dependency>  <!-- only for AWS-KMS-AES-256-GCM-SHA256 keys -->
    <groupId>org.jwcarman.bulla</groupId>
    <artifactId>bulla-aws-kms</artifactId>
  </dependency>
  <dependency>  <!-- only for OPENBAO-AES-256-GCM-SHA256 keys -->
    <groupId>org.jwcarman.bulla</groupId>
    <artifactId>bulla-openbao</artifactId>
  </dependency>
  <dependency>  <!-- only for PKCS11-SP800-108-HMAC-SHA256 keys -->
    <groupId>org.jwcarman.bulla</groupId>
    <artifactId>bulla-pkcs11</artifactId>
  </dependency>
</dependencies>
```

Local keys and ML-KEM are in `bulla-core`, which the starter brings. The BOM lists
`bulla-core`, `bulla-aws-kms`, `bulla-gcp-kms`, `bulla-azure-keyvault`, `bulla-openbao`,
`bulla-pkcs11`, `bulla-bouncycastle`, `bulla-hibernate`, `bulla-test` (test scope; see [Testing](testing.md)),
`bulla-autoconfigure` and `bulla-spring-boot-starter`, and nothing else: importing it never changes your Spring Boot, Jackson or cloud SDK versions.

Every YAML example on this page is a file that Bulla's own tests start a Spring Boot
application with, so what you see here is what is tested.

## One key from the environment

The smallest configuration: one local key whose master key comes from an environment
variable. With exactly one key, it is the key every new envelope is sealed with.

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/drop-in.yml"
```

Declare each kind of value once, as a constant, and make its sealer, opener and refresher
beans. They are immutable and thread-safe, and each is checked against the configuration
when it is created, so a mistake stops startup:

```java
import org.jwcarman.bulla.Bulla;
import org.jwcarman.bulla.Envelope;
import org.jwcarman.bulla.Kind;
import org.jwcarman.bulla.Opener;
import org.jwcarman.bulla.Refresher;
import org.jwcarman.bulla.Sealer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.stereotype.Service;

@Configuration
class PatientKinds {

  static final Kind<Long, String> DIAGNOSIS =
      Kind.ofString("acme.patient-diagnosis", Long.class)
          .contextLong("patient", Long::longValue)
          .unsigned();

  @Bean
  Sealer<Long, String> diagnosisSealer(Bulla bulla) {
    return bulla.sealer(DIAGNOSIS);
  }

  @Bean
  Opener<Long, String> diagnosisOpener(Bulla bulla) {
    return bulla.opener(DIAGNOSIS);
  }

  @Bean
  Refresher<Long> diagnosisRefresher(Bulla bulla) {
    return bulla.refresher(DIAGNOSIS);
  }
}

@Service
class PatientStore {

  private final Sealer<Long, String> sealer;
  private final Opener<Long, String> opener;

  PatientStore(Sealer<Long, String> sealer, Opener<Long, String> opener) {
    this.sealer = sealer;
    this.opener = opener;
  }

  String protect(long id, String diagnosis) {
    return sealer.seal(id, diagnosis).text();
  }

  String read(long id, String stored) {
    return opener.open(id, Envelope.fromText(stored)).value();
  }
}
```

The kind's context names the record the value belongs to: an envelope copied to another
record doesn't open. There are no properties for kinds, sealers, openers or refreshers: they
are code, built from the `Bulla` bean. See [Your own data](guides/own-data.md) for what a kind
can say, and [Keeping values current](guides/keeping-values-current.md) for the refresh sweep. Make a master key with
`openssl rand -base64 32`, and keep it in your secret store: [Where secrets live](secrets.md)
shows how to load it from Spring Cloud Vault, Spring Cloud AWS, a mounted secret or the
environment.

An ML-KEM key from the environment works the same way: `alg: ML-KEM-768-SHA256`, with
`public-key` and `private-key` placeholders instead of `secret`. ML-KEM keys require
[writer signatures](concepts/signatures.md) by default, so add a signer as in
[Signing](#signing), and declare the kind `.writtenBy` that signer rather than `.unsigned()`.

## AWS KMS with several keys

Each entry under `bulla.keys` is one key. `seal.keys` gives every new envelope a slot for
each listed key; any listed key opens it.

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/aws-kms.yml"
```

- `kid` is always a key ARN and never changes. `call-as` is the ARN Bulla calls, and its
  Region picks the endpoint: a service in us-west-2 calls its local replica of a
  multi-Region key while writing the same `kid` as everyone else.
- `equivalents` lists other replicas' ARNs, for envelopes that were written naming them.
- With the `bulla-aws-kms` jar on the classpath, the starter registers
  `AwsKmsKeyWrapper.Sha256` and `AwsKmsKeyWrapper.Sha384` beans and an `AwsKmsKeyHolder` bean
  (for [held ML-KEM and ML-DSA keys](backends/aws-kms.md#post-quantum-keys-in-kms)), all on the
  AWS SDK's default credentials chain. See [AWS KMS](backends/aws-kms.md) for the IAM
  permissions and errors.

## OpenBao with AppRole

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/openbao-approle.yml"
```

The server and its login are set once, under `bulla.openbao`, for every OpenBao key; a key
names only its Transit key. Token and Kubernetes auth use `bulla.openbao.token` (an explicit
`auth.method: token` then needs `token` or `token-file`) or `auth.method: kubernetes`. Anything left unset falls back to
`BAO_ADDR`, `BAO_TOKEN` and the other variables the `bao` CLI reads;
[OpenBao Transit](backends/openbao.md#the-server) lists every setting.

## Signing

A signer proves which service sealed an envelope and that its content is what that service
wrote. This is the usual post-quantum shape:
an ML-KEM key, which requires signatures, and an ML-DSA signer.

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/signing.yml"
```

A signer is an identity with a list of keys: exactly one has the private key and signs; any
others are earlier keys, public keys only, whose values are re-signed with it. To rotate,
add the new key with the private key and keep the old one as an earlier key
([Rotating a signing key](concepts/key-rotation.md#rotating-a-signing-key)). A kind written by
this signer says so, `.writtenBy("app")`, and its readers then accept only that identity; see
[One writer, other readers](guides/writer-and-readers.md). Keys are
base64, in the scheme's own encoding. For ML-DSA that is the raw FIPS 204 public key and the
32-byte private seed (not X.509 or PKCS#8). Services that only read list their writers under
`bulla.verifiers`, public keys only, and run [open-only](#reading-only). `deployment` is bound into every signature, so a signed
envelope from `staging` doesn't open in `prod`.

## Reading only

A service that opens envelopes and never seals one sets `bulla.open-only: true`. This
reader holds the ML-KEM private key and only the writer's public key, so it opens what that
writer signed and can neither seal nor sign:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/ml-kem-reader.yml"
```

On an open-only service no `bulla.seal.*` setting and no `bulla.signers` may be set, every key must be able to
open, and creating a sealer or a refresher fails with a `ConfigurationException`, so a bean
that makes one stops startup. Openers work as usual.
Setting `bulla.seal.keys` to an empty list does **not** make a service open-only: an empty
list is the same as leaving it unset. [Open-only services](configuration.md#open-only-services)
lists every rule.

## Allowing and forbidding

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/policy.yml"
```

- `allow.ciphers` is an exact allowlist: once set, only the ciphers it lists seal and open,
  built-ins included, and `seal.cipher` must be one of them. Unset, every built-in is
  allowed. An add-on data cipher (from a module on the classpath) is used only once
  `allow.ciphers` names it. Allowing an id that no module provides fails startup.
- `forbid` refuses things outright: envelopes that use them don't open. Keys are
  forbidden by `kid`, never by entry name. Forbidding strands data, so retire a key through
  `state: decrypt-only` and a refresh first. To stop trusting a signing key, remove it from its identity.

[Configuration](configuration.md) describes every setting.

## Property names

- Bulla's own settings and every backend setting it knows (`secret`, `public-key`,
  `call-as`, `key-label`, `bulla.openbao.*` and the rest) are typed properties, so
  they get IDE completion with descriptions, and Spring Boot's relaxed binding applies:
  `private-key-ref`, `privateKeyRef` and `private_key_ref` are the same setting, and an
  environment variable follows Spring Boot's usual mapping (`BULLA_KEYS_MAIN_SECRET` for
  `bulla.keys.main.secret`).
- An entry name is a map key, so it is used as written. Use lowercase names with dashes
  (`orders-dr`). An environment variable can't express a dash inside a map key, which is
  one more reason to keep the keys in `application.yml` and only the secret values in the
  environment, as the examples do.
- Settings for an add-on key wrapper go under `extra`, by the names its documentation
  gives. `extra` is a plain map that accepts any name, and passes names as written. Use
  the bracket form for a name with a dot or a capital letter. A list is passed as one
  comma-separated setting, so its elements may not contain commas (startup fails if one
  does). Once bound, a list element can't be told from a name ending in a dot and digits
  (`name.0`), so such names are read as list elements and must form a whole list numbered
  from 0 without gaps or repeats; startup fails on any other name ending in digits, such as
  `api.v.2`:

  ```yaml
  --8<-- "bulla-autoconfigure/src/test/resources/examples/extra.yml"
  ```
- **A misspelled property fails startup.** Every property under `bulla.*` must be one
  Bulla knows (anything goes under `extra`). A typo such as `signature:` for
  `signatures:` or `forbid.kids` for `forbid.keys` would otherwise be ignored and leave a
  policy you didn't intend, so Bulla refuses it and names it, with where it was set, but
  never its value. Spring Boot does not check properties set through environment
  variables or `-D` system properties, so keep policy settings (`signatures`, `state`,
  `forbid`, `allow`, `seal`) in `application.yml` and use environment variables only to
  fill `${...}` placeholders for secrets:

  ```text
  Description:

  Bulla does not know these properties: bulla.keys.main.signature (class path resource [application.yml] - 7:18)
  ```

## Startup failures

The configuration is validated in full at startup. A problem stops the application with a
report naming the entry and the setting at fault, never its value:

```text
***************************
APPLICATION FAILED TO START
***************************

Description:

Bulla's configuration is invalid: key 'main': kid is required

Action:

Fix the bulla.* setting named above. Bulla never prints configured values, so check the value you gave that setting.
```

A setting whose `${...}` placeholder Spring couldn't resolve (an unset environment variable,
say) is reported as such, for example `key 'main': secret still contains an unresolved
${...} placeholder`, rather than as an invalid key.

Without any `bulla.keys`, startup fails too: an application that has the starter is
expected to configure a key, or to define its own `Bulla` bean.

## Your own beans

- **A `Bulla` bean** of your own replaces the auto-configured one entirely; the `bulla.*`
  properties are then not used.
- **`BullaBuilderCustomizer` beans** run after the properties are applied, for anything
  properties can't express.
- **`KeyWrapper`, `DataCipher` and `SignatureScheme` beans** are registered with the
  builder explicitly. An explicit registration takes precedence over the same id found
  through `ServiceLoader`, so a bean never conflicts with the module's own service entry.
  Registering an add-on doesn't enable it: a key, a signer or `allow.ciphers` still has to
  name it. Two beans with one id are refused, and a bean may not reuse a built-in id.
- **`PrivateKeyHolder` beans** are registered too. A registered holder that holds a
  `private-key-ref` is used before any found through `ServiceLoader`; two registered holders
  that both hold one are refused.
- **Declare a replacement backend wrapper with its concrete type**, the nested class of its
  id, such as `AwsKmsKeyWrapper.Sha256` or `OpenBaoKeyWrapper.Aes256GcmSha256`, and a
  replacement holder as `AwsKmsKeyHolder` or `GcpKmsKeyHolder`. The default is skipped only
  when a bean of that type exists. A bean declared as `KeyWrapper` (or as a wrapper class of your own
  that handles `AWS-KMS-AES-256-GCM-SHA256`) leaves the default in place, and the two then clash as two beans
  with one id.
- **A different AWS client setup** (credentials, HTTP client, endpoint): define your own
  `AwsKmsKeyWrapper.Sha256` bean (or `.Sha384`) and it replaces that default. A KMS client serves one Region and
  each key's `call-as` picks its own, so give the wrapper a function from Region to client:

  ```java
  @Bean
  AwsKmsKeyWrapper.Sha256 awsKmsKeyWrapper(AwsCredentialsProvider credentials) {
    return new AwsKmsKeyWrapper.Sha256(region -> KmsClient.builder()
        .region(region)
        .credentialsProvider(credentials)
        .build());
  }
  ```

  The wrapper never closes clients you give it.
- **OpenBao** is configured once, under `bulla.openbao` (each setting falling back to
  `BAO_ADDR`, `BAO_TOKEN` and the other `bao` CLI variables), and one `OpenBaoClient` bean
  serves every OpenBao key and the held-signing-key holder. For a private CA set
  `bulla.openbao.ca-cert`; for client certificates or any other HTTP setup, define your own
  `OpenBaoClient` bean, which the wrappers and the holder then use:

  ```java
  @Bean
  OpenBaoClient openBaoClient(SSLContext internalCa) {
    var http = HttpClient.newBuilder().sslContext(internalCa).build();
    return OpenBaoClient.builder().transport(HttpTransport.of(http)).fromEnvironment().build();
  }
  ```

  See [OpenBao Transit](backends/openbao.md#the-server).

## Stale reads

Every open of a stale value is reported to the `Bulla`'s
[stale listener](guides/keeping-values-current.md#the-stale-listener). The starter chooses it:

- **An application `StaleListener` bean** is used, and replaces anything below. Two
  `StaleListener` beans need one marked `@Primary`; otherwise startup fails, since the starter
  can't tell which to use. `StaleListener.ignore()` as a bean turns reporting off.
- **Otherwise, with Micrometer** on the classpath and a `MeterRegistry` bean (Spring Boot's
  Actuator brings both), the starter registers a `MicrometerStaleListener` that counts stale reads
  in the counter **`bulla.stale.reads`**. Each stale read increments it once per reason, tagged:
    - `purpose`: the kind's purpose, or `raw` for a raw kind;
    - `reason`: the `Staleness.Reason` name in lower case: `cipher`, `slot_set`,
      `decrypt_only_key`, `signer` or `context`.

  The counter carries no value, reference or context. Purposes are your own constants, so its
  cardinality is at most the number of kinds times five.

  The same listener counts what refreshes leave unfixed (every `Replaced` with reasons
  remaining, and every `Blocked`) in the counter **`bulla.refresh.leftovers`**, once per
  remaining reason, tagged `purpose`, `reason` and `obstacle` (the `Obstacle` in snake case:
  `outside_identity`, `unsigned_value`, `needs_body`, `needs_in_memory_refresh`,
  `foreign_slots` or `slot_limit`). A sweep needs no table of what it couldn't fix: watch this
  counter instead.
- **Without Micrometer,** stale reads and refresh leftovers are logged: a count per purpose and
  reason (and obstacle, for leftovers), at `WARN` on the `org.jwcarman.bulla.stale` logger, at
  most one line a minute each.

An open-only service measures nothing, so the listener, whichever it is, is accepted and never
called. The startup summary's `stale reads:` line, and the actuator endpoint's `staleReads`,
say which is in effect: `logged`, `reported to <class>` (for the Micrometer counter,
`reported to org.jwcarman.bulla.autoconfigure.MicrometerStaleListener`), `ignored`, or
`not measured (open-only)`.

```java
@Bean
@Primary
StaleListener staleAlerts(AlertService alerts) {
  return read -> alerts.raise(read.purpose(), read.stale().reasons());
}
```

A listener is called on the opening thread, so it must be thread-safe and quick; one that throws
is logged, and the open still succeeds. Watch the counter fall to zero for a purpose to know a
rotation's sweep is done.

## The audit logger

`Sealer.endorse` refuses to run, with a `ConfigurationException`, unless the
`org.jwcarman.bulla.audit` logger records `INFO` (see [Endorse](operations.md#endorse)). Bulla logs through `System.Logger`, which
Spring Boot's default Logback setup receives through its `java.util.logging` bridge, and
Spring Boot passes the level you set on to that bridge. Bulla's tests check that, with
this configuration, an audit record reaches a Logback appender while the rest of the log
stays at `warn`:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/audit-logging.yml"
```

`info` is the default, but set it explicitly if your root level is `warn` or higher. Then
send the logger to durable storage, separate from the application log. For example, a
`logback-spring.xml` along these lines (a sketch to adapt; the file location and pattern
are yours to choose):

```xml
<configuration>
  <include resource="org/springframework/boot/logging/logback/base.xml"/>
  <appender name="BULLA_AUDIT" class="ch.qos.logback.core.FileAppender">
    <file>/var/log/orders/bulla-audit.log</file>
    <encoder>
      <pattern>%d{ISO8601} %msg%n</pattern>
    </encoder>
  </appender>
  <logger name="org.jwcarman.bulla.audit" level="INFO" additivity="false">
    <appender-ref ref="BULLA_AUDIT"/>
  </logger>
</configuration>
```

Bulla can only check that `INFO` is enabled, not that a handler keeps the record.

## Actuator endpoint

The read-only `bulla` [Actuator](https://docs.spring.io/spring-boot/reference/actuator/endpoints.html)
endpoint shows what the application's `Bulla` uses, as JSON: the same redacted summary as
the [startup summary](operations.md#startup-summary), from the same model
(`Bulla.summary()`), so it never shows a secret or a hash of one, and the
built-in backends never show a full ARN or an account id. A third-party key wrapper shows no
description unless it overrides `KeyWrapper.describe`, and must leave out of it any `kid` that
carries a sensitive identifier. It has no write or delete operation.

It is **off by default**. It needs Actuator on the classpath (`spring-boot-starter-actuator`;
the Bulla starter never brings it, and without it nothing changes) and two opt-ins: access,
which is `none` until you raise it, and exposure over HTTP.

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/actuator.yml"
```

Other settings grant access too, as for every endpoint: a `management.endpoints.access.default`
of `read-only` or `unrestricted`, and the legacy `management.endpoint.bulla.enabled=true` and
`management.endpoints.enabled-by-default=true`, both of which grant unrestricted access (this
endpoint has nothing but its read operation either way). Exposure is still needed: exposing
every endpoint with `include: "*"` does not grant access by itself. `GET /actuator/bulla` then answers like this
(the example application's `demo` profile):

```json
{
  "header": {
    "deployment": "",
    "mode": "sealing",
    "cipher": "AES-256-GCM-SHA256",
    "frameSize": 65536,
    "staleReads": "logged"
  },
  "keys": [
    {
      "name": "main",
      "role": "seal",
      "alg": "LOCAL-HKDF-SHA256",
      "signatures": "optional",
      "description": "kid demo-main"
    }
  ],
  "signers": [],
  "restrictions": {
    "allowCiphers": [],
    "forbiddenKeys": 0,
    "forbidAlgs": []
  }
}
```

- `header`: the deployment (empty when none is set), the mode (`sealing` or `open-only`),
  for a sealing instance the data cipher and frame size, and `staleReads`, what happens to
  [stale reads](#stale-reads). An open-only instance has no `cipher` or `frameSize`.
- `keys`: one entry per key, in configuration order, with its role (`seal`, `open`,
  `decrypt-only` or `forbidden`), alg, signature policy and the backend's `description`.
  The description is empty when the backend reports nothing, and absent when asking it
  failed.
- `signers`: one entry per key of every signer and verifier identity, with its `identity`,
  its `section` (`signers` or `verifiers`), its role (`seal`, `sign`, `earlier`, `verify` or
  `forbidden`), `sid`, alg and `publicKey` fingerprint.
- `restrictions`: the allow and forbid lists, sorted; forbidden keys are a count only. An
  empty `allowCiphers` means `allow.ciphers` is unset: every built-in cipher is allowed.

### Crypto inventory (CBOM)

`GET /actuator/bulla/cbom` is a selector on the same endpoint, not a new one. It serves
[`Bulla.cbom()`](operations.md#crypto-inventory-cbom), a CycloneDX 1.6 cryptographic bill of
materials, as `application/vnd.cyclonedx+json`, the way Spring Boot's own `sbom` endpoint serves
an SBOM. It has the endpoint's access and exposure and needs no opt-in of its own; any other
selector is a 404. It is served over HTTP only. The document never contains key material.

It leaves each key's `kid` and any `private-key-ref` out. To list them, set
`bulla.cbom.include-key-refs` (default `false`). The setting is read once from configuration; a
request cannot ask for it. A `kid` or a ref can name a key in its key service (an AWS KMS key
ARN, for example), so turn it on only where the endpoint's readers may know that.

```yaml
bulla:
  cbom:
    include-key-refs: true
```

**Keep it internal.** Nothing it shows is secret, but it maps your keys, their backends and
your policy: reconnaissance for an attacker. In production, keep it on a management port
that only your network reaches (`management.server.port`), or behind Spring Security with
an administrator role. The example application turns it on in its `demo` profile only.

## Secrets in properties

- Bulla never prints a key, secret or token: not in `toString` of `BullaProperties`, not
  in startup failures, not in logs.
- Spring Boot itself never echoes them either: Bulla's secret settings are plain strings,
  so binding them can't fail with a conversion error that shows the value. A misspelled
  property fails startup, and Bulla's report of it runs ahead of Spring Boot's own (which
  would print the value) and names the property only. Properties set through environment
  variables or `-D` system properties aren't checked, so keep policy settings
  (`signatures`, `state`, `forbid`, `allow`, `seal`) in `application.yml` and use
  environment variables only to fill `${...}` placeholders for secrets.
- The actuator's `configprops` and `env` endpoints mask every value unless you set
  `show-values`. Leave it unset, or at `never`, in production.
- Secrets bound from properties, such as a local master key or a signer's private seed,
  are Java `String`s, which can't be wiped from memory. Bulla wipes the bytes it decodes
  from them once it has its own copy; the strings stay until the garbage collector
  reclaims them. If that matters to you, build `Bulla` yourself from a secret store's
  byte arrays (see [Without Spring](getting-started.md#without-spring)).
