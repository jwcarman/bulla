# Where secrets live

Bulla's configuration names keys; it should never hold them. A local master `secret`, an
ML-KEM `private-key`, a signer's `private-key`, and the credentials Bulla uses to reach a key
service (an OpenBao `bulla.openbao.token` or AppRole `secret-id`, an HSM `pin`) belong in a secrets manager or a mounted
secret. The configuration file, the repository and the container image only say where each
one comes from.

**Public keys and ids are not secret.** An ML-KEM `public-key` and a signer's `public-key`
are public by design, and a `kid` or `sid` is written into every envelope (the `sid` into
signed ones) anyway: all of them can sit in `application.yml` in plain sight. A service that only seals to an ML-KEM key needs nothing secret for
that key at all (`KeyConfig.mlKemWriterOnly`, or a key with no `private-key`).

Every example in these docs follows the rule: secrets arrive as `${ENVIRONMENT_VARIABLES}`
or from a secrets manager, never as literals.

## Choosing a source

| Source | What does it | Fits |
|---|---|---|
| A secrets manager through `spring.config.import` | Spring Cloud Vault, Spring Cloud AWS | services that already use one; rotation and audit live there |
| A mounted secret through `configtree:` | Spring Boot itself | Kubernetes and Docker secrets |
| Environment variables | your platform | anything; the simplest, and the least contained |
| Your secrets manager's SDK | your code | applications without Spring |

Whatever the source, the property names are the same `bulla.*` names: a secrets manager
entry or a mounted file called `bulla.keys.main.secret` fills `bulla.keys.main.secret`.

## OpenBao or Vault KV: Spring Cloud Vault

[Spring Cloud Vault](https://docs.spring.io/spring-cloud-vault/reference/) reads a KV secret
into the environment at startup. It speaks the Vault HTTP API, which OpenBao implements, so it
works against OpenBao and HashiCorp Vault alike. It is version 5.1.0 in the Spring Cloud
2026.0.0 release train, the train for Spring Boot 4.2:

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.springframework.cloud</groupId>
      <artifactId>spring-cloud-dependencies</artifactId>
      <version>2026.0.0</version>
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>

<dependency>
  <groupId>org.springframework.cloud</groupId>
  <artifactId>spring-cloud-starter-vault-config</artifactId>
</dependency>
```

Store the secrets under their property names, in a KV v2 secret named after the application.
Write them as one JSON object, generated where it is stored (a throwaway container, as the
example does with its `GenerateVaultSecrets.java`), and delete the file afterwards:

```bash
# bulla-secrets.json: {"bulla.keys.main.secret": "<base64>", "app-signer.private-key": "<base64>"}
bao kv put -mount=secret orders-api @bulla-secrets.json
```

A signer's keys are a list, and Spring Boot binds a list from one property source as a
whole, so keep each signer's `keys` in `application.yml` and store only its key material,
under a name of your own that the list refers to:
`private-key: ${app-signer.private-key}`.

Prefer the JSON form to `bao kv put ... bulla.keys.main.secret=@main.b64`: that form stores
the file byte for byte, including the newline `openssl rand -base64 32 > main.b64` ends it
with, and Bulla's strict base64 decoding then refuses the value at startup.

Then import it. The [example application's `vault` profile](examples.md) does exactly this and
is tested end to end against a real OpenBao:

```yaml
spring:
  application:
    name: orders-api
  config:
    import: "vault://secret/${spring.application.name}"   # KV v2 mount "secret", path "orders-api"
  cloud:
    vault:
      uri: https://openbao.internal:8200
bulla:
  keys:
    main:
      alg: LOCAL-HKDF-SHA256
      kid: main-2026                    # the secret comes from KV
```

### Spring Cloud Vault's own credentials

Spring Cloud Vault has to log in before it can read anything, and that login is a secret
too. Do not solve "no keys in config" by putting a Vault token in config. Use an auth method
whose credentials the platform provides:

```yaml
# Kubernetes: the pod's service account token is the credential.
spring:
  cloud:
    vault:
      uri: https://openbao.internal:8200
      authentication: KUBERNETES
      kubernetes:
        role: orders-api                # an OpenBao Kubernetes auth role
        kubernetes-path: kubernetes     # where the method is mounted (the default)
        service-account-token-file: /var/run/secrets/kubernetes.io/serviceaccount/token
```

```yaml
# AppRole: the role id is not secret; the secret id is delivered by your platform.
spring:
  cloud:
    vault:
      uri: https://openbao.internal:8200
      authentication: APPROLE
      app-role:
        role-id: ${VAULT_ROLE_ID}
        secret-id: ${VAULT_SECRET_ID}
        role: orders-api
        app-role-path: approle
```

Token authentication (`spring.cloud.vault.token: ${VAULT_TOKEN}`) works too, and is what the
example uses against its dev server, but a long-lived token in an environment variable is the
weakest of the three.

### KV is not Transit

OpenBao plays two different parts, and Bulla works with both:

- **A key service.** With the `OPENBAO-AES-256-GCM-SHA256` backend ([OpenBao Transit](backends/openbao.md))
  the master key never leaves OpenBao; Bulla asks it to make and unwrap data keys. Bulla needs
  OpenBao credentials, which are secrets like any other.
- **A secrets manager.** With KV and Spring Cloud Vault, OpenBao only stores a local secret or
  private key, and hands it to the application at startup. The key then lives in the
  application's memory.

## AWS Secrets Manager and Parameter Store: Spring Cloud AWS

[Spring Cloud AWS](https://docs.awspring.io/spring-cloud-aws/docs/current/reference/html/index.html)
imports a Secrets Manager secret (a JSON object of property names to values) or every
parameter under a Parameter Store path. **No GA release supports Spring Boot 4.2 yet.**
Version 4.2.2 is the current release, for Spring Boot 4.0.x; 4.3.0-M1 is a milestone for
Spring Boot 4.2. On Spring Boot 4.0.x:

```xml
<dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>io.awspring.cloud</groupId>
      <artifactId>spring-cloud-aws-dependencies</artifactId>
      <version>4.2.2</version>        <!-- Spring Boot 4.0.x -->
      <type>pom</type>
      <scope>import</scope>
    </dependency>
  </dependencies>
</dependencyManagement>

<dependency>
  <groupId>io.awspring.cloud</groupId>
  <artifactId>spring-cloud-aws-starter-secrets-manager</artifactId>
</dependency>
<!-- or spring-cloud-aws-starter-parameter-store -->
```

```yaml
spring:
  config:
    # A JSON secret: {"bulla.keys.main.secret": "...", "app-signer.private-key": "..."}
    # (the signer's keys list stays in application.yml: private-key: ${app-signer.private-key})
    import: "aws-secretsmanager:/orders-api/bulla"
    # or, one SecureString parameter per setting, named after the property:
    #   /orders-api/bulla/secret -> ?prefix=bulla.keys.main.
    # import: "aws-parameterstore:/orders-api/bulla/?prefix=bulla.keys.main."
```

An application that cannot use Spring Cloud AWS can use Spring Boot's own `configtree:` (below)
with the [Secrets Store CSI driver](https://secrets-store-csi-driver.sigs.k8s.io/), or the AWS
SDK in its own code.

If your data already lives in AWS, consider the `AWS-KMS-AES-256-GCM-SHA256` backend first
([AWS KMS](backends/aws-kms.md)): its master key never leaves KMS, so there is no secret to
store at all, only IAM permissions.

## Mounted secrets: `configtree:`

Spring Boot reads a directory of files as properties: each file is one property, named after
the file, and its contents are the value (a trailing newline is dropped). Docker secrets
(mounted under `/run/secrets/`) and Kubernetes secret volumes both produce exactly that:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/configtree.yml"
```

On Kubernetes, mount the secret somewhere of its own, such as `/etc/bulla/secrets`, and import
`configtree:/etc/bulla/secrets/` instead: Kubernetes mounts the service account token under
`/var/run/secrets/`, and `/var/run` is usually a link to `/run`, so a volume at `/run/secrets`
collides with it. Create the secret with its key
named after the property, without writing the key to disk:

```bash
kubectl create secret generic orders-api-bulla \
  --from-file=bulla.keys.main.secret=<(openssl rand -base64 32)
```

```yaml
# in the pod spec
volumes:
  - name: bulla
    secret:
      secretName: orders-api-bulla
containers:
  - name: orders-api
    volumeMounts:
      - name: bulla
        mountPath: /etc/bulla/secrets
        readOnly: true
```

A file named `BULLA_MAIN_SECRET` instead fills `${BULLA_MAIN_SECRET}`, if your configuration
refers to the secret that way. Make the import `optional:configtree:...` only when some
profiles run without the mount.

## Environment variables

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/drop-in.yml"
```

Supply `BULLA_LOCAL_KEY` from your platform's secret store (a Kubernetes `secretKeyRef`, an
ECS task definition's `secrets`, a systemd credential), not from a file in the repository.
Environment variables are visible to everything in the process and, on many platforms, to
anyone who can inspect it; mounted files are easier to contain.

## A committed development key

For local development and tests, a key committed to the repository is convenient, and safe if
production can never use it. Put it in a profile of its own, marked as such, with a `kid` that
says so:

```yaml
# application-dev.yml: DEV ONLY. This key is public; nothing it seals is secret.
bulla:
  keys:
    main:
      alg: LOCAL-HKDF-SHA256
      kid: dev-only-2026
      secret: 3q2+7wAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=
```

Then forbid that `kid` in production's own configuration, so a value sealed with it never opens
there, and the dev key can't seal there even if the dev profile is switched on by mistake:

```yaml
# application-prod.yml
bulla:
  forbid:
    keys:
      - dev-only-2026
```

Never reuse a `kid` for another secret, in development or anywhere else. A `kid` names one
secret for good: give it a new secret and every value sealed with the old one fails to open,
exactly like a tampered value, with the same `RefusedException`. The same holds for a `sid` and
its public key.

## Without Spring

Fetch the values with your secrets manager's SDK, then build the configuration from them.
Here `secrets.fetch(name)` stands for your secrets manager's client and returns the stored
base64 string:

```java
Base64.Decoder base64 = Base64.getDecoder();
Bulla bulla =
    Bulla.builder()
        .deployment("prod") // bound into every signature
        .key(KeyConfig.local("main", "main-2026", secrets.fetch("bulla/main-secret")))
        .key(
            KeyConfig.mlKem(
                "kem",
                KeyAlgs.ML_KEM_768,
                "kem-2026",
                kemPublicKey, // not secret: configuration is fine
                secrets.fetch("bulla/kem-private-key")))
        .signer(
            Identity.of(
                "app",
                IdentityKey.signing(
                    "app-2026",
                    SignatureSchemes.ML_DSA_65,
                    base64.decode(signerPublicKey), // not secret
                    base64.decode(secrets.fetch("bulla/app-seed")))))
        .sealKeys("main", "kem")
        .sealSigner("app")
        .build();
```

`KeyConfig.local` and `KeyConfig.mlKem` take the base64 strings directly; an unset value fails
at once with a `ConfigurationException` that names the key and the setting, never the
value.

## The key still reaches memory

A secrets manager keeps a secret out of files, repositories and images, and records who read
it. It does not keep it out of the application: a local secret, an ML-KEM private key or a
signer's private key is fetched at startup and held in the process for as long as it runs.
Someone who can read that process's memory or heap dumps has the key.

Only a key service keeps the key out of the process entirely: the AWS KMS, Google Cloud KMS,
Azure Key Vault, OpenBao Transit and PKCS#11 keys, for the key-wrapping layer, and a
`private-key-ref` in place of a `private-key`: ML-KEM keys held in AWS KMS or Cloud KMS, X-Wing
keys in Cloud KMS, ML-DSA signers in AWS KMS, Cloud KMS or OpenBao Transit, and
`SLH-DSA-SHA2-128s` signers in Cloud KMS (see [Key Backends](backends/index.md)).

## Don't leak it afterwards

- **Never log or print the Environment**, a `PropertySource`, or `BullaProperties`. Bulla's own
  errors and audit records name keys and settings, never values.
- **Keep Actuator's sanitizing on.** Spring Boot shows no values from the `env` and
  `configprops` endpoints unless `management.endpoint.env.show-values` or
  `management.endpoint.configprops.show-values` says otherwise; leave them at `never`
  in production.
- **Keep secrets out of command lines.** `--bulla.keys.main.secret=...` is visible in the
  process list.
- **Generate keys where they will be stored**, not on a laptop that keeps a copy. The
  [example application](examples.md) generates its OpenBao KV contents in a throwaway
  container.
