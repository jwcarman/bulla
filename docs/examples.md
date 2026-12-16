# Examples

## Spring Boot

[`examples/spring-boot`](https://github.com/jwcarman/bulla/tree/main/examples/spring-boot)
is a runnable Spring Boot application to copy from. It stores access tokens for third-party
APIs, each sealed with Bulla in its database column. Run with no flags, it is a zero-setup
demo: an ML-KEM key and a local key generated at startup, and an explorer page at `/` that draws
each envelope's layers. Its README opens with
[Try it in 60 seconds](https://github.com/jwcarman/bulla/tree/main/examples/spring-boot#try-it-in-60-seconds):
store a token and see its ML-KEM-768 and local slots and its ML-DSA-65 signature, read it
back, watch it refuse to open as another record or after one flipped bit, and restart to
find that nothing stored before opens, because the keys were never written down.

It shows:

- **A sealed column bound to its row.** The token is one [kind](guides/own-data.md),
  `connection.access-token`, whose context is its row's id. The row is inserted first so its id
  exists, then the token is sealed and stored in [text form](guides/bytes-and-streams.md#text-form).
  A token copied onto another row doesn't open.
- **Rotation with a refresher.** A maintenance endpoint calls `refresh` on each token, switches
  over the outcome, and writes each `Replaced` result back only if the row hasn't changed
  meanwhile (compare-and-set). The README walks through adding a key, making the old
  one `decrypt-only`, changing the cipher, and retiring the old key once nothing is stale.
- **A real key service.** The `openbao` profile seals with a key in
  [OpenBao Transit](backends/openbao.md), using a dev server from `compose.yaml`; only the
  configuration changes.
- **No keys in configuration.** The `demo` profile (the default) generates a local key, an
  ML-KEM-768 key pair and an ML-DSA-65 signer at startup, the `env` profile reads its key
  from the environment or a mounted secret, and the `vault` profile loads a
  local secret, an ML-KEM-768 key and an ML-DSA-65 signer from OpenBao KV through Spring
  Cloud Vault, sealing to both keys with a signature. See [Where secrets live](secrets.md).
- **What Bulla uses, at a glance.** The `demo` profile, and only it, turns on the read-only
  [`bulla` actuator endpoint](spring-boot.md#actuator-endpoint) at `/actuator/bulla`: a dev
  convenience. In production keep that endpoint internal.

Both OpenBao profiles are tested end to end against a real OpenBao with Testcontainers.

It uses Spring Boot web, `JdbcClient` and an H2 database, and only Bulla's public API and
`bulla.*` properties. From the repository root, with Java 25 and nothing else:

```bash
./mvnw -B install -DskipTests
./mvnw -pl examples/spring-boot spring-boot:run
```

Then follow the README's 60-second walkthrough, or open <http://localhost:8080/>. The README
also has the rotation walkthrough and numbered steps for both OpenBao profiles. The example is part of Bulla's build, so it always compiles and its tests run against
the current code, but it is never published.

## Post-quantum intake: write-only, signed

[`examples/pq-intake`](https://github.com/jwcarman/bulla/tree/main/examples/pq-intake) is
two Spring Boot applications that share a store of sealed submissions:

- **The intake** seals every submission to an [ML-KEM-768](backends/ml-kem.md) public key
  and signs it with its own ML-DSA-65 key. It holds no key that opens anything, so breaking
  into it exposes nothing already stored, not even what it wrote.
- **The reader** holds the ML-KEM-768 private key and only the intake signer's public key. It
  runs [open-only](configuration.md#open-only-services) with `signatures: required`, so it
  opens only content the intake signed, unchanged, and can neither seal nor sign. It refuses an unsigned
  envelope sealed with the public key, which anyone could make, an envelope from any other
  signer, and an envelope copied onto another record.

Each application loads its keys from its own OpenBao KV secret through Spring Cloud Vault,
with its own token and policy: the intake's token can't read the reader's secret. Neither
configuration holds key material. Its README explains why ML-KEM (write-only services, and
data recorded now to be decrypted by a future quantum computer) and why public-key wrapping
needs [writer signatures](concepts/signatures.md), then walks through both applications on
a Docker Compose OpenBao dev server:

```bash
./mvnw -B install -DskipTests
docker compose -f examples/pq-intake/compose.yaml up -d
docker compose -f examples/pq-intake/compose.yaml wait openbao-init
# The two tokens below are DEV ONLY: fixed by the dev server, never use them anywhere else.
VAULT_TOKEN=pq-intake-dev-token ./mvnw -pl examples/pq-intake spring-boot:run -Pintake
VAULT_TOKEN=pq-reader-dev-token ./mvnw -pl examples/pq-intake spring-boot:run -Preader
```

(the last two in terminals of their own; the README has every step, and the cleanup). Its
tests run both applications end to end against a real OpenBao with Testcontainers. Like the
other examples, it is built and tested with Bulla but never published.

## Command line: crypto agility

[`examples/cli`](https://github.com/jwcarman/bulla/tree/main/examples/cli) is an interactive
command line, plain Java with no framework, that tells the crypto-agility story on real
Bulla envelopes: start on a local symmetric key, move new data to ML-KEM by changing one
setting (so a writer needs only a public key, from an asymmetric algorithm that is also
post-quantum), keep reading everything written before, bring old records forward, retire the
old key without stranding anything, and take an inventory. From the repository root:

```bash
./mvnw -B install -DskipTests
./mvnw -q -pl examples/cli exec:java
```

Every record and sealed file is a [raw kind](guides/bytes-and-streams.md#raw-kinds)
(`Kind.raw()`): bytes under a context the CLI builds itself, so a sealer, an opener and a
refresher for it are all it needs. Tab completes commands and their arguments. The commands:

- **`use` and `sign`** rebuild the `Bulla` instance with a new seal key (local,
  ML-KEM-768-SHA256, ML-KEM-1024-SHA256), data cipher or ML-DSA key. The CLI has one writer
  identity, `bulla-cli.writer`: `sign` adds a key to it, and the key that signed before stays as
  an earlier key, so its records are signer-stale until refreshed. Bulla refuses an ML-KEM seal
  key until there is a signer, and the CLI shows the refusal.
- **`write`, `read`, `list` and `show`** seal records under `Context.of("record", id)`,
  open them, and read their headers without a key: `show` draws one field by field, with a
  `symmetric`, `post-quantum` or `classical` badge on each key slot (the 256-bit local key
  is symmetric, and quantum-safe), and `list` reports each record's
  staleness (see [Keeping values current](guides/keeping-values-current.md)).
- **`refresh [--drop-foreign]`** refreshes each record with a `Refresher`, which chooses and
  applies every fix this setup can (rewrap, re-encrypt, re-sign) in one pass, and reports
  `Current`, `Replaced` or `Blocked` with each reason left and its obstacle. Refresh never
  endorses a record, so an unsigned record that must move onto a key that requires signatures
  stays (`UnsignedValue`) until **`endorse <record> <reason>`** signs it on your word through
  [`Sealer.endorse`](operations.md#endorse), with a reason that goes to the audit log, shown on
  screen.
- **`retire <alg>`** opens every record under the configuration that forbids the algorithm
  before forbidding it, and makes it `decrypt-only` instead while records still need it,
  naming them; `--force` forbids it anyway. `enable` brings it back.
- **`keys`, `algorithms` and `cbom`** report what is in use from `Bulla.summary()` and the
  stored headers; `cbom` writes a CycloneDX 1.6 cryptographic bill of materials.
- **`seal-file` and `open-file`** stream a file of any size in constant memory, through a
  temporary file moved into place only when it is complete.

`--script examples/cli/docs/walkthrough.demo` plays the talk's walkthrough back, a command
per key press, typing each one out at the same prompt (`DEMO_TYPING=0` turns typing off).
The setup is kept between sessions in `data/setup.properties`. The keys are generated into
a git-ignored `examples/cli/data/`, marked DEV ONLY, and never printed; a real deployment keeps them in a KMS or secrets manager
([Where secrets live](secrets.md)). Bulla has no RSA or classical ECDH wrapping, so the story
starts at a local key; the CLI doesn't offer `bulla-bouncycastle`'s X-Wing and HQC, or the
SHA-384 suites. Like the Spring Boot example, it
is built and tested with Bulla but never published.

## Agility: from OpenBao to an HSM

[`examples/agility`](https://github.com/jwcarman/bulla/tree/main/examples/agility) is a Spring
Boot service that moves its records from an [OpenBao Transit](backends/openbao.md) key to a key
in an HSM ([PKCS#11](backends/pkcs11.md), a SoftHSM token inside its image) by configuration
alone. It needs only Docker:

```bash
cd examples/agility
docker compose up --build -d --wait
```

Each stage is a Spring profile, picked by the `STAGE` environment variable, so each step is a
file to diff:

- **`openbao`:** the Transit key seals and opens every record.
- **`moving`:** the HSM key is added and seals everything new; the OpenBao key becomes
  `decrypt-only`, so old records still open and are reported stale. `POST /migrate` refreshes
  each record with a `Refresher`, which proves it opens in full and then rewraps it onto the HSM
  without re-encrypting any data, and reports what it moved.
- **`hsm`:** the OpenBao key is forbidden, and with OpenBao stopped every record still opens.

`/actuator/bulla/cbom` shows the custody move, from `openbao` to `pkcs11`. Both keys are
generated where they live, and the OpenBao root token and the token's PINs are fixed DEV ONLY
values. The README has every command with its output, and the same three stages with AWS KMS
and Google Cloud KMS keys. Its tests run the migration end to end against a real OpenBao and
SoftHSM; its image is built by hand. Like the other examples, it is never published.

## Hibernate: sealed entity fields

[`examples/hibernate`](https://github.com/jwcarman/bulla/tree/main/examples/hibernate) is a
Spring Boot patient service for several clinics. Each patient's SSN is a `@Sealed` field of a
JPA entity ([Hibernate](hibernate.md)): the column holds only an envelope, bound to the
patient's id and clinic, so one clinic's value won't open as another's. The clinic comes from an
`X-Clinic` header, as Hibernate's `@TenantId`. After a key rotation (the `rotated` profile),
`POST /patients/refresh` reseals one batch of stale SSNs; pass the batch's `after` as `?after=` for the next. `Patient` is `@Audited`:
`GET /patients/{id}/history` reads Envers' history with each SSN opened, while `patient_aud`
holds only envelopes. `spring-boot:run` starts its Postgres with Docker Compose, on port 15432 for
your IDE. Its tests run on Postgres, including the bindings-file test every application with
sealed fields should have.
