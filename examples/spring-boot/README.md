# Bulla example: Spring Boot

A small Spring Boot application that stores access tokens for third-party APIs
("connections"), each sealed with Bulla in its database column. It shows:

- a sealed column bound to its row with a [context](../../docs/concepts/context.md), so a
  token copied onto another row doesn't open;
- key, cipher and signer rotation driven by Bulla's staleness report: a key change is a
  rewrap that never re-encrypts the token;
- the same application against a real key service, OpenBao Transit, by changing
  configuration only;
- keys kept out of configuration: generated, from the environment, or from OpenBao KV
  through Spring Cloud Vault.

The code is in `src/main/java`: `ConnectionService` is where Bulla is used, and
`ConnectionController` exposes it over HTTP. Configuration is in `src/main/resources`.

## The application

A `connection` row has an id, a provider name and an `access_token` column holding the
sealed token in Bulla's text form (`bulla1.…`). Creating a connection inserts the row first,
so its id exists, then seals the token under `Context.of("connection", id)` and stores it.

| Endpoint | What it does |
|---|---|
| `POST /connections` | Creates a connection: `{"provider": "github", "accessToken": "gho_…"}` → `{"id": 1}`; 400 if either is missing or blank |
| `GET /connections/{id}/token` | Opens the token: `{"accessToken": "gho_…"}`, or 404 |
| `POST /maintenance/refresh` | Brings every stale token up to date: `{"checked": 1, "rewrapped": 1, "reencrypted": 0, "resigned": 0, "stillStale": 0}` |

`GET /connections/{id}/token` exists only to show opening. A real application uses the
token to call the provider and never returns it to anyone.

`POST /maintenance/refresh` opens each token and applies the fix `Opened.staleness()` names:
`bulla.rewrap` for `Fix.REWRAP`, `bulla.reencrypt` for `Fix.REENCRYPT` and `bulla.resign` for
`Fix.RESIGN`. It then opens the result again, because one fix can leave another to do (a
rewrap keeps the old signature, for example); such rows are counted in `stillStale`, and the
next refresh takes them further. It stores a result only if the row still holds the token it
read, so a token that was replaced meanwhile is not overwritten; it counts that row in
`stillStale` for the next pass to look at. A token that can't be opened, or whose fix Bulla
refuses, fails the whole refresh so the demo fails loudly; a real job would log and skip
that row, count it as still stale, and keep going. It loads every row at once, which suits
a demo; a real job pages through the table and runs where your batch work runs.

## Running it

You need Java 25. From the repository root, build the Bulla modules once, and again whenever
Bulla's code changes:

```bash
./mvnw -B install -DskipTests
```

No key is ever written into this application's configuration: each profile takes its keys
from somewhere else.

| Profile | Keys come from | Needs |
|---|---|---|
| `demo` | generated at random on every start (`DemoKeys`) | nothing |
| none (the default) | `BULLA_MAIN_SECRET`, from the environment or a mounted secret | a master key |
| `openbao` | OpenBao Transit: the key never leaves OpenBao | Docker |
| `vault` | OpenBao KV, loaded by Spring Cloud Vault | Docker |

The `demo` profile runs with zero setup. Its key is new on every start and its database is
in memory, so nothing outlives the process:

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=demo
```

In another terminal:

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "github", "accessToken": "gho_example"}'
# {"id":1}

curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example"}
```

### The configuration endpoint (dev only)

The `demo` profile also turns on Bulla's read-only actuator endpoint, which shows what Bulla
uses (keys, signers and policy, redacted: never a secret):

```bash
curl -s localhost:8080/actuator/bulla
# {"header":{"deployment":"","mode":"sealing","cipher":"AES-256-GCM","frameSize":65536},
#  "keys":[{"name":"main","role":"seal","alg":"LOCAL-HKDF-SHA256","signatures":"optional",
#  "description":"kid demo-main"}],"signers":[],"restrictions":{...}}
```

This is **dev only**: the endpoint is off by default, and `application-demo.yml` sets both of
its opt-ins (`management.endpoint.bulla.access: read-only` and `bulla` in
`management.endpoints.web.exposure.include`) only because this profile runs on your machine
with a throwaway key. No other profile turns it on. In production, keep it on the management
port (`management.server.port`, reachable only from your network) or behind Spring Security:
nothing it shows is secret, but it maps your keys and policy for anyone who can reach it. See
[Actuator endpoint](../../docs/spring-boot.md#actuator-endpoint).

Without a profile, the application takes its master key from the environment, as a real
deployment would (a file `/run/secrets/BULLA_MAIN_SECRET` works too, through Spring Boot's
`configtree:` import):

```bash
export BULLA_MAIN_SECRET=$(openssl rand -base64 32)
./mvnw -pl examples/spring-boot spring-boot:run
```

## Rotating the key and the cipher

Rotation is a configuration change followed by a refresh. This walkthrough uses the default
profile, with its keys in the environment and its database in a file, so both survive a
restart. Use one terminal for the application and run every `export` in it.

**1. Seal a token with the current key.** Stop the application if it is running (Ctrl-C).
From the repository root, generate a master key, point the database at a fresh file, and
start:

```bash
export BULLA_MAIN_SECRET=$(openssl rand -base64 32)
export SPRING_DATASOURCE_URL=jdbc:h2:file:./target/walkthrough-db/connections
export SPRING_SQL_INIT_MODE=always
rm -rf examples/spring-boot/target/walkthrough-db
./mvnw -pl examples/spring-boot spring-boot:run
```

In another terminal:

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "github", "accessToken": "gho_example"}'
# {"id":1}

curl -s -X POST localhost:8080/maintenance/refresh
# {"checked":1,"rewrapped":0,"reencrypted":0,"resigned":0,"stillStale":0}
```

The token is sealed with `main`, the only key, so nothing is stale.

**2. Add a new key and flip the states.** The `rotated` profile (`application-rotated.yml`)
makes the change you would make in `application.yml`: it adds the key `next`, makes it the
sealing key, and marks `main` decrypt-only, so `main` still opens existing tokens but never
seals new ones. Like `main`'s, `next`'s master key comes from the environment:

```yaml
bulla:
  seal:
    keys: [ next ]
  keys:
    main:
      state: decrypt-only
    next:
      alg: LOCAL-HKDF-SHA256
      kid: next-2026
      secret: ${BULLA_NEXT_SECRET}
```

Stop the application (Ctrl-C), generate the new key, and start it with the profile:

```bash
export BULLA_NEXT_SECRET=$(openssl rand -base64 32)
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=rotated
```

The existing token still opens, through `main`:

```bash
curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example"}
```

**3. Refresh.** The token is now stale (its only slot is for a decrypt-only key), and the
staleness report asks for a rewrap, which moves it onto `next`:

```bash
curl -s -X POST localhost:8080/maintenance/refresh
# {"checked":1,"rewrapped":1,"reencrypted":0,"resigned":0,"stillStale":0}

curl -s -X POST localhost:8080/maintenance/refresh
# {"checked":1,"rewrapped":0,"reencrypted":0,"resigned":0,"stillStale":0}

curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example"}
```

Only the key layer changed: the token was not re-encrypted.

**4. Change the cipher.** A new data cipher is a change a rewrap can't make: the staleness
report asks for a re-encrypt instead. The `cipher` profile sets
`bulla.seal.cipher: ChaCha20-Poly1305`. Stop the application (Ctrl-C) and start it with both
profiles:

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=rotated,cipher
```

```bash
curl -s -X POST localhost:8080/maintenance/refresh
# {"checked":1,"rewrapped":0,"reencrypted":1,"resigned":0,"stillStale":0}

curl -s -X POST localhost:8080/maintenance/refresh
# {"checked":1,"rewrapped":0,"reencrypted":0,"resigned":0,"stillStale":0}

curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example"}
```

**5. Retire the old key.** Retire `main` only once nothing is stale: a refresh that changes
nothing and reports `"stillStale":0`, as the last one above. Then nothing needs `main`, and
you can remove it or add its `kid` to `bulla.forbid.keys`. Retiring it any earlier strands
the tokens still sealed with it: they no longer open.

When you are done, stop the application and clear the walkthrough's environment:

```bash
unset BULLA_MAIN_SECRET BULLA_NEXT_SECRET SPRING_DATASOURCE_URL SPRING_SQL_INIT_MODE
```

`KeyRotationTest` runs these steps, and also a signer change, where a refresh rewraps first
and resigns on the next pass.

## OpenBao: a key service, or a secrets manager

OpenBao can play two different parts, and this application has a profile for each:

- **`openbao`: a key service (Transit).** The key never leaves OpenBao. Every seal asks it for
  a data key and every open asks it to decrypt one; Bulla only needs OpenBao credentials.
- **`vault`: a secrets manager (KV).** OpenBao stores the keys, and Spring Cloud Vault loads
  them into the application at startup, through `spring.config.import`. After that the keys
  live in the application's memory and OpenBao is not called again.

Prefer Transit when the key can stay in OpenBao. Use KV for keys that must be in the
process: local keys, and ML-KEM and ML-DSA keys, which OpenBao Transit can't use for Bulla.

Both run against the dev server in `compose.yaml`. The dev server keeps everything in
memory, is unsealed, and has a fixed root token: **DEV ONLY**, never run it this way
anywhere else. Its init step enables Transit and creates the Transit key, and stores freshly
generated keys for the `vault` profile in KV. A throwaway JDK container generates them into
a Docker volume, not a file in your working tree; they stay in that volume until
`docker compose down -v` removes it. From this directory
(`examples/spring-boot`):

```bash
export VAULT_TOKEN=bulla-example-dev-root   # DEV ONLY: the dev server's fixed root token
docker compose up -d && docker compose wait openbao-init
```

`docker compose wait` returns once the init step has finished, and prints
`... exited with status code 0`.

The application reads `VAULT_TOKEN` from the environment in both profiles; no token is
written into its configuration. Run it from the repository root in the same terminal, so it
sees the variable.

### The `openbao` profile (Transit)

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=openbao
```

The same `curl` commands work. Stop the server (`docker compose stop openbao`) and opening a
token fails with `KeyServiceUnavailableException`. The dev server keeps its keys in memory, so
starting it again (`docker compose up -d && docker compose wait openbao-init`) creates a new
Transit key that can't open tokens sealed before: restart the application too, which starts
with an empty database.

See [OpenBao Transit](../../docs/backends/openbao.md) for AppRole and Kubernetes auth, which
a real deployment uses instead of a token.

### The `vault` profile (KV)

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=vault
```

`application-vault.yml` holds no key material. It imports the KV secret
`secret/bulla-example` (named after the application), which holds the local master secret,
an ML-KEM-768 key pair and an ML-DSA-65 signer, all under their `bulla.*` property names.
To see one of them (a public key, so not secret), from this directory:

```bash
docker compose exec openbao bao kv get -mount=secret -field=bulla.keys.kem.public-key bulla-example
```

Every token is sealed to both keys, `main` (local) and `kem` (ML-KEM-768), and signed by the
`app` signer; either key alone opens it. The same `curl` commands work.

A service that only writes tokens and never reads them holds far less: the ML-KEM
**public** key, which is not secret, and the signer it signs with. It has no `main` secret
and no ML-KEM private key, so nothing it holds can open a token:

```yaml
bulla:
  deployment: example
  seal:
    keys: [ kem ]
    signer: app                                 # ML-KEM keys require writer signatures
  keys:
    kem:
      alg: ML-KEM-768
      kid: vault-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}       # not secret; no private-key: it never opens
  signers:
    app:
      sid: example-app-2026
      alg: ML-DSA-65
      public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
      private-key: ${BULLA_SIGNER_PRIVATE_KEY}  # secret: the writer signs what it seals
```

Spring Cloud Vault needs credentials of its own to read KV, and those are a secret too. This
profile uses the dev server's token; a real deployment uses AppRole or Kubernetes auth, as
[Where secrets live](../../docs/secrets.md) shows, so no Vault token sits in configuration
either.

When you are done, from this directory:

```bash
docker compose down -v
```

`-v` also removes the volume holding the generated keys.

## Secrets in production

Every profile here keeps keys out of its configuration, and a real deployment should too.
[Where secrets live](../../docs/secrets.md) covers OpenBao or Vault KV through Spring Cloud
Vault, AWS Secrets Manager and Parameter Store through Spring Cloud AWS, mounted secrets
through `configtree:`, and environment variables, and what each still leaves in the
process's memory.

## Tests

```bash
./mvnw -pl examples/spring-boot verify
```

`ConnectionsTest` covers the round trip over HTTP, refuses incomplete requests, and shows
that a token copied onto another row fails with `EnvelopeOpenException`. `ActuatorEndpointTest`
shows the `demo` profile serving `/actuator/bulla`, the default profile answering 404 unless
both opt-ins are set, and the response never holding the master key. `KeyRotationTest`
runs the rotations above, a signer change, and a token replaced during a refresh.

`OpenBaoProfileTest` and `VaultProfileTest` run the two OpenBao profiles end to end against a
real OpenBao in a container ([Testcontainers](https://testcontainers.com/)), set up as
`compose.yaml` sets it up, so **the tests need Docker**. `OpenBaoProfileTest` creates,
reads and refreshes a connection through Transit, and shows an unreachable OpenBao failing
with `KeyServiceUnavailableException`. `VaultProfileTest` stores keys made by the same
`GenerateVaultSecrets.java` in KV, starts the application, seals to both keys with a
signature, opens with either key alone, and shows a KV secret missing a key failing startup
with an error that names the setting.

This module is part of Bulla's build so that it always compiles against the current code,
but it is never published.
