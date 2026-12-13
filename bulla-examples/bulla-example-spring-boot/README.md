# Bulla example: Spring Boot

A small Spring Boot application that stores access tokens for third-party APIs
("connections"), each sealed with Bulla in its database column. It shows:

- a sealed column bound to its row with a [context](../../docs/concepts/context.md), so a
  token copied onto another row doesn't open;
- key, cipher and signer rotation driven by Bulla's staleness report: a key change is a
  rewrap that never re-encrypts the token;
- the same application against a real key service, OpenBao Transit, by changing
  configuration only.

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

The `demo` profile runs with zero setup. Its master keys are fixed values in
`application-demo.yml` and `application-demo-rotated.yml`, **DEMO ONLY, never use in
production**: they are published in this repository, so anything sealed with them is
readable by anyone. Its database is a file
under `target/demo-db`, so data survives a restart.

```bash
./mvnw -pl bulla-examples/bulla-example-spring-boot spring-boot:run -Dspring-boot.run.profiles=demo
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

Without a profile, the application takes its master key from the environment, as a real
deployment would:

```bash
export BULLA_MAIN_SECRET=$(openssl rand -base64 32)
./mvnw -pl bulla-examples/bulla-example-spring-boot spring-boot:run
```

The database is then in memory and starts empty on every run.

## Rotating the key and the cipher

Rotation is a configuration change followed by a refresh. This walkthrough starts from an
empty demo database.

**1. Seal a token with the current key.** Stop the application if it is running (Ctrl-C),
clear the demo database, and start it again:

```bash
rm -rf bulla-examples/bulla-example-spring-boot/target/demo-db
./mvnw -pl bulla-examples/bulla-example-spring-boot spring-boot:run -Dspring-boot.run.profiles=demo
```

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "github", "accessToken": "gho_example"}'
# {"id":1}

curl -s -X POST localhost:8080/maintenance/refresh
# {"checked":1,"rewrapped":0,"reencrypted":0,"resigned":0,"stillStale":0}
```

The token is sealed with `main`, the only key, so nothing is stale.

**2. Add a new key and flip the states.** The `demo-rotated` profile makes the change you
would make in `application.yml`: it adds the key `next`, makes it the sealing key, and
marks `main` decrypt-only, so `main` still opens existing tokens but never seals new ones.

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
      secret: …
```

Stop the application (Ctrl-C) and start it with both profiles:

```bash
./mvnw -pl bulla-examples/bulla-example-spring-boot spring-boot:run -Dspring-boot.run.profiles=demo,demo-rotated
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
report asks for a re-encrypt instead. The `demo-cipher` profile sets
`bulla.seal.cipher: ChaCha20-Poly1305`. Stop the application (Ctrl-C) and start it with all
three profiles:

```bash
./mvnw -pl bulla-examples/bulla-example-spring-boot spring-boot:run -Dspring-boot.run.profiles=demo,demo-rotated,demo-cipher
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

`KeyRotationTest` runs these steps, and also a signer change, where a refresh rewraps first
and resigns on the next pass.

## OpenBao Transit

The `openbao` profile seals with a key in OpenBao Transit instead of a local key.
`compose.yaml` runs an OpenBao dev server, and `openbao-init.sh` enables Transit and
creates the key. The dev server keeps everything in memory, and its root token is a fixed
dev-only value; never run it this way anywhere else. From this directory:

```bash
docker compose up -d
```

From the repository root:

```bash
./mvnw -pl bulla-examples/bulla-example-spring-boot spring-boot:run -Dspring-boot.run.profiles=openbao
```

The same `curl` commands work. Every seal asks OpenBao for a data key and every open asks it
to decrypt one: stop the server (`docker compose stop openbao`) and opening a token fails
with `KeyServiceUnavailableException`. The dev server keeps its keys in memory, so starting
it again (`docker compose up -d`) creates a new Transit key that can't open tokens sealed
before: restart the application too, which starts with an empty database. When you are
done:

```bash
docker compose down
```

See [OpenBao Transit](../../docs/backends/openbao.md) for AppRole and Kubernetes auth, which
a real deployment uses instead of a token.

## Tests

```bash
./mvnw -pl bulla-examples/bulla-example-spring-boot verify
```

`ConnectionsTest` covers the round trip over HTTP, refuses incomplete requests, and shows
that a token copied onto another row fails with `EnvelopeOpenException`. `KeyRotationTest`
runs the rotations above, a signer change, and a token replaced during a refresh.
`OpenBaoProfileTest` checks that the `openbao` profile's configuration is valid; the OpenBao
round trip itself needs the server, so it is run by hand as above.

This module is part of Bulla's build so that it always compiles against the current code,
but it is never published.
