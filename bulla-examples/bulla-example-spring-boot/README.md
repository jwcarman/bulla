# Bulla example: Spring Boot

A small Spring Boot application that stores access tokens for third-party APIs
("connections"), each sealed with Bulla in its database column. It shows:

- a sealed column bound to its row with a [context](../../docs/concepts/context.md), so a
  token copied onto another row doesn't open;
- key rotation driven by Bulla's staleness report, with a rewrap that never re-encrypts the
  token;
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
| `POST /connections` | Creates a connection: `{"provider": "github", "accessToken": "gho_…"}` → `{"id": 1}` |
| `GET /connections/{id}/token` | Opens the token: `{"accessToken": "gho_…"}`, or 404 |
| `POST /maintenance/rewrap` | Rewraps every token whose staleness report asks for it: `{"checked": 1, "rewrapped": 1}` |

`GET /connections/{id}/token` exists only to show opening. A real application uses the
token to call the provider and never returns it to anyone.

`POST /maintenance/rewrap` opens each token and, when `Opened.staleness()` reports
`Fix.REWRAP`, stores `bulla.rewrap(envelope, ctx)` in its place. It loads every row at once,
which suits a demo; a real job pages through the table and runs where your batch work runs.

## Running it

You need Java 25. From the repository root, build the Bulla modules once:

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

## Rotating the key

Rotation is a configuration change followed by a rewrap. This walkthrough starts from an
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

curl -s -X POST localhost:8080/maintenance/rewrap
# {"checked":1,"rewrapped":0}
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

**3. Rewrap.** The token is now stale (its only slot is for a decrypt-only key), and the
rewrap moves it onto `next`:

```bash
curl -s -X POST localhost:8080/maintenance/rewrap
# {"checked":1,"rewrapped":1}

curl -s -X POST localhost:8080/maintenance/rewrap
# {"checked":1,"rewrapped":0}

curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example"}
```

Only the key layer changed: the token was not re-encrypted. Once a rewrap reports nothing
left to move, nothing needs `main`, and you can remove it or add its `kid` to
`bulla.forbid.keys`. `KeyRotationTest` runs these same steps.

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
with `KeyServiceUnavailableException`. When you are done:

```bash
docker compose down
```

See [OpenBao Transit](../../docs/backends/openbao.md) for AppRole and Kubernetes auth, which
a real deployment uses instead of a token.

## Tests

```bash
./mvnw -pl bulla-examples/bulla-example-spring-boot verify
```

`ConnectionsTest` covers the round trip over HTTP and shows that a token copied onto
another row fails with `EnvelopeOpenException`. `KeyRotationTest` runs the rotation above
and checks that the `openbao` profile's configuration is valid; the OpenBao round trip
itself needs the server, so it is run by hand as above.

This module is part of Bulla's build so that it always compiles against the current code,
but it is never published.
