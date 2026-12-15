# Bulla example: Spring Boot

A small Spring Boot application that stores access tokens for third-party APIs
("connections"), each sealed with Bulla in its database column. Run it with no flags and it
is a demo: an ML-KEM key and a local key generated at startup, and an explorer page that draws
each envelope. It also shows:

- a sealed column bound to its row with a [context](../../docs/concepts/context.md), so a
  token copied onto another row doesn't open;
- key, cipher and signer rotation swept by a `Refresher`, which applies every fix a token
  needs in one write: a key change is a rewrap that never re-encrypts the token;
- the same application against a real key service, OpenBao Transit, by changing
  configuration only;
- keys kept out of configuration: generated, from the environment, or from OpenBao KV
  through Spring Cloud Vault.

The code is in `src/main/java`: `ConnectionService` is where Bulla is used, and
`ConnectionController` exposes it over HTTP. Configuration is in `src/main/resources`.

## Try it in 60 seconds

You need Java 25 and nothing else: no Docker and no secrets. From the repository root,
build the Bulla modules once (and again whenever Bulla's code changes), then start the
example with no flags:

```bash
./mvnw -B install -DskipTests
./mvnw -pl examples/spring-boot spring-boot:run
```

With no profile chosen it runs the `demo` profile. At startup it generates three keys in
memory, never writes them down and never logs them: a local master key, an ML-KEM-768 key
pair and an ML-DSA-65 signer. Every token is sealed to both keys, a classical slot and a
post-quantum slot (either one opens it), and signed. Bulla logs what it is configured with,
and the demo adds a line with where to start:

```
Bulla configuration: deployment 'demo', mode sealing, cipher AES-256-GCM-SHA256, frame-size 65536
  stale reads: reported to org.jwcarman.bulla.autoconfigure.MicrometerStaleListener
  default signer: 'app'
  key 'main': role seal, alg LOCAL-HKDF-SHA256, signatures required, description 'kid demo-main'
  key 'kem': role seal, alg ML-KEM-768-SHA256, signatures required, description 'kid demo-kem, public-key sha256:…'
  signer 'app': sids 'demo-app'; signs with 'demo-app'
  sid 'demo-app' of 'app': role seal, alg ML-DSA-65, public-key sha256:…
...
Bulla demo: keys generated in memory for this run only: demo-main (LOCAL-HKDF-SHA256) + demo-kem (ML-KEM-768-SHA256), signed by demo-app (ML-DSA-65)
  Explorer: http://localhost:8080/
  Try:      curl -s -X POST localhost:8080/connections -H 'Content-Type: application/json' -d '{"provider": "github", "accessToken": "gho_example"}'
```

Run the `curl` commands below in another terminal. The outputs assume a fresh demo database
(`examples/spring-boot/target/demo-db`): if you have run the demo before, stop it, run
`rm -rf examples/spring-boot/target/demo-db` and start it again.

**1. Store a token, and look at its envelope.** The envelope view is Bulla's own header
inspection (`Envelope.header()`), read without any key: one slot per key, the signer, the
size. It holds no key material and no plaintext, and none of it is authenticated until the
envelope is opened.

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "github", "accessToken": "gho_example"}'
# {"id":1}

curl -s localhost:8080/connections/1/envelope
# {"id":1,"format":"bulla1","headerVersion":1,"dataVersion":1,"cipher":"AES-256-GCM-SHA256","frameSize":65536,
#  "slots":[{"alg":"LOCAL-HKDF-SHA256","kid":"demo-main","kind":"classical"},
#           {"alg":"ML-KEM-768-SHA256","kid":"demo-kem","kind":"post-quantum"}],
#  "writer":{"signed":true,"sid":"demo-app","scheme":"ML-DSA-65"},"size":4808,"authenticated":false}
```

Most of the 4808 bytes are post-quantum: the ML-KEM-768 encapsulation and the ML-DSA-65
signature. The token itself is 11 bytes.

**2. Read it back.** Opening checks everything: the slot, the header, every frame and the
writer's signature.

```bash
curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example","writer":{"signed":true,"sid":"demo-app","scheme":"ML-DSA-65"}}
```

**3. Context binding.** The token was sealed under its kind's context,
`purpose=connection.access-token` and `connection=1`. A demo-only endpoint opens record 1's
envelope as if it belonged to record 2, as a copied column would be opened:

```bash
curl -s localhost:8080/demo/connections/1/open-as/2
# {"error":"envelope could not be opened","why":"each envelope is sealed under its own record's context, purpose=connection.access-token and connection=<id>; under any other context it fails to authenticate, so it never opens as another record"}
```

**4. Tamper.** A demo-only endpoint flips one bit of the stored envelope (its last byte,
part of the final frame's authentication tag; the two hex digits vary). Like every POST
here that changes data without a JSON body, it needs the header `X-Bulla-Example: 1`,
which a form on another site can't send. The next open fails with Bulla's one generic
message, which never says what was wrong:

```bash
curl -s -X POST -H 'X-Bulla-Example: 1' localhost:8080/demo/connections/1/tamper
# {"id":1,"offset":4789,"before":"15","after":"14"}

curl -s localhost:8080/connections/1/token
# {"error":"envelope could not be opened"}
```

**5. Restart.** Store one more token and read it:

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "slack", "accessToken": "xoxb-example"}'
# {"id":2}

curl -s localhost:8080/connections/2/token
# {"accessToken":"xoxb-example","writer":{"signed":true,"sid":"demo-app","scheme":"ML-DSA-65"}}
```

Stop the application (Ctrl-C) and start it again with the same command. The database is a
file, so the envelopes are still there, but the keys lived only in memory and the new run
has new ones. Nothing stored before opens, and nothing ever will:

```bash
curl -s localhost:8080/connections/2/token
# {"error":"envelope could not be opened"}

curl -s localhost:8080/connections
# [{"id":1,"provider":"github","status":"unreadable"},{"id":2,"provider":"slack","status":"unreadable"}]
```

Then open <http://localhost:8080/> in a browser to explore what you stored.

## The explorer page

`/` serves a single page (`src/main/resources/static`: plain HTML, CSS and JavaScript, no
build step) that calls only the application's own JSON endpoints:

- **Left:** the records with their status (current, stale or unreadable), a form to store a
  secret, and the Configuration panel, fed by `/actuator/bulla`.
- **Right:** the selected envelope drawn as layers: the header (version, cipher, frame
  size), the key slots (each badged classical or post-quantum), the writer signature
  (scheme, signer, deployment, and what it covers) and the body (the frames, the encrypted
  signature after them when signed, and the raw bytes in hex).
- **Buttons:** **Open** shows the plaintext and its verified writer. **Open as another
  record** is refused, with a line on context binding. **Tamper a byte** flips the byte you
  choose (the last one by default), highlights it in the hex, and makes the next Open fail.
  **Refresh stale envelopes** appears when a record is stale, as under the `rotated`
  profile, and moves it forward.

Open as another record and Tamper exist only in the `demo` profile; in every other profile
the page hides them and says that the demo-only actions are off (Store, Open and Refresh
stay, because those endpoints exist in every profile). The page shows no key material: there is none in any
response. Every value it shows is written as text, never as markup, because much of it
comes from envelope headers, which anyone who can edit the database can write, and a
Content-Security-Policy (`default-src 'self'`) lets the page run only its own script and
styles.

## The application

A `connection` row has an id, a provider name and an `access_token` column holding the
sealed token in Bulla's text form (`bulla1.…`). Creating a connection inserts the row first,
so its id exists, then seals the token with `sealer.seal(id, token)` (its context is the kind's
purpose and the connection id) and stores it.

| Endpoint | What it does |
|---|---|
| `POST /connections` | Creates a connection: `{"provider": "github", "accessToken": "gho_…"}` → `{"id": 1}`; 400 if either is missing or blank |
| `GET /connections` | Lists the connections, each with its status: `current`, `stale` or `unreadable` |
| `GET /connections/{id}/token` | Opens the token: `{"accessToken": "gho_…", "writer": {...}}`; 404 if there is no such connection, 422 if it doesn't open |
| `GET /connections/{id}/envelope` | The envelope's header, read without a key (see step 1 above); 404, or 422 if the header can't be read |
| `GET /connections/{id}/envelope/hex` | The envelope's bytes in hex: `{"id": 1, "size": 4808, "hex": "8942554c…"}` |
| `POST /maintenance/refresh` | Needs the header `X-Bulla-Example: 1`. Brings every stale token up to date, and counts what each refresh came to: `{"checked":1,"unchanged":0,"updated":1,"partial":0,"blocked":0,"rejected":0,"refused":0,"changedMeanwhile":0,"remaining":[]}` |
| `GET /explorer/features` | Tells the explorer page whether the demo-only endpoints exist: `{"demo": true}` |
| `GET /demo/connections/{id}/open-as/{otherId}` | **`demo` profile only.** Opens one record's envelope under another record's context: 422 with the refusal |
| `POST /demo/connections/{id}/tamper[?offset=n]` | **`demo` profile only.** Needs the header `X-Bulla-Example: 1`. Flips the lowest bit of one stored byte, the last one by default |

`GET /connections/{id}/token` exists only to show opening. A real application uses the
token to call the provider and never returns it to anyone. The two `/demo` endpoints misuse
stored envelopes on purpose and exist only in the `demo` profile; never add endpoints like
them to a real application.

The two POSTs that change data without a JSON body, refresh and tamper, answer 400 unless
the request carries the header `X-Bulla-Example: 1`. A form on another site can't send a
custom header, and a script on another site can't without a CORS preflight, which this
application never answers; so no page elsewhere can make your browser call them. The
explorer page sends it. (`POST /connections` takes a JSON body, which a cross-site form
can't send either.)

The `demo` profile listens on 127.0.0.1 only (`server.address` in `application-demo.yml`),
because it serves plaintext tokens, tampering and the actuator endpoint without any
authentication. To reach it from another machine anyway, override that deliberately:
`./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.arguments=--server.address=0.0.0.0`.

The token is one kind of value, declared once in `ConnectionService`:

```java
static final Kind<Long, String> ACCESS_TOKEN =
    Kind.ofString("connection.access-token", Long.class)
        .contextLong("connection", Long::longValue);
```

The service builds a `Sealer`, an `Opener` and a `Refresher` for it from the `Bulla` bean, and
seals with `sealer.seal(id, token)` and opens with `opener.open(id, envelope)`.

`POST /maintenance/refresh` calls `refresher.refresh(id, envelope)` on each token. One refresh
applies every fix this service can, in one write: a rewrap onto the current sealing keys, a
re-encrypt under the current cipher, a re-sign with the signer's current key. It switches over the
`RefreshOutcome` and counts each one. A `Replaced` is written back, with compare-and-set: the
result is stored only if the row still holds the token it read, so a token that was replaced
meanwhile is not overwritten, and that row is counted in `changedMeanwhile` for the next pass to
look at. It is counted as `updated` when nothing remains and `partial` when something does. A
`Replaced` with reasons left, and a `Blocked`, list each reason left and what stood in the way
under `remaining` (`OutsideIdentity`, say, which only the value's writer can fix); Bulla also
reports them to the `bulla.refresh.leftovers` counter. `Current` needs no write and is counted
as `unchanged`. A `RejectedWriterException`, a value from a writer the kind doesn't accept, is
only counted in `rejected`, for a person to look at. A token that doesn't open
(`RefusedException`) is counted in `refused` and the pass goes on. It loads every row at once, which suits a demo; a real job pages
through the table and runs where your batch work runs.

## Profiles

No key is ever written into this application's configuration: each profile takes its keys
from somewhere else.

| Profile | Keys come from | Database | Needs |
|---|---|---|---|
| `demo` (the default) | generated in memory on every start (`DemoKeys`) | a file in `target/demo-db` | nothing |
| `env` | `BULLA_MAIN_SECRET`, from the environment or a mounted secret | in memory | a master key |
| `env,rotated`, `env,rotated,cipher` | `env`, plus `BULLA_NEXT_SECRET` | as `env` | see [rotation](#rotating-the-key-and-the-cipher) |
| `openbao` | OpenBao Transit: the key never leaves OpenBao | in memory | Docker |
| `vault` | OpenBao KV, loaded by Spring Cloud Vault | in memory | Docker |

`rotated` and `cipher` only change `env`'s configuration, so they are always run together
with it, as `env,rotated` and `env,rotated,cipher`.

The `env` profile takes its master key from the environment, as a real deployment would (a
file `/run/secrets/BULLA_MAIN_SECRET` works too, through Spring Boot's `configtree:`
import):

```bash
export BULLA_MAIN_SECRET=$(openssl rand -base64 32)
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=env
```

Without `BULLA_MAIN_SECRET` it refuses to start: `key 'main': secret still contains an
unresolved ${...} placeholder`. Its tokens are unsigned, so the token endpoint answers
`"writer":{"signed":false}`.

### The configuration endpoint (dev only)

The `demo` profile also turns on Bulla's read-only actuator endpoint, which shows what Bulla
uses (keys, signers and policy, redacted: never a secret). The explorer's Configuration
panel reads it:

```bash
curl -s localhost:8080/actuator/bulla
# {"header":{"deployment":"demo","mode":"sealing","cipher":"AES-256-GCM-SHA256","frameSize":65536,"staleReads":"reported to org.jwcarman.bulla.autoconfigure.MicrometerStaleListener"},
#  "keys":[{"name":"main","role":"seal","alg":"LOCAL-HKDF-SHA256","signatures":"required",
#  "description":"kid demo-main"},{"name":"kem",...}],"signers":[{"identity":"app",...}],
#  "restrictions":{...}}
```

This is **dev only**: the endpoint is off by default, and `application-demo.yml` sets both of
its opt-ins (`management.endpoint.bulla.access: read-only` and `bulla` in
`management.endpoints.web.exposure.include`) only because this profile runs on your machine
with throwaway keys. No other profile turns it on. In production, keep it on the management
port (`management.server.port`, reachable only from your network) or behind Spring Security:
nothing it shows is secret, but it maps your keys and policy for anyone who can reach it. See
[Actuator endpoint](../../docs/spring-boot.md#actuator-endpoint).

## Rotating the key and the cipher

Rotation is a configuration change followed by a refresh. This walkthrough uses the `env`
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
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=env
```

In another terminal:

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "github", "accessToken": "gho_example"}'
# {"id":1}

curl -s -X POST -H 'X-Bulla-Example: 1' localhost:8080/maintenance/refresh
# {"checked":1,"unchanged":1,"updated":0,"partial":0,"blocked":0,"rejected":0,"refused":0,"changedMeanwhile":0,"remaining":[]}
```

The token is sealed with `main`, the only key, so nothing is stale.

**2. Add a new key and flip the states.** The `rotated` profile (`application-rotated.yml`)
makes the change you would make in `application.yml`: it adds the key `next`, makes it the
sealing key, and marks `main` decrypt-only, so `main` still opens existing tokens but never
seals new ones. Like `main`'s, `next`'s master key comes from the environment:

```yaml
bulla:
  seal:
    keys:
      - next
  keys:
    main:
      state: decrypt-only
    next:
      alg: LOCAL-HKDF-SHA256
      kid: next-2026
      secret: ${BULLA_NEXT_SECRET}
```

Stop the application (Ctrl-C), generate the new key, and start it with `rotated` added to
`env` (the profiles build on each other):

```bash
export BULLA_NEXT_SECRET=$(openssl rand -base64 32)
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=env,rotated
```

The existing token still opens, through `main`:

```bash
curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example","writer":{"signed":false}}
```

**3. Refresh.** The token is now stale (its only slot is for a decrypt-only key), and the
refresh rewraps it, which moves it onto `next`:

```bash
curl -s -X POST -H 'X-Bulla-Example: 1' localhost:8080/maintenance/refresh
# {"checked":1,"unchanged":0,"updated":1,"partial":0,"blocked":0,"rejected":0,"refused":0,"changedMeanwhile":0,"remaining":[]}

curl -s -X POST -H 'X-Bulla-Example: 1' localhost:8080/maintenance/refresh
# {"checked":1,"unchanged":1,"updated":0,"partial":0,"blocked":0,"rejected":0,"refused":0,"changedMeanwhile":0,"remaining":[]}

curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example","writer":{"signed":false}}
```

Only the key layer changed: the token was not re-encrypted.

**4. Change the cipher.** A new data cipher is a change a rewrap can't make: the refresh
re-encrypts the token instead. The `cipher` profile sets
`bulla.seal.cipher: ChaCha20-Poly1305-SHA256`. Stop the application (Ctrl-C) and start it with all
three profiles:

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=env,rotated,cipher
```

```bash
curl -s -X POST -H 'X-Bulla-Example: 1' localhost:8080/maintenance/refresh
# {"checked":1,"unchanged":0,"updated":1,"partial":0,"blocked":0,"rejected":0,"refused":0,"changedMeanwhile":0,"remaining":[]}

curl -s -X POST -H 'X-Bulla-Example: 1' localhost:8080/maintenance/refresh
# {"checked":1,"unchanged":1,"updated":0,"partial":0,"blocked":0,"rejected":0,"refused":0,"changedMeanwhile":0,"remaining":[]}

curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example","writer":{"signed":false}}
```

**5. Retire the old key.** Retire `main` only once nothing is stale: a refresh that reports
every token `unchanged`, with nothing `remaining`, as the last one above. Then nothing needs `main`, and
you can remove it or add its `kid` to `bulla.forbid.keys`. Retiring it any earlier strands
the tokens still sealed with it: they no longer open.

When you are done, stop the application and clear the walkthrough's environment:

```bash
unset BULLA_MAIN_SECRET BULLA_NEXT_SECRET SPRING_DATASOURCE_URL SPRING_SQL_INIT_MODE
```

`KeyRotationTest` runs these steps, and also a key and signer change together, which one
refresh rewraps and re-signs in a single pass.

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
a Docker volume, not a file in your working tree.

Run every step **from the repository root**, in one terminal (step 2 sets a variable that
step 3 needs). Every Compose command names the file with `-f`, so none of them depends on
the directory you are in.

**0. Prerequisites.**

- Java 25, and the Bulla modules built once (`./mvnw -B install -DskipTests`, as in
  [Try it in 60 seconds](#try-it-in-60-seconds)).
- Docker with Compose v2.20.0 or later, the first version with `docker compose wait`.
  Check with:

  ```bash
  docker compose version
  ```

- Port 8200 free on 127.0.0.1, where OpenBao listens. `lsof -i :8200` prints nothing when
  it is free.
- The application uses port 8080; stop the demo first if it is running.

**1. Start OpenBao.**

```bash
docker compose -f examples/spring-boot/compose.yaml up -d
docker compose -f examples/spring-boot/compose.yaml wait openbao-init
```

`up -d` starts the server, generates the keys and runs the init step; its last lines are
`Container spring-boot-openbao-init-1 Started`. `wait` returns once the init step has
finished, and prints:

```
container "…" exited with status code 0
```

Any other status code means the init step failed: see
`docker compose -f examples/spring-boot/compose.yaml logs openbao-init`.

**2. Export `VAULT_TOKEN`.**

```bash
export VAULT_TOKEN=bulla-example-dev-root   # DEV ONLY: the dev server's fixed root token
```

Both profiles read `${VAULT_TOKEN}` from the environment; no token is written into the
application's configuration, which is checked in. A real deployment logs in with AppRole or
Kubernetes auth instead (see [OpenBao Transit](../../docs/backends/openbao.md) and
[Where secrets live](../../docs/secrets.md)), so no token sits in a file at all.

**3. Run a profile.** Either one; stop it with Ctrl-C before starting the other.

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=openbao
```

or

```bash
./mvnw -pl examples/spring-boot spring-boot:run -Dspring-boot.run.profiles=vault
```

**4. Check it worked.** In another terminal, store a token:

```bash
curl -s -X POST localhost:8080/connections \
  -H 'Content-Type: application/json' \
  -d '{"provider": "github", "accessToken": "gho_example"}'
# {"id":1}
```

With `openbao`, the token is unsigned and its envelope has one slot, for the Transit key:

```bash
curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example","writer":{"signed":false}}

curl -s localhost:8080/connections/1/envelope
# {"id":1,"format":"bulla1","headerVersion":1,"dataVersion":1,"cipher":"AES-256-GCM-SHA256","frameSize":65536,
#  "slots":[{"alg":"OPENBAO-AES-256-GCM-SHA256","kid":"bao-example-2026","kind":"classical"}],
#  "writer":{"signed":false},"size":323,"authenticated":false}
```

With `vault`, it is signed, and sealed to a local key and an ML-KEM-768 key, both from KV:

```bash
curl -s localhost:8080/connections/1/token
# {"accessToken":"gho_example","writer":{"signed":true,"sid":"example-app-2026","scheme":"ML-DSA-65"}}

curl -s localhost:8080/connections/1/envelope
# {"id":1,"format":"bulla1","headerVersion":1,"dataVersion":1,"cipher":"AES-256-GCM-SHA256","frameSize":65536,
#  "slots":[{"alg":"LOCAL-HKDF-SHA256","kid":"vault-main-2026","kind":"classical"},
#           {"alg":"ML-KEM-768-SHA256","kid":"vault-kem-2026","kind":"post-quantum"}],
#  "writer":{"signed":true,"sid":"example-app-2026","scheme":"ML-DSA-65"},"size":4828,"authenticated":false}
```

The explorer page at <http://localhost:8080/> works too, without the demo-only actions.

**5. Stop and clean up.** Stop the application (Ctrl-C), then:

```bash
docker compose -f examples/spring-boot/compose.yaml down -v
unset VAULT_TOKEN
```

`down` removes the three containers and their network, which also deletes everything the
dev server held in memory: the Transit key and the KV secret. `-v` also removes the `keys`
volume, which holds the keys generated for the `vault` profile. Tokens sealed under any of
them can't be opened again (the application's database is in memory, so they are gone too).

### If it doesn't work

- **Port 8200 is in use.** `up -d` fails with `ports are not available: exposing port TCP
  127.0.0.1:8200 … bind: address already in use`. Stop whatever holds the port (`lsof -i
  :8200` shows it, perhaps an OpenBao or Vault of your own), run step 5's `down -v`, and
  start again at step 1.
- **`VAULT_TOKEN` is not set** in the terminal running the application. With `openbao`
  startup fails with `Bulla's configuration is invalid: bulla.openbao.token still contains an
  unresolved ${...} placeholder: check that the environment variable or property it names is
  set`. With `vault` it fails with `VaultClientResponseException: Status 403 Forbidden
  [secret/bulla-example]: permission denied`. Run step 2 in the same terminal as step 3.
- **OpenBao is not running.** With `vault` startup fails with `VaultException: Cannot
  determine MountInfo for path 'secret/bulla-example'`, caused by `Connection refused`
  (`application-vault.yml` sets `spring.cloud.vault.fail-fast: true`, so this is reported
  at once). With `openbao` the application starts, but every seal and open answers 500, and
  the log shows `KeyServiceUnavailableException: key service unavailable for key 'bao'`.
  Run step 1.
- **OpenBao is running but was not initialised** (the init step didn't run, or failed: check
  that step 1's `wait` printed status code 0). With `vault` startup fails with `Bulla's
  configuration is invalid: signer 'app': keys[0].public-key still contains an unresolved
  ${...} placeholder`: Spring Cloud Vault skips a KV secret that isn't there, even with
  fail-fast on, so Bulla finds no keys. With
  `openbao` every seal answers 500, and the log shows `KeyUnusableException: key 'bao' is
  unusable`, because the Transit key doesn't exist. Run step 5's `down -v`, then step 1.
- **OpenBao was restarted** (`docker compose -f examples/spring-boot/compose.yaml stop
  openbao`, then step 1 again). The dev server starts empty, and the init step creates new
  keys. With `openbao`, which asks Transit on every open, tokens sealed before don't open:
  `/connections/1/token` answers 422 `{"error": "envelope could not be opened"}`. Restart
  the application too: its database is in memory, so it starts empty. A running `vault`
  application is not affected: it loaded its keys into memory at startup and keeps opening
  with them until it stops. Started again, it loads the new keys from KV (and starts with an
  empty database).
- **Compose is older than v2.20.0.** `docker compose wait` is not a known command there.
  Upgrade Docker Compose (or Docker Desktop, which bundles it).

### The `openbao` profile (Transit)

`application-openbao.yml` names the server under `bulla.openbao` and a Transit key,
`transit/keys/bulla-example`, which the init step creates; Bulla asks OpenBao to wrap and
unwrap each data key with it. Any `bulla.openbao` setting left out falls back to the
variable the `bao` CLI reads (`BAO_ADDR`, `BAO_TOKEN`, or their `VAULT_*` names). Stop the server
(`docker compose -f examples/spring-boot/compose.yaml stop openbao`) and opening a token
fails with `KeyServiceUnavailableException`. See
[OpenBao Transit](../../docs/backends/openbao.md) for AppRole and Kubernetes auth, which a
real deployment uses instead of a token.

### The `vault` profile (KV)

`application-vault.yml` holds no key material. It imports the KV secret
`secret/bulla-example` (named after the application), which holds the local master secret,
an ML-KEM-768 key pair and an ML-DSA-65 signer, all under their `bulla.*` property names.
To see one of them (a public key, so not secret):

```bash
docker compose -f examples/spring-boot/compose.yaml exec openbao bao kv get -mount=secret -field=bulla.keys.kem.public-key bulla-example
```

Every token is sealed to both keys, `main` (local) and `kem` (ML-KEM-768), and signed by the
`app` signer; either key alone opens it.

A service that only writes tokens and never reads them holds far less: the ML-KEM
**public** key, which is not secret, and the signer it signs with. It has no `main` secret
and no ML-KEM private key, so nothing it holds can open a token:

```yaml
bulla:
  deployment: example
  seal:
    keys:
      - kem
    signer: app                                 # the default signer, for kinds with no writtenBy
  keys:
    kem:
      alg: ML-KEM-768-SHA256
      kid: vault-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}       # not secret; no private-key: it never opens
  signers:
    app:
      keys:
        - sid: example-app-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
          private-key: ${BULLA_SIGNER_PRIVATE_KEY}  # secret: the writer signs what it seals
```

Spring Cloud Vault needs credentials of its own to read KV, and those are a secret too. This
profile uses the dev server's token; a real deployment uses AppRole or Kubernetes auth, as
[Where secrets live](../../docs/secrets.md) shows, so no Vault token sits in configuration
either.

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

`DemoProfileTest` starts the application with no profile set, proves it runs the demo, and
walks steps 1 to 4 of [Try it in 60 seconds](#try-it-in-60-seconds) through every JSON
endpoint the explorer page uses. It also checks that no response holds any form of the
demo's private keys, that only the token endpoints hold the plaintext, and that the page's
script calls only endpoints that exist, sends the `X-Bulla-Example` header (and that refresh
and tamper refuse requests without it), keeps hidden buttons hidden, and has its
Content-Security-Policy. `ProfilesTest` covers step 5 (a restart) with the demo's own file
database, the loopback address, the startup banner, the page at `/`, and the `env` profile:
no demo endpoints, the demo-only actions off, and a refusal to start without
`BULLA_MAIN_SECRET`. `ConnectionsTest` covers the round trip,
incomplete requests and a token copied onto another row. `ActuatorEndpointTest` shows the
`demo` profile serving `/actuator/bulla`, the `env` profile answering 404 unless both opt-ins
are set, and the response never holding the master key. `KeyRotationTest` runs the
rotations above, a signer change, and a token replaced during a refresh. `ReadmeTest` keeps
this README's Compose commands, in code blocks and in the prose, in step with `compose.yaml`'s service names and its profiles
with the configuration files.

`OpenBaoProfileTest` and `VaultProfileTest` run the two OpenBao profiles end to end against a
real OpenBao in a container ([Testcontainers](https://testcontainers.com/)), set up as
`compose.yaml` sets it up, so **the tests need Docker**. `OpenBaoProfileTest` creates,
reads and refreshes a connection through Transit, and shows an unreachable OpenBao failing
with `KeyServiceUnavailableException`. `VaultProfileTest` stores keys made by the same
`GenerateVaultSecrets.java` in KV, starts the application, seals to both keys with a
signature, and opens with either key alone. It also pins the failures listed under
[If it doesn't work](#if-it-doesnt-work): an unreachable OpenBao, a refused token, a KV
secret that was never stored and one missing a key. Neither OpenBao profile has the demo
endpoints.

This module is part of Bulla's build so that it always compiles against the current code,
but it is never published.
