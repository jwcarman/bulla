# OpenBao Transit

`alg: OPENBAO-AES-256-GCM-SHA256`, `OPENBAO-AES-256-GCM-SHA384` or `OPENBAO-CHACHA20-POLY1305-SHA256` · module: `bulla-openbao`

Also holds ML-DSA signing keys: see [Held ML-DSA signing keys](#held-ml-dsa-signing-keys).

Wraps data keys with an [OpenBao](https://openbao.org) Transit key. OpenBao is the
open-source fork of HashiCorp Vault. Its Transit API is shared with Vault, so the module may
also work against Vault, but OpenBao is the supported and tested target (tested against
OpenBao 2.7.3).

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-openbao</artifactId>
</dependency>
```

The module talks to OpenBao with the JDK's own `HttpClient`. Its only dependency besides
`bulla-core` is Jackson's streaming parser, `jackson-core` (no data binding; see
[HTTP client and TLS](#http-client-and-tls)). Putting the jar on the classpath enables
nothing by itself: the wrapper is discovered through `ServiceLoader` and loaded only when a
configured key names one of its ids.

The id names the Transit key's cipher, because Transit itself wraps the key-wrapping key:

| `alg` | Transit key type |
|---|---|
| `OPENBAO-AES-256-GCM-SHA256` | `aes256-gcm96` |
| `OPENBAO-AES-256-GCM-SHA384` | `aes256-gcm96`; for the [CNSA 2.0 profile](../cnsa.md#kms-keys) |
| `OPENBAO-CHACHA20-POLY1305-SHA256` | `chacha20-poly1305` |

The `-SHA384` id calls Transit the same way and differs only in the suite hash.

## Configuring keys

Like every backend, OpenBao keys are entries under `bulla.keys`; configure as many as you
need, alongside keys of other kinds.

```yaml
bulla:
  seal:
    keys: [ bao-main ]
  keys:
    bao-main:
      alg: OPENBAO-AES-256-GCM-SHA256
      kid: bao-main-2026
      address: https://bao.internal:8200
      mount: transit                  # the default
      key: bulla
      auth: kubernetes
      role: orders-service

    bao-batch:
      alg: OPENBAO-AES-256-GCM-SHA256
      kid: bao-batch-2026
      address: https://bao.internal:8200
      namespace: team-a/
      key: batch
      auth: approle
      role-id: ${BULLA_ROLE_ID}         # not secret, but deployment-specific
      secret-id-file: /run/secrets/bao-secret-id

    bao-dev:
      alg: OPENBAO-AES-256-GCM-SHA256
      kid: bao-dev
      address: http://127.0.0.1:8200   # plain http: loopback only
      key: bulla
      auth: token
      token-file: /home/dev/.bao-token
```

!!! note "Spring Boot binding"
    The YAML above is the `bulla.*` form that `bulla-autoconfigure` binds. Without Spring,
    build the same keys with `Bulla.builder().key(new KeyConfig(...))`, with these settings
    in the key's `KeySettings`.

### Settings

`kid`
:   Explicit and permanent, like every key. Because the `kid` is what envelopes record,
    `address`, `mount` and `key` can change (say, a migration to a new cluster that imported
    the key) without touching stored data.

`address`
:   The OpenBao server, `https://host[:port]`. Plain `http` is allowed only for loopback
    hosts: `localhost` or a loopback IP literal (`127.0.0.1`, `[::1]`); no name is resolved
    to decide. No path, query, fragment or credentials. A trailing `/` is ignored.
    (An address with a path prefix, for OpenBao behind a reverse proxy at a sub-path, is
    refused today; support for it is a possible later addition.)

`mount`
:   The Transit mount path. Default `transit`; nested mounts such as `team/transit` are
    fine.

`key`
:   The Transit key name. Its type must be the one the id names (above), and it must not be
    derived or convergent; startup checks this (see below).

`namespace`
:   Optional; sent as the `X-Vault-Namespace` header on every request, logins included.

`auth`
:   `token`, `approle` or `kubernetes`, with the settings below.

Mount, key, namespace and auth-mount names are plain path segments
(`[A-Za-z0-9._-]`, separated by `/` where a path is allowed, none starting with a dot), so
a setting can never reach another path. Any setting not listed here, or one that belongs to
another `auth`, is refused at startup, so a misspelt name fails early.

At startup the wrapper also logs in and reads the Transit key once,
`GET {address}/v1/{mount}/keys/{key}`, and refuses a key of another type (so an `aes128-gcm96`
or `xchacha20-poly1305` key is refused), a derived key and a convergent key. A read or login
that OpenBao refuses (403, a missing key) also fails startup. These are
`BullaConfigurationException`s naming the key. A server that is sealed, unreachable or
throttled doesn't stop startup, as before: the check then runs before the key's first call,
where a refused key is `KeyUnusableException`.

### Authentication

**`auth: token`** — set exactly one of:

`token`
:   The token itself.

`token-file`
:   A file holding the token (surrounding whitespace is ignored). It is re-read whenever its
    modification time changes, so a token rotated by an agent or a mounted secret is picked
    up without a restart.

**`auth: approle`** — logs in with `POST {address}/v1/auth/{auth-mount}/login`:

`role-id`
:   The AppRole role id.

`secret-id` or `secret-id-file`
:   Exactly one. A secret-id file is read at each login.

`auth-mount`
:   Optional; default `approle`.

**`auth: kubernetes`** — logs in with `POST {address}/v1/auth/{auth-mount}/login`:

`role`
:   The Kubernetes auth role.

`service-account-token-file`
:   Optional; default `/var/run/secrets/kubernetes.io/serviceaccount/token`. Read at each
    login, so projected tokens that Kubernetes rotates are always current.

`auth-mount`
:   Optional; default `kubernetes`.

Login tokens are cached until **30 seconds before their lease ends**
(`auth.lease_duration`), then renewed by logging in again. A token with no lease is kept.
When OpenBao answers a Transit call with 403, a `token-file` is re-read on the next call, and
a cached login token is dropped so the next call logs in again, but only once the token is at
least 30 seconds old. A 403 for a fresher token is a policy denial that a new login would
not fix, so repeated denials cost at most one login every 30 seconds rather than one per
call (each AppRole login can use up a `secret_id` use). Tokens, secret ids and JWTs never appear in
exception messages or `toString`, and the module logs nothing.

## How it works

Sealing calls

```
POST {address}/v1/{mount}/datakey/plaintext/{key}
{"bits": 256, "associated_data": "<base64 of the binding hash>"}
```

The returned `plaintext` (base64) must decode to exactly 32 bytes; it is the slot's
key-wrapping key. The returned `ciphertext` (`vault:v<N>:…`, 1 to 6144 bytes) is stored in
the slot, exactly as returned, as its only field, `ciphertext`. If the response also has a
`key_version`, it must equal `<N>`. Anything else fails the seal with
`KeyUnusableException`. Opening calls

```
POST {address}/v1/{mount}/decrypt/{key}
{"ciphertext": "vault:v<N>:…", "associated_data": "<base64 of the binding hash>"}
```

and the returned plaintext must again be exactly 32 bytes, or the open fails generically. A
slot whose `ciphertext` is not `vault:v<N>:` followed by base64 is refused before any call.

The key version Bulla reports (`Opened.keyVersion()`) is the `<N>` of the ciphertext's
prefix: the Transit key version that wrapped it. Rotating the Transit key never makes data
stale on its own; rewrap to move envelopes onto the newest version.

### Associated data

Every request carries the envelope's [binding hash](index.md#the-binding-hash) as Transit
**associated data**, which `aes256-gcm96` and `chacha20-poly1305` keys authenticate. So
Transit itself refuses a slot moved to another envelope (verified on OpenBao 2.7.3: a data
key made with associated data decrypts only with the same associated data). The hash
differs for every envelope, so it links nothing in OpenBao's audit log, and nothing about
your context reaches OpenBao.

## Policy

Bulla needs `read` on the key, for the startup check, and `update` on two paths:

```hcl
path "transit/keys/bulla"              { capabilities = ["read"] }
path "transit/datakey/plaintext/bulla" { capabilities = ["update"] }
path "transit/decrypt/bulla"           { capabilities = ["update"] }
```

(with your own mount and key name). A writer-only service needs the first two; a read-only
service the first and last. Bulla never calls `transit/encrypt`, `rewrap` or `datakey/wrapped`.

## Held ML-DSA signing keys

OpenBao 2.7 Transit has ML-DSA keys (`mldsa-44`, `mldsa-65`, `mldsa-87`). A signer whose
private key stays in OpenBao is configured as core's own `ML-DSA-44` / `ML-DSA-65` /
`ML-DSA-87` signer, with `private-key-ref` in place of `private-key`. The signature is
ordinary pure ML-DSA with the empty context, so readers verify it with the public key alone,
**with no OpenBao access**. OpenBao has no ML-KEM, so it holds no KEM keys.

The reference names the server, mount, key and key version:

```text
openbao:<address>/<mount>/keys/<key>/versions/<n>
openbao:https://bao.internal:8200/transit/keys/orders-signing/versions/1
```

The version is required. Transit signs with the version named, so rotating the Transit key
never changes which public key verifies this signer; to move to a new version, configure a
new signer with its public key. Raising the key's `min_encryption_version` above the pinned
version stops it signing: Transit refuses with a 400, which is `KeyUnusableException`.

OpenBao has no ambient credentials, so the holder isn't discovered through `ServiceLoader`:
create an `OpenBaoKeyHolder` with the server's settings and register it. The settings are
those of [a key](#settings) without `mount` and `key`: `address` (exactly as the references
spell it), optional `namespace`, and `auth` with its settings. One holder serves one server.
Register one holder per address: two holders on the same address (for example with different
namespaces) both claim a reference, and startup refuses it as ambiguous.

```java
var holder = new OpenBaoKeyHolder(Map.of(
    "address", "https://bao.internal:8200",
    "auth", "kubernetes",
    "role", "orders-service"));

Bulla bulla = Bulla.builder()
    .deployment("prod")
    .privateKeyHolder(holder)
    .signer(new SignerConfig("orders-api", "orders-api-2026", "ML-DSA-65",
        publicKey, Optional.empty(),
        Optional.of("openbao:https://bao.internal:8200/transit/keys/orders-signing/versions/1")))
    .sealSigner("orders-api")
    // keys ...
    .build();
```

In Spring Boot, define the holder as a `@Bean`; every `PrivateKeyHolder` bean is registered
with the builder, and the signer is the usual YAML:

```yaml
bulla:
  signers:
    orders-api:
      sid: orders-api-2026
      alg: ML-DSA-65
      public-key: ${BULLA_SIGNER_PUBLIC_KEY}  # raw FIPS 204 key, base64; not secret
      private-key-ref: openbao:https://bao.internal:8200/transit/keys/orders-signing/versions/1
```

At startup the holder reads the Transit key and refuses one whose type isn't the alg's
(`mldsa-65` for `ML-DSA-65`), then core signs once and verifies with the configured
`public-key`. The token's policy needs:

```hcl
path "transit/keys/orders-signing" { capabilities = ["read"] }
path "transit/sign/orders-signing" { capabilities = ["update"] }
```

Signing calls `POST /v1/<mount>/sign/<key>` with the message and `key_version`, and takes the
raw signature from the `vault:v<n>:` response. Its errors map as a data key's do (below).

### Exporting the public key

The key read reports each version's raw FIPS 204 public key in base64, Bulla's `public-key`
as is:

```bash
bao read -format=json transit/keys/orders-signing | jq -r '.data.keys["1"].public_key'
```

## Errors

| OpenBao response | Bulla exception |
|---|---|
| On decrypt: 400 (invalid ciphertext, authentication failure), 403 | `EnvelopeOpenException` (generic) |
| On data key: 403; any operation: 404 (key or mount missing), 400 "key is disabled for this operation" style refusals | `KeyUnusableException` |
| 429, 5xx (including 503 sealed or standby), timeouts, connection errors, login failures that are not 4xx | `KeyServiceUnavailableException` |
| Login refused (400/403 from the auth method); reading the key: any 4xx, or a key of the wrong type, derived or convergent | `KeyUnusableException` (`BullaConfigurationException` at startup) |

In detail:

- OpenBao answers a missing Transit key with **400** "encryption key not found", not 404.
  On decrypt, 400s that refuse the *key* rather than the ciphertext ("encryption key not
  found", "… not supported for key type …", "missing 'context' for key derivation", "… is
  disabled …") are `KeyUnusableException`; every other 400 is generic. On data key, every
  4xx is `KeyUnusableException`: a seal request carries nothing from an envelope.
- A response that is neither success nor 4xx (for example a standby's redirect, which is
  never followed) is `KeyServiceUnavailableException`.
- A credential that can't be read (a missing or empty token, secret-id or JWT file) and a
  malformed login response are `KeyServiceUnavailableException`, like a login that gets no
  answer. Every login refused with a 4xx, including 404 for a missing auth mount, is
  `KeyUnusableException`.

A sealed or unreachable server on open falls through to the envelope's next usable slot;
if every usable slot is unavailable, the open throws `KeyServiceUnavailableException`,
which is safe to retry. The two distinguishable exceptions name the configured key and
carry a cause with the HTTP status and OpenBao's error messages; the generic one carries
nothing.

## HTTP client and TLS

The default wrapper uses one JDK `HttpClient` with a **10-second connect timeout**, a
**10-second deadline per request**, and **redirects off**. The deadline covers the whole
exchange, up to the last byte of the response body, so a server that sends headers and then
stalls can't hold a caller (or, during a login, every caller of that key) past it; the
exchange is cancelled and the call fails with `KeyServiceUnavailableException`. Responses
over 1 MiB are refused. The client is built on first use and then lives for the life of the
JVM.

A request answered with 429 or 5xx, or not answered at all (a connection error or a timeout),
is sent **once more after 250 milliseconds**; any other 4xx is not. Logins follow the same
rule, and so does a transport you supply. So a hung service fails a call within about 30
seconds (two tries of 10 seconds, plus the pause); Bulla then tries the next slot.

TLS is the JDK's default. JDK 25 offers the hybrid post-quantum key exchange
`X25519MLKEM768` first by default, so the connection that carries each key-wrapping key is
post-quantum protected wherever the OpenBao listener supports it, with
nothing to configure. This depends on the JDK build: check
`SSLContext.getDefault().getDefaultSSLParameters().getNamedGroups()` on yours.

To trust a private CA, or otherwise configure the client, register the wrapper with your own
`HttpClient`:

```java
var client = HttpClient.newBuilder()
    .sslContext(mySslContext)
    .connectTimeout(Duration.ofSeconds(10))
    .build();                                   // redirects stay off (the default)
var wrapper = new OpenBaoTransitKeyWrapper.Aes256GcmSha256(   // the nested class of your id
    HttpTransport.of(client), Clock.systemUTC());
Bulla bulla = Bulla.builder().keyWrapper(wrapper).key(...).build();
```

`HttpTransport.of` refuses a client that follows redirects. Each request still gets the
10-second deadline. You own the client and close it. `HttpTransport` is a one-method
interface, so any other HTTP stack can be plugged in too. A transport you supply is retried
once like the default, so a call over it can take about twice its own timeout.

## Testing

The unit tests use an in-memory fake of the Transit and login endpoints that fails with the
statuses and messages a real OpenBao 2.7 server returns. `OpenBaoLiveTest` runs in every build
against a real OpenBao: by default an OpenBao 2.7.3 dev server it starts in a container
(Testcontainers, so the build needs Docker), set up as below. To run it against a server of
your own instead (the variables are Bulla's own, so the `bao` CLI's `BAO_ADDR` never
redirects a build):

| Variable | |
|---|---|
| `BULLA_OPENBAO_ADDR` | the server, such as `http://127.0.0.1:8200`; unset, the test starts a container |
| `BULLA_OPENBAO_TOKEN` | a token allowed to use the Transit key (the dev root token is fine) |
| `BULLA_OPENBAO_KEY` | optional: the Transit key on the `transit` mount; default `bulla` |
| `BULLA_OPENBAO_ROLE_ID`, `BULLA_OPENBAO_SECRET_ID` | optional: an AppRole for the AppRole test; without them it is skipped |

Start a dev server and set it up (in another terminal, or with the `openbao/openbao`
container image):

```bash
bao server -dev -dev-root-token-id=dev-root   # DEV ONLY: a dev server's fixed root token
# or: docker run --rm --cap-add=IPC_LOCK -p 127.0.0.1:8200:8200 \
#       -e BAO_DEV_ROOT_TOKEN_ID=dev-root openbao/openbao server -dev -dev-listen-address=0.0.0.0:8200
#     (DEV ONLY: dev-root is a dev server's fixed root token)

export BAO_ADDR=http://127.0.0.1:8200 BAO_TOKEN=dev-root   # DEV ONLY
bao secrets enable transit
bao write -f transit/keys/bulla type=aes256-gcm96

bao policy write bulla - <<'HCL'
path "transit/keys/bulla"              { capabilities = ["read"] }
path "transit/datakey/plaintext/bulla" { capabilities = ["update"] }
path "transit/decrypt/bulla"           { capabilities = ["update"] }
HCL
bao auth enable approle
bao write auth/approle/role/bulla token_policies=bulla token_ttl=20m
export BULLA_OPENBAO_ROLE_ID=$(bao read -field=role_id auth/approle/role/bulla/role-id)
export BULLA_OPENBAO_SECRET_ID=$(bao write -f -field=secret_id auth/approle/role/bulla/secret-id)
export BULLA_OPENBAO_ADDR=$BAO_ADDR BULLA_OPENBAO_TOKEN=$BAO_TOKEN
```

Then run:

```bash
./mvnw -B -pl bulla-openbao -am test -Dtest=OpenBaoLiveTest -Dsurefire.failIfNoSpecifiedTests=false
```

The tests check a seal/open round trip with token auth for the SHA-256 and SHA-384 ids, the
same with AppRole, that Transit itself refuses a slot moved to another envelope (associated
data) and that a missing Transit key is `KeyUnusableException` on use. Against the container
only, they also create `chacha20-poly1305`, `aes128-gcm96`, `xchacha20-poly1305` and derived
keys, round-trip the ChaCha20 id, check that startup refuses each key its id can't use, and
check that a key rotated five times is accepted.
