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

The module talks to OpenBao with the JDK's own `HttpClient`, through a small client of its
own, `org.jwcarman.bulla.openbao.client.OpenBaoClient`. Its only dependency besides
`bulla-core` is Jackson's streaming parser, `jackson-core` (no data binding; see
[HTTP client and TLS](#http-client-and-tls)). Putting the jar on the classpath enables
nothing by itself: the wrapper and the signing-key holder are discovered through
`ServiceLoader` and used only when a configured key or signer names them.

The id names the Transit key's cipher, because Transit itself wraps the key-wrapping key:

| `alg` | Transit key type |
|---|---|
| `OPENBAO-AES-256-GCM-SHA256` | `aes256-gcm96` |
| `OPENBAO-AES-256-GCM-SHA384` | `aes256-gcm96`; for the [CNSA 2.0 profile](../cnsa.md#kms-keys) |
| `OPENBAO-CHACHA20-POLY1305-SHA256` | `chacha20-poly1305` |

The `-SHA384` id calls Transit the same way and differs only in the suite hash.

## The server

An application talks to **one** OpenBao server. Its address, namespace and login are
configured once, and every OpenBao key and [held signing key](#held-ml-dsa-signing-keys)
shares them. Each setting falls back to the environment variable OpenBao's own CLI and Go
client read, so a service that already has `BAO_ADDR` and `BAO_TOKEN` set needs nothing
else. In Spring Boot:

```yaml
bulla:
  openbao:
    address: https://bao.internal:8200
    namespace: team-a/
    auth:
      method: kubernetes
      role: orders-service
```

| Property | Falls back to | Default |
|---|---|---|
| `bulla.openbao.address` | `BAO_ADDR` (or `VAULT_ADDR`) | `https://127.0.0.1:8200` |
| `bulla.openbao.namespace` | `BAO_NAMESPACE` (or `VAULT_NAMESPACE`) | none |
| `bulla.openbao.ca-cert` | `BAO_CACERT` (or `VAULT_CACERT`) | the JDK's trust store |
| `bulla.openbao.token` | `BAO_TOKEN` (or `VAULT_TOKEN`), when no other login is set | none: every call fails with "no OpenBao token" |
| `bulla.openbao.token-file` | | |
| `bulla.openbao.auth.method` | | `token` |
| `bulla.openbao.auth.mount`, `role-id`, `secret-id`, `secret-id-file`, `role`, `service-account-token-file` | | see [Authentication](#authentication) |

A property that is set wins over its variable, which wins over the default, setting by
setting: the address can come from a property and the token from `BAO_TOKEN`, so a
`VAULT_TOKEN` left in the environment for another server is sent to the configured address
unless a login is configured. The variables
are read from the process environment only, not from Spring properties or `-D` system
properties. A `VAULT_*` name is read only when its `BAO_*` name is not set at all, and an
empty value (of a variable or a property) counts as unset, as in OpenBao's Go client. Setting
`token`, `token-file` or `auth.method` replaces the environment's token, so an explicit
`auth.method: token` needs `token` or `token-file`. `auth` settings that don't fit together
(an unknown method, a setting of another method, both `token` and `token-file`, a missing
`role-id`, `role` or secret id) fail startup. In short: settings you write under
`bulla.openbao` that can't be read (not a path, an unresolved placeholder, an inconsistent
auth block) fail startup; values from the environment only fail when OpenBao is used.

Nothing needs to be set for the module to load: with no settings and no variables, the
client uses the default address and no token, building it makes no request, and only a
configured OpenBao key or signer ever calls it. Every failure names the server and where its
address came from, such as `OpenBao at https://127.0.0.1:8200 (the default; set
bulla.openbao.address or BAO_ADDR): no OpenBao token: set BAO_TOKEN (or VAULT_TOKEN), or
configure an auth method`, and never a credential. A setting that is given but unusable (an
`http` address to a remote host, a `ca-cert` file that is missing or not PEM, a namespace or
token the client can't send) doesn't fail building the client: every call then fails naming
the setting or variable, never its value. So such a value in `BAO_ADDR` or `VAULT_ADDR`,
perhaps set for another tool, doesn't stop an application that uses no OpenBao key, while one
with an OpenBao key or signer fails startup, as its key check is the first call.

`address`
:   `https://host[:port]`. Plain `http` is allowed only for loopback hosts: `localhost` or a
    loopback IP literal (`127.0.0.1`, `[::1]`); no name is resolved to decide. No path,
    query, fragment or credentials. A trailing `/` is ignored.

`namespace`
:   Sent as the `X-Vault-Namespace` header on every request, logins included.

`ca-cert`
:   A PEM file of the CA certificates to trust, in place of the JDK's trust store.

The Go client's other variables (`BAO_CLIENT_CERT`, `BAO_CLIENT_KEY`, `BAO_TLS_SERVER_NAME`,
`BAO_SKIP_VERIFY`, `BAO_CAPATH`, `BAO_MAX_RETRIES`, `BAO_CLIENT_TIMEOUT` and the rest) are
not read. For client certificates or other HTTP setup, see
[HTTP client and TLS](#http-client-and-tls).

Without Spring, build the client and pass it to the wrappers and the holder:

```java
var openBao = OpenBaoClient.builder()
    .address("https://bao.internal:8200")
    .auth(Auth.kubernetes(Auth.KUBERNETES_MOUNT, "orders-service", Auth.KUBERNETES_JWT_FILE))
    .fromEnvironment()                 // anything not set above comes from BAO_* (optional)
    .build();

Bulla bulla = Bulla.builder()
    .keyWrapper(new OpenBaoKeyWrapper.Aes256GcmSha256(openBao))
    .privateKeyHolder(new OpenBaoKeyHolder(openBao))
    .key(...)
    .build();
```

`OpenBaoClient.fromEnvironment()` is a client from the environment alone. A wrapper or
holder that `ServiceLoader` creates (with no client of yours) uses one such client, created
on first use and shared by all of them. In Spring Boot, `bulla-autoconfigure` builds one
`OpenBaoClient` bean from the table above, and the wrapper and holder beans use it; define
your own `OpenBaoClient` bean to replace it.

## Configuring keys

Like every backend, OpenBao keys are entries under `bulla.keys`; configure as many as you
need, alongside keys of other kinds. A key names only its Transit key:

```yaml
bulla:
  seal:
    keys:
      - bao-main
  keys:
    bao-main:
      alg: OPENBAO-AES-256-GCM-SHA256
      kid: bao-main-2026
      key: transit/keys/bulla

    bao-batch:
      alg: OPENBAO-AES-256-GCM-SHA256
      kid: bao-batch-2026
      key: team/transit/keys/batch
```

!!! note "Spring Boot binding"
    The YAML above is the `bulla.*` form that `bulla-autoconfigure` binds. Without Spring,
    build the same keys with `Bulla.builder().key(new KeyConfig(...))`, with `key` in the
    key's `KeySettings`.

### Settings

`kid`
:   Explicit and permanent, like every key. Because the `kid` is what envelopes record, the
    server and `key` can change (say, a migration to a new cluster that imported the key)
    without touching stored data.

`key`
:   The Transit key, as `<mount>/keys/<name>`: `transit/keys/bulla`, or
    `team/transit/keys/batch` on a nested mount. Its type must be the one the id names
    (above), and it must not be derived or convergent; startup checks this (see below).

Mount, key, namespace and auth-mount names are plain path segments
(`[A-Za-z0-9._-]`, separated by `/` where a path is allowed, none starting with a dot), so
a setting can never reach another path. Any other key setting is refused at startup, so a
misspelt name fails early. (Before 0.2.0 each key carried its own `address`, `mount`,
`namespace` and `auth` settings; those are now refused: move them to `bulla.openbao`.)

At startup the wrapper also logs in and reads the Transit key once,
`GET {address}/v1/{mount}/keys/{name}`, and refuses a key of another type (so an
`aes128-gcm96` or `xchacha20-poly1305` key is refused), a derived key and a convergent key.
A read or login that OpenBao refuses (403, a missing key), or no token at all, also fails
startup. These are `ConfigurationException`s naming the key. A server that is sealed,
unreachable or throttled doesn't stop startup: the check then runs before the key's first
call, where a refused key is `KeyUnusableException`.

### Authentication

**`auth.method: token`** (the default) — set at most one of (and, with `auth.method: token`
set explicitly, exactly one):

`bulla.openbao.token`
:   The token itself. Unset, with no other login configured, `BAO_TOKEN` (or `VAULT_TOKEN`).

`bulla.openbao.token-file`
:   A file holding the token (surrounding whitespace is ignored). It is re-read whenever its
    modification time changes, so a token rotated by an agent or a mounted secret is picked
    up without a restart.

**`auth.method: approle`** — logs in with `POST {address}/v1/auth/{mount}/login`:

`auth.role-id`
:   The AppRole role id.

`auth.secret-id` or `auth.secret-id-file`
:   Exactly one. A secret-id file is read at each login.

`auth.mount`
:   Optional; default `approle`.

**`auth.method: kubernetes`** — logs in with `POST {address}/v1/auth/{mount}/login`:

`auth.role`
:   The Kubernetes auth role.

`auth.service-account-token-file`
:   Optional; default `/var/run/secrets/kubernetes.io/serviceaccount/token`. Read at each
    login, so projected tokens that Kubernetes rotates are always current.

`auth.mount`
:   Optional; default `kubernetes`.

In plain Java these are `Auth.token`, `Auth.tokenFile`, `Auth.appRole`,
`Auth.appRoleSecretIdFile` and `Auth.kubernetes`.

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

The key version Bulla reports (`Slot.keyVersion()` on `Envelope.header()`) is the `<N>` of the ciphertext's
prefix: the Transit key version that wrapped it. Rotating the Transit key never makes data
stale on its own; refresh with `RefreshOption.ALWAYS_REWRAP` to move envelopes onto the newest
version, selecting only the rows still on an older one
([Options](../guides/keeping-values-current.md#options)).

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

The reference names the mount, key and key version; the server is the
[one configured](#the-server):

```text
openbao:<mount>/keys/<name>/versions/<n>
openbao:transit/keys/orders-signing/versions/1
```

The version is required. Transit signs with the version named, so rotating the Transit key
never changes which public key verifies this signer; to move to a new version, configure a
new signer with its public key. Raising the key's `min_encryption_version` above the pinned
version stops it signing: Transit refuses with a 400, which is `KeyUnusableException`.

The holder, `OpenBaoKeyHolder`, is discovered through `ServiceLoader` with the client from
the environment, and Spring Boot registers one over its `OpenBaoClient` bean; in plain Java,
pass `new OpenBaoKeyHolder(openBao)` to `privateKeyHolder(...)` to use a client of your own.
Recognising a reference needs no call to OpenBao.

```yaml
bulla:
  openbao:
    address: https://bao.internal:8200
    auth:
      method: kubernetes
      role: orders-service
  signers:
    orders-api:
      keys:
        - sid: orders-api-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}  # raw FIPS 204 key, base64; not secret
          private-key-ref: openbao:transit/keys/orders-signing/versions/1
```

At startup the holder reads the Transit key and refuses one whose type isn't the alg's
(`mldsa-65` for `ML-DSA-65`), then core signs once and verifies with the configured
`public-key`. The token's policy needs:

```hcl
path "transit/keys/orders-signing" { capabilities = ["read"] }
path "transit/sign/orders-signing" { capabilities = ["update"] }
```

Signing calls `POST /v1/<mount>/sign/<name>` with the message and `key_version`, and takes
the raw signature from the `vault:v<n>:` response. Its errors map as a data key's do (below).

### Exporting the public key

The key read reports each version's raw FIPS 204 public key in base64, Bulla's `public-key`
as is:

```bash
bao read -format=json transit/keys/orders-signing | jq -r '.data.keys["1"].public_key'
```

## Errors

| OpenBao response | Bulla exception |
|---|---|
| On decrypt: 400 (invalid ciphertext, authentication failure), 403 | `RefusedException` (generic) |
| On data key: 403; any operation: 404 (key or mount missing), 400 "key is disabled for this operation" style refusals | `KeyUnusableException` |
| 429, 5xx (including 503 sealed or standby), timeouts, connection errors, login failures that are not 4xx | `KeyServiceUnavailableException` |
| Login refused (400/403 from the auth method); reading the key: any 4xx, or a key of the wrong type, derived or convergent | `KeyUnusableException` (`ConfigurationException` at startup) |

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
  `KeyUnusableException`, and so is having no token at all.

A sealed or unreachable server on open falls through to the envelope's next usable slot;
if every usable slot is unavailable, the open throws `KeyServiceUnavailableException`,
which is safe to retry. The two distinguishable exceptions name the configured key and
carry a cause with the HTTP status and OpenBao's error messages; the generic one carries
nothing.

## HTTP client and TLS

The default client uses one JDK `HttpClient` with a **10-second connect timeout**, a
**10-second deadline per request**, and **redirects off**. The deadline covers the whole
exchange, up to the last byte of the response body, so a server that sends headers and then
stalls can't hold a caller (or, during a login, every caller) past it; the exchange is
cancelled and the call fails with `KeyServiceUnavailableException`. Responses over 1 MiB
are refused. The `HttpClient` is built on first use and then lives as long as the
`OpenBaoClient`.

A request answered with 429 or 5xx, or not answered at all (a connection error or a timeout),
is sent **once more after 250 milliseconds**; any other 4xx is not. Logins follow the same
rule, and so does a transport you supply. So a hung service fails a call within about 20
seconds (two tries of 10 seconds, plus the pause); Bulla then tries the next slot.

TLS is the JDK's default, or trusts only the CA certificates in `ca-cert` (`BAO_CACERT`).
JDK 25 offers the hybrid post-quantum key exchange `X25519MLKEM768` first by default, so the
connection that carries each key-wrapping key is post-quantum protected wherever the OpenBao
listener supports it, with nothing to configure. This depends on the JDK build: check
`SSLContext.getDefault().getDefaultSSLParameters().getNamedGroups()` on yours.

For client certificates (mutual TLS) or any other HTTP setup, give the client your own
`HttpClient` (in Spring Boot, as your own `OpenBaoClient` bean):

```java
var http = HttpClient.newBuilder()
    .sslContext(mySslContext)
    .connectTimeout(Duration.ofSeconds(10))
    .build();                                   // redirects stay off (the default)
var openBao = OpenBaoClient.builder()
    .transport(HttpTransport.of(http))
    .fromEnvironment()
    .build();
```

`HttpTransport.of` refuses a client that follows redirects. Each request still gets the
10-second deadline. You own the `HttpClient` and close it. `HttpTransport` is a one-method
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
