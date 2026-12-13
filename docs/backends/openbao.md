# OpenBao Transit

`alg: OPENBAO-TRANSIT` · module: `bulla-openbao`

Wraps data keys with an [OpenBao](https://openbao.org) Transit key. OpenBao is the
open-source fork of HashiCorp Vault. Its Transit API is shared with Vault, so the module may
also work against Vault, but OpenBao is the supported and tested target.

The module uses the JDK `HttpClient`; its only dependency besides `bulla-core` is Jackson.

```yaml
bulla:
  keys:
    bao-main:
      alg: OPENBAO-TRANSIT
      kid: bao-main-2026
      address: https://bao.internal:8200
      mount: transit
      key: bulla
      auth: …               # token, approle or kubernetes; see below
```

!!! note "Coming with v1"
    The settings below are the ones the design names. The exact YAML nesting of `auth` is
    settled by the implementation and documented when v1 ships.

## Settings

`kid`
:   Explicit and permanent, like every key. Because the `kid` is what envelopes record,
    `address`, `mount` and `key` can change (say, a migration to a new cluster that imported
    the key) without touching stored data.

`address`
:   The OpenBao server. Must be `https`; plain `http` is allowed only for loopback hosts.

`mount`
:   The Transit mount. Default `transit`.

`key`
:   The Transit key name. Key type `aes256-gcm96` or `chacha20-poly1305`, not derived or
    convergent.

`namespace`
:   Optional; sent as the `X-Vault-Namespace` header.

`auth`
:   One of:

    - **`token`**: a token value, or a `token-file` that is re-read when it changes.
    - **`approle`**: `role-id`, and `secret-id` or `secret-id-file`.
    - **`kubernetes`**: `role`, and a service-account token file (default
      `/var/run/secrets/kubernetes.io/serviceaccount/token`).

    Login tokens are cached until shortly before their lease expires, then renewed by
    logging in again. Tokens and secret ids are never logged.

## How it works

Sealing calls `POST {address}/v1/{mount}/datakey/plaintext/{key}` with `bits = 256`; the
returned plaintext is the key-wrapping key, and the Transit ciphertext (`vault:v<N>:…`) is
stored in the slot. The `<N>` is reported as the key version. Opening calls
`POST {address}/v1/{mount}/decrypt/{key}`.

The [binding hash](index.md#the-binding-hash) is sent as Transit associated data if the
OpenBao release supports it on data keys; otherwise it is not sent, and core binds every
slot regardless.

## Policy

Bulla needs `update` on two paths only:

```hcl
path "transit/datakey/plaintext/bulla" { capabilities = ["update"] }
path "transit/decrypt/bulla"           { capabilities = ["update"] }
```

(with your own mount and key name).

## Errors

| OpenBao response | Bulla exception |
|---|---|
| On decrypt: 400 (invalid ciphertext, authentication failure), 403 | `EnvelopeOpenException` (generic) |
| On data key: 403; any operation: 404 (key or mount missing), 400 "key is disabled for this operation" style refusals | `KeyUnusableException` |
| 429, 5xx (including 503 sealed or standby), timeouts, connection errors, login failures that are not 4xx | `KeyServiceUnavailableException` |
| Login refused (400/403 from the auth method) | `KeyUnusableException` |

A sealed or unreachable server on open falls through to the envelope's next usable slot.

## Testing

The default test suite uses an in-memory fake of the Transit and login endpoints. Live tests
against a local dev server (`bao server -dev`) are opt-in.
