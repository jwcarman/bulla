# Local Keys

`alg: LOCAL-HKDF-SHA256` or `LOCAL-HKDF-SHA384` · module: `bulla-core`

A local key is a 32-byte master key held by your application, typically from a secret store
or the environment ([Where secrets live](../secrets.md)), never written into configuration. No key management service is involved. It is the simplest way to start,
and the usual source of a later migration onto a KMS or ML-KEM.

```yaml
bulla:
  keys:
    local-2026:
      alg: LOCAL-HKDF-SHA256
      kid: local-2026
      secret: ${BULLA_LOCAL_2026}
```

## Settings

`secret`
:   The master key, base64. It must decode to **exactly 32 bytes**; anything else is
    refused at startup. Passwords are not accepted: generate the key with a CSPRNG.

`kid`
:   Explicit and permanent. Name it so you can tell keys apart (`local-2026`).

## How it works

Every wrap draws a fresh random 32-byte salt, stored in the slot, and derives the
key-wrapping key from the master key with HKDF using that salt, over SHA-256 for
`LOCAL-HKDF-SHA256` and SHA-384 for `LOCAL-HKDF-SHA384`. The slot adds about
120 bytes to the header.

## Signatures

Local keys default to `signatures: optional`.

## Retiring a local key

Set the key to `state: decrypt-only`, add the new key to `seal.keys`, and refresh existing
data, which [rewraps](../operations.md#rewrap) it. When nothing is left on the old key, remove
or forbid it.
