# Configuration

All of Bulla's policy lives under `bulla.*`. With Spring Boot it binds from
`application.yml`; without Spring the same settings go through `Bulla.builder()`.

!!! note "Coming with v1"
    The property names here follow the design (spec §8 and §11). The builder methods that
    mirror them, and any detail the implementation settles, are documented when v1 ships.

## A full example

```yaml
bulla:
  deployment: prod                       # bound into signatures
  seal:
    cipher: AES-256-GCM
    keys: [ prod-aws, dr-kem ]           # one slot per key; first is the primary
    signer: api-svc                      # required if any sealing key requires signatures
  keys:                                  # complete allowlist; nothing else is ever used
    prod-aws:
      alg: AWS-KMS
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234   # stored in headers
      call-as: arn:aws:kms:us-east-2:111122223333:key/mrk-1234 # what Bulla calls (Region)
      equivalents: [ arn:aws:kms:us-west-2:111122223333:key/mrk-1234 ]
      signatures: optional
    intake-kem:
      alg: ML-KEM-768
      kid: intake-kem-2026               # required, explicit, permanent
      public-key: …                      # raw FIPS 203 encoding, base64
      private-key: …                     # omit on writer-only services
      signatures: required
    dr-kem:                              # disaster-recovery copy; private key kept offline
      alg: ML-KEM-1024
      kid: dr-kem-2026
      public-key: …
      signatures: required
    local-2025:
      alg: LOCAL-HKDF-SHA256
      kid: local-2025
      secret: ${BULLA_LOCAL_2025}
      state: decrypt-only                # opens, never seals; urgent-stale
  signers:
    api-svc: { sid: api-svc-2026, alg: ML-DSA-65, public-key: …, private-key: … }
  forbid:
    keys: [ ]
    algs: [ ]
    ciphers: [ ]
    signers: [ ]
```

Only `bulla.keys` is required. Everything else has a default.

## Top level

`bulla.deployment`
:   The environment name (`prod`, `staging`). Bound into every
    [writer signature](concepts/signatures.md), so a signed envelope can't move between
    deployments. Required only when signers are configured.

## `bulla.seal`

What **new** data uses.

`cipher`
:   The data cipher: `AES-256-GCM` (default) or `ChaCha20-Poly1305`. The list is closed;
    no other cipher can be configured or registered.

`keys`
:   The keys every new envelope gets a [slot](concepts/slots.md) for: at least one, at most
    8, all `active`; the first is the primary. Defaults to the only configured key when
    there is exactly one. Writer-only ML-KEM keys can be sealing keys.

`signer`
:   The signer (entry name under `bulla.signers`) that signs new envelopes. Required if any
    sealing key requires signatures.

## `bulla.keys.<name>`

The **complete allowlist** of keys. A slot naming any other key is never used, and an
envelope with no usable slot is refused before any backend call. The entry name is yours
to choose and rename.

`alg`
:   The key-wrapping scheme: `LOCAL-HKDF-SHA256`, `ML-KEM-768`, `ML-KEM-1024`, `AWS-KMS` or
    `OPENBAO-TRANSIT`. The backend module for it must be present.

`kid`
:   The key id stored in every envelope's header. Required, explicit and **permanent**: it
    is bound into the key layer, so never change it. At most 2048 bytes.

`state`
:   `active` (default; may seal) or `decrypt-only` (opens, never seals, always reported
    stale). See [key rotation](concepts/key-rotation.md#the-lifecycle-of-a-key).

`signatures`
:   `required` or `optional`. Defaults: ML-KEM `required`; local and KMS `optional`. See
    [signature policy](concepts/signatures.md#signature-policy).

`equivalents`
:   `AWS-KMS` only: other key ARNs of the same multi-Region key that also open this key's
    slots.

Backend settings
:   Everything else under a key belongs to its backend: `secret` for
    [local keys](backends/local.md), `public-key` and `private-key` for
    [ML-KEM](backends/ml-kem.md), `call-as` for [AWS KMS](backends/aws-kms.md), and
    `address`, `mount`, `key`, `namespace` and `auth` for
    [OpenBao Transit](backends/openbao.md).

## `bulla.signers.<name>`

`sid`
:   The signer id stored in signed envelopes. Explicit and permanent, like `kid`.

`alg`
:   The signature algorithm. `ML-DSA-65` by default.

`public-key`, `private-key`
:   The signer's key pair. Readers need only the public key; the private key is needed only
    on a service that signs.

## `bulla.forbid`

Refuse things outright: envelopes that use them don't open.

`keys`
:   Forbidden keys, by `kid` (not entry name).

`algs`
:   Forbidden key-wrapping schemes.

`ciphers`
:   Forbidden data ciphers.

`signers`
:   Forbidden signers, by `sid` (not entry name).

Forbidding strands data. Retire a key through `decrypt-only` and rewrap first.

## What you can't configure

There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: the format fixes
them. Master keys must be exactly 32 bytes (no passwords). Nothing unsafe can be configured.

## Startup validation

Bulla validates the whole configuration at startup and fails fast with a
`BullaConfigurationException` naming the setting at fault (never its value):

- every configured key's backend module is present,
- ML-KEM key pairs pass a test encapsulate and decapsulate,
- AWS aliases are resolved,
- master keys are exactly 32 bytes,
- `seal.signer` is set if a sealing key requires signatures,
- `deployment` is set when signers are configured.

It warns about ML-KEM keys set to `signatures: optional`: anyone with the public key can
then plant data.
