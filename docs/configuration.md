# Configuration

All of Bulla's policy lives under `bulla.*`. With Spring Boot it binds from
`application.yml`; without Spring the same settings go through `Bulla.builder()`.

With Spring Boot, `bulla-autoconfigure` binds these properties (see
[Spring Boot](spring-boot.md) for tested examples); each one maps onto one
`BullaBuilder` method.

## A full example

```yaml
bulla:
  deployment: prod                       # bound into signatures
  seal:
    cipher: AES-256-GCM-SHA256
    keys: [ prod-aws, dr-kem ]           # one slot per key; first is the primary
    signer: api-svc                      # required if any sealing key requires signatures
  keys:                                  # complete allowlist; nothing else is ever used
    prod-aws:
      alg: AWS-KMS-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234   # stored in headers
      call-as: arn:aws:kms:us-east-2:111122223333:key/mrk-1234 # what Bulla calls (Region)
      equivalents: [ arn:aws:kms:us-west-2:111122223333:key/mrk-1234 ]
      signatures: optional
    intake-kem:
      alg: ML-KEM-768-SHA256
      kid: intake-kem-2026               # required, explicit, permanent
      public-key: ${INTAKE_KEM_PUBLIC_KEY}   # raw FIPS 203 encoding, base64; not secret
      private-key: ${INTAKE_KEM_PRIVATE_KEY} # secret; omit on writer-only services
      signatures: required
    dr-kem:                              # disaster-recovery copy; private key kept offline
      alg: ML-KEM-1024-SHA256
      kid: dr-kem-2026
      public-key: ${DR_KEM_PUBLIC_KEY}
      signatures: required
    local-2025:
      alg: LOCAL-HKDF-SHA256
      kid: local-2025
      secret: ${BULLA_LOCAL_2025}
      state: decrypt-only                # opens, never seals; urgent-stale
  signers:
    api-svc:
      sid: api-svc-2026
      alg: ML-DSA-65
      public-key: ${API_SVC_PUBLIC_KEY}     # not secret
      private-key: ${API_SVC_PRIVATE_KEY}   # secret
  allow:
    ciphers: [ ]                         # add-on data ciphers (built-ins are always allowed)
  forbid:
    keys: [ ]
    algs: [ ]
    ciphers: [ ]
```

Only `bulla.keys` is required. Everything else has a default.

Secrets (`secret`, every `private-key`, and the credentials a key service needs) are never
written into the file: they come from the environment, a mounted secret or a secrets manager,
as described in [Where secrets live](secrets.md). Public keys, `kid`s and `sid`s are not
secret.

## Top level

`bulla.deployment`
:   The environment name (`prod`, `staging`). Bound into every
    [writer signature](concepts/signatures.md), so a signed envelope can't move between
    deployments. Required only when signers are configured.

`bulla.open-only`
:   `true` for a service that only opens envelopes and never seals one. Default `false`. See
    [Open-only services](#open-only-services).

## `bulla.seal`

What **new** data uses. None of these may be set on an
[open-only service](#open-only-services).

`cipher`
:   The data cipher id: `AES-256-GCM-SHA256` (default), `AES-256-GCM-SHA384` or `ChaCha20-Poly1305-SHA256`, or an add-on
    cipher's id. Naming an add-on cipher here also allows it.

`keys`
:   The keys every new envelope gets a [slot](concepts/slots.md) for: at least one, at most
    8, all `active`; the first is the primary. Defaults to the only configured key when
    there is exactly one. Writer-only ML-KEM keys can be sealing keys. An empty list is the
    same as leaving it unset.

`signer`
:   The signer (entry name under `bulla.signers`) that signs new envelopes. Required if any
    sealing key requires signatures.

## `bulla.keys.<name>`

The **complete allowlist** of keys. A slot naming any other key is never used, and an
envelope with no usable slot is refused before any backend call. The entry name is yours
to choose and rename.

`alg`
:   The key-wrapping scheme: `LOCAL-HKDF-SHA256`, `LOCAL-HKDF-SHA384`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`,
    `ML-KEM-1024-SHA384`, `AWS-KMS-SHA256` or
    `OPENBAO-TRANSIT-SHA256`. The backend module for it must be present.

`kid`
:   The key id stored in every envelope's header. Required, explicit and **permanent**: it
    is bound into the key layer, so never change it. At most 2048 bytes, with no whitespace,
    control, format (such as zero-width or bidirectional), separator, lone surrogate,
    unassigned or private-use characters, since it appears in audit records; `=` and other
    printable characters are fine. The same rule applies to `sid`, entry names and the
    `forbid.keys` list (`forbid.algs` and `forbid.ciphers` entries must
    have the form of an algorithm id). "Unassigned" depends on the JDK's Unicode version, so an id using a
    newly assigned character may be refused on an older JDK.

`state`
:   `active` (default; may seal) or `decrypt-only` (opens, never seals, always reported
    stale). See [key rotation](concepts/key-rotation.md#the-lifecycle-of-a-key).

`signatures`
:   `required` or `optional`. Defaults: ML-KEM (and any add-on wrapper that seals with a
    public key) `required`; local and KMS `optional`. See
    [signature policy](concepts/signatures.md#signature-policy).

`equivalents`
:   `AWS-KMS-SHA256` only (or an add-on wrapper that allows equivalents): other key ARNs of the same
    multi-Region key that also open this key's slots. Each follows the same rules as `kid`.

Backend settings
:   Everything else under a key belongs to its backend: `secret` for
    [local keys](backends/local.md), `public-key` and `private-key` for
    [ML-KEM](backends/ml-kem.md), `call-as` for [AWS KMS](backends/aws-kms.md), and
    `address`, `mount`, `key`, `namespace`, `auth`, `token`, `token-file`, `role-id`,
    `secret-id`, `secret-id-file`, `role`, `service-account-token-file` and `auth-mount` for
    [OpenBao Transit](backends/openbao.md). A backend refuses settings it doesn't know.

`extra`
:   Settings for an add-on key wrapper, by the names its documentation gives, passed as
    written. Use the bracket form for a name with a dot or a capital letter
    (`"[endpoint.url]": …`). See [Property names](spring-boot.md#property-names).

## `bulla.signers.<name>`

`sid`
:   The signer id stored in signed envelopes. Explicit and permanent, like `kid`. At most
    255 bytes, with the same character rules as `kid`.

`alg`
:   The signature scheme: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (built in), or an add-on
    scheme's id, such as the [SLH-DSA](concepts/signatures.md#slh-dsa) ids of
    `bulla-bouncycastle`. When opening, the scheme comes from this setting, never from the envelope:
    an envelope whose header names a different algorithm for this `sid` doesn't open.

`public-key`, `private-key`
:   The signer's key pair, base64, in the scheme's own encoding. For ML-DSA: the raw FIPS 204
    public key and the 32-byte private seed, not the X.509 and PKCS#8 forms the JDK's
    `getEncoded()` returns. For [SLH-DSA](concepts/signatures.md#slh-dsa): the raw FIPS 205
    keys. Readers need only the public key; the private key is needed
    only on a service that signs, and must match the public key. A reader that never seals
    is an [open-only service](#open-only-services).

## Open-only services

A service that only reads, such as one that holds an ML-KEM private key and only the public
key of the writer that signs for it, sets `bulla.open-only: true`. It then needs no sealing
key and no signing key of its own:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/ml-kem-reader.yml"
```

The key material comes from the environment; only public keys could safely sit in the file.
On an open-only service:

- none of `seal.keys`, `seal.signer` or `seal.cipher` may be set; each
  one set fails startup, naming it,
- no key needs to be `active`: every key may be `decrypt-only`,
- signers need only their public keys,
- every key must be able to open: a writer-only ML-KEM key (public key only) is refused,
  naming the key, because it could neither seal nor open there,
- at least one key must not be forbidden,
- if every key that isn't forbidden requires signatures (ML-KEM keys do by default), at
  least one signer that isn't forbidden must be configured, or nothing could ever open;
  the refusal names those keys,
- every other check is unchanged.

Every operation that produces an envelope (`seal` and its streaming and detached forms,
`rewrap`, `rewrapHeader`, `recontext`, `reencrypt`, `resign`, `attest`) throws
`IllegalStateException("this Bulla instance is open-only")`, and so does
`Opened.staleness()`: staleness is measured against seal configuration, which an open-only
service doesn't have. Every open, and `Envelope.header()`, works as usual. In plain Java,
call `openOnly()` on the builder.

## `bulla.allow`

`ciphers`
:   Add-on data ciphers (from a module on the classpath, or registered on the builder) that
    may be used to seal or open. Built-in ciphers are always allowed. An add-on cipher that
    isn't named here (or as `seal.cipher`) is never used, and naming one that no module
    provides is a startup error.

## `bulla.forbid`

Refuse things outright: envelopes that use them don't open.

`keys`
:   Forbidden keys, by `kid` (not entry name).

`algs`
:   Forbidden key-wrapping and signature algorithms (one namespace: algorithm ids are unique
    across key wrappers, data ciphers and signature schemes).

`ciphers`
:   Forbidden data ciphers. Forbidding beats allowing; forbidding an unknown id is fine.

Ids are case-sensitive. So that a typo can't silently forbid nothing, startup refuses an
`algs` or `ciphers` entry that is not 1 to 64 characters of `[A-Za-z0-9._+-]` (the form of
every algorithm id; a pasted ARN or a comma-joined list is not), a data cipher id under
`algs`, a key or signature algorithm id under `ciphers`, and any `algs` or `ciphers` entry
that differs from a known id only in case (`aes-256-gcm-sha256`). The refusal never shows the
entry. Unknown ids are still allowed, for example to forbid an add-on before it is ever
installed.

Forbidding strands data. Retire a key through `decrypt-only` and rewrap first. To stop
trusting a signer, remove its entry from `bulla.signers`: its envelopes no longer open.

## What you can't configure

There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: the format, or
the cipher's id, fixes them. Master keys must be exactly 32 bytes (no passwords). Nothing unsafe can be configured.

## Startup validation

Bulla validates the whole configuration at startup and fails fast with a
`BullaConfigurationException` naming the setting at fault (never its value):

- every algorithm the configuration uses is available from the installed security providers:
  the format's own (HKDF, HMAC and the hash of each suite in use: SHA-256 or SHA-384, and AES-256-GCM), every enabled cipher
  that is not forbidden (so a provider without ChaCha20-Poly1305 needs `ChaCha20-Poly1305-SHA256` listed in
  `forbid.ciphers`), every key's alg and every signer's scheme. Each is
  only looked up, never used with a key, and the error names the missing algorithm,
- every configured key's backend module is present,
- ML-KEM key pairs pass a test encapsulate and decapsulate,
- AWS aliases are resolved,
- master keys are exactly 32 bytes,
- `seal.signer` is set if a sealing key requires signatures (unless open-only),
- `deployment` is set when signers are configured,
- every signer's `alg` is known, its keys decode, and a private key matches its public key,
- every allowed add-on cipher passes a self-test,
- at least one key may seal (not all `decrypt-only`), unless the service is
  [open-only](#open-only-services), whose own checks are listed there.

It warns about ML-KEM keys (and keys of any add-on wrapper that seals with a public key) set
to `signatures: optional`: anyone with the public key can then plant data.
