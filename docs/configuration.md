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
    keys:                                # one slot per key; first is the primary
      - prod-aws
      - dr-kem
    signer: acme.api-svc                 # the default signer, for kinds with no writtenBy
  keys:                                  # complete allowlist; nothing else is ever used
    prod-aws:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234   # stored in headers
      call-as: arn:aws:kms:us-east-2:111122223333:key/mrk-1234 # what Bulla calls (Region)
      equivalents:
        - arn:aws:kms:us-west-2:111122223333:key/mrk-1234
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
  signers:                               # identities this service signs as
    acme.api-svc:
      keys:
        - sid: api-svc-2026              # the signing key
          alg: ML-DSA-65
          public-key: ${API_SVC_PUBLIC_KEY}     # not secret
          private-key: ${API_SVC_PRIVATE_KEY}   # secret
        - sid: api-svc-2025              # an earlier key: its values are re-signed
          alg: ML-DSA-65
          public-key: ${API_SVC_2025_PUBLIC_KEY}
  verifiers:                             # identities whose signatures this service accepts
    acme.pricing-svc:
      keys:
        - sid: pricing-svc-2026
          alg: ML-DSA-65
          public-key: ${PRICING_SVC_PUBLIC_KEY}
  allow:
    ciphers:                             # exactly these data ciphers; unset = every built-in
      - AES-256-GCM-SHA256
  forbid:
    keys:                                # by kid: envelopes using them never open
      - local-2024
    algs:                                # key-wrapping and signature algorithm ids
      - ML-DSA-44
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
    deployments. Required when any signer or verifier identity is configured.

`bulla.open-only`
:   `true` for a service that only opens envelopes and never seals one. Default `false`. See
    [Open-only services](#open-only-services).

## `bulla.seal`

What **new** data uses. None of these may be set on an
[open-only service](#open-only-services).

`cipher`
:   The data cipher id: `AES-256-GCM-SHA256` (default), `AES-256-GCM-SHA384` or `ChaCha20-Poly1305-SHA256`, or an add-on
    cipher's id. It must be allowed by [`allow.ciphers`](#bullaallow): unset, that is any
    built-in; set, it must be listed there.

`keys`
:   The keys every new envelope gets a [slot](concepts/slots.md) for: at least one, at most
    8, all `active`; the first is the primary. Defaults to the only configured key when
    there is exactly one. Writer-only ML-KEM keys can be sealing keys. An empty list is the
    same as leaving it unset.

`signer`
:   The **default signer**: the identity (a name under `bulla.signers`) that signs values of
    kinds that name no writer, neither `writtenBy` nor `unsigned`. A kind's `writtenBy` picks its
    own signer identity instead, and an `unsigned` kind is never signed. Optional: without it, a
    kind with no `writtenBy` seals unsigned, and while a sealing key requires signatures its
    sealer is refused when it is created, naming the purpose. A verifier can't be the default
    signer.

## `bulla.keys.<name>`

The **complete allowlist** of keys. A slot naming any other key is never used, and an
envelope with no usable slot is refused before any backend call. The entry name is yours
to choose and rename.

`alg`
:   The key-wrapping scheme: `LOCAL-HKDF-SHA256`, `LOCAL-HKDF-SHA384`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`,
    `ML-KEM-1024-SHA384`, `AWS-KMS-AES-256-GCM-SHA256`, `AWS-KMS-AES-256-GCM-SHA384`,
    `GCP-KMS-AES-256-GCM-SHA256`, `GCP-KMS-AES-256-GCM-SHA384`, `AZURE-KV-AES-256-GCM-SHA256`,
    `AZURE-KV-AES-256-GCM-SHA384`, `OPENBAO-AES-256-GCM-SHA256`, `OPENBAO-AES-256-GCM-SHA384`,
    `OPENBAO-CHACHA20-POLY1305-SHA256`, `PKCS11-SP800-108-HMAC-SHA256` or
    `PKCS11-SP800-108-HMAC-SHA384`, or an add-on wrapper's id, such as `bulla-bouncycastle`'s
    `X-WING-DRAFT-11-SHA256` and `HQC-*-20261012-SHA256`. The backend module for it must be
    present. See [how an id is named](backends/index.md#how-an-id-is-named).

`kid`
:   The key id stored in every envelope's header. Required, explicit and **permanent**: it
    is bound into the key layer, so never change it. At most 2048 bytes, with no whitespace,
    control, format (such as zero-width or bidirectional), separator, lone surrogate,
    unassigned or private-use characters, since it appears in audit records; `=` and other
    printable characters are fine. The same rule applies to `sid`, entry names and the
    `forbid.keys` list (`forbid.algs` entries must have the form of an algorithm id). "Unassigned" depends on the JDK's Unicode version, so an id using a
    newly assigned character may be refused on an older JDK.

`state`
:   `active` (default; may seal) or `decrypt-only` (opens, never seals, always reported
    stale). See [key rotation](concepts/key-rotation.md#the-lifecycle-of-a-key).

`signatures`
:   `required` or `optional`. Defaults: ML-KEM (and any add-on wrapper that seals with a
    public key) `required`; local and KMS `optional`. See
    [signature policy](concepts/signatures.md#signature-policy).

`equivalents`
:   `AWS-KMS-AES-256-GCM-SHA256` and `AWS-KMS-AES-256-GCM-SHA384` only (or an add-on wrapper that allows equivalents): other key ARNs of the same
    multi-Region key that also open this key's slots. Each follows the same rules as `kid`.

Backend settings
:   Everything else under a key belongs to its backend: `secret` for
    [local keys](backends/local.md); `public-key` and `private-key` (or `private-key-ref`) for
    [ML-KEM](backends/ml-kem.md) and [X-Wing](bouncycastle.md), and `public-key` and
    `private-key` for HQC; `call-as` for [AWS KMS](backends/aws-kms.md); `key` (`<mount>/keys/<name>`) for
    [OpenBao Transit](backends/openbao.md), whose server is set once under
    [`bulla.openbao`](#bullaopenbao); and `library`, `slot`, `key-label` and `pin` for
    [PKCS#11](backends/pkcs11.md). [Google Cloud KMS](backends/gcp-kms.md) and
    [Azure Key Vault](backends/azure-keyvault.md) keys have none: the `kid` names the key. A
    backend refuses settings it doesn't know.

`extra`
:   Settings for an add-on key wrapper, by the names its documentation gives, passed as
    written. Use the bracket form for a name with a dot or a capital letter
    (`"[endpoint.url]": …`). See [Property names](spring-boot.md#property-names).

## `bulla.signers.<name>` and `bulla.verifiers.<name>`

A signer or verifier is an **identity**: a name and a list of keys. `bulla.signers` lists the
identities this service signs as; `bulla.verifiers` lists the identities whose signatures it
accepts, such as another service that writes values this one opens. The trust list is every key
of every identity in both sections: a service trusts its own signers' keys without repeating
them under `verifiers`. An identity name appears once across both sections, and a `sid` belongs
to one identity, so no key belongs to two identities. When a signed value is opened,
`Provenance.Signed` names the identity, the `sid` and the scheme that signed it.

Identity names are what a kind's [`writtenBy`](guides/writer-and-readers.md) refers to, so
across services they are a shared contract: the writer's `signers.acme.pricing-svc` and its
readers' `verifiers.acme.pricing-svc`. A shared kind binds to whatever each service's
configuration calls that name, so use **qualified names** (`acme.pricing-svc`) for identities
used across teams. A name with a dot is an ordinary map key in YAML, as above.

`keys`
:   The identity's keys, at least one. A signer's list has exactly one key with
    `private-key` or `private-key-ref`: its **signing key**, which signs new values. Its
    other keys are earlier keys, public keys only: values they signed still open, are
    reported signer-stale, and are [re-signed](operations.md#re-sign) with the signing key by
    a refresh. A verifier's keys are public keys only; its values are never signer-stale.

`source`
:   Reserved for loading an identity's keys from elsewhere. Setting it fails startup: key
    sources are not supported yet.

Rotating a signing key means adding a key to the identity: make the new key the one with
the private key and keep the old key, public key only, in the list
([Rotating a signing key](concepts/key-rotation.md#rotating-a-signing-key) has every step).
Pointing `seal.signer` at a new signer entry instead creates a new identity, and the old
identity's values are never re-signed.

```yaml
bulla:
  seal:
    signer: acme.api-svc
  signers:
    acme.api-svc:
      keys:
        - sid: api-svc-2027              # new: signs from now on
          alg: ML-DSA-65
          public-key: ${API_SVC_2027_PUBLIC_KEY}
          private-key: ${API_SVC_2027_PRIVATE_KEY}
        - sid: api-svc-2026              # earlier: its values are re-signed with api-svc-2027
          alg: ML-DSA-65
          public-key: ${API_SVC_2026_PUBLIC_KEY}
```

Each key has these settings:

`sid`
:   The signer id stored in signed envelopes. Explicit and permanent, like `kid`. At most
    255 bytes, with the same character rules as `kid`. Never point an existing `sid` at a
    different public key: that is a trust change, and every value the old key signed then fails
    to open exactly like a tampered one.

`alg`
:   The signature scheme: `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87` (built in), or an add-on
    scheme's id, such as the [SLH-DSA](concepts/signatures.md#slh-dsa) ids of
    `bulla-bouncycastle`. When opening, the scheme comes from this setting, never from the envelope:
    an envelope whose header names a different algorithm for this `sid` doesn't open.
    A signer whose signing key's `alg` is in `forbid.algs` fails startup; an earlier key
    or a verifier key under a forbidden `alg` is allowed, and its values no longer open.

`public-key`, `private-key`
:   The key pair, base64, in the scheme's own encoding. For ML-DSA: the raw FIPS 204
    public key and the 32-byte private seed, not the X.509 and PKCS#8 forms the JDK's
    `getEncoded()` returns. For [SLH-DSA](concepts/signatures.md#slh-dsa): the raw FIPS 205
    keys. `private-key` goes only on a signer's signing key, and must match the public
    key; a verifier key with one fails startup. A reader that never seals is an
    [open-only service](#open-only-services).

`private-key-ref`
:   In place of `private-key`: a signing key held outside the process, such as the ARN of an
    [AWS KMS ML-DSA key](backends/aws-kms.md#post-quantum-keys-in-kms) or the key version of a
    [Cloud KMS one](backends/gcp-kms.md#post-quantum-keys-in-cloud-kms) (ML-DSA or
    `SLH-DSA-SHA2-128s`), or an
    [OpenBao Transit key](backends/openbao.md#held-ml-dsa-signing-keys). The signatures are
    the same, so verifiers configure only the public key.

The 0.2 form, with `sid`, `alg`, `public-key`, `private-key` or `private-key-ref` directly
under `bulla.signers.<name>`, fails startup and says where each entry moves: under
`bulla.verifiers.<name>.keys` if it is another service whose values this service accepts,
or into the `keys` of one of this service's signers if it is an earlier key of that signer. See
[Migrating from 0.2](migrating-from-0.2.md#configuration) for a before and after.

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
- `signers` must not be set: the identities whose signatures it accepts go under
  `verifiers`, public keys only,
- every key must be able to open: a writer-only ML-KEM key (public key only) is refused,
  naming the key, because it could neither seal nor open there,
- at least one key must not be forbidden,
- if every key that isn't forbidden requires signatures (ML-KEM keys do by default), at
  least one verifier key that isn't forbidden must be configured, or nothing could ever open;
  the refusal names those keys,
- every other check is unchanged.

Creating anything that produces an envelope (a sealer, a stream sealer, a refresher or a reader
refresher) fails with a `ConfigurationException` naming the kind. What an open returns reports
`Staleness.Unmeasured()`: staleness is measured against seal configuration, which an open-only
service doesn't have, so it never calls a [stale listener](guides/keeping-values-current.md#the-stale-listener)
(configuring one is still accepted). Openers, stream openers and `Envelope.header()` work as
usual. In plain Java, call `openOnly()` on the builder.

## `bulla.allow`

An allowlist names exactly what may be used, and fails closed: anything it doesn't name is
refused, including whatever a later release adds. A forbid list (`bulla.forbid`, below) is a
kill switch for what would otherwise be allowed, and it always wins.

| What | Allowed by | Refused by |
|---|---|---|
| Data ciphers | `allow.ciphers` | anything `allow.ciphers` leaves out |
| Keys | `bulla.keys` | `forbid.keys` (by `kid`), `forbid.algs` |
| Key and signature algorithms | the keys and signers configured | `forbid.algs` |

`ciphers`
:   The data ciphers that may seal and open: exactly these, built-ins included. Unset (or
    empty), every built-in cipher is allowed (`AES-256-GCM-SHA256`, `AES-256-GCM-SHA384`,
    `ChaCha20-Poly1305-SHA256`) and no add-on is. Set, every other cipher is refused,
    including any built-in a later release adds, and an envelope that uses one doesn't
    open. `seal.cipher` must be one of the allowed ciphers. An add-on cipher (from a module
    on the classpath, or registered on the builder) is used only once it is listed here.
    Naming an id that no module provides, or one in the wrong case, is a startup error.

## `bulla.forbid`

Refuse things outright: envelopes that use them don't open.

`keys`
:   Forbidden keys, by `kid` (not entry name).

`algs`
:   Forbidden key-wrapping and signature algorithms (one namespace: algorithm ids are unique
    across key wrappers, data ciphers and signature schemes). To stop using a data cipher,
    leave it out of `allow.ciphers`.

Ids are case-sensitive. So that a typo can't silently forbid nothing, startup refuses an
`algs` entry that is not 1 to 64 characters of `[A-Za-z0-9._+-]` (the form of every
algorithm id; a pasted ARN or a comma-joined list is not), a data cipher id, and any entry
that differs from a known id only in case (`ml-kem-768-sha256`). The refusal never shows the
entry. Unknown ids are still allowed, for example to forbid an add-on before it is ever
installed.

Forbidding strands data. Retire a key through `decrypt-only` and refresh first. To stop
trusting a signing key, remove it from its identity: values it signed no longer open.

Never change a `kid`'s `secret` (or a KMS `kid`'s key) in place: the old values then fail to open
exactly like tampered ones, with the same `RefusedException`. Add a new key with a new `kid`
instead, and [rotate](concepts/key-rotation.md).

## `bulla.openbao`

The one [OpenBao](backends/openbao.md#the-server) server that every `OPENBAO-*` key and every
`openbao:` `private-key-ref` uses, with `bulla-openbao`. Every setting is optional and falls
back to the variable OpenBao's `bao` CLI reads:

| Setting | Falls back to | Default |
|---|---|---|
| `address` | `BAO_ADDR` (or `VAULT_ADDR`) | `https://127.0.0.1:8200` |
| `namespace` | `BAO_NAMESPACE` (or `VAULT_NAMESPACE`) | none |
| `ca-cert` | `BAO_CACERT` (or `VAULT_CACERT`) | the JDK's trust store |
| `token`, `token-file` | `BAO_TOKEN` (or `VAULT_TOKEN`) | none |
| `auth.method` | | `token`; or `approle`, `kubernetes` |
| `auth.mount`, `auth.role-id`, `auth.secret-id`, `auth.secret-id-file`, `auth.role`, `auth.service-account-token-file` | | see [Authentication](backends/openbao.md#authentication) |

## What you can't configure

There are no knobs for nonces, tag sizes, KDFs, wrap modes or frame layout: the format, or
the cipher's id, fixes them. Master keys must be exactly 32 bytes (no passwords). Nothing unsafe can be configured.

## Startup validation

Bulla validates the whole configuration at startup and fails fast with a
`ConfigurationException` naming the setting at fault (never its value):

- every algorithm the configuration uses is available from the installed security providers:
  the format's own (HKDF, HMAC and the hash of each suite in use: SHA-256 or SHA-384, and AES-256-GCM), every allowed cipher
  (so a provider without ChaCha20-Poly1305 needs an `allow.ciphers` list that leaves
  `ChaCha20-Poly1305-SHA256` out), every key's alg and every signer's scheme. Each is
  only looked up, never used with a key, and the error names the missing algorithm,
- every configured key's backend module is present,
- ML-KEM key pairs pass a test encapsulate and decapsulate (an add-on KEM checks its own
  pairs), and every `private-key-ref` one test decapsulation or signature by its holder,
- AWS aliases are resolved, OpenBao Transit keys are read and their type checked, and
  PKCS#11 keys are logged in to and probed,
- master keys are exactly 32 bytes,
- if a sealing key requires signatures, at least one signer identity is configured (unless
  open-only); `seal.signer`, when set, names a signer identity, not a verifier,
- `deployment` is set when signers or verifiers are configured,
- an open-only service has no `signers` and no seal settings,
- identity names are unique across signers and verifiers, and every `sid` belongs to one
  identity,
- every signer has exactly one key with a private key, and its `alg` is not forbidden;
  no verifier key has one,
- every identity key's `alg` is known, its keys decode, and a private key matches its
  public key,
- no identity sets `source` (reserved for key sources, not supported yet),
- `seal.cipher` is an allowed cipher (unless open-only),
- every `allow.ciphers` entry is a known cipher id,
- every allowed add-on cipher passes a self-test,
- at least one key may seal (not all `decrypt-only`), unless the service is
  [open-only](#open-only-services), whose own checks are listed there.

It warns about ML-KEM keys (and keys of any add-on wrapper that seals with a public key) set
to `signatures: optional`: anyone with the public key can then plant data.
