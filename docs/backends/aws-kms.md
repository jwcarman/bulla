# AWS KMS

`alg: AWS-KMS-AES-256-GCM-SHA256` or `AWS-KMS-AES-256-GCM-SHA384` · module: `bulla-aws-kms`

Wraps data keys with an AWS KMS symmetric encryption key, and holds
[post-quantum ML-KEM and ML-DSA private keys](#post-quantum-keys-in-kms) for core's own
`ML-KEM-*` keys and `ML-DSA-*` signers. The module depends only on
`bulla-core` and the AWS SDK for Java v2 `kms` client (with the SDK's URL-connection HTTP
client; see [HTTP client and TLS](#http-client-and-tls)).

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-aws-kms</artifactId>
</dependency>
```

Putting the jar on the classpath enables nothing by itself: the wrapper is discovered through
`ServiceLoader` and loaded only when a configured key names one of its ids. The
`-SHA384` id calls KMS the same way and differs only in the suite hash; it is for the
[CNSA 2.0 profile](../cnsa.md#kms-keys).

## Configuring keys

Bulla is configured with **a set of keys**, not one: each entry under `bulla.keys` has its own
`alg`, `kid` and settings, and you can configure as many AWS KMS keys as you need, alongside
keys of other kinds. `seal.keys` says which of them every new envelope gets a slot for; every
configured key can open.

```yaml
bulla:
  seal:
    keys:                                # one slot per key; the first is the primary
      - orders-east
      - dr-kem
  keys:
    # A multi-Region key, called in this service's own Region.
    orders-east:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd
      equivalents:
        - arn:aws:kms:us-west-2:111122223333:key/mrk-1234abcd

    # A second, single-Region key. It opens envelopes written under it,
    # but new envelopes don't get a slot for it.
    billing:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-east-1:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
      call-as: arn:aws:kms:us-east-1:111122223333:alias/billing   # resolved at startup

    # Keys of other kinds sit beside AWS keys; see their own pages.
    dr-kem:
      alg: ML-KEM-1024-SHA256
      kid: dr-kem-2026
      public-key: ...
```

The same multi-Region key, configured by a service in **us-west-2**, which opens the
envelopes `orders-east` writes and writes envelopes that `orders-east` opens:

```yaml
bulla:
  keys:
    orders-west:
      alg: AWS-KMS-AES-256-GCM-SHA256
      kid: arn:aws:kms:us-west-2:111122223333:key/mrk-1234abcd
      equivalents:
        - arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd
```

There is no Region failover within a single slot: each configured key calls exactly one
Region, its `call-as`. To keep opening when that Region is unavailable, give envelopes a
slot per Region (configure each replica as its own key in `seal.keys`), or configure the
other replica as a separate key whose `equivalents` name this one.

A slot stores the `kid` of the key that wrote it. `equivalents` lets the us-west-2 entry
select a slot written under the us-east-2 ARN (and the reverse), and the wrapper then calls
**this entry's** `call-as` key, in this entry's Region. A multi-Region key's primary and
replicas share key material, so each decrypts the others' data keys.

!!! note "Spring Boot binding"
    The YAML above is the `bulla.*` form that `bulla-autoconfigure` binds. Without Spring,
    build the same keys with `Bulla.builder().key(new KeyConfig(...))`; the `call-as`
    setting goes in the key's `KeySettings`.

### Settings

`kid`
:   The key **ARN** (`arn:aws:kms:<region>:<account>:key/<id>`), stored in every slot the key
    writes. Never an alias or a bare key id: an alias can be retargeted, which would look like
    tampering. Refused at startup otherwise.

`call-as`
:   Optional. The key Bulla actually calls; its Region picks the KMS endpoint. Defaults to
    `kid`. It may be a key ARN or an **alias ARN** (`arn:aws:kms:<region>:<account>:alias/<name>`).
    An alias is resolved once, at startup, with `DescribeKey`; the resolved key ARN is used
    from then on, so retargeting the alias later has no effect until restart. Bare names
    (`alias/orders`) are refused because they don't say which Region to call.

    `call-as` (after resolving an alias) must name **the same key as `kid`**: the same
    partition, account and key id. It may be in a different Region only when the key id
    starts with `mrk-`, because the replicas of a multi-Region key share its key id. Anything
    else is refused at startup. So an alias retargeted to another key can never redirect
    Bulla, and a single-Region key called in the wrong Region fails at startup instead of on
    every open.

`equivalents`
:   Other ARNs of the same **multi-Region** key (`mrk-...`). A slot naming any of them opens
    through this entry, called as this entry's `call-as`. Allowed only for `AWS-KMS-AES-256-GCM-*` keys.
    Every `kid` and equivalent must be unique across the configuration.

Any other setting is refused at startup, so a misspelt name fails early. Symmetric
encryption keys (`SYMMETRIC_DEFAULT`) only; any other key spec fails on first use with
`KeyUnusableException`.

## How it works

Sealing calls

```
GenerateDataKey(KeyId = call-as ARN, NumberOfBytes = 32,
                EncryptionContext = {"bulla:bind": <lowercase hex of the binding hash>})
```

The returned plaintext is the slot's key-wrapping key, and the `CiphertextBlob` is stored
in the slot as its only field, `blob` (1 to 6144 bytes; about 300 bytes per slot in
practice). Opening calls `Decrypt` with the same `KeyId`, the stored blob and the same
encryption context. Bulla always passes `KeyId`, so KMS never picks a key from the blob.
The plaintext must be exactly 32 bytes and the `KeyId` KMS reports must be the `call-as`
ARN; otherwise the open fails generically. The same `KeyId` check applies on seal, where a
mismatch is `KeyUnusableException`.

The key version Bulla reports (`Opened.openedBy().keyVersion()`) is the `KeyMaterialId` of the
`Decrypt` response on open (recorded at seal from the `GenerateDataKey` response), which changes
when the key material is rotated. It never makes data stale on its own.

### Encryption context

The only encryption context Bulla sends is the per-envelope
[binding hash](index.md#the-binding-hash):

```
EncryptionContext = {"bulla:bind": <lowercase hex: 64 characters, 96 for the -SHA384 id>}
```

It differs for every envelope, so KMS refuses a slot moved to another envelope, and nothing
about your own context (patient ids, record ids) ever reaches KMS or CloudTrail: CloudTrail
sees only an unlinkable hash. Bulla sends no other pair, and there is no setting to add one.

## Permissions

Least privilege, on the key ARNs this service calls (its `call-as` keys):

| Action | Needed for |
|---|---|
| `kms:GenerateDataKey` | sealing, and rewrapping onto the key |
| `kms:Decrypt` | opening, and rewrapping off the key |
| `kms:DescribeKey` | only if `call-as` is an alias (resolved at startup) |

Bulla never uses `kms:Encrypt` or `kms:ReEncrypt*`; don't grant them. A writer-only service
needs only `GenerateDataKey`; a read-only service (run
[open-only](../configuration.md#open-only-services)) only `Decrypt`.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "BullaEnvelopeKeys",
      "Effect": "Allow",
      "Action": ["kms:GenerateDataKey", "kms:Decrypt"],
      "Resource": "arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd",
      "Condition": {
        "ForAllValues:StringEquals": { "kms:EncryptionContextKeys": ["bulla:bind"] },
        "Null": { "kms:EncryptionContextKeys": "false" }
      }
    }
  ]
}
```

The `Condition` is optional hardening: it allows these calls only when the encryption
context is Bulla's single `bulla:bind` pair. The service in us-west-2 grants the same
actions on the us-west-2 replica ARN instead.

## Errors

| AWS error | Bulla exception |
|---|---|
| On open: `InvalidCiphertextException`, `IncorrectKeyException`, `AccessDeniedException` (including encryption-context policy conditions), any other refusal not listed here | `RefusedException` (generic) |
| On seal: `AccessDeniedException`, `InvalidKeyUsageException`, any other refusal not listed here | `KeyUnusableException` |
| Throttling (any throttling error code, HTTP 429), timeouts, network errors, credentials that could not be loaded, 5xx, `KMSInternalException`, `DependencyTimeoutException`, `KeyUnavailableException` | `KeyServiceUnavailableException` |
| Credential and authentication refusals: `ExpiredTokenException`, `UnrecognizedClientException`, `InvalidSignatureException`, `MissingAuthenticationToken`, `ExpiredToken`, `InvalidClientTokenId`, `RequestExpired`, `IncompleteSignature` | `KeyServiceUnavailableException` |
| `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidKeyUsageException` (on open) for the configured key | `KeyUnusableException` |

A throttled or unavailable key on open falls through to the envelope's next usable slot;
if every usable slot is unavailable, the open throws `KeyServiceUnavailableException`, which
is safe to retry. The two distinguishable exceptions name the configured key and carry the
SDK exception as their cause; the generic one carries nothing. A `call-as` alias that can't
be resolved at startup is a `ConfigurationException`.

Credential and authentication errors are treated like a credentials-load failure: they are
about the service's own identity (often an expired session that the SDK will refresh), and
nobody can trigger them by editing an envelope, so reporting them distinctly leaks nothing.
A credential that is permanently wrong therefore looks retryable; watch for repeated
`KeyServiceUnavailableException` causes.

**Troubleshooting an open that fails with `RefusedException`.** On open, an IAM
`AccessDenied` (a missing `kms:Decrypt` grant, a key policy that does not name the role, or an
encryption-context condition that does not match) is reported as the generic failure, the
same as a tampered envelope, because KMS answers a forged ciphertext and a refused request
alike. If every open through a KMS key fails while seals succeed, check the role's
`kms:Decrypt` permission and the key policy in CloudTrail (`Decrypt` events with
`errorCode` `AccessDenied`) before suspecting the data.

## HTTP client and TLS

The default wrapper builds one `KmsClient` per Region, on first use, with the SDK's default
credentials chain, the **URL-connection** HTTP client, and explicit timeouts: **10 seconds
per HTTP attempt** (`apiCallAttemptTimeout`) and **30 seconds per call including retries**
(`apiCallTimeout`). The SDK has no timeouts by default; these make a slow Region fail as
`KeyServiceUnavailableException` promptly: a hung service fails a call within about 30
seconds; Bulla then tries the next slot. These
clients live for the life of the JVM and are never closed. The SDK's Apache and Netty
clients are excluded from the module's dependencies: Bulla makes a few small synchronous
calls and doesn't need them.

Credentials come from the SDK's [default credentials provider chain](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/credentials-chain.html).
A local profile that uses IAM Identity Center or `aws login` needs the matching SDK module on
your application's class path (`sso` and `ssooidc`, or `signin`); `bulla-aws-kms` doesn't
bring them.

The URL-connection client uses the JDK's TLS stack. Verified on JDK 25.0.5, which offers
the hybrid post-quantum key exchange `X25519MLKEM768` first by default, so the connection
that carries each key-wrapping key is post-quantum protected wherever the KMS endpoint
supports it, with nothing to configure. This depends on the JDK build: check
`SSLContext.getDefault().getDefaultSSLParameters().getNamedGroups()` on yours.

To supply your own clients (other credentials, an HTTP client of your choice, VPC
endpoints), register the wrapper explicitly:

```java
var wrapper = new AwsKmsKeyWrapper.Sha256(region ->   // or AwsKmsKeyWrapper.Sha384
    KmsClient.builder().region(region).credentialsProvider(myProvider).build());
Bulla bulla = Bulla.builder().keyWrapper(wrapper).key(...).build();
```

The factory is called at most once per Region. **You own the clients it returns**: the
wrapper never closes them, so close them yourself when you are done with the wrapper. A
factory that returns `null` makes the call fail with `KeyServiceUnavailableException` (at
startup, resolving an alias: `ConfigurationException`), never a
`NullPointerException`.

## Post-quantum keys in KMS

An ML-KEM or ML-DSA key pair whose private key stays in AWS KMS is configured as core's own
`ML-KEM-768-SHA256` / `ML-KEM-1024-SHA256` / `ML-KEM-1024-SHA384` key or `ML-DSA-44` /
`ML-DSA-65` / `ML-DSA-87` signer, with `private-key-ref: <key ARN>` in place of
`private-key`. The algorithm id names the math; the ARN only says where the private key lives.
So there are no new algorithm ids and no new slot format:

- an ML-KEM slot is the ordinary slot of its id, with the same KWK derivation; only
  decapsulation happens in KMS. Writers seal with the exported public key as an ordinary
  writer-only key, **with no AWS credentials**, and a local copy of the same private key (if
  one existed) would open the same slots;
- an ML-DSA signature is ordinary pure ML-DSA with the empty context, so readers verify it with
  the public key alone, **with no AWS credentials**.

A writer that seals for a KMS-held ML-KEM key and signs with a KMS-held ML-DSA key:

```yaml
bulla:
  deployment: prod
  seal:
    signer: orders-api
  keys:
    intake-kem:
      alg: ML-KEM-768-SHA256
      kid: intake-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}     # raw FIPS 203 key, base64; not secret
  signers:
    orders-api:
      keys:
        - sid: orders-api-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}  # raw FIPS 204 key, base64; not secret
          private-key-ref: arn:aws:kms:us-east-2:111122223333:key/2222bbbb-12ab-34cd-56ef-1234567890ab
```

The reader, which opens through KMS and verifies locally:

```yaml
bulla:
  deployment: prod
  open-only: true
  keys:
    intake-kem:
      alg: ML-KEM-768-SHA256
      kid: intake-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}
      private-key-ref: arn:aws:kms:us-east-2:111122223333:key/1111aaaa-12ab-34cd-56ef-1234567890ab
  verifiers:
    orders-api:
      keys:
        - sid: orders-api-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}
```

Without Spring, use `KeyConfig.mlKemHeld(name, alg, kid, publicKey, arn)` and
`Identity.of(name, IdentityKey.held(sid, alg, publicKey, arn))`. The
holder, `AwsKmsKeyHolder`, is found through `ServiceLoader` when a configured
`private-key-ref` is a KMS key ARN; to supply your own clients, register
`new AwsKmsKeyHolder(region -> client)` with the builder's `privateKeyHolder(...)` (or define
it as a bean). Its clients follow the [same rules](#http-client-and-tls) as the wrapper's.
A `private-key-ref` must be a key ARN, never an alias. AWS KMS has no X-Wing, so an
`X-WING-DRAFT-11-SHA256` key naming a KMS key ARN fails startup.

### Key specs

| KMS key spec | Key usage | Bulla |
|---|---|---|
| `ML_KEM_768` | `ENCAPSULATE_DECAPSULATE` | `ML-KEM-768-SHA256` |
| `ML_KEM_1024` | `ENCAPSULATE_DECAPSULATE` | `ML-KEM-1024-SHA256` or `ML-KEM-1024-SHA384` |
| `ML_DSA_44`, `ML_DSA_65`, `ML_DSA_87` | `SIGN_VERIFY` | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |

`ML_KEM_512` has no Bulla id. AWS doesn't offer ML-KEM keys in the China Regions
([AWS KMS post-quantum keys](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html)).

### Exporting the public key

`GetPublicKey` returns an X.509 SubjectPublicKeyInfo; Bulla takes the raw FIPS 203 or 204
key. For every ML-KEM and ML-DSA parameter set the SubjectPublicKeyInfo is a 22-byte header
followed by the raw key (1206 bytes for ML-KEM-768, 1974 for ML-DSA-65), so drop the header:

```bash
aws kms get-public-key --key-id "$ARN" --query PublicKey --output text \
  | base64 --decode | tail -c +23 | base64 | tr -d '\n'
```

Export once and distribute the public key to writers and verifiers as configuration.

### How it works

Opening an ML-KEM slot calls
`Decapsulate(KeyId = ARN, SharedSecretCiphertextBlob = kemct, EncapsulationAlgorithm = ML_KEM)`;
the 32-byte shared secret goes into the usual KWK derivation. The `KeyId` KMS reports must be
the ARN and the secret 32 bytes, or the open fails generically.

Signing calls `Sign(KeyId = ARN, SigningAlgorithm = ML_DSA_SHAKE_256, MessageType = EXTERNAL_MU,
Message = mu)`, with mu computed locally as FIPS 204 section 6.2 defines it for pure ML-DSA with
the empty context: `mu = SHAKE256(SHAKE256(publicKey, 64) || 0x00 || 0x00 || message, 64)`.
AWS documents an `EXTERNAL_MU` signature as the same as a `RAW` one on the whole message.
`RAW` takes at most 4096 bytes, and Bulla's signature input can be longer (the context alone
may be 4096 bytes), so `EXTERNAL_MU` is always used. The `KeyId` KMS reports must be the ARN,
or the seal fails with `KeyUnusableException`.

At **startup**, each KMS-held ML-KEM key decapsulates one test ciphertext and each KMS-held
signer signs one test message, which catches an ARN that doesn't match its `public-key`. So
startup needs KMS. Each failure is a `ConfigurationException` naming the entry:

- `private-key-ref does not match public-key` (a signer) or `key setting does not match the
  public key: private-key-ref` (an ML-KEM key): KMS answered, but with another key pair.
- `private-key-ref could not be checked: the key service was unreachable at startup`:
  throttling, a 5xx, or a network or credentials failure.
- `private-key-ref could not be checked: <exception>`: KMS refused the call, for example
  without `kms:Sign` or `kms:Decapsulate`, or a disabled key.

For a signer, the exception from the holder is the cause, with the AWS request details. For an
ML-KEM key, a refused `Decapsulate` is the generic open failure, as it is on open: the message
ends `RefusedException` and the cause carries no AWS detail. Look for the `Decapsulate`
event in CloudTrail to see why KMS refused it.

### Permissions

| Action | Who needs it |
|---|---|
| `kms:Decapsulate` | readers of a KMS-held ML-KEM key |
| `kms:Sign` | services that sign with a KMS-held ML-DSA key |
| `kms:GetPublicKey` | whoever exports the public key, once |

Writers that seal for a KMS-held ML-KEM key and readers that verify a KMS-held signer need
no AWS permissions at all.

Errors map as in [Errors](#errors): `Decapsulate` failures as an open (throttling and outages
are `KeyServiceUnavailableException`; `AccessDeniedException` and `InvalidCiphertextException`
the generic failure), `Sign` failures as a seal (`AccessDeniedException` is
`KeyUnusableException`). A wrong or swapped ML-KEM key isn't an error at KMS: ML-KEM's implicit
rejection returns an unrelated secret, so the open fails generically.

## Testing

The default test suite uses an in-memory fake KMS client: no containers, no network.

Live tests against real AWS are opt-in, and run with whatever credentials the SDK's default
chain finds (`AWS_PROFILE`, environment variables, SSO, an instance role). The module's test
class path includes `signin`, so an `aws login` session works too:

| Variable | |
|---|---|
| `BULLA_AWS_LIVE` | `true` to enable the live tests |
| `BULLA_AWS_KEY_ARN` | a symmetric key ARN; use a multi-Region primary to also test equivalents |
| `BULLA_AWS_REPLICA_ARN` | optional: a replica of that key in another Region; without it the equivalents test is skipped |
| `BULLA_AWS_MLKEM_ARN` | optional: an `ML_KEM_768` key (`ENCAPSULATE_DECAPSULATE`); without it the `ml_kem` test is skipped |
| `BULLA_AWS_MLDSA_ARN` | optional: an `ML_DSA_65` key (`SIGN_VERIFY`); without it the `ml_dsa` tests are skipped |

```bash
BULLA_AWS_LIVE=true \
BULLA_AWS_KEY_ARN=arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd \
BULLA_AWS_REPLICA_ARN=arn:aws:kms:us-west-2:111122223333:key/mrk-1234abcd \
./mvnw -B -pl bulla-aws-kms -am test -Dtest=AwsKmsLiveTest -Dsurefire.failIfNoSpecifiedTests=false
```

The credentials need `kms:GenerateDataKey` and `kms:Decrypt` on the primary key, and
`kms:Decrypt` on the replica. The tests check a seal/open round trip, that the replica opens
the primary's envelopes through `equivalents`, and that `KeyMaterialId` is reported as the
key version.

The post-quantum tests need `kms:GetPublicKey` and `kms:Decapsulate` on the ML-KEM key, and
`kms:GetPublicKey` and `kms:Sign` on the ML-DSA key. They check that a KMS ML-KEM key opens
what its exported public key sealed without AWS, that a KMS ML-DSA signature verifies with the
JDK's ML-DSA, and that a KMS-signed envelope (with a signature input over 4096 bytes) opens
with only the public key. To run only them:

```bash
BULLA_AWS_LIVE=true \
BULLA_AWS_MLKEM_ARN=arn:aws:kms:us-east-2:111122223333:key/1111aaaa-12ab-34cd-56ef-1234567890ab \
BULLA_AWS_MLDSA_ARN=arn:aws:kms:us-east-2:111122223333:key/2222bbbb-12ab-34cd-56ef-1234567890ab \
./mvnw -B -pl bulla-aws-kms -am test '-Dtest=AwsKmsLiveTest#ml_*' -Dsurefire.failIfNoSpecifiedTests=false
```
