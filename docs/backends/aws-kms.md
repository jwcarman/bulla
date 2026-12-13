# AWS KMS

`alg: AWS-KMS-SHA256` · module: `bulla-aws-kms`

Wraps data keys with an AWS KMS symmetric encryption key. The module depends only on
`bulla-core` and the AWS SDK for Java v2 `kms` client (with the SDK's URL-connection HTTP
client; see [HTTP client and TLS](#http-client-and-tls)).

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-aws-kms</artifactId>
</dependency>
```

Putting the jar on the classpath enables nothing by itself: the wrapper is discovered through
`ServiceLoader` and loaded only when a configured key names `alg: AWS-KMS-SHA256`.

## Configuring keys

Bulla is configured with **a set of keys**, not one: each entry under `bulla.keys` has its own
`alg`, `kid` and settings, and you can configure as many AWS KMS keys as you need, alongside
keys of other kinds. `seal.keys` says which of them every new envelope gets a slot for; every
configured key can open.

```yaml
bulla:
  seal:
    keys: [ orders-east, dr-kem ]        # one slot per key; the first is the primary
  keys:
    # A multi-Region key, called in this service's own Region.
    orders-east:
      alg: AWS-KMS-SHA256
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd
      equivalents: [ arn:aws:kms:us-west-2:111122223333:key/mrk-1234abcd ]

    # A second, single-Region key. It opens envelopes written under it,
    # but new envelopes don't get a slot for it.
    billing:
      alg: AWS-KMS-SHA256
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
      alg: AWS-KMS-SHA256
      kid: arn:aws:kms:us-west-2:111122223333:key/mrk-1234abcd
      equivalents: [ arn:aws:kms:us-east-2:111122223333:key/mrk-1234abcd ]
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
    through this entry, called as this entry's `call-as`. Allowed only for `AWS-KMS-SHA256` keys.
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

The key version Bulla reports (`Opened.keyVersion()`) is the response's `KeyMaterialId`,
which changes when the key material is rotated. It never makes data stale on its own.

### Encryption context

The only encryption context Bulla sends is the per-envelope
[binding hash](index.md#the-binding-hash):

```
EncryptionContext = {"bulla:bind": <64 lowercase hex characters>}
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
| On open: `InvalidCiphertextException`, `IncorrectKeyException`, `AccessDeniedException` (including encryption-context policy conditions), any other refusal not listed here | `EnvelopeOpenException` (generic) |
| On seal: `AccessDeniedException`, `InvalidKeyUsageException`, any other refusal not listed here | `KeyUnusableException` |
| Throttling (any throttling error code, HTTP 429), timeouts, network errors, credentials that could not be loaded, 5xx, `KMSInternalException`, `DependencyTimeoutException`, `KeyUnavailableException` | `KeyServiceUnavailableException` |
| Credential and authentication refusals: `ExpiredTokenException`, `UnrecognizedClientException`, `InvalidSignatureException`, `MissingAuthenticationToken`, `ExpiredToken`, `InvalidClientTokenId`, `RequestExpired`, `IncompleteSignature` | `KeyServiceUnavailableException` |
| `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidKeyUsageException` (on open) for the configured key | `KeyUnusableException` |

A throttled or unavailable key on open falls through to the envelope's next usable slot;
if every usable slot is unavailable, the open throws `KeyServiceUnavailableException`, which
is safe to retry. The two distinguishable exceptions name the configured key and carry the
SDK exception as their cause; the generic one carries nothing. A `call-as` alias that can't
be resolved at startup is a `BullaConfigurationException`.

Credential and authentication errors are treated like a credentials-load failure: they are
about the service's own identity (often an expired session that the SDK will refresh), and
nobody can trigger them by editing an envelope, so reporting them distinctly leaks nothing.
A credential that is permanently wrong therefore looks retryable; watch for repeated
`KeyServiceUnavailableException` causes.

**Troubleshooting an open that fails with `EnvelopeOpenException`.** On open, an IAM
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
`KeyServiceUnavailableException` promptly, so an open falls through to the next slot. These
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
var wrapper = new AwsKmsKeyWrapper(region ->
    KmsClient.builder().region(region).credentialsProvider(myProvider).build());
Bulla bulla = Bulla.builder().keyWrapper(wrapper).key(...).build();
```

The factory is called at most once per Region. **You own the clients it returns**: the
wrapper never closes them, so close them yourself when you are done with the wrapper. A
factory that returns `null` makes the call fail with `KeyServiceUnavailableException` (at
startup, resolving an alias: `BullaConfigurationException`), never a
`NullPointerException`.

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
