# AWS KMS

`alg: AWS-KMS` · module: `bulla-aws-kms`

Wraps data keys with an AWS KMS symmetric key. The module depends only on `bulla-core` and
the AWS SDK for Java v2.

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-aws-kms</artifactId>
</dependency>
```

```yaml
bulla:
  keys:
    prod-aws:
      alg: AWS-KMS
      kid: arn:aws:kms:us-east-2:111122223333:key/mrk-1234
      call-as: arn:aws:kms:us-east-2:111122223333:key/mrk-1234
      equivalents: [ arn:aws:kms:us-west-2:111122223333:key/mrk-1234 ]
```

## Settings

`kid`
:   The key **ARN**, stored in headers. Never an alias: an alias can be retargeted, which
    would look like tampering.

`call-as`
:   The key Bulla actually calls, which chooses the Region. Defaults to `kid`. May be an
    alias, resolved to a key ARN at startup.

`equivalents`
:   Other ARNs of the same multi-Region key. A slot naming any of them opens through this
    entry, called with this entry's `call-as`.

Symmetric keys only.

## How it works

Sealing calls `GenerateDataKey` for 32 bytes; the returned plaintext is the key-wrapping key
and the `CiphertextBlob` is stored in the slot (about 300 bytes per slot). Opening calls
`Decrypt` with the stored blob, always passing the configured key id.

The only encryption context Bulla sends is the per-envelope
[binding hash](index.md#the-binding-hash):

```
EncryptionContext = {"bulla:bind": <lowercase hex of the binding hash>}
```

KMS therefore refuses a slot moved to another envelope, and nothing about your context
(patient ids, record ids) ever reaches CloudTrail.

## Permissions

Bulla needs `kms:GenerateDataKey` and `kms:Decrypt` only. It doesn't use `kms:Encrypt`;
don't grant it. There is no `ReEncrypt` fast path either: every rewrap goes through core.

## Errors

| AWS error | Bulla exception |
|---|---|
| On open: `InvalidCiphertextException`, `IncorrectKeyException`, `AccessDeniedException` (including encryption-context policy conditions) | `EnvelopeOpenException` (generic) |
| On seal: `AccessDeniedException`, `InvalidKeyUsageException` | `KeyUnusableException` |
| Throttling, timeouts, network errors, 5xx, `KMSInternalException`, `DependencyTimeoutException`, `KeyUnavailableException` | `KeyServiceUnavailableException` |
| `DisabledException`, `KMSInvalidStateException`, `NotFoundException`, `InvalidKeyUsageException` (on open) for the configured key | `KeyUnusableException` |

A throttled or unavailable key on open falls through to the envelope's next usable slot.

## Testing

The default test suite uses an in-memory fake KMS client: no containers, no network. Live
tests against real AWS are opt-in.
