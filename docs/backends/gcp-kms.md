# Google Cloud KMS

`alg: GCP-KMS-AES-256-GCM-SHA256` or `GCP-KMS-AES-256-GCM-SHA384` · module: `bulla-gcp-kms`

Wraps key-wrapping keys with a Cloud KMS symmetric key, and holds
[post-quantum ML-KEM, X-Wing, ML-DSA and SLH-DSA private keys](#post-quantum-keys-in-cloud-kms)
for core's own `ML-KEM-*` keys and `ML-DSA-*` signers and for
[`bulla-bouncycastle`](../bouncycastle.md)'s X-Wing keys and `SLH-DSA-SHA2-128s` signers. The module depends on `bulla-core` and Google's
`google-cloud-kms` client, used over its HTTP/JSON transport (see
[Client and TLS](#client-and-tls)).

```xml
<dependency>
  <groupId>org.jwcarman.bulla</groupId>
  <artifactId>bulla-gcp-kms</artifactId>
</dependency>
```

Putting the jar on the classpath enables nothing by itself: the wrapper is discovered through
`ServiceLoader` and used only when a configured key names one of its ids. The `-SHA384`
id calls Cloud KMS the same way and differs only in the suite hash; it is for the
[CNSA 2.0 profile](../cnsa.md#kms-keys).

## Creating the keys

```bash
gcloud kms keyrings create bulla --location=us-east1

# GCP-KMS-AES-256-GCM-SHA256: a symmetric encryption key (GOOGLE_SYMMETRIC_ENCRYPTION)
gcloud kms keys create kwk --keyring=bulla --location=us-east1 --purpose=encryption

# A held ML-KEM-768 key (or ml-kem-1024)
gcloud kms keys create intake-kem --keyring=bulla --location=us-east1 \
  --purpose=key-encapsulation --default-algorithm=ml-kem-768

# A held X-Wing key (X-WING-DRAFT-11-SHA256, with bulla-bouncycastle)
gcloud kms keys create intake-xwing --keyring=bulla --location=us-east1 \
  --purpose=key-encapsulation --default-algorithm=kem-xwing

# A held ML-DSA-65 signing key: the external-mu algorithm (or -44-, -87-external-mu)
gcloud kms keys create orders-api --keyring=bulla --location=us-east1 \
  --purpose=asymmetric-signing --default-algorithm=pq-sign-ml-dsa-65-external-mu

# A held SLH-DSA-SHA2-128s signing key (with bulla-bouncycastle): the pure algorithm
gcloud kms keys create orders-slh --keyring=bulla --location=us-east1 \
  --purpose=asymmetric-signing --default-algorithm=pq-sign-slh-dsa-sha2-128s
```

## Configuring keys

```yaml
bulla:
  keys:
    orders:
      alg: GCP-KMS-AES-256-GCM-SHA256
      kid: projects/acme-prod/locations/us-east1/keyRings/bulla/cryptoKeys/kwk
```

`kid`
:   The crypto key's full resource name,
    `projects/<project>/locations/<location>/keyRings/<ring>/cryptoKeys/<key>`, stored in every
    slot the key writes. Never a key version: Cloud KMS encrypts with the key's primary version
    and records the version in the ciphertext, so rotating the key needs no configuration
    change, and slots sealed under an older version still open while that version is enabled.
    Name the project by its ID, not its number: Cloud KMS refuses a name with the project number.

There are no other settings; any setting is refused at startup. Configure as many keys as you
need, beside keys of other kinds, as for any backend; `equivalents` aren't allowed.

## How it works

Sealing draws a fresh 32-byte key-wrapping key from the JDK's `SecureRandom` and calls

```
Encrypt(name = kid, plaintext = KWK, additional_authenticated_data = <binding hash>)
```

The `ciphertext` is stored in the slot as its only field, `ciphertext` (1 to 6144 bytes). The
version Cloud KMS reports must be a version of `kid`, or the seal fails with
`KeyUnusableException`; its number is the key version Bulla reports on seal. Opening calls
`Decrypt(name = kid, ciphertext, additional_authenticated_data = <binding hash>)`; the plaintext
must be exactly 32 bytes. `Decrypt` doesn't say which version it used, so `Opened.openedBy().keyVersion()`
is empty for these slots. The version is recorded in the slot at seal, from the `Encrypt`
response, and `Header.Slot.keyVersion()` on `Envelope.header()` shows it (unauthenticated, so
fit for finding rows to refresh, not for trusting).

The associated data is the per-envelope [binding hash](index.md#the-binding-hash), so Cloud KMS
refuses a slot moved to another envelope, and nothing about your own context reaches Cloud KMS
or its audit logs.

## Permissions

Grant on the crypto key, to the service account Bulla runs as:

| Role | Needed for |
|---|---|
| `roles/cloudkms.cryptoKeyEncrypterDecrypter` | sealing and opening |
| `roles/cloudkms.cryptoKeyEncrypter` | sealing only (a writer-only service) |
| `roles/cloudkms.cryptoKeyDecrypter` | opening only ([open-only](../configuration.md#open-only-services)) |

```bash
gcloud kms keys add-iam-policy-binding kwk --keyring=bulla --location=us-east1 \
  --member=serviceAccount:orders@acme-prod.iam.gserviceaccount.com \
  --role=roles/cloudkms.cryptoKeyEncrypterDecrypter
```

## Errors

| Cloud KMS status | Bulla exception |
|---|---|
| `UNAVAILABLE`, `DEADLINE_EXCEEDED`, `RESOURCE_EXHAUSTED`, `INTERNAL`, `ABORTED`, `UNAUTHENTICATED`, and `UNKNOWN` (the HTTP/JSON transport's code for a network failure) | `KeyServiceUnavailableException` |
| `PERMISSION_DENIED`, `NOT_FOUND`, `FAILED_PRECONDITION`, or a `PreconditionFailure` detail (a disabled or destroyed version) | `KeyUnusableException` |
| On seal, anything else | `KeyUnusableException` |
| On open, anything else (`INVALID_ARGUMENT` for another binding hash or a damaged ciphertext) | `RefusedException` (generic) |
| A response whose ciphertext, plaintext, shared secret or signature fails its CRC32C (damage in transit) | `KeyServiceUnavailableException` |

A key service that is unavailable on open falls through to the envelope's next usable slot. The
two distinguishable exceptions name the configured key and carry the client's exception as their
cause. Unlike AWS, a permission refusal is reported as `KeyUnusableException` on open too:
Bulla always names the configured key and Cloud KMS has no policy on associated data, so an
edited envelope can't cause one.

Over HTTP/JSON the client takes the status from the HTTP status alone, and Cloud KMS sends a
disabled version as HTTP 400, so it arrives as `INVALID_ARGUMENT`, like a damaged ciphertext.
Bulla tells them apart by the `google.rpc.PreconditionFailure` detail (`KEY_DISABLED`) that
Cloud KMS attaches only to the first.

## Client and TLS

The default wrapper and holder each create one `KeyManagementServiceClient` on first use, never
at startup for a configuration that only names the key, with
[Application Default Credentials](https://cloud.google.com/docs/authentication/application-default-credentials)
(`gcloud auth application-default login`, `GOOGLE_APPLICATION_CREDENTIALS`, or the attached
service account) and the **HTTP/JSON** transport. If the client can't be created (no
credentials, for one), the call fails with `KeyServiceUnavailableException` and the next call
tries again. One client serves every location; the default client lives for the life of the
JVM. Each call gets **10 seconds per attempt and 30 seconds in all**, retries and backoff
included, with the client's own retry codes for Cloud KMS (`UNAVAILABLE` and
`DEADLINE_EXCEEDED`; `Decapsulate` is never retried). So a hung service fails a call within
about 30 seconds; Bulla then tries the next slot. A client you supply keeps its own settings.

The module excludes the gRPC transport's runtime (Netty, ALTS, xDS) and Conscrypt from
`google-cloud-kms`'s dependencies, which takes them from about 47 MiB to about 15 MiB. Without
Conscrypt, the HTTP/JSON transport uses the JDK's TLS stack, which on JDK 25 offers the hybrid
post-quantum key exchange `X25519MLKEM768` first by default. If another Google library brings
Conscrypt back onto the class path, set the system property
`com.google.api.gax.httpjson.disableConscrypt=true` to keep the JDK's TLS.

The module is built and tested against `com.google.cloud:libraries-bom`; an application whose
dependency management (Spring Boot's, for one) chooses other versions of protobuf, gRPC or
`commons-codec` resolves those instead, and a build that enforces upper bounds may need to pin
`commons-codec` to 1.23.0, as this module does.

To use other credentials, a regional endpoint or the gRPC transport, build the client yourself
and register it; you own it and close it, Bulla never does:

```java
var client = KeyManagementServiceClient.create(
    KeyManagementServiceSettings.newHttpJsonBuilder()
        .setCredentialsProvider(FixedCredentialsProvider.create(credentials))
        .build());
Bulla bulla = Bulla.builder()
    .keyWrapper(new GcpKmsKeyWrapper.Sha256(client))   // or GcpKmsKeyWrapper.Sha384
    .privateKeyHolder(new GcpKmsKeyHolder(client))
    .key(...)
    .build();
```

With Spring Boot, define `GcpKmsKeyWrapper.Sha256`, `GcpKmsKeyWrapper.Sha384` or
`GcpKmsKeyHolder` beans of your own; each replaces its default. A gRPC client needs
`io.grpc:grpc-netty-shaded` on your class path.

## Post-quantum keys in Cloud KMS

As with [AWS KMS](aws-kms.md#post-quantum-keys-in-kms), an ML-KEM or ML-DSA key whose private
key stays in Cloud KMS is configured as core's own key or signer with
`private-key-ref` in place of `private-key`. Here the reference is a **crypto key version**'s
resource name, because Cloud KMS names a version for every asymmetric operation:

```yaml
bulla:
  deployment: prod
  open-only: true
  keys:
    intake-kem:
      alg: ML-KEM-768-SHA256
      kid: intake-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}
      private-key-ref: projects/acme-prod/locations/us-east1/keyRings/bulla/cryptoKeys/intake-kem/cryptoKeyVersions/1
  verifiers:
    orders-api:
      keys:
        - sid: orders-api-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}
```

A writer configures `intake-kem` with its `public-key` alone, and signs with
`private-key-ref: .../cryptoKeys/orders-api/cryptoKeyVersions/1` on its `orders-api` signer.
Slots and signatures are the ordinary ones of their ids, so writers that seal for a held ML-KEM
key and readers that verify a held signer need **no Google Cloud access**. The holder,
`GcpKmsKeyHolder`, is found through `ServiceLoader`. A new key version is a new key pair: give
it a new `kid` or `sid`, as for any key change.

| Cloud KMS algorithm | Purpose | Bulla |
|---|---|---|
| `ML_KEM_768` | `KEY_ENCAPSULATION` | `ML-KEM-768-SHA256` |
| `ML_KEM_1024` | `KEY_ENCAPSULATION` | `ML-KEM-1024-SHA256` or `ML-KEM-1024-SHA384` |
| `KEM_XWING` | `KEY_ENCAPSULATION` | `X-WING-DRAFT-11-SHA256`, with `bulla-bouncycastle` |
| `PQ_SIGN_ML_DSA_44_EXTERNAL_MU`, `PQ_SIGN_ML_DSA_65_EXTERNAL_MU`, `PQ_SIGN_ML_DSA_87_EXTERNAL_MU` | `ASYMMETRIC_SIGN` | `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` |
| `PQ_SIGN_SLH_DSA_SHA2_128S` | `ASYMMETRIC_SIGN` | `SLH-DSA-SHA2-128s`, with `bulla-bouncycastle` |

An X-Wing key is configured the same way, with `alg: X-WING-DRAFT-11-SHA256` and
`bulla-bouncycastle` on the class path: Cloud KMS's `KEM_XWING` is the same draft-11 X-Wing, so
its slots are ordinary X-Wing slots, and writers seal with the public key alone.

An SLH-DSA signer is configured the same way, with `alg: SLH-DSA-SHA2-128s` and
`bulla-bouncycastle` on the class path; see [SLH-DSA](#slh-dsa) below.

### Exporting the public key

The `nist-pqc` format is the raw FIPS 203, 204 or 205 key, which is exactly Bulla's `public-key`, so
no conversion is needed beyond base64:

```bash
gcloud kms keys versions get-public-key 1 --key=intake-kem --keyring=bulla \
  --location=us-east1 --public-key-format=nist-pqc --output-file=intake-kem.pub
base64 < intake-kem.pub | tr -d '\n'
```

For an X-Wing key, use `--public-key-format=xwing-raw-bytes`: the raw 1216-byte X-Wing
encapsulation key, again Bulla's `public-key` as is.

### Why ML-DSA needs an external-mu key

A Cloud KMS ML-DSA key's algorithm is fixed when it is created: a pure `PQ_SIGN_ML_DSA_65` key
signs the bytes it is sent, and a `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` key signs a 64-byte message
representative, mu, computed by the caller (FIPS 204 section 6.2). Bulla computes mu for pure
ML-DSA with the empty context, `mu = SHAKE256(SHAKE256(publicKey, 64) || 0x00 || 0x00 ||
message, 64)`, and calls `AsymmetricSign(name = version, digest.external_mu = mu)`. The
signature is the ordinary pure ML-DSA signature of the message, so verifiers need only the public
key, and the request stays 64 bytes however large Bulla's signature input is.

When the signer is made, at startup, the holder reads the version's algorithm with `GetPublicKey`
and refuses any other, a pure key included:
`signer 'orders-api': key 'orders-api-2026': private-key-ref cannot sign with ML-DSA-65`, caused by
`the Cloud KMS key version's algorithm is PQ_SIGN_ML_DSA_65; ML-DSA-65 needs
PQ_SIGN_ML_DSA_65_EXTERNAL_MU, ...`. Create a new key with the external-mu algorithm.

### SLH-DSA

Cloud KMS has one SLH-DSA parameter set, `SLH-DSA-SHA2-128s`, in a pure form
(`PQ_SIGN_SLH_DSA_SHA2_128S`) and a pre-hash form. Bulla's `SLH-DSA-SHA2-128s` is pure SLH-DSA
with the empty context, so it needs the pure key. Pure SLH-DSA signs the message itself, so the
holder calls `AsymmetricSign(name = version, data = message)`; the signature is the ordinary
7856-byte SLH-DSA signature, and verifiers need only the 32-byte public key.

Cloud KMS takes at most 65,536 bytes of `data`. Bulla's signature input is about 1 KB plus the
encoded [context](../concepts/context.md), so an envelope whose encoded context is over about
64 KB can't be signed this way: Cloud KMS refuses it, and the seal fails with
`KeyUnusableException` (its cause names the limit). Any other SLH-DSA alg, and the pre-hash key
`PQ_SIGN_HASH_SLH_DSA_SHA2_128S_SHA256`, are refused at startup.

### How it works

Opening an ML-KEM or X-Wing slot calls `Decapsulate(name = version, ciphertext = kemct)`; the 32-byte
shared secret goes into the usual KWK derivation. The version Cloud KMS reports must be the
reference and the secret 32 bytes, or the open fails generically. The version reported on
`AsymmetricSign` must be the reference, or the seal fails with `KeyUnusableException`.

At startup, each held ML-KEM or X-Wing key decapsulates one test ciphertext and each held signer signs one
test message, which catches a version that doesn't match its `public-key`, a missing role, or a
key service that can't be reached; the failure is a `ConfigurationException` naming the
entry, with the holder's exception as its cause, as with AWS KMS. Errors
map as in [Errors](#errors): `Decapsulate` as an open, `AsymmetricSign` and `GetPublicKey` as a
seal.

### Permissions

| Role | Who needs it |
|---|---|
| `roles/cloudkms.decapsulator` | readers of a held ML-KEM or X-Wing key (`Decapsulate`) |
| `roles/cloudkms.signerVerifier`, or `roles/cloudkms.signer` with `roles/cloudkms.publicKeyViewer` | services that sign with a held ML-DSA or SLH-DSA key (`AsymmetricSign`, and `GetPublicKey` at startup) |
| `roles/cloudkms.publicKeyViewer` | whoever exports a public key, once |

## Testing

The default test suite runs against an in-memory fake Cloud KMS behind the real client: no
network, except one test that checks a refused connection on `localhost` through the real
HTTP/JSON transport.

The live tests are opt-in and use Application Default Credentials:

| Variable | |
|---|---|
| `BULLA_GCP_LIVE` | `true` to enable the live tests |
| `BULLA_GCP_SYMMETRIC_KEY` | a symmetric crypto key's resource name (`roles/cloudkms.cryptoKeyEncrypterDecrypter`) |
| `BULLA_GCP_MLKEM_KEY_VERSION` | optional: an `ML_KEM_768` key version (`roles/cloudkms.decapsulator`); without it the `ml_kem` test is skipped |
| `BULLA_GCP_MLDSA_MU_KEY_VERSION` | optional: a `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` key version (`roles/cloudkms.signerVerifier`); without it the `ml_dsa` tests are skipped |
| `BULLA_GCP_XWING_KEY_VERSION` | optional: a `KEM_XWING` key version (`roles/cloudkms.decapsulator`); without it the `x_wing` test is skipped |
| `BULLA_GCP_SLHDSA_KEY_VERSION` | optional: a `PQ_SIGN_SLH_DSA_SHA2_128S` key version (`roles/cloudkms.signerVerifier`); without it the `slh_dsa` tests are skipped |

```bash
BULLA_GCP_LIVE=true \
BULLA_GCP_SYMMETRIC_KEY=projects/acme-dev/locations/us-east1/keyRings/bulla/cryptoKeys/kwk \
BULLA_GCP_MLKEM_KEY_VERSION=projects/acme-dev/locations/us-east1/keyRings/bulla/cryptoKeys/intake-kem/cryptoKeyVersions/1 \
BULLA_GCP_MLDSA_MU_KEY_VERSION=projects/acme-dev/locations/us-east1/keyRings/bulla/cryptoKeys/orders-api/cryptoKeyVersions/1 \
BULLA_GCP_XWING_KEY_VERSION=projects/acme-dev/locations/us-east1/keyRings/bulla/cryptoKeys/intake-xwing/cryptoKeyVersions/1 \
BULLA_GCP_SLHDSA_KEY_VERSION=projects/acme-dev/locations/us-east1/keyRings/bulla/cryptoKeys/orders-slh/cryptoKeyVersions/1 \
./mvnw -B -pl bulla-gcp-kms -am test -Dtest=GcpKmsLiveTest -Dsurefire.failIfNoSpecifiedTests=false
```

They check a symmetric seal/open round trip; that a held ML-KEM key, and a held X-Wing key,
opens what its exported public key sealed without Google Cloud; that a held ML-DSA signature verifies with the JDK's
ML-DSA; that a signed envelope with a signature input over 4096 bytes opens with only the
public key; and that a held SLH-DSA key signs a 65,536-byte message that Bouncy Castle verifies,
and an envelope that opens with only the public key.
