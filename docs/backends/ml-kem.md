# ML-KEM

`alg: ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256` or `ML-KEM-1024-SHA384` · module: `bulla-core`

ML-KEM (FIPS 203) is the post-quantum key-encapsulation mechanism in JDK 25. An ML-KEM key is
a key pair: the **public** key seals (wraps), the **private** key opens. That makes it the
natural choice for:

- **post-quantum migration** of data that must stay confidential for decades,
- **writer-only services** that seal data they never need to read (configure only the
  public key),
- **offline disaster-recovery keys** whose private key is kept off every server,
- **read-only services** that open data a separate writer sealed and signed (configure the
  private key and run [open-only](#reading-without-sealing)).

```yaml
bulla:
  keys:
    intake-kem:
      alg: ML-KEM-768-SHA256
      kid: intake-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}     # raw FIPS 203 encoding, base64; not secret
      private-key: ${BULLA_KEM_PRIVATE_KEY}   # secret; omit on writer-only services
```

The public key is not secret and may be written into the file; the private key comes from
a secrets manager or the environment ([Where secrets live](../secrets.md)).

## Settings

`public-key`
:   The raw FIPS 203 encapsulation key, base64 (not an X.509 SubjectPublicKeyInfo).

`private-key`
:   The decapsulation key, base64, in the PKCS#8 encoding the JDK's `getEncoded()` returns
    (the default seed-only form, or the expanded forms). Omit it on services that only seal.

`private-key-ref`
:   In place of `private-key`: a decapsulation key held outside the process, such as the
    ARN of an [AWS KMS ML-KEM key](aws-kms.md#post-quantum-keys-in-kms) or the key version of
    a [Cloud KMS one](gcp-kms.md#post-quantum-keys-in-cloud-kms). Only decapsulation
    happens there; the slots are the same, so writers seal with the public key alone, and a
    local private key of the same pair opens them too.

At startup Bulla checks each configured key pair with a test encapsulate and decapsulate
(for a `private-key-ref`, one decapsulation by the key's holder).

## Generating keys

The JDK generates both the ML-KEM key pair and the ML-DSA signer that ML-KEM keys need
(see below). Bulla takes the raw public keys, so strip the 22-byte X.509 prefix the JDK
puts in front of them; an ML-DSA private key is the 32-byte seed at the end of the JDK's
seed-only PKCS#8 encoding:

```java
var b64 = Base64.getEncoder();

// ML-KEM key pair: the raw FIPS 203 public key, and the JDK's PKCS#8 private key
KeyPair kem = KeyPairGenerator.getInstance("ML-KEM-768").generateKeyPair();
byte[] kemSpki = kem.getPublic().getEncoded();
String kemPublic = b64.encodeToString(Arrays.copyOfRange(kemSpki, 22, kemSpki.length));
String kemPrivate = b64.encodeToString(kem.getPrivate().getEncoded());

// ML-DSA signer: the raw FIPS 204 public key, and the 32-byte seed
KeyPair dsa = KeyPairGenerator.getInstance("ML-DSA-65").generateKeyPair();
byte[] dsaSpki = dsa.getPublic().getEncoded();
byte[] dsaPkcs8 = dsa.getPrivate().getEncoded();
String dsaPublic = b64.encodeToString(Arrays.copyOfRange(dsaSpki, 22, dsaSpki.length));
String dsaSeed =
    b64.encodeToString(Arrays.copyOfRange(dsaPkcs8, dsaPkcs8.length - 32, dsaPkcs8.length));
```

Use `ML-KEM-1024-SHA256` (or `ML-KEM-1024-SHA384`) and `ML-DSA-44` or `ML-DSA-87` the same way. Put the private values in
your secrets manager, never in the repository ([Where secrets live](../secrets.md)).

## Why there is no ML-KEM-512

The key layer caps an envelope's confidentiality: whoever breaks the KEM recovers the data
key, however strong the data cipher. ML-KEM-512 is NIST security category 1 (about AES-128),
so it would cap every envelope sealed to it at category 1, beside 256-bit data ciphers
(AES-256-GCM-SHA256, AES-256-GCM-SHA384, ChaCha20-Poly1305-SHA256). `ML-KEM-768-SHA256` is
category 3, the default choice.
`ML-KEM-1024-SHA256` is category 5, which matches the 256-bit ciphers.

CNSA 2.0 needs more than ML-KEM-1024: it also needs ML-DSA-87 signatures, and SHA-384 or
stronger in both layers. `ML-KEM-1024-SHA384` is the matching slot suite; see the
[CNSA 2.0 profile](../cnsa.md).

## Signatures are required by default

Anyone holding the public key can seal an envelope that opens as genuine, so ML-KEM keys
default to `signatures: required`: an envelope must carry a valid
[writer signature](../concepts/signatures.md) from a trusted signer. Bulla warns at startup
if you set an ML-KEM key to `optional`.

A sealing service for an ML-KEM key therefore needs a signer:

```yaml
bulla:
  deployment: prod
  seal:
    keys:
      - intake-kem
    signer: api-svc
  signers:
    api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # raw FIPS 204 key, base64; not secret
          private-key: ${BULLA_SIGNER_PRIVATE_KEY}  # the 32-byte seed, base64; secret
```

## Reading without sealing

The other half of a writer-only service is a reader that holds the private key and only the
writer's ML-DSA **public** key. It never seals, so it runs open-only and needs no signing
key of its own:

```yaml
--8<-- "bulla-autoconfigure/src/test/resources/examples/ml-kem-reader.yml"
```

It opens only envelopes the trusted writer signed: an unsigned envelope, or one signed by
anyone else holding the public key, doesn't open. Every sealing operation throws
`IllegalStateException`. A writer-only key (no `private-key`) is refused on an open-only
service, since it could neither seal nor open there. See
[Open-only services](../configuration.md#open-only-services).

## How it works

Every wrap encapsulates against the public key, giving a shared secret and a KEM ciphertext.
The KEM ciphertext is stored in the slot (1088 bytes for ML-KEM-768, 1568 for
ML-KEM-1024), and the key-wrapping key is derived from the shared secret with HKDF over the suite's hash.
The `alg` id names the whole suite: ML-KEM, that derivation, and the SHA-256 or SHA-384 the
key-layer wrap and bind hash use. An
ML-KEM-768 slot adds about 1.2 KB to the header.

## Moving existing data onto ML-KEM

Moving signed data onto an ML-KEM key is an ordinary refresh, which [rewraps](../operations.md#rewrap) it.
A refresh never moves **unsigned** legacy data onto a key that requires signatures, because
it would be unopenable there: it reports `UnsignedValue`.
[Vouch for it, then refresh it](../operations.md#moving-unsigned-data-onto-a-key-that-requires-signatures),
an operator-run step that asserts the data's provenance.

## Hybrid X-Wing

The hybrid X-Wing (ML-KEM-768 + X25519), `X-WING-DRAFT-11-SHA256`, is in `bulla-bouncycastle`
and works like ML-KEM. It is provisional; see [Key Backends](index.md).
