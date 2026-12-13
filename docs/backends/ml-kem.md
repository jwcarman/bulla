# ML-KEM

`alg: ML-KEM-768` or `ML-KEM-1024` · module: `bulla-core`

ML-KEM (FIPS 203) is the post-quantum key-encapsulation mechanism in JDK 25. An ML-KEM key is
a key pair: the **public** key seals (wraps), the **private** key opens. That makes it the
natural choice for:

- **post-quantum migration** of data that must stay confidential for decades,
- **writer-only services** that seal data they never need to read (configure only the
  public key),
- **offline disaster-recovery keys** whose private key is kept off every server.

```yaml
bulla:
  keys:
    intake-kem:
      alg: ML-KEM-768
      kid: intake-kem-2026
      public-key: …       # raw FIPS 203 encoding, base64
      private-key: …      # omit on writer-only services
```

## Settings

`public-key`
:   The raw FIPS 203 encapsulation key, base64 (not an X.509 SubjectPublicKeyInfo).

`private-key`
:   The decapsulation key. Omit it on services that only seal.

At startup Bulla checks each configured key pair with a test encapsulate and decapsulate.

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
    keys: [ intake-kem ]
    signer: api-svc
  signers:
    api-svc: { sid: api-svc-2026, alg: ML-DSA-65, public-key: …, private-key: … }  # raw key, 32-byte seed
```

## How it works

Every wrap encapsulates against the public key, giving a shared secret and a KEM ciphertext.
The KEM ciphertext is stored in the slot (1088 bytes for ML-KEM-768, 1568 for
ML-KEM-1024), and the key-wrapping key is derived from the shared secret with HKDF-SHA256.
The `alg` id names the whole suite: ML-KEM, that derivation and the key-layer wrap. An
ML-KEM-768 slot adds about 1.2 KB to the header.

## Moving existing data onto ML-KEM

Rewrapping signed data onto an ML-KEM key is an ordinary [rewrap](../operations.md#rewrap).
Rewrapping **unsigned** legacy data onto a key that requires signatures is refused, because
it would be unopenable; use [`migrate`](../operations.md#migrate), an operator-run step that
attests the data's provenance and rewraps it in one go.

## Not in v1

Hybrid KEMs (X-Wing) are reserved but not in v1.
