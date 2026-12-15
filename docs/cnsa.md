# CNSA 2.0 Profile

The NSA's CNSA 2.0 suite asks for AES-256, SHA-384 or stronger, ML-KEM-1024 and ML-DSA-87.
Bulla's profile for it uses three ids, all built into `bulla-core`:

| Layer | Id |
|---|---|
| Data cipher | `AES-256-GCM-SHA384` |
| Key wrapper | `ML-KEM-1024-SHA384` |
| Signature | `ML-DSA-87` |

SHA-384 runs through both layers: the data cipher's key derivations, header MAC, key
commitment and signature body hash, and the slot's key derivation and binding. `commit` and
`hdrMac` are 48 bytes. `LOCAL-HKDF-SHA384` is the local-key counterpart, for development and
tests. These are new ids, not a new format version, and the same envelope format carries them.

The ids describe the algorithms Bulla uses, not a certification. Bulla has not been audited
or validated against any standard.

Key fingerprints and audit-log digests stay on SHA-256. They are outside the envelope format
and not part of the profile.

## Configuration

```yaml
bulla:
  deployment: prod
  seal:
    cipher: AES-256-GCM-SHA384
    keys:
      - main
    signer: api-svc
  keys:
    main:
      alg: ML-KEM-1024-SHA384
      kid: main-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}
      private-key: ${BULLA_KEM_PRIVATE_KEY}
      signatures: required
  signers:
    api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-87
          public-key: ${API_SVC_PUBLIC_KEY}
          private-key: ${API_SVC_PRIVATE_KEY}
  allow:
    ciphers:                            # exactly this cipher; nothing else opens or seals
      - AES-256-GCM-SHA384
```

[`allow.ciphers`](configuration.md#bullaallow) pins the profile's data cipher. Every other
cipher is refused, including any built-in a later release adds, so none can slip in on an
upgrade.

The same service with the builder:

```java
Base64.Decoder base64 = Base64.getDecoder();
Bulla bulla =
    Bulla.builder()
        .deployment("prod")
        .allowCipher(Ciphers.AES_256_GCM_SHA384)
        .sealCipher(Ciphers.AES_256_GCM_SHA384)
        .key(
            KeyConfig.mlKem(
                "main",
                KeyAlgs.ML_KEM_1024_SHA384,
                "main-kem-2026",
                System.getenv("BULLA_KEM_PUBLIC_KEY"),
                System.getenv("BULLA_KEM_PRIVATE_KEY")))
        .signer(
            Identity.of(
                "api-svc",
                IdentityKey.signing(
                    "api-svc-2026",
                    SignatureSchemes.ML_DSA_87,
                    base64.decode(System.getenv("API_SVC_PUBLIC_KEY")),
                    base64.decode(System.getenv("API_SVC_PRIVATE_KEY")))))
        .sealKeys("main")
        .sealSigner("api-svc")
        .build();
```

Generate the keys as in [ML-KEM](backends/ml-kem.md#generating-keys), using `ML-KEM-1024` and
`ML-DSA-87`. Either private key may instead stay in a key service, with `private-key-ref`: the
`ML-KEM-1024-SHA384` key in [AWS KMS](backends/aws-kms.md#post-quantum-keys-in-kms) or
[Cloud KMS](backends/gcp-kms.md#post-quantum-keys-in-cloud-kms), the `ML-DSA-87` signer there
or in [OpenBao Transit](backends/openbao.md#held-ml-dsa-signing-keys).

## Moving existing data onto the profile

Existing envelopes keep opening as long as their cipher is allowed. While data still uses
another cipher, list it too under `allow.ciphers` (here `AES-256-GCM-SHA256` beside
`AES-256-GCM-SHA384`), and drop it once a refresh sweep has moved everything:

```yaml
bulla:
  allow:
    ciphers:
      - AES-256-GCM-SHA384
      - AES-256-GCM-SHA256              # until the sweep is done
```

A refresh applies both moves below as needed, in one call:

- **Slots:** a [rewrap](operations.md#rewrap) replaces the slots with ones for the current `seal.keys`, so data
  protected by a SHA-256 slot moves onto `ML-KEM-1024-SHA384` without touching the data.
- **Data:** the data cipher is part of the data, so only a [re-encrypt](operations.md#re-encrypt)
  moves it onto `AES-256-GCM-SHA384`. A signed value is re-signed by the identity that wrote it,
  so the service must hold that identity's signing key; otherwise the cipher change is left
  with `OutsideIdentity`.

Opened envelopes report themselves [stale](concepts/key-rotation.md#stale-data) until they
match. The profile is complete for an envelope only when its cipher, slots and signature are
all on it.

## KMS keys

Each key service has a SHA-384 id, so a slot in a KMS, Key Vault, OpenBao or an HSM can be
part of the profile:

| Backend | Id |
|---|---|
| [AWS KMS](backends/aws-kms.md) | `AWS-KMS-AES-256-GCM-SHA384` |
| [Google Cloud KMS](backends/gcp-kms.md) | `GCP-KMS-AES-256-GCM-SHA384` |
| [Azure Key Vault](backends/azure-keyvault.md) | `AZURE-KV-AES-256-GCM-SHA384` |
| [OpenBao Transit](backends/openbao.md) | `OPENBAO-AES-256-GCM-SHA384` |
| [PKCS#11 (HSMs)](backends/pkcs11.md) | `PKCS11-SP800-108-HMAC-SHA384` |

Each calls its service exactly as its `-SHA256` sibling does, with the same kind of key: an
AES-256 key wrapping the key-wrapping key (for PKCS#11, an HMAC-SHA384 derivation). How the
service runs that cipher inside is the service's own, outside what the id can promise. Only
the suite hash is SHA-384. They are separate ids: a slot records its id, and is opened only by
a key configured under that id, so move `-SHA256` slots onto the profile with `rewrap`. There
are no SHA-384 ids for X-Wing, HQC or ChaCha20-Poly1305, which are not CNSA 2.0 algorithms.

A typical deployment seals with an ML-KEM-1024 key and a KMS key, so either can open:

```yaml
bulla:
  deployment: prod
  seal:
    cipher: AES-256-GCM-SHA384
    keys:
      - main
      - kms
    signer: api-svc
  keys:
    main:
      alg: ML-KEM-1024-SHA384
      kid: main-kem-2026
      public-key: ${BULLA_KEM_PUBLIC_KEY}
      private-key: ${BULLA_KEM_PRIVATE_KEY}
    kms:
      alg: AWS-KMS-AES-256-GCM-SHA384
      kid: arn:aws:kms:us-east-2:111122223333:key/1234abcd-12ab-34cd-56ef-1234567890ab
  signers:
    api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-87
          public-key: ${API_SVC_PUBLIC_KEY}
          private-key: ${API_SVC_PRIVATE_KEY}
  allow:
    ciphers:
      - AES-256-GCM-SHA384
```

`allow.ciphers` takes data ciphers only, and for a strict profile it is exactly
`[ AES-256-GCM-SHA384 ]`, as above. Key-wrapping ids are not allowlisted: only the configured
keys are ever used, so the profile's slots are exactly the keys you configure under its ids.
