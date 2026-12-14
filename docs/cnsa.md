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
    keys: [ main ]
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
      sid: api-svc-2026
      alg: ML-DSA-87
      public-key: ${API_SVC_PUBLIC_KEY}
      private-key: ${API_SVC_PRIVATE_KEY}
  allow:
    ciphers: [ AES-256-GCM-SHA384 ]     # exactly this cipher; nothing else opens or seals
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
            new SignerConfig(
                "api-svc",
                "api-svc-2026",
                SignatureSchemes.ML_DSA_87,
                base64.decode(System.getenv("API_SVC_PUBLIC_KEY")),
                Optional.of(base64.decode(System.getenv("API_SVC_PRIVATE_KEY")))))
        .sealKeys("main")
        .sealSigner("api-svc")
        .build();
```

Generate the keys as in [ML-KEM](backends/ml-kem.md#generating-keys), using `ML-KEM-1024` and
`ML-DSA-87`.

## Moving existing data onto the profile

Existing envelopes keep opening as long as their cipher is allowed. While data still uses
another cipher, list it too, for example
`allow.ciphers: [ AES-256-GCM-SHA384, AES-256-GCM-SHA256 ]`, and drop it once `reencrypt` has
moved everything. Move them when you choose:

- **Slots:** `rewrap` replaces the slots with ones for the current `seal.keys`, so data
  protected by a SHA-256 slot moves onto `ML-KEM-1024-SHA384` without touching the data.
- **Data:** the data cipher is part of the data, so only `reencrypt` moves it onto
  `AES-256-GCM-SHA384`. A signed envelope is re-signed, so the service needs a `seal.signer`.

Opened envelopes report themselves [stale](concepts/key-rotation.md#stale-data) until they
match. The profile is complete for an envelope only when its cipher, slots and signature are
all on it.

## KMS keys

There is no SHA-384 AWS KMS suite yet, so a KMS slot cannot be part of this profile.
`AWS-KMS-SHA256` slots stay on SHA-256; keep the profile's data on ML-KEM keys until a
SHA-384 KMS suite is offered.
