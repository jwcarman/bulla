# Writer Signatures

An envelope can carry an optional **writer signature**: proof that a trusted writer sealed
this header and this body, for this context. It is the cylinder seal rolled across the clay.

## Why

With a KEM such as ML-KEM, anyone holding the **public** key can seal an envelope that opens
as genuine. That's the point of a public key, but it means a reader can't tell your service's
data from data someone else planted. A writer signature closes that gap. Elsewhere (local
keys, KMS keys) it is optional.

Signatures use ML-DSA (FIPS 204, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), the post-quantum
signature scheme in the JDK, or [SLH-DSA](#slh-dsa) from the `bulla-bouncycastle` module.
Other schemes plug in as `SignatureScheme` modules with signatures of up to 65517 bytes.

## What is signed

The signature covers the `deployment` name, the signature algorithm and signer id, the data
section (cipher, frame size, nonce prefix, key commitment), the [context](context.md), and a
hash of every encrypted frame of the body, exactly as stored, with the hash the cipher suite
names (SHA-256 or SHA-384, as its id says). Anyone who can open an
envelope knows its data key and could write a different body under it; because the body is
signed, any changed byte makes the envelope fail to open as signed. The key slots are not
signed.

The signature is checked after the last frame. It is stored at the end of the body, after the
final frame, so a writer can sign while it streams.

So:

- **Rewraps keep signatures valid.** Rewrap changes only key slots, and the body and the
  signature are carried over unchanged.
- `deployment` stops envelopes moving between environments (staging to production, say).
- The context is signed, so a re-context must be re-signed by a trusted signer on the
  service doing it.

## Sign-then-encrypt

The signature is stored **encrypted** under a key derived from the data key, as OpenPGP, CMS
and nested JWTs do. Otherwise anyone with a stored envelope and the signer's public key
(which is not secret) could test guesses of the context offline. Only data-key holders can
see or check the signature, which is everyone who can open the envelope, which is who the
signature policy is for.

The signature algorithm and signer id stay in the clear for key-less inventory and are
authenticated by the header MAC.

## Signature policy

Each key says whether envelopes opened through it must be signed:
`signatures: required | optional`. ML-KEM keys, and keys of any add-on wrapper that seals with
a public key, default to `required`; local and KMS keys to `optional`.

| Key setting | Unsigned | Valid trusted signature | Invalid, unknown or forbidden signer |
|---|---|---|---|
| `required` | refused | opens | refused |
| `optional` | opens | opens | refused |

Policy follows **the slot that opened the envelope**: if that slot's key requires
signatures, an unsigned envelope is refused, whatever other slots say. Because the header
MAC covers the signature section, stripping, adding or swapping a signature by anyone who
does not hold the data key is detected, even under `optional`. Anyone who can open the
envelope holds the data key and can strip the signature and recompute the MAC, so under
`optional` an application that cares who wrote a value must check `Opened.writer()` itself.

Opening an envelope reports its writer as either signed (with the identity, the signer id and
the algorithm) or unsigned.

## Signers

```yaml
bulla:
  deployment: prod
  seal:
    signer: api-svc
  signers:                                # identities this service signs as
    api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
          private-key: ${BULLA_SIGNER_PRIVATE_KEY}  # secret: this key signs
  verifiers:                              # identities whose signatures this service accepts
    pricing-svc:
      keys:
        - sid: pricing-svc-2026
          alg: ML-DSA-65
          public-key: ${PRICING_SVC_PUBLIC_KEY}     # not secret
```

A signer is an **identity**: a name and a list of keys. Exactly one key of a signer has a
private key and signs; its other keys are earlier keys, public keys only, whose values are
reported stale and re-signed with the signing key, so a value keeps its writer. A verifier
is an identity whose values this service only accepts, never re-signs. To rotate a signing
key, add the new key to the identity (with the private key) and keep the old one, public key
only: see [the configuration reference](../configuration.md#bullasignersname-and-bullaverifiersname).

Like a key's `kid`, a key's `sid` is explicit and permanent, and belongs to one identity.
In place of `private-key`, `private-key-ref` names a signing key held outside the process,
such as an [AWS KMS ML-DSA key](../backends/aws-kms.md#post-quantum-keys-in-kms), an
[OpenBao Transit one](../backends/openbao.md#held-ml-dsa-signing-keys) or a
[Cloud KMS SLH-DSA key](../backends/gcp-kms.md#slh-dsa); its signatures are the ordinary ones of
its scheme, so readers still need only the public key.
A reader only needs the public key. Keys are base64: for ML-DSA, the raw public key and the
32-byte private seed. A reader verifies with the scheme its configuration names for the
`sid`, never the one the envelope names, so a public-key holder can't claim a weaker
scheme.

A reader that never seals runs [open-only](../configuration.md#open-only-services): it
lists its writers under `verifiers`, public keys only, and has no signers and no
`seal.signer`, so it opens only what its trusted writers signed, and can't sign anything
itself:

```yaml
bulla:
  deployment: prod
  open-only: true                         # no seal settings, no signers
  verifiers:
    api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
```

## SLH-DSA

SLH-DSA (FIPS 205) is hash-based: its security rests only on its hash function, so it is
the most conservative post-quantum choice. The price is large signatures and slow signing.
ML-DSA-65 remains the usual choice; pick SLH-DSA when you want a signature that does not
depend on lattices.

Add the [`bulla-bouncycastle`](../bouncycastle.md) module; nothing else changes until a signer
names one of its ids.

| `alg` | Signature (bytes) | Public / private key (bytes) |
|---|---|---|
| `SLH-DSA-SHA2-128s`, `SLH-DSA-SHAKE-128s` | 7,856 | 32 / 64 |
| `SLH-DSA-SHA2-128f`, `SLH-DSA-SHAKE-128f` | 17,088 | 32 / 64 |
| `SLH-DSA-SHA2-192s`, `SLH-DSA-SHAKE-192s` | 16,224 | 48 / 96 |
| `SLH-DSA-SHA2-192f`, `SLH-DSA-SHAKE-192f` | 35,664 | 48 / 96 |
| `SLH-DSA-SHA2-256s`, `SLH-DSA-SHAKE-256s` | 29,792 | 64 / 128 |
| `SLH-DSA-SHA2-256f`, `SLH-DSA-SHAKE-256f` | 49,856 | 64 / 128 |

The `s` sets have smaller signatures and slower signing; the `f` sets sign faster with larger
signatures. Every signed envelope carries the full signature length, padded. Signing is pure
SLH-DSA with the empty context, hedged with fresh randomness. Keys are base64 in FIPS 205's
raw encodings: the public key `PK.seed || PK.root` and the private key
`SK.seed || SK.prf || PK.seed || PK.root`.

## Operations that touch signatures

- [`rewrap`](../operations.md#rewrap) keeps an existing signature. It usually reads no
  body, so it checks that the signer is trusted but carries the signature over without
  verifying it; with `RewrapOption.VERIFY_BODY` it verifies it too, and it always does when
  the opening key requires signatures and a sealing key does not. Rewrapping an
  **unsigned** envelope onto a key that requires signatures is refused.
- A [`recontext`](../operations.md#recontext) re-signs a signed envelope over the new
  context with the signing key of the identity that wrote it, and is refused when that
  writer is not one of this service's signer identities. It reads the body and first
  verifies the existing signature, so a changed body is refused.
- [`reencrypt`](../operations.md#reencrypt) re-signs with the writer identity's signing
  key, but only if the existing signature verified under a trusted signer. A signed envelope
  is refused when its writer is not one of this service's signer identities, and an unsigned
  one is refused onto a key that requires signatures.
- [`resign`](../operations.md#resign) is for planned signer or algorithm rotation: it moves a
  value signed by an earlier key of a signer identity onto that identity's signing key. It
  re-signs only an envelope whose existing signature verifies under a trusted,
  non-forbidden signer, over the body as stored, and refuses an unsigned one.
- [`attest`](../operations.md#attest) signs unsigned data whose provenance you have
  established some other way. It checks everything an open does except signature policy,
  every frame included, and logs an audit record on `org.jwcarman.bulla.audit` naming the
  signer, the reason and digests of the input and output headers. It signs anything that is
  MAC-valid under the context, so the reason and that record are the only control.

Bulla never signs or attests data it has not authenticated, and no library automation ever
attests.

## Limits

A reader can't change what a writer signed, but it can forward the writer's exact envelope
onto another key it is configured with, and replay an older genuine envelope. A stream
releases every frame but the last before the signature is checked. See
[accepted limits](../security.md#accepted-limits).
