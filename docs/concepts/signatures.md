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
- The context is signed, so moving a value to another context re-signs it, within the
  writer's own identity.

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
`optional` an application that cares who wrote a value must check `Opened.provenance()` itself.

Opening an envelope reports its writer as `Opened.provenance()`: `Provenance.Signed(identity,
sid, alg)` or `Provenance.Unsigned()`. It comes from the signature check every open already
does, so it costs nothing extra.

## Signers

```yaml
bulla:
  deployment: prod
  seal:
    signer: acme.api-svc
  signers:                                # identities this service signs as
    acme.api-svc:
      keys:
        - sid: api-svc-2026
          alg: ML-DSA-65
          public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
          private-key: ${BULLA_SIGNER_PRIVATE_KEY}  # secret: this key signs
  verifiers:                              # identities whose signatures this service accepts
    acme.pricing-svc:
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
only: see [Rotating a signing key](key-rotation.md#rotating-a-signing-key).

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
    acme.api-svc:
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

## Who writes a kind

A [kind](../guides/own-data.md) states who writes it, and that one declaration governs both
sides:

- `.writtenBy("acme.api-svc")`: the writer signs as that identity, and readers accept only it. An
  unsigned value, or one signed by any other trusted writer, authenticates in full and then
  throws `RejectedWriterException`, whose `provenance()` names the verified writer. A signature
  from a signer that isn't trusted at all is a `RefusedException`, like any forgery.
- `.unsigned()`: the writer never signs. Readers accept unsigned values as far as the opening key's
  policy allows, and still accept signed values from any trusted writer.
- Neither: the writer signs as `bulla.seal.signer`, if set, and readers accept any trusted writer.

Under `optional`, a kind's `writtenBy` is what makes a reader insist on a writer: the opening
key's policy alone would accept an unsigned value. See
[One writer, other readers](../guides/writer-and-readers.md).

## Operations that touch signatures

- A [rewrap](../operations.md#rewrap) keeps an existing signature: it covers the data, the
  context and the body, not the slots. An in-memory refresh verifies the signature over the
  body before it rewraps. A header refreshed without its body carries the signature over
  unverified (every reader still checks it on open), except that a signed value whose opening key
  requires signatures moves onto a sealing key that doesn't only through the in-memory `refresh`,
  which proves the signature first; every other form reports `NeedsInMemoryRefresh`. Rewrapping an **unsigned** value onto a key that requires signatures is never
  done (`UnsignedValue`).
- A [context move](../operations.md#context-move) re-signs a signed value over the new context,
  and a [re-encrypt](../operations.md#re-encrypt) re-signs its new body, both with the signing key
  of the identity that wrote it, after verifying the existing signature.
- A [re-sign](../operations.md#re-sign) is for planned signing-key or algorithm rotation: it
  moves a value signed by an earlier key of a signer identity onto that identity's signing key.
- Each of those re-signs **only within the writer's identity**: a value whose writer is not one
  of this service's signer identities is left with `OutsideIdentity`, and an unsigned value stays
  unsigned. Re-signing never changes who a value claims to be from.
- [`endorse`](../operations.md#endorse) signs a value as this sealer's identity whoever wrote it, for
  data whose provenance you have established some other way. It checks everything an open does
  except the kind's writer rule and signature policy, every frame included, and logs an audit
  record on `org.jwcarman.bulla.audit` naming the kind, the signer, the previous writer, the
  reason and digests of the input and output headers. It signs anything that is MAC-valid under
  the context, so the reason and that record are the only control.

Bulla never signs or endorses data it has not authenticated, and no library automation ever
endorses.

## Limits

A reader can't change what a writer signed, but it can forward the writer's exact envelope
onto another key it is configured with, and replay an older genuine envelope. A streamed open
hands each authenticated frame to your code before the signature is checked at the end, so if it
throws there, discard what your code produced. See
[accepted limits](../security.md#accepted-limits).
