# Writer Signatures

An envelope can carry an optional **writer signature**: proof of which trusted writer
sealed it. It is the cylinder seal rolled across the clay.

## Why

With a KEM such as ML-KEM, anyone holding the **public** key can seal an envelope that opens
as genuine. That's the point of a public key, but it means a reader can't tell your service's
data from data someone else planted. A writer signature closes that gap. Elsewhere (local
keys, KMS keys) it is optional.

Signatures use ML-DSA (FIPS 204, `ML-DSA-44`, `ML-DSA-65` or `ML-DSA-87`), the post-quantum
signature scheme in the JDK. Other schemes, such as SLH-DSA, plug in as `SignatureScheme`
modules with signatures of up to 65519 bytes.

## What is signed

The signature covers the `deployment` name, the signature algorithm and signer id, the data
section (cipher, frame size, nonce prefix, key commitment) and the [context](context.md).
The key commitment pins the data key and the frames are authenticated under it, so the
signature pins the data without covering the key layer.

So:

- **Rewraps keep signatures valid.** The data key never changes on rewrap.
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
MAC covers the signature section, stripping, adding or swapping a signature is detected
even under `optional`.

Opening an envelope reports its writer as either signed (with the signer id and algorithm)
or unsigned.

## Signers

```yaml
bulla:
  deployment: prod
  seal:
    signer: api-svc
  signers:
    api-svc:
      sid: api-svc-2026
      alg: ML-DSA-65
      public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
      private-key: ${BULLA_SIGNER_PRIVATE_KEY}  # secret; omit on services that only verify
```

Like a key's `kid`, a signer's `sid` is explicit and permanent; the entry name can change.
A reader only needs the public key. Keys are base64: for ML-DSA, the raw public key and the
32-byte private seed. A reader verifies with the scheme its configuration names for the
`sid`, never the one the envelope names, so a public-key holder can't claim a weaker
scheme.

A reader that never seals runs [open-only](../configuration.md#open-only-services): it
holds the signer's public key and no `seal.signer`, so it opens only what its trusted
writers signed, and can't sign anything itself:

```yaml
bulla:
  deployment: prod
  open-only: true                         # no seal settings, no signing key
  signers:
    api-svc:
      sid: api-svc-2026
      alg: ML-DSA-65
      public-key: ${BULLA_SIGNER_PUBLIC_KEY}    # not secret
```

## Operations that touch signatures

- [`rewrap`](../operations.md#rewrap) keeps an existing signature. Rewrapping an
  **unsigned** envelope onto a key that requires signatures is refused.
- A [`recontext`](../operations.md#recontext) re-signs a signed envelope over the new
  context with the current `seal.signer`, and is refused when there is none.
- [`reencrypt`](../operations.md#reencrypt) re-signs with the current signer, but only if
  the existing signature verified under a trusted signer. A signed envelope is refused when
  there is no `seal.signer`, and an unsigned one is refused onto a key that requires
  signatures.
- [`resign`](../operations.md#resign) is for planned signer or algorithm rotation. It
  re-signs only an envelope whose existing signature verifies under a trusted,
  non-forbidden signer, and refuses an unsigned one.
- [`attest`](../operations.md#attest) and [`migrate`](../operations.md#migrate) sign
  unsigned data whose provenance you have established some other way. They check
  everything an open does except signature policy, every frame included, and log an audit
  record on `org.jwcarman.bulla.audit` naming the signer, the reason and digests of the
  input and output headers. They sign anything that is MAC-valid under the context, so the
  reason and that record are the only control.

Bulla never signs, attests or rewraps data it has not authenticated, and no library
automation ever attests.

## Limits

Signatures stop outsiders and public-key holders, not a compromised reader. See
[accepted limits](../security.md#accepted-limits).
