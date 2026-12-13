# Bulla: the writer signature covers the body (footer signature)

Status: approved by James, 2026-12-13. This amends `2026-12-12-bulla-design.md`
(§6.2, §6.4, §9, inv. 4 and inv. 6, and "Accepted limits") before 0.1.0 freezes the format.

## Why

Today the writer signature covers the header's signed fields, including `commit`, but not
the body. Anyone who can open an envelope knows its DEK, so any reader, or any former reader,
can write a new body under the writer's signed header, and it opens as `Signed(writer)`.

Signatures exist for setups where writers and readers differ, such as the ML-KEM intake and
reader. There, "signed by the intake" has to mean that the intake wrote these bytes. OpenPGP,
CMS/S-MIME, nested JWS-in-JWE and the AWS Encryption SDK (with its footer signature) all sign
the content. Nobody ships a signature that a recipient can re-body. After 0.1.0 a fix would
need a format version that readers support forever, so the fix goes in now.

The external review rated this P0, and Fable's design review recommended changing it now.
James approved the change on 2026-12-13.

## Goals and non-goals

**Goals**
- A DEK holder who changes any body byte makes the envelope fail to open as signed.
- `rewrap` stays header-only.
- An unknown or forbidden signer is still refused before any backend call.

**Non-goals**
- Stopping a reader from *forwarding* the writer's exact content onto another configured key.
  This stays an accepted limit, as in CMS and OpenPGP; the mitigation is a tenant entry in
  the context.
- Replay and rollback, which stay as documented.

**Anti-goals**
- A clear (unencrypted) signature. It would bring back the offline context-guessing oracle
  (§9, "Sign-then-encrypt").
- A second signature in the header.

## Approaches

| Approach | Trade-off | Verdict |
|---|---|---|
| **A. Footer signature over a hash of every frame's ciphertext** (AWS Encryption SDK) | Single pass; the signature is checked at EOF, which streaming already requires for truncation | **Chosen** |
| B. Hash only the frame tags | Zero insider security: a DEK holder knows the GHASH and Poly1305 keys, and both MACs are linear, so all but about one block of a frame can be changed while its tag is kept | Rejected (Fable) |
| C. Body hash signed in the header | Needs two passes or buffering, which breaks single-pass `sealing()` | Rejected |
| D. Per-frame signatures | Kilobytes of ML-DSA per frame | Rejected |
| E. Keep it and document it | Leaves "signed" meaning less than every comparable format | Rejected by James |

## The construction

The format is unreleased, so `headerVersion` and `dataVersion` stay 1 and are redefined. All
vectors and the Python decoder are regenerated.

**Header signature section** (still covered by `hdrMac`):

```
signature section
  present        u8        0 or 1
  if 1:  sigAlg       str8
         sid          str8
         sigSalt      32 bytes
         encSigLength u16      = sigPlainLength + 16; known before the first frame is written
```

`encSig` leaves the header. The allowlist checks `encSigLength` against the configured
scheme's limit, at the same point it checks `encSig` today.

**Trailer** (the signed form only): `encSig` comes right after the final frame, as the last
`encSigLength` bytes of the body, in both the attached and detached forms.

```
sigPlain = u16 sigLength ‖ sig ‖ zero padding up to maxSignatureLength
          (sigPlainLength = 2 + maxSignatureLength; the reader refuses non-zero padding or
           sigLength > maxSignatureLength)
encSig   = AES-256-GCM(sigKey, sigNonce, sigPlain, aad = label(sig1/enc) ‖ str8(sigAlg) ‖ str8(sid))
```

`sigKey`, `sigNonce` and `sigSalt` are derived exactly as today. Padding to the maximum makes
the length fixed per scheme, so a streaming writer knows it up front. ML-DSA signatures are
already fixed-length, so ML-DSA pays only the 2-byte length prefix.

**Signed input:**

```
bodyHash = SHA-256(label(sig1/body) ‖ frame_0 ‖ frame_1 ‖ … ‖ frame_last)
           (each frame exactly as stored: ciphertext ‖ tag, in order)
sigInput = label(sig1) ‖ str8(deployment) ‖ str8(sigAlg) ‖ str8(sid)
         ‖ u8 dataVersion ‖ str8(enc) ‖ u32 frameSize ‖ noncePrefix ‖ commit
         ‖ bytes16(ctxBytes) ‖ bodyHash
```

- The hash covers the ciphertexts, not just the tags (approach B).
- `commit` stays signed. `commit`, `noncePrefix` and the ciphertext together fix the
  plaintext.
- The frame count and the final flag need no field of their own. `frameSize` is signed and
  the exact body bytes are hashed, so every boundary is fixed.
- The hash is plain SHA-256. A key derived from the DEK adds nothing against a DEK holder.
  What the construction needs is second-preimage resistance.
- The key slots stay unsigned, so `rewrap` works.

## Open order

1. Parse with limits.
2. Allowlist, including `encSigLength`.
3. Select a slot.
4. `recoverKwk`.
5. Unwrap the DEK.
6. Verify `hdrMac`.
7. Check `commit`.
8. Frames: each frame is verified and fed into `bodyHash`.
9. At EOF, decrypt `encSig`, verify the signature over `sigInput`, and apply signature
   policy.

**Streaming.** `opening()` holds back `encSigLength` bytes so it can find the trailer, and
releases the final frame's plaintext only after the signature verifies. So a single-frame
value is fully verified before any byte is released.

**Accepted regression.** Under a key that requires signatures, a holder of only the public
key, with no signing key, used to be refused before the first frame. Now their frames, except
the last, can be released before the refusal. The streaming contract ("do not act before EOF")
already covers this. One-shot `open` and `openVerified` are unaffected.

## Operations

- **`rewrap`**: header-only. It checks that the signer is allowed and carries the signature
  bytes over unchanged. It cannot verify the signature without the body; `Verify.BODY` does.
  This launders nothing, because the signature is carried, not recreated.
- **`resign`** and **`recontext`**: they read the body, verify the old signature over the
  real `bodyHash`, and then re-sign. A forged body is refused.
- **`reencrypt`**: it already opens the envelope fully, and now also refuses a body that fails
  the signature.
- **`attest`** and **`migrate`** (owner ruling after the Task 29 review): before they replace an
  existing signature they verify it over the real body, when its signer (`sid`) is configured
  and neither the signer nor its algorithm is forbidden. A body that fails, such as a reader's
  re-bodied forgery under a trusted writer's header, is refused with the generic failure, so
  neither launders it. A signature from a signer that is unknown here or forbidden (a retired
  signer, the signer-compromise recovery path) is dropped unread, as before: the operator
  vouches for those envelopes unchecked. An unsigned envelope is signed as it is.

## Tests (each must fail on today's code where that applies)

1. **Reader forgery:** a DEK holder re-seals a different body under the same header, with a
   recomputed `hdrMac`. It is refused.
2. **Tag-preserving forgery:** ciphertext blocks are changed while every GCM and Poly1305 tag
   is kept. It is refused.
3. **Trailer tampering:** truncate, extend, change `encSigLength`, swap trailers between
   envelopes, shift the boundary between frames and trailer, or use non-zero padding. Each
   gives the generic failure.
4. **Recipient substitution:**
   - The writer's exact content forwarded onto another configured key opens as `Signed`,
     which pins the accepted limit.
   - Any body change fails.
   - A tenant entry in the context stops the forwarding.
5. **Rewrap:** the signature still verifies afterwards, and `Verify.BODY` catches a forged
   body.
6. **Streaming:** no final-frame byte and no EOF before the signature verifies. A forger who
   holds only the public key never reaches EOF.
7. **Re-signing:** `resign`, `recontext` and `reencrypt` each refuse a forged body.
8. **Vectors and the Python decoder:** regenerated. Python verifies independently and agrees
   byte for byte.

## Doc corrections (ride along)

These statements are wrong today:
- `docs/security.md` "Former readers", and spec §9: "can't produce an envelope that opens".
- "proves which writer sealed it" and "the signature pins the data": spec §9,
  `docs/concepts/signatures.md`, `docs/faq.md`, `docs/spring-boot.md`.
- "opens only what the intake signed": `docs/examples.md`, `docs/spring-boot.md`,
  `examples/pq-intake/README.md`, `README.md`.
- "no automation launders data": `docs/security.md`.
- The `Writer` and `Opened` Javadoc ("who wrote", "verified writer").

After the change, each of these is restated accurately for the new guarantee:
- The compromised-reader limit shrinks to forwarding and replay.
- The streaming limit names the signature.
- `docs/operations.md` "no byte is released from an unauthentic envelope" is qualified.

## Left to the builder

- Internal type and method names.
- How the trailer is buffered in `FramingInputStream` and `FrameOpener`.
- Test structure.
- Extending the attached and detached container lengths in §6.1 to carry the trailer, as
  long as the structural checks stay exact.
