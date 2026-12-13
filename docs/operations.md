# Operations

Beyond seal and open, Bulla has six operations for changing how stored data is protected.
Each takes an envelope and the context it was sealed under, and returns a new envelope to
store in place of the old one.

!!! note "Coming with v1"
    The calls below are the API shape from the design (spec §10). Overloads, option types
    and the exact return types are documented when v1 ships.

```java
byte[]  env    = bulla.seal(bytes, ctx);
Opened  opened = bulla.open(env, ctx);             // fully verified before returning
byte[]  moved  = bulla.rewrap(env, ctx);            // onto the current key; data untouched
byte[]  moved2 = bulla.rewrap(env, oldCtx, newCtx); // re-context; re-sign if signed
byte[]  fresh  = bulla.reencrypt(env, ctx);         // stale cipher; new DEK and KWK
byte[]  signed = bulla.resign(env, ctx);
byte[]  att    = bulla.attest(env, ctx, reason);    // deliberate only
byte[]  mig    = bulla.migrate(env, ctx, key, reason); // operator-run migration
Header  h      = Envelope.header(env);              // no keys; advisory view
```

| Operation | Use it to | Data re-encrypted? | Reads the body? |
|---|---|---|---|
| [`rewrap`](#rewrap) | Move to the current keys | No | No (optional) |
| [re-context](#re-context) | Change the context | No | No |
| [`reencrypt`](#reencrypt) | Change the data cipher | Yes | Yes |
| [`resign`](#resign) | Rotate the signer | No | No |
| [`attest`](#attest) | Sign unsigned data | No | Yes |
| [`migrate`](#migrate) | `attest` + `rewrap` | No | Yes |

## Seal and open

`seal` and `open` work on in-memory bytes. `open` verifies everything (header, context, key
commitment, signature policy and every frame) before it returns anything.

```java
byte[] envelope = bulla.seal(bytes, ctx);
Opened opened   = bulla.open(envelope, ctx);
```

### Streaming

`sealing` and `opening` wrap streams, for values of any size. Both streams hold the frame key
and **must be closed**, also when you stop early: closing writes the final frame (sealing),
wipes the key and closes the underlying stream. A stream that is abandoned without being
closed keeps the key in memory until it is garbage collected. Always use try-with-resources.

The streaming methods take over the stream you give them: it is closed when the returned
stream is closed, or at once if the call itself throws (a refused header, an unavailable key
service), so the idiom below never leaks a file handle.

```java
try (OutputStream out = bulla.sealing(Files.newOutputStream(path), ctx)) {
  value.transferTo(out);
}

try (InputStream in = bulla.opening(Files.newInputStream(path), ctx)) {
  in.transferTo(sink);                                          // see caveat
}

byte[] all = bulla.openVerified(source, ctx, maxBytes);         // buffer, verify, return
```

`sealing` makes every key service call before it returns, and writes nothing to the target
until the first frame is sealed. Its envelope is the same as `seal` would produce for the same
bytes. `opening` authenticates the header (context, key commitment and signature policy)
before it returns, so no byte is released from an unauthentic envelope; after that, each
frame is released once it authenticates.

!!! warning "Streaming caveat"
    `opening()` releases plaintext frame by frame, and truncation is only detected at the
    end of the stream: a stream cut at a frame boundary, or with bytes after the last frame,
    fails only on the read that reaches the end. Don't act on partial output. `openVerified`
    buffers, verifies and then returns: it is the default for anything that fits in memory.

`openVerified` stops reading as soon as the envelope is certainly larger than `maxBytes` and
throws `IllegalStateException`. Otherwise it reads up to the end of the envelope. It never
closes the source: you own it.

### Detached envelopes

The [detached form](concepts/envelopes.md#forms) keeps a small header (for a database row)
apart from the body (for an object store). Each part must belong to the other: a body from
another envelope fails the key commitment, and a body with another `dataVersion` is refused.

```java
Detached detached = bulla.sealDetached(bytes, ctx);
Opened opened     = bulla.openDetached(detached.header(), detached.body(), ctx);

try (DetachedSealing sealing = bulla.sealingDetached(objectStoreOut, ctx)) {
  rows.saveHeader(id, sealing.header());                        // ready before any body byte
  value.transferTo(sealing.body());
}

try (InputStream in = bulla.openingDetached(header, objectStoreIn, ctx)) {
  in.transferTo(sink);                                          // same caveat as opening()
}
```

### Text form

For channels that carry only text, `Envelope.toText` turns any container (attached envelope,
detached header or detached body) into `bulla1.` followed by unpadded base64url, and
`Envelope.fromText` turns it back. Decoding is strict: padding, whitespace, the standard
base64 alphabet and non-zero trailing bits are refused with the generic
`EnvelopeOpenException`.

```java
String text     = Envelope.toText(envelope);
byte[] envelope = Envelope.fromText(text);
```

## Rewrap

Moves an envelope onto the current [sealing keys](concepts/slots.md#sealing-keys) without
touching the data. Bulla unwraps the data key through a usable slot, then:

- produces a slot for every key in `seal.keys` (a fresh key-wrapping key per slot; slots
  already present for those keys are rewrapped too),
- drops slots for `decrypt-only` and forbidden keys,
- **keeps slots for keys not configured here** unchanged (they still wrap the same data key),
  unless told to drop foreign slots,
- recomputes the header MAC.

Rewrap authenticates the whole header (it unwraps the data key, verifies the header MAC
under the given context, checks the key commitment and verifies any signature) but doesn't
read the body, so a detached multi-gigabyte body is never read to change keys. The body is
still checked on every open; a rewrap variant that also reads and authenticates the body is
there for migrations that want proof before retiring a key.

Rewrap keeps an existing signature. Rewrapping an **unsigned** envelope onto a key that
requires signatures is refused: it would be unopenable, and signing it automatically would
launder it. Use [`attest`](#attest) or [`migrate`](#migrate).

## Re-context

`rewrap(env, oldCtx, newCtx)` changes the [context](concepts/context.md) an envelope is bound
to: for example after a record's id changes. It keeps every slot and only recomputes the
header MAC. A signed envelope is re-signed, because the context is signed; that needs a
trusted signer on the service doing it.

## Reencrypt

Changes the data layer: a new data key, new frames under the current cipher, new slots. Use
it when the **cipher** is stale; key changes never need it.

Because the data key changes, every slot is invalidated, including foreign slots this
service can't recreate. Reencrypt therefore **refuses** when foreign slots are present unless
told to drop them, so a disaster-recovery copy is never lost silently. (Writer-only ML-KEM
keys configured here *can* be recreated, since only the public key is needed.)

A signed envelope is re-signed by the current `seal.signer`, but only if its existing
signature verified under a trusted signer. The new signature names the re-encrypting
service, not the original writer. Reencrypting an unsigned envelope onto a key that requires
signatures is refused, as for rewrap. Reencrypt always fully opens the envelope first.

## Resign

Re-signs an envelope with the current signer, for **planned** signer or signature-algorithm
rotation. It only re-signs an envelope whose existing signature verifies under a trusted,
non-forbidden signer, after authenticating the header.

It cannot recover from a compromised signer: that would re-sign the attacker's forgeries
too. For that, see [attest](#attest).

## Attest

Signs a previously unsigned envelope (or one from a forbidden signer). It asserts provenance
that **you** established out of band, so it is never run by library automation and always
takes a reason.

Attest runs an *attest-open*: every check of a normal open (allowlist, unwrap, commitment,
every frame) except signature policy, which is the thing being replaced. It logs the signer,
`sid`, reason and a header digest, never content or context.

**Signer compromise:** forbid the signer (its envelopes stop opening), then attest the
envelopes whose provenance you can re-establish.

## Migrate

`attest` plus `rewrap` in one step, for moving unsigned legacy data onto a key that requires
signatures: the main post-quantum migration path (local or KMS keys onto ML-KEM).

It may be run in bulk, but only by an operator-invoked tool that records the reason. It is
never invoked by library automation, such as stale handling on read or an add-on module's
implicit paths.

## Reading a header without keys

`Envelope.header(env)` reads the header without any keys, for inventory: which cipher,
keys, key versions and signers protect what. It is an **advisory** view: it is authenticated
only when the envelope is opened, so anyone who can edit stored headers can mislead a
key-less scan. Bulla's own decisions always use values authenticated on open.
