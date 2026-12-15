# Bytes and Streams

Tools and services that seal files, blobs or streams, attached or detached, sometimes under a
context they build themselves. Everything here works on bytes: a raw kind, or a byte kind
(`Kind.ofBytes`, or any `Kind<R, byte[]>` whose codec is `ValueCodec.bytes()`).

## Raw kinds

`Kind.raw()` returns a `RawKind`, for bytes sealed under a context the caller builds: a CLI where
the user types the context, data sealed earlier with a hand-built context, tools that open
envelopes they didn't define. Its reference is the `Context` itself and its value is `byte[]`;
no purpose is added and no codec runs.

```java
static final RawKind FILES = Kind.raw().unsigned();

Context ctx = Context.of("purpose", "acme.upload", "file", fileId);
Envelope envelope = bulla.sealer(FILES).seal(ctx, bytes);
byte[] opened = bulla.opener(FILES).open(ctx, envelope).value();
```

- A raw kind has `.writtenBy`, `.unsigned` and `.previously(UnaryOperator<Context>)`, and no
  context methods, so nothing it offers can fail for being unsupported.
- Its sealer, opener and refresher are `Sealer<Context, byte[]>`, `Opener<Context, byte[]>` and
  `Refresher<Context>`, with the same rules as any kind's.
- It is labelled `raw` in errors, logs, metrics and the stale listener, and it is not entered in
  the purpose registry: it has no purpose, and its contexts are whatever the caller builds. A
  hand-built context that should not collide with a kind's can carry a `purpose` entry of its
  own, as above.

Prefer a `Kind` whenever the context can be derived from a reference: a raw kind leaves building
the context, the one thing that keeps a value bound to its record, to every call site.

## Streams

`bulla.streamSealer(kind)` and `bulla.streamOpener(kind)` offer the forms that don't fit a single
value in memory, for byte kinds and raw kinds only: streaming bypasses the codec, so any other
codec is refused at creation with a `ConfigurationException`. They follow the same writer rules
and refusals as a sealer and an opener. A value too large to hold in memory is therefore
declared as a byte kind from the start, with the application doing its own encoding around the
stream.

```java
static final Kind<UUID, byte[]> SCAN = Kind.ofBytes("acme.document-scan", UUID.class)
    .contextUuid("document", Function.identity())
    .writtenBy("acme.intake");

StreamSealer<UUID> scans = bulla.streamSealer(SCAN);
try (SealingStream out = scans.sealing(documentId, Files.newOutputStream(path))) {
  source.transferTo(out);
  out.finish();                                                 // only on success
}

StreamOpener<UUID> reader = bulla.streamOpener(SCAN);
try (OpeningStream in = reader.opening(documentId, Files.newInputStream(path))) {
  in.transferTo(sink);                                          // see the caveat below
  if (in.result() instanceof StreamResult.Finished(Provenance provenance, Staleness staleness, OpenedBy by)) {
    audit(provenance, by);
  }
}
```

### `finish()` completes a sealing stream

`sealing(ref, target)` returns a `SealingStream`, and **only its `finish()` completes the
envelope**: it writes the final frame and any writer signature, then closes the stream. Call it
once the whole value is written. Closing without `finish()` abandons the envelope: no final frame
and no signature are written, so if the value's source fails part-way (a dropped upload, a read
error), the exception leaves the try block before `finish()`, and what reached the target never
opens. It is never a valid envelope of the part that was read. A failed write, flush or
`finish()` abandons it the same way. Don't hand the stream to code that closes it when done, as
some serializers do: that abandons the envelope too. With a wrapper such as a `java.io.Writer`,
flush the wrapper, then call `finish()`.

`sealing` makes every key service call before it returns, and writes nothing to the target until
the first frame is sealed. Its envelope is the same as `seal` would produce for the same bytes,
apart from the random values.

### Read to the end before `result()`

`opening(ref, source)` returns an `OpeningStream`, an `InputStream` of the plaintext. It
authenticates the header (context, key commitment, the kind's writer rule and the signature
policy) before it returns, so no byte is released from an envelope whose header is unauthentic;
after that, each frame is released once it authenticates. The final frame, and the end of the
stream, are released only after the writer signature over the whole body verifies.

`result()` is `StreamResult.Unfinished()` until a read has returned `-1` (reading exactly the
expected length is not enough) and `StreamResult.Finished(provenance, staleness, openedBy)` after. A
stale value is reported to the stale listener at that moment, on the reading thread.

!!! warning "Streaming caveat"
    An opening stream releases plaintext frame by frame, and truncation, trailing bytes and the
    writer signature are only checked at the end of the stream: they fail with
    `RefusedException` on the read that reaches the end. Don't act on partial output.
    `openVerified(ref, source, maxBytes)` reads everything, verifies it and then returns an
    `Opened<byte[]>`: it is the default for anything that fits in memory. It throws
    `IllegalStateException` as soon as the value is certainly larger than `maxBytes`, and never
    closes the source.

Both streams hold the frame key and **must be closed**, also when you stop early: closing wipes
the key and closes the underlying stream. The streaming methods take over the stream you give
them: it is closed when the returned stream is closed, or at once if the call itself throws (a
refused header, an unavailable key service), so try-with-resources never leaks a file handle.

## Detached envelopes

The [detached form](../concepts/envelopes.md#forms) keeps a small header (for a database row)
apart from the body (for an object store). Each part must belong to the other: a body from
another envelope fails the key commitment.

```java
DetachedEnvelope detached = scans.sealDetached(documentId, bytes);
rows.saveHeader(documentId, detached.header().text());
objects.put(documentId, detached.body());

Opened<byte[]> opened = reader.openDetached(documentId, detached);

try (DetachedSealing sealing = scans.sealingDetached(documentId, objectStoreOut)) {
  rows.saveHeader(documentId, sealing.header().text());         // the header is ready at once
  source.transferTo(sealing.body());
  sealing.body().finish();                                      // only on success
}

try (OpeningStream in = reader.openingDetached(documentId, header, objectStoreIn)) {
  in.transferTo(sink);                                          // same caveat as opening()
}
```

A detached body is plain bytes and has no text form.

### Refreshing a detached header

`refresher.refreshHeader(ref, header, options...)` and
`refreshHeader(ref, header, body, options...)` return `Refreshed<DetachedHeader>`, with the same
outcomes and [options](keeping-values-current.md#options) as `refresh`.

- **Without the body,** only fixes confined to the header apply: rewraps, and moving an unsigned
  value off a previous context. A multi-gigabyte body is never read to change keys. A rewrap
  that must verify the signature first (a signed value whose opening key requires signatures,
  moving onto a sealing key that doesn't) is left with `BodyRequired()`: pass the body. Without
  the body the writer can't be verified, so the kind's writer rule isn't checked and the result
  is never `Rejected`: the rewrap carries the existing signature over unchanged and unverified,
  and every reader still checks it on open.
- **With the body,** the body and signature are verified first (the body is read to its end but
  never closed), so every rewrap applies and `Rejected` is reported as for attached values.
- **Fixes that change the body** (a cipher change, a re-sign, a context move of a signed value)
  need a new body, which a header refresh never writes, so they are left with `NeedsReseal()`. A
  signed value read under a previous context is rewrapped under the context it authenticated
  with, and reports `Remaining(CONTEXT, NeedsReseal())`. Fix these by opening and sealing the
  value again:

```java
Opened<byte[]> opened = reader.openDetached(documentId, new DetachedEnvelope(header, body));
DetachedEnvelope fresh = scans.sealDetached(documentId, opened.value());
```

## Text form

`Envelope` and `DetachedHeader` are immutable values you store. `text()` gives `bulla1.` followed
by unpadded base64url, for text columns, JSON and caches; `bytes()` gives the raw bytes, for
binary columns, files and queues. `Envelope.fromText` and `Envelope.fromBytes` (and the same on
`DetachedHeader`) rebuild them, parsing the header eagerly. Decoding is strict: padding,
whitespace, the standard base64 alphabet, non-zero trailing bits, a header of the other form and
anything malformed are refused with the generic `RefusedException`; `null` is a
`NullPointerException`. Equality is by content, and `toString` never prints the envelope.

```java
String text       = envelope.text();
Envelope envelope = Envelope.fromText(text);        // or Envelope.fromBytes(bytes)
String headerText = detached.header().text();       // a DetachedHeader, the same shape
```

`header()` on either gives the key-less [`Header`](../operations.md#reading-a-header-without-keys).
