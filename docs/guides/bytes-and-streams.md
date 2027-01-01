# Bytes and Streams

Tools and services that seal files, blobs or streams, store a header apart from its body, or
build their context themselves. Everything here works on bytes: a raw kind, or a byte kind
(`ByteKind`, which `Kind.ofBytes` returns).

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
- Its sealer, opener and refresher are `ByteSealer<Context>`, `ByteOpener<Context>` and
  `Refresher<Context>`, with the same rules as any kind's; the byte sealer and opener also
  stream.
- It is labelled `raw` in errors, logs, metrics and the stale listener, and it is not entered in
  the purpose registry: it has no purpose, and its contexts are whatever the caller builds. A
  hand-built context that should not collide with a kind's can carry a `purpose` entry of its
  own, as above.

Prefer a `Kind` whenever the context can be derived from a reference: a raw kind leaves building
the context, the one thing that keeps a value bound to its record, to every call site.

## Streams

A value too large for memory goes through the same four verbs. The arguments choose the size:
an `Envelope` means in memory, streams mean streamed. A streamed method returns the `Header`
where the in-memory form returns an `Envelope`, because the body is already in your stream.

| In memory | Streamed |
|---|---|
| `Envelope seal(ref, value)` | `Header seal(ref, out, body -> ...)` |
| `Opened<V> open(ref, envelope)` | `Opened<T> open(ref, in, body -> ...)` |
| `RefreshOutcome<Envelope> refresh(ref, envelope, options...)` | `RefreshOutcome<Header> refresh(ref, in, out, options...)` |
| `Envelope endorse(ref, envelope, reason)` | `Header endorse(ref, in, out, reason)` |

Streamed `seal` and `open` exist only where the value is raw bytes, because streaming bypasses
the codec. `Kind.ofBytes` returns a `ByteKind<R>` (a `Kind<R, byte[]>` whose builders all return
`ByteKind`), and `bulla.sealer` and `bulla.opener` give it a `ByteSealer<R>` and a
`ByteOpener<R>`: a `Sealer<R, byte[]>` and an `Opener<R, byte[]>` that add streamed `seal`,
`sealBody`, `open` and `openBody`. A raw kind gets the same pair. Streaming any other kind,
including `Kind.of(purpose, type, codec)` with a `byte[]` codec of your own, doesn't compile.
Declare a value too large for memory as a byte kind from the start, and do your own encoding
around the stream. Streamed `refresh` and `endorse` never call the codec, so they work on every
refresher and sealer.

```java
static final ByteKind<UUID> SCAN =
    Kind.ofBytes("acme.document-scan", UUID.class)
        .contextUuid("document", Function.identity())
        .writtenBy("acme.intake");

ByteSealer<UUID> sealer = bulla.sealer(SCAN);
ByteOpener<UUID> opener = bulla.opener(SCAN);

try (OutputStream out = Files.newOutputStream(sealed)) {
  Header header = sealer.seal(documentId, out, body -> Files.copy(scan, body));
}

try (InputStream in = Files.newInputStream(sealed);
    OutputStream out = Files.newOutputStream(restored)) {
  Opened<Long> opened = opener.open(documentId, in, body -> body.transferTo(out));
}
```

Every streamed method declares `IOException` and passes plain I/O failures through untouched;
Bulla's own failures are the same `BullaException`s as in memory. No streamed method closes a
stream you pass it.

### Sealing

The lambda (a `BodyWriter`) writes the plaintext to `body`. Every key service call happens
before it runs, nothing reaches `out` until the first frame is sealed, and the envelope is
finished (its final frame, then the signature) only once the lambda returns. If the lambda
throws, its exception propagates and the envelope is never finished: what reached `out` never
opens, and is never a valid envelope of the part that was written. Closing `body` is allowed
and does nothing; `out` is flushed, never closed.

### Opening

The lambda (a `BodyReader<T>`) reads the plaintext from `body`, and what it returns becomes
`Opened.value()`. Return what you computed, or the byte count: `body -> body.transferTo(out)`
gives an `Opened<Long>`. It must not return `null`.

**Open checks everything before it returns.** The header is authenticated (context, key
commitment, signature policy) before the lambda is called, and each frame before the lambda sees
it. If the lambda returns without reading to the end, Bulla reads and discards the rest, then
checks the end of the body and the signature. So if `open` returns, the whole envelope checked
out, whatever the lambda read. A truncated body, bytes after the end and a signature that fails
are all `RefusedException`. A writer the kind doesn't accept is known from the header, so the
lambda never runs: the body is verified to its end, then `RejectedWriterException` names the
writer. A stale value is reported to the stale listener only once everything has verified.

### A failure at the end means discard the output

The signature, which says who wrote a value, can only be checked at the end of the body. So some
streamed calls can throw after output was written:

- **Streamed `open` and `openBody`:** a truncated body or a signature that fails throws
  `RefusedException` after the lambda ran, so discard what it wrote or computed. A writer the
  kind doesn't accept is known from the header, so the lambda is never called:
  `RejectedWriterException` comes with nothing handed out.
- **Streamed `refresh` and `refreshBody`:** `RefusedException` or `RejectedWriterException` can
  come after the new envelope or body was partly written to `out` (only when a fix applied;
  nothing is written for `Current` or `Blocked`).
- **Streamed `endorse`:** `RefusedException`, when an existing signature from a trusted signer
  fails, can come after the new envelope was partly written. Endorse never applies the writer
  rule, so it never throws `RejectedWriterException`.

**When a streamed method throws, discard what it, or your lambda, wrote.** Write to a temporary
file or object, and move it into place only when the call returns.

### A small value from a stream

Nothing in Bulla takes a stream and then loads it all into memory. A small value that arrives as
a stream is `Envelope.fromBytes(in.readAllBytes())`, opened in memory; anything large, or of
unknown size, goes through the streamed forms.

## A header stored apart from its body

The large-object case: the small header in a database row, the body in object storage. Changing
keys then rewrites only the header, and the body is never read to do it.

```java
try (OutputStream bodyOut = objects.create(documentId)) {
  Header header = sealer.sealBody(documentId, bodyOut, body -> Files.copy(scan, body));
  rows.saveHeader(documentId, header.text());
}

Header stored = Header.fromText(rows.header(documentId));
try (InputStream bodyIn = objects.read(documentId)) {
  Opened<Long> opened = opener.openBody(documentId, stored, bodyIn, body -> body.transferTo(sink));
}
```

| Method | Does |
|---|---|
| `sealer.sealBody(ref, bodyOut, body -> ...)` | writes only the body to `bodyOut` and returns the header to store |
| `opener.openBody(ref, header, bodyIn, body -> ...)` | opens a stored header with its body |
| `refresher.refreshHeader(ref, header, options...)` | refreshes the header without reading the body |
| `refresher.refreshBody(ref, header, bodyIn, bodyOut, options...)` | refreshes both, writing a new body to `bodyOut` |

The body written is what `Body.bytes()` gives, so `Envelope.of(header, Body.fromBytes(bytes))`
is the same envelope a whole-envelope `seal` would have written, and opens in memory too.
`envelope.header()` and `envelope.body()` split one the other way. A body must belong to its
header: one sealed for another envelope fails to decrypt and is refused.

### Signing a stored body yourself

To sign or MAC a body in your own application, cover three parts: your identity for the record,
the header's `dataSection()` and the body's bytes. Put each part's length in front of it:

```java
byte[] recordId = ("scans/" + documentId).getBytes(StandardCharsets.UTF_8);
for (byte[] part : List.of(recordId, header.dataSection(), body.bytes())) {
  mac.update(ByteBuffer.allocate(4).putInt(part.length).array());
  mac.update(part);
}
```

`dataSection()` is the part of the header that says how the body is encrypted, including the key
commitment. A rewrap or `refreshHeader` never changes it, so the signature stays valid while keys
rotate. Encrypting the value again changes it and the body, so sign again then.

Don't cover the body alone: whoever seals a value can make one body open as different plaintexts
under different headers (see [Accepted limits](../security.md#accepted-limits)). If a Bulla writer
signature is enough, use that instead: see [Signatures](../concepts/signatures.md).

### Looking at the header first

A proxy or gateway can read the header off a whole-envelope stream without any key, decide
whether to go on, then open the rest of the same stream:

```java
Header header = Header.fromStream(in);   // a claim: decide whether to continue
Opened<Long> opened = opener.openBody(ref, header, in, body -> body.transferTo(out));
```

`Header.fromStream` reads only the header (at most 512 KiB, the largest the format allows) and
leaves a whole-envelope stream positioned at its body; it also reads a stream that holds only a
stored header. Everything the header says is a claim until the envelope is opened: see
[Reading a header without keys](../operations.md#reading-a-header-without-keys).

### Refreshing a header stored apart

`refreshHeader` and `refreshBody` return `RefreshOutcome<Header>`, with the same
[outcomes](keeping-values-current.md#the-outcome) and [options](keeping-values-current.md#options)
as `refresh`. A `Replaced` holds the new header.

- **`refreshHeader`, without the body,** applies only the fixes confined to the header: a rewrap
  onto the current sealing keys, and moving an unsigned value off a previous context. A
  multi-gigabyte body is never read to change keys. Without the body the writer can't be
  verified, so the kind's writer rule isn't checked and it never throws
  `RejectedWriterException`; the rewrap carries the existing signature over unchanged and
  unverified, and every reader still checks it on open. A fix that changes the body (a cipher
  change, a re-sign, moving a signed value to the kind's context) is left with `NeedsBody()`.
- **`refreshBody`, with the body,** applies every fix the streamed `refresh` applies and writes
  the new body to `bodyOut`, only for `Replaced`; store the new header with the new body. Nothing
  is written for `Current` or `Blocked`.
- **The one move neither makes:** a signed value whose opening key requires signatures, moving
  onto a sealing key that accepts unsigned values. Its signature must be proven before the slots
  move, or a forger could strip it, and a streamed refresh writes the header before it reaches
  the signature. Both report it as `NeedsInMemoryRefresh()`; only the in-memory
  `refresh(ref, Envelope.of(header, body))` makes it. The streamed whole-envelope `refresh`
  reports it the same way.

```java
Header header = Header.fromText(row.header());
if (refresher.refreshHeader(ref, header)
    instanceof RefreshOutcome.Replaced<Header>(var fresh, var left)) {
  rows.replaceHeaderIfUnchanged(id, row.header(), fresh.text());
}
```

## Text form

`Envelope`, `Header` and `Body` are immutable values you store, and each has the same four
methods. `text()` gives `bulla1.` followed by unpadded base64url, for text columns, JSON and
caches; `bytes()` gives the raw bytes, for binary columns, files and queues. `fromText` and
`fromBytes` rebuild them, parsing eagerly. Decoding is strict: padding, whitespace, the standard
base64 alphabet, non-zero trailing bits and anything malformed are refused with
`RefusedException`, and so is the wrong part (a body given to `Header.fromText`, say), with a
message naming the part it got; `null` is a `NullPointerException`. Equality is by content, and
`toString` never prints the bytes.

```java
String text       = envelope.text();
Envelope envelope = Envelope.fromText(text);        // or Envelope.fromBytes(bytes)
String headerText = envelope.header().text();       // a Header, the same four methods
Body body         = Body.fromText(bodyText);
```

`envelope.header()` gives the key-less [`Header`](../operations.md#reading-a-header-without-keys).
