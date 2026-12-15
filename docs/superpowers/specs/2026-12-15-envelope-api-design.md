# Bulla's public API, revision 8: envelopes, headers and bodies

Status: draft, with the in-memory and streamed APIs settled; not yet built. This revision amends [revision 7](2026-12-14-sealed-values-design.md): it replaces the
sections named under "What this supersedes" and leaves everything else in revision 7 standing
(kinds, identities and signing rules, staleness, the stale listener, changing context, codecs,
Spring, documentation). The byte format does not change: no header field, container, test vector
or `headerVersion`/`dataVersion` moves.

## Intent

Revision 7 was built and works, but it doesn't read well. Its vocabulary leaked the format's
mechanics ("attached", "detached", "detached header", "detached envelope"), it had two families
of objects for one job (`Sealer`/`Opener` beside `StreamSealer`/`StreamOpener`, `SealingStream`,
`OpeningStream`), and its results took many shapes (`Refreshed` with five arms, `StreamResult`,
`Writer`). A person, or a coding agent, had to learn the format to use the library.

The goal of this revision is an API that is **super intuitive and rigidly consistent**: one verb
per operation, the same in every size; one rule for when a result is a record, a sealed type or
an exception; and plain words for the two parts of an envelope.

**Agents are first-class users.** Most code that calls Bulla will be written by coding agents.
An agent guesses from patterns, fixes compile errors quickly, and acts on exception messages, so
the API must make the guess right, make mistakes fail to compile, and make every message name
its fix.

## The rules

Every part of the API follows these. A change that breaks one needs a reason written here.

1. **One verb per operation, the same in every size:** `seal`, `open`, `refresh`, `endorse`.
   The arguments choose the size: an `Envelope` means in memory, streams mean streamed.
2. **One argument order:** ref first, then input, then output, then extras (`reason`,
   `RefreshOption...`).
3. **The object you call holds the keys the operation needs.** A `Sealer` seals and endorses,
   an `Opener` opens, a `Refresher` refreshes. `Envelope`, `Header` and `Body` need no keys.
4. **Results:** a **record** when success always has the same parts, named for what happened
   (`Opened`); a **sealed type** when success is exactly one of several shapes, named as a noun
   for the choice (`Provenance`, `Staleness`, `RefreshOutcome`); **no wrapper** when success has
   one shape and nothing else to say (`seal` and `endorse` return `Envelope`).
5. **Three kinds of "not what you hoped":**

   | Category | Means | Reported as |
   |---|---|---|
   | Your code is wrong | a bug; fix the code | `IllegalArgumentException`, `IllegalStateException`, `NullPointerException` |
   | Something else is wrong: data, settings or environment | handle it, or fix the settings | the sealed `BullaException` hierarchy (unchecked) |
   | Nothing is wrong | a normal situation | arms of a sealed result |

   The test for the last two: would a healthy system hit this routinely? If yes, it's an arm.
   If no, it's an exception. The test between the first two: does the fix go in the code or
   in the configuration?
6. **Anything you can store has the same four methods:** `bytes()`, `text()`, `fromBytes`,
   `fromText`.
7. **Plain words.** An envelope has a **header** and a **body**. "Attached", "detached" and
   "trailer" never appear in the API or its docs outside the format specification.
8. **Wrong code doesn't compile where the type system can say so,** and every exception
   message names its fix: the setting, the method, or the docs page.
9. **A stream argument means streamed processing.** Nothing takes a stream and then loads it
   all into memory. A method takes `maxBytes` exactly when it reads into memory and nothing
   else bounds the read; going over throws `RefusedException` naming the limit. Today no method
   needs one: the format bounds every read Bulla makes (a header is at most 512 KiB, a frame
   at most 4 MiB, a sealed signature under 64 KiB).
10. **Streamed operations return the `Header` where the in-memory form returns an
    `Envelope`:** the body is already in your stream.

Revision 7's API conventions stand, with one refinement: a collection inside an arm may be
empty when emptiness changes nothing the caller does (see `Replaced` below).

## Envelopes, headers and bodies

An envelope is two parts: a **header** (the key slots, the data section, the header MAC) and a
**body** (the encrypted frames, followed by the sealed signature when the envelope is signed).
The header records the sealed signature's length, so the frames are the body minus its last
`encSigLength` bytes; an unsigned header has length 0. A body can't be interpreted without its
header, which is fine: opening it needs the header's keys anyway.

The signature is not a third part. It is encrypted with the data key, so without that key it is
opaque bytes, and it covers the body's hash, so it always travels with the body.

```java
// Envelope: the whole thing
Envelope env = Envelope.fromBytes(bytes);
Envelope env = Envelope.fromText(text);               // "bulla1...."
byte[] b = env.bytes();
String t = env.text();
Header h = env.header();
Body   y = env.body();
Envelope env = Envelope.of(header, body);

// Header and Body: the parts, when stored apart
Header h = Header.fromBytes(b);   Header h = Header.fromText(t);   h.bytes();   h.text();
Body   y = Body.fromBytes(b);     Body   y = Body.fromText(t);     y.bytes();   y.text();

// Reading a header without keys
Header h = Header.fromStream(in);                     // reads only the header (see below)
h.cipher();  h.frameSize();  h.slots();  h.signed();  h.signer();   // and the rest of HeaderView
```

- `Header` and `Body` serialize as the format's existing header-only and body-only containers
  (form bytes 1 and 2), so each part identifies itself: `Header.fromBytes` given a body refuses
  it with a message saying so. Text forms use the same `bulla1.` encoding as envelopes. Revision
  7 offered no text form for a body; this revision does, for rule 6.
- `Header` takes over `HeaderView`'s accessors. Everything on a `Header` is **a claim until
  opened**: nothing is authenticated without the data key, and the docs keep revision 7's
  warning that it must never drive a security decision. `signed()` reads the signature fields
  (algorithm set and `encSigLength` > 0; the format refuses a header where they disagree).
- `Body` has no accessors about its contents; it is stored bytes.
- `Header.fromStream(in)` accepts either a whole-envelope stream, which it leaves positioned at
  the body, or a stream holding only a stored header. It takes no limit: the format caps a
  header at 512 KiB. There is no `Envelope.fromStream` or `Body.fromStream` (rule 9): a small
  value arriving as a stream is `Envelope.fromBytes(in.readAllBytes())`, and anything large or
  of unknown size goes through the streamed operations.
- Parsing failures (malformed input, the wrong part) throw `RefusedException`
  with a specific message. Parsing needs no keys, so a specific message reveals nothing secret.
- `Envelope`, `Header` and `Body` define equality by content and a `toString` that never prints
  bytes.

## Operations

```java
Sealer<R, V>    sealer    = bulla.sealer(kind);
Opener<R, V>    opener    = bulla.opener(kind);
Refresher<R>    refresher = bulla.refresher(kind);

Envelope                 env = sealer.seal(ref, value);
Opened<V>                o   = opener.open(ref, env);
RefreshOutcome<Envelope> r   = refresher.refresh(ref, env, options...);
Envelope                 e   = sealer.endorse(ref, env, reason);
```

The everyday database column:

```java
String column = sealer.seal(ref, ssn).text();
String ssn    = opener.open(ref, Envelope.fromText(column)).value();
```

### Open

`open` always returns `Opened<V>`; there is no second method for the details.

```java
record Opened<V>(V value, Provenance provenance, Staleness staleness, OpenedBy openedBy) {}
record OpenedBy(String keyName, Optional<String> keyVersion) {}

sealed interface Provenance {
  record Signed(String identity, String sid, String alg) implements Provenance {}
  record Unsigned() implements Provenance {}
}
```

- Nothing extra is computed: provenance comes from the signature check every open already does
  to enforce the kind's writer rule, staleness is already measured for the stale listener, and
  the opening key is known from the unwrap. The only cost is one small record.
- `String s = opener.open(ref, env)` doesn't compile, so the agent or person adds `.value()`.
- `Provenance` replaces revision 7's `Writer`. The case is `Signed`, not `Signature`, so it
  doesn't clash with the signature inside the body.
- `openedBy()` names the configured key that opened the value and, for backends with versions,
  the version the backend reported. It is always present and authenticated: it comes from the
  key that actually unwrapped the data key, never from the header's slots, which are only a
  claim. It is how an operator confirms a rotation moved reads onto the new key.
- A value written by a writer the kind doesn't accept throws `RejectedWriterException` (below).

### Refresh

What refresh does is unchanged from revision 7: it brings a value up to the current seal policy
as far as this service can (rewrap, re-encrypt, re-sign, move context), never calls the codec,
keeps the original writer's signature wherever it can, and keeps other teams' slots. Only its
result changes.

```java
sealed interface RefreshOutcome<E> {
  record Current<E>() implements RefreshOutcome<E> {}                             // nothing was stale
  record Replaced<E>(E replacement, List<Remaining> remaining) implements RefreshOutcome<E> {}
  record Blocked<E>(List<Remaining> remaining) implements RefreshOutcome<E> {}  // never empty
}
record Remaining(Staleness.Reason reason, Obstacle obstacle) {}
```

`E` is `Envelope` in memory and `Header` when streamed or header-only (rule 10).

- `Replaced`: store `replacement` in place of the old one, with compare-and-set. `remaining` lists
  what this service couldn't fix and is empty when everything was. Revision 7's `Updated` and
  `Partial` are both `Replaced`: the caller does the same thing in either case.
- `Blocked`: stale, and nothing could be applied.
- Revision 7's `Rejected(writer)` becomes `RejectedWriterException`, as on open. A planted or
  untrusted value is a security event, not a routine state.
- **Leftovers are reported for the caller.** Every `Remaining` in `Replaced` or `Blocked` is
  reported the way stale reads are: logged by default on `org.jwcarman.bulla.stale`, counted
  with Micrometer through the starter, or sent to the `StaleListener` (a new default method,
  so existing listeners keep compiling; the builder chooses its name). A sweep therefore
  doesn't need a residue table.
- `Current` means the same as `Staleness.Current`: a value that opens as current refreshes as
  `Current`.
- The name: there is no single industry term for this. "Rewrap" (HashiCorp Vault Transit) and
  "re-encrypt" (AWS KMS `ReEncrypt`) are two of the four fixes. "Refresh" pairs with "stale",
  the word every open already uses.

A sweep:

```java
for (Row row : rows.page(after, 500)) {
  try {
    if (refresher.refresh(row.ref(), Envelope.fromText(row.token()))
          instanceof RefreshOutcome.Replaced(var fresh, var _)) {
      rows.replaceIfUnchanged(row, fresh);
    }
  } catch (RejectedWriterException e) {
    review.record(row.ref(), e.provenance());       // a person decides: endorse or delete
  } catch (RefusedException e) {
    suspicious.record(row.ref());                   // forged or tampered
  }
  // KeyServiceUnavailableException propagates: stop the pass and retry later
}
```

Bulla doesn't own the loop: storage pages and writes too differently for a `sweep(...)` helper
to be simpler than the loop. A JDBC helper may follow in its own module.

**Obstacles** lose the two names that existed only because of detached envelopes:

```java
sealed interface Obstacle {
  record OutsideIdentity() implements Obstacle {}   // must re-sign a value another service wrote
  record UnsignedValue() implements Obstacle {}     // target keys require signatures: a person must endorse
  record NeedsBody() implements Obstacle {}         // header-only refresh; the fix needs the body
  record NeedsInMemoryRefresh() implements Obstacle {} // the signature must be proven before the slots move
  record ForeignSlots() implements Obstacle {}      // a cipher change can't recreate other teams' slots
  record SlotLimit() implements Obstacle {}         // more than eight slots
}
```

`NeedsBody` replaces both `NeedsReseal` and `BodyRequired`. They merge because the streamed
body refresh (below) can now produce a new body, so "pass the body" resolves both.

`NeedsInMemoryRefresh` is for one rare setup: a signed value opened with a key that requires
signatures, moving onto a key that accepts unsigned values. The signature must be proven before
the data key is wrapped for that key, or a forger could strip it; a streamed refresh writes the
header before it reaches the signature, so only the in-memory `refresh` can make that move. Every
form that can't (`refreshHeader`, streamed `refresh`, `refreshBody`) reports this obstacle, and
its name says the fix. (Decided during the build, after review found the forgery.)

### Endorse

`vouch` is renamed `endorse`: endorsing a check is signing something you didn't write and taking
responsibility for it, which is exactly the operation, and "endorse" is the more widely known
word. Its behaviour is revision 7's vouch:

- It replaces the signature and nothing else: the header's signature fields, the sealed
  signature at the end of the body, and the header MAC. Slots, context, cipher and frames stay
  byte for byte, and no key service is asked for anything new.
- It runs every check of an open except the kind's writer rule and the opening key's signature
  policy, which are what it replaces. An existing signature from a trusted, non-forbidden signer
  is verified first; one from an unknown or forbidden signer is dropped unread.
- It requires a one-line reason and an audit logger recording `INFO`, and writes one audit
  record: `endorse kind=... sid=... previous=... header=... out=... reason="..."`.
- Nothing calls it automatically.

It returns `Envelope`: success has one shape, the caller already knows who wrote the value
before (that is why they are endorsing), and the audit record keeps the before and after.

Failure modes:

| Condition | Exception |
|---|---|
| `reason` is blank, or not one line | `IllegalArgumentException` |
| The kind is `unsigned()`, so there's no identity to endorse as | `IllegalStateException` |
| The settings give this service no signing key (open-only, or no signer) | `ConfigurationException` |
| The audit logger isn't recording `INFO` | `ConfigurationException` |
| Malformed envelope | `RefusedException` |
| None of this service's keys can open it | `RefusedException` |
| A key service is unreachable | `KeyServiceUnavailableException` |
| A key is present but unusable | `KeyUnusableException` |
| Tampered: header MAC, commitment or a frame fails | `RefusedException` |
| The ref's context matches neither the kind's context nor a previous one | `RefusedException` |
| A trusted signer's existing signature fails | `RefusedException` |

Deliberately not failures: an unsigned value, a writer the kind doesn't accept, a signature from
an unknown or retired signer, and an opening key that requires signatures. A forgery made with a
compromised key, or by any holder of the data key, endorses successfully; the reason and the
audit record are the only control, and the docs say so.

### Seal

Unchanged from revision 7 apart from its return type staying a plain `Envelope`. A kind that
requires a writer when no signer is configured throws `ConfigurationException` whose message
names both fixes (`writtenBy(...)` or `bulla.seal.signer`), as built on PR #15.

## Errors

The sealed hierarchy stays, with one new member:

```java
abstract sealed class BullaException extends RuntimeException
    permits RefusedException, RejectedWriterException, KeyServiceUnavailableException,
            KeyUnusableException, ConfigurationException, CodecException {}
```

| Exception | Thrown by | Means |
|---|---|---|
| `RefusedException` | parse, `open`, `refresh`, `endorse` | malformed, forged, tampered, or wrong context. Deliberately vague about why once keys are involved, but says what to check ("if your own code sealed this, check the ref and context match") |
| `RejectedWriterException` | `open`, `refresh` | the value authenticated, but its writer isn't one the kind accepts. Carries `provenance()`: checked, safe to log |
| `KeyServiceUnavailableException` | any operation using a key service | unreachable; retry later |
| `KeyUnusableException` | any operation using a key | present but unusable (disabled, no permission) |
| `ConfigurationException` | startup, `seal`, `endorse` | the settings are wrong; the message names the setting |
| `CodecException` | `seal`, `open` | the value won't encode or decode |

A header-only refresh can't verify the writer, so it never throws `RejectedWriterException`,
exactly as revision 7's header refresh never reported `Rejected`.

## The streamed API

Streamed forms are overloads of the same four verbs. Streamed `seal` and `open` exist only
where the value is raw bytes, so streaming a value kind doesn't compile (rule 8). Streamed
`refresh` and `endorse` never decode a value, so they are on every kind.

```java
ByteKind<UUID> scans = Kind.ofBytes("scans", UUID.class)   // a Kind<UUID, byte[]> with no codec to bypass
    .contextUuid("scan_id", id -> id);                       // same context builders, returning ByteKind

ByteSealer<UUID> s = bulla.sealer(scans);   // a Sealer<UUID, byte[]> plus streamed seal and sealBody
ByteOpener<UUID> o = bulla.opener(scans);   // an Opener<UUID, byte[]> plus streamed open and openBody
bulla.sealer(Kind.ofString("notes", UUID.class)).seal(id, out, w -> ...);   // doesn't compile
```

- `ByteKind<R>` extends `Kind<R, byte[]>`; `ByteSealer<R>` extends `Sealer<R, byte[]>`;
  `ByteOpener<R>` extends `Opener<R, byte[]>` (sealed parents, same package). A byte sealer is a
  sealer: everything in memory works as before.
- `Kind.ofBytes` returns `ByteKind`; its context, writer and previous-context builders return
  `ByteKind`. A `ByteKind` resolves the same purpose and context as the `Kind<R, byte[]>` it
  replaces, so the envelopes are identical.
- `Kind.raw()` stays `RawKind`; `bulla.sealer(RawKind)` returns `ByteSealer<Context>` and
  `bulla.opener(RawKind)` returns `ByteOpener<Context>`.
- `Kind.of(purpose, type, codec)` with a custom `byte[]` codec is a value kind: no streaming.
- The name says what the value is, not how it moves: a byte sealer seals a `byte[]` in memory
  too. (Decided during the build at the user's request, replacing a runtime
  `IllegalStateException`.)

There is no separate streaming object.

```java
Header                 h = sealer.seal(ref, out, body -> Files.copy(path, body));     // body: OutputStream
Opened<T>              o = opener.open(ref, in, body -> Report.parse(body));           // body: InputStream
RefreshOutcome<Header> r = refresher.refresh(ref, in, out, options...);
Header                 e = sealer.endorse(ref, in, out, reason);
```

- **The lambda is the only streamed form.** Its type is a small Bulla functional interface
  that may throw `IOException`. The open lambda's return value becomes `Opened.value()`, so
  `T` is whatever it computes; copying with `body.transferTo(out)` gives `Opened<Long>`, the
  byte count. There is no `void` overload: two overloads differing only in the lambda's shape
  cause ambiguous-call errors, and a `void` form would need a null value. The docs say "return
  what you computed, or the byte count".
- **Open checks everything before it returns.** If the lambda returns without reading to the
  end, Bulla reads and discards the rest and checks the signature, so if `open` returns, the
  whole envelope checked out. Each frame is authenticated before the lambda sees it; the
  signature, which says who wrote it, can only be checked at the end.
- **A failure at the end means discard the output.** Streamed `open`, `refresh` and `endorse`
  can throw after output was written (a failed signature, `RejectedWriterException`); the
  caller discards what was written. One rule, documented once, for all three.
- **Streamed `refresh` writes to `out` only for `Replaced`.** For `Current` and `Blocked`
  nothing is written.
- **Streamed methods declare `IOException`** and pass plain I/O failures through untouched;
  Bulla's own failures are `BullaException`s as in memory.
- Internally a streamed open holds back the last `encSigLength` bytes to find the signature, as
  the format requires; callers never see this. Memory use is bounded by the format: one frame,
  the held-back signature, and the header.

**A header stored apart from its body** (the large-object case: header in a database row, body
in object storage):

```java
Header                 h = sealer.sealBody(ref, bodyOut, body -> ...);      // returns the header to store
Opened<T>              o = opener.openBody(ref, h, bodyIn, body -> ...);
RefreshOutcome<Header> r = refresher.refreshHeader(ref, h, options...);     // body untouched
RefreshOutcome<Header> r = refresher.refreshBody(ref, h, bodyIn, bodyOut, options...);
```

- `refreshHeader` applies the fixes confined to the header (rewraps, and moving an unsigned
  value's context) and reports `NeedsBody` for the rest; `refreshBody` applies every fix the
  streamed `refresh` applies and writes the new body to `bodyOut` (only for `Replaced`). The one
  move neither can make is reported as `NeedsInMemoryRefresh`. Revision 7's header-refresh rules
  otherwise stand, including that a header-only refresh can't verify the writer.
- **A proxy that inspects the header first** needs nothing more:

  ```java
  Header h = Header.fromStream(in);      // a claim; decide whether to continue
  Opened<Long> o = opener.openBody(ref, h, in, body -> body.transferTo(out));
  ```

**Not in this revision: a step-by-step form.** The lambda form covers everything except
returning an `InputStream` for something to read later and data that arrives through callbacks.
Those are rare in a blocking library, the phased objects are the easiest part to misuse, and
adding them later breaks nothing. The sketch, for when someone asks: `sealer.writer(ref, out)`
returns a `HeaderWriter` whose `write()` returns the `Header` and whose `body()` returns a
a `BodyOutput` (an `OutputStream`) with `finish()`; `opener.reader(ref, in)` returns a
`HeaderReader` whose `read()` returns the `Header` and whose `body()` returns a `BodyInput` (an
`InputStream`) whose `finish()` refuses unless it was read to the end and returns `Provenance`.
All `AutoCloseable`.

## Agent-friendliness requirements

- Javadoc with a short working example on every entry point.
- An `llms.txt` and a Claude Code skill shipped with the library: setup, the four operations, a
  sweep, and the error rules.
- A test kit, `Bulla.forTests()`, so a first test runs with no configuration. Each call makes a
  fresh random key, so nothing it seals opens anywhere else or after a restart. Misuse is made
  loud rather than refused (the format records no deployment to refuse by): every call logs a
  WARNING saying values sealed there are lost on restart and naming the production setup, and
  the javadoc opens with the same warning. (Decided during the build; revision 7 only had a docs
  recipe for a dev key, never a refusal.)
- Every exception message names its fix.

## Packages

The public API is split by what a caller is doing, so the front door holds only what an everyday
seal or open touches. (Added during the build at the user's request.)

| Package | Types |
|---|---|
| `org.jwcarman.bulla` | `Bulla`, `BullaBuilder`, `Kind`, `ByteKind`, `RawKind`, `Context`, `Sealer`, `ByteSealer`, `Opener`, `ByteOpener`, `Refresher`, `Envelope`, `Header`, `Body`, `Opened`, `OpenedBy`, `Provenance`, `Staleness`, `BodyWriter`, `BodyReader` |
| `org.jwcarman.bulla.refresh` | `RefreshOutcome`, `Remaining`, `Obstacle`, `RefreshOption`, `RefreshLeftover`, `StaleListener`, `StaleRead` |
| `org.jwcarman.bulla.error` | `BullaException` and every subtype |
| `org.jwcarman.bulla.config` | `KeyConfig`, `KeyState`, `KeyAlgs`, `Ciphers`, `SignaturePolicy`, `SignatureSchemes`, `Identity`, `IdentityKey`, `WriterRule`, `ValueCodec`, `CbomOption`, `ConfigurationSummary` |
| `org.jwcarman.bulla.spi` | unchanged |

- There is no `module-info`, so a sealed type and its subtypes share a package: the whole
  exception hierarchy moves together.
- No constructor or method becomes public just to cross a package. Package-private plumbing that
  must cross goes through `org.jwcarman.bulla.internal`.
- Behaviour and the byte format don't change; only package names and imports do.

## What this supersedes in revision 7

| Revision 7 | Revision 8 |
|---|---|
| `Envelope.header()` returning `HeaderView` | `Header`, which also has `bytes()`/`text()`/`fromBytes`/`fromText` |
| `DetachedHeader`, `DetachedEnvelope`, `DetachedSealing` | `Header`, `Body`, `Envelope.of(header, body)` and the body variants |
| `StreamSealer`, `StreamOpener`, `SealingStream`, `OpeningStream`, `StreamResult` | the streamed overloads on `Sealer`, `Opener` and `Refresher` |
| `bulla.streamSealer(kind)`, `bulla.streamOpener(kind)` | removed; `bulla.sealer`/`opener` cover both sizes |
| `opener.open` returning `V` and `openDetailed` returning `Opened<V>` | `open` returning `Opened<V>` |
| `Opened(value, writer, staleness, openedBy)` | `Opened(value, provenance, staleness, openedBy)` |
| `Writer` (`Signed`, `Unsigned`) | `Provenance` (`Signed`, `Unsigned`) |
| `Refreshed<E>` with `Unchanged`, `Updated`, `Partial`, `Blocked`, `Rejected` | `RefreshOutcome` with `Current`, `Replaced`, `Blocked`, plus `RejectedWriterException` |
| `refreshHeader` returning `Refreshed<DetachedHeader>` | `refreshHeader` returning `RefreshOutcome<Header>`, and `refreshBody` |
| `Obstacle.NeedsReseal`, `Obstacle.BodyRequired` | `Obstacle.NeedsBody` |
| `Sealer.vouch` | `Sealer.endorse`; the migration table maps 0.2's `attest` to `endorse` |
| `IllegalStateException` for vouch on a sealer that doesn't sign | `IllegalStateException` only when the kind is `unsigned()`; `ConfigurationException` when the settings lack a signer |
| `openVerified(ref, in, maxBytes)` | `opener.open(ref, Envelope.fromBytes(...))` for small values, or the streamed `open` |

## Approaches considered

- **Detached as a form of envelope (revision 7).** Rejected: it named a storage choice as if
  it were a different kind of object.
- **Three parts, with the signature as its own part.** Rejected: the signature is unreadable
  without the data key and always travels with the body. `Header.signed()` and `Provenance`
  answer every question a third part would.
- **`open` returning `V`, plus `openDetailed` or `openWithDetails`.** Rejected for one method
  that always returns `Opened<V>`: one verb and one return type in both sizes, and provenance
  and staleness are discoverable from autocomplete. The cost is `.value()` on every read.
- **`Refreshed` as a record** of `Optional<Envelope>` and a list. Rejected for the sealed
  `RefreshOutcome`: named states read better in code, logs and the debugger, and mirror
  `Staleness`.
- **A step-by-step streamed form now.** Deferred; see the streamed API.
- **`Envelope.fromStream(in, maxBytes)`.** Dropped: it takes a stream and loads it all, which
  misleads, and `fromBytes(in.readAllBytes())` covers small values.
- **Streamed operations returning nothing.** Rejected for returning the `Header` (rule 10): one
  mapping from the in-memory forms, and the header is what a caller storing it apart needs.
- **Errors as arms** (a `Forged` or `Rejected` case). Rejected: foreign to Java, and easy to
  ignore, the worst possible property for a forged value. Crypto libraries (the JDK's
  `AEADBadTagException`, Tink, Bouncy Castle) throw when a value fails to authenticate.

## Left to the builder

- The name of the `StaleListener` method that hears refresh leftovers, and the log line's format.
- The names of the two lambda interfaces.
- Whether `Header`'s accessors keep `HeaderView`'s names one for one.

## Revision history

### Revision 8

Designed conversationally after revision 7 was built on PR #15, because its vocabulary and
result types made the API hard to learn. Settled the in-memory and streamed APIs, the result
and error rules, and `endorse`.
