# Bulla's public API: kinds, sealers, openers and refreshers

Status: approved, revision 7 (after the review of revision 6), with the reviewer's builder notes
folded in. Revisions 1 to 4 designed a layer over the 0.2 API; revisions 5 and 6 design Bulla's
whole public API from first principles instead, keeping every mechanic underneath (the byte
format, slots, key backends, signatures, staleness, rotation). The revision history is at the
end.

## Intent

Encrypting a value and storing it somewhere is the most common thing anyone will do with Bulla,
and today it takes more glue than it should. Ledgerless, the first outside adopter, sealed its
Plaid tokens with Bulla 0.2.0 and wrote the same small helpers every adopter will write: UTF-8
conversion around `seal` and `open`, a `Context.of("table", t, "column", c, "id", id)` builder,
and a wrapper that returns a `String` from `open`. That wrapper threw away
`Opened.staleness()`, so Ledgerless's key rotation can never finish. Bulla's own examples
repeat the same glue (agility, cli).

Rather than add a convenience layer beside the existing API, this design replaces the public
API with one that makes the easy path the correct one: values go in and come out typed, the
context and the expected writer are declared once and shared by writer and reader, staleness
is reported without anyone asking, and keeping values current is one verb. There is one way
in, for typed values and raw bytes alike.

## Use cases

1. **An application's own data at rest.** One application writes and reads its own values,
   typically in a database column. It holds a local or KMS key; signatures add little, since
   it is both writer and reader. What matters is that a value copied to another row or field
   doesn't open, and that rotation finishes.
2. **One writer, other readers.** A writer puts values somewhere the readers don't control: a
   cache, a queue, a shared table, object storage. Readers must be able to insist that a value
   was written by that writer. Writer and readers are separate services, possibly separate
   codebases.
3. **Bytes and streams.** Tools and services that seal files, blobs or streams, attached or
   detached, sometimes with a context they build themselves.

All must stay storage-agnostic: Bulla never knows or cares where a value is kept.

## Goals, non-goals, anti-goals

Goals:

- One public API with a small vocabulary: kinds, envelopes, sealers, openers, refreshers and
  identities; four verbs (`seal`, `open`, `refresh`, `vouch`).
- Seal and open typed values with no hand-built `Context`.
- One declaration of a value's purpose, context, encoding and writer, shared by writer and
  reader, so the two cannot disagree.
- Types that offer only what the service can do: a reader has no `seal` method, and a kind
  with a caller-built context has no context methods.
- Every configuration mistake fails at startup or when a sealer, opener or refresher is
  created, not on first use.
- Reads have no side effects: opening never writes anything back.
- Staleness is reported by default, and keeping values current is one call with a clear
  outcome.
- Re-signing never changes who a value claims to be from.
- Configuration is explicit wherever security depends on it: which key signs, which keys
  belong to an identity, and who writes each kind are stated, never inferred.
- One shape for every outcome (see API conventions).
- Multi-tenancy is supported from the start, as ordinary context.

Non-goals:

- **JPA / Hibernate integration.** A follow-up module built on this API (see Follow-ups).
- **Per-tenant or per-value sealing keys.** The cipher and sealing keys stay the global seal
  policy (`bulla.seal.cipher`, `bulla.seal.keys`).
- **Migrating existing plaintext.** Encrypting an existing column is an explicit migration (a
  new column, a job that seals into it, then a switch); nothing opens plaintext on the fly.
- **Any byte format change.** Envelopes are byte-for-byte what they are today. In particular
  the data key stays 32 bytes, as format version 1 fixes it.
- **Remote verification-key sources** (X.509, JWKS). Deferred entirely, SPI included;
  configuration reserves room for them.
- **Compatibility shims for the old API.** Pre-1.0, the old API is replaced, not deprecated
  (see Migration from 0.2).
- **Deciding the relationship with the `codec-crypto` module** of the codec library. Parked.

Anti-goals (would make this a failure even if it works):

- A context that can contain something not reconstructible at read time.
- A derived context that silently changes on a refactor (a renamed field, class, column or
  type).
- An API whose easy path drops staleness.
- A reader that can call an operation it isn't configured for and fails only at runtime.
- A sweep that re-signs another writer's values under the sweeper's identity.
- A rotation that quietly never finishes.
- Two ways to do the same thing.

## Constraints

- Pre-1.0: the Java API and configuration may change in 0.x minor releases; the byte format is
  frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1) and must not change.
- `Context` is flat: string keys to string values, at most 32 entries and 4096 encoded bytes,
  sorted canonically by key, so insertion order never matters.
- Opening reports every refusal as one `RefusedException` that says nothing about which check
  failed. Nothing may weaken that, including through timing or KMS audit differences between
  refusal reasons, with one exception: a refusal decidable from the header bytes alone (an
  unknown or unaccepted signer id, a missing signature) may happen before any slot is tried,
  since it reveals nothing the bytes don't. Any other distinguishable outcome is allowed only
  after the envelope has fully authenticated: header MAC, body, and signature (if any) all
  verified.
- No secret, plaintext or context value ever appears in an exception message or log.
- `bulla-core` keeps no runtime dependencies.
- Repository rules: no warning suppressions, no star imports, JUnit 5 with snake_case names,
  `@DisplayNameGeneration(ReplaceUnderscores.class)` and `@Nested` grouping.

## Approaches considered

1. **Recipe only.** Document the helpers each application should write. Every adopter still
   writes the glue, and the staleness handling is the part people skip. Rejected.
2. **A typed layer over today's API** (revisions 1 to 4). It works, but leaves two APIs: the
   byte-level one, with its own `Opened`, `Envelope` utility class and five fix operations, and
   the typed one beside it. Rejected for the anti-goal of two ways to do the same thing.
3. **One API built around kinds, with caller-built contexts as a kind of their own.**
   **Chosen.**

Also rejected along the way:

- **One combined object per value** with `seal`, `open` and `refresh`: a reader would hold a
  `seal` method it can't use.
- **`refresh` on the sealer** (revision 5): a service that can't sign a kind (a reader holding
  an ML-KEM private key, say) couldn't refresh it, though rewrapping needs no signer. Refreshing
  is its own capability, held by a `Refresher`.
- **A separate `bulla-values` module depending on the codec library**, or core depending on
  `codec-core`: a two-method codec interface in core avoids both.
- **A separate `Binding`** with the codec chosen per sealer or opener: the codec is part of the
  stored format, so it belongs on the kind.
- **Automatic fixing on read**: reads would write, racing concurrent updates and breaking
  read-only transactions, and values nobody reads would never be fixed.
- **Signer settings on sealers and openers**: who writes a kind is part of its format, so it is
  declared once on the kind (`writtenBy`).
- **Public fix operations** (`rewrap`, `reencrypt`, `resign`, `recontext`) and a `Fix` in
  `Staleness`: callers would choose an operation Bulla can choose better. `refresh` decides.
- **A separate `adopt` verb**: a value read under a previous context is just stale, so `refresh`
  moves it.
- **Routing values signed by another local identity to "that identity's sealer"** (revision 5's
  `OtherIdentity`): the rules made that sealer impossible to create. Refresh re-signs with
  whichever local identity owns the writer's key instead.
- **`Kind.raw()` as an ordinary `Kind`**: its `.context` methods could only fail at runtime, and
  it has no purpose for the registry, errors or metrics. It is its own type, `RawKind`.
- **One signer or verifier entry per key, with lineage as references to other entries**, and
  **`current` / `previous` blocks**: replaced by identities that own a flat `keys` list.
- **"The first key in the list signs"**: reordering would silently change the signing key.
- **A configurable data-key size**: every cipher, wrapper and standard in scope tops out at
  256-bit strength, HKDF already derives cipher keys of any length, and a variable size is
  parsing and downgrade surface. A larger data key, if ever needed, is a new format version.

## API conventions

Every outcome type follows one rule:

- **A closed set of alternatives where any one carries data** is a sealed interface with one
  nested record per case; a case with no data is a record with no components. Callers switch
  exhaustively with no `default`, so a new case is a compile error.
- **A closed set of plain labels**, where no case carries data, is an enum.
- **A single shape** is a record. Records holding arrays copy them in and out and define
  equality by content. The one exception is a generic record whose type parameter happens to
  be an array (`Opened<byte[]>`): it hands the array over once, fresh, and compares it by
  reference, as documented on the type.

Three refinements keep the cases consistent:

- **Arms are alternatives that exclude each other.** Things that can be true together go in a
  set or list inside an arm.
- **A collection inside an arm is never empty.** If emptiness means something, it is its own
  arm.
- **States are named for the state** (`Current`, `Stale`, `Unmeasured`, `Signed`); **operation
  results are named for what happened**, in one vocabulary: `Unchanged`, `Updated`, `Partial`,
  `Blocked`, `Rejected`.

And two boundaries:

- **Never** a flag plus fields that mean something only in some states, and never `null`
  standing for a case. An accessor never throws to stand for a case either.
- **Exceptions are not outcomes.** A configuration mistake, a refused value and a key-service
  outage are exceptions, in one sealed hierarchy (see Errors); a programming error is a plain
  Java exception.

## Overview

```java
// shared by writer and reader, typically in a small shared module
public static final Kind<QuoteRef, Quote> PRICE =
    Kind.of("quote-price", QuoteRef.class, QUOTE_CODEC)
        .contextUuid("tenant", QuoteRef::tenantId)
        .contextUuid("id", QuoteRef::id)
        .writtenBy("pricing-svc");

// writer
Sealer<QuoteRef, Quote> prices = bulla.sealer(PRICE);
Envelope env = prices.seal(ref, quote);                    // signs as pricing-svc
store.put(ref, env.text());

// reader
Opener<QuoteRef, Quote> prices = bulla.opener(PRICE);
Quote quote = prices.open(ref, Envelope.fromText(stored)); // accepts only pricing-svc

// keeping values current (a sweep, on the writer)
Refresher<QuoteRef> refresher = bulla.refresher(PRICE);
switch (refresher.refresh(ref, env)) {
  case Refreshed.Unchanged() -> { }
  case Refreshed.Updated(Envelope fresh) -> store.replaceIfUnchanged(ref, env, fresh);
  case Refreshed.Partial(Envelope fresh, List<Remaining> left) -> {
    store.replaceIfUnchanged(ref, env, fresh);
    residue.add(ref, left);
  }
  case Refreshed.Blocked(List<Remaining> left) -> residue.add(ref, left);
  case Refreshed.Rejected(Writer writer) -> suspicious.add(ref, writer);
}
```

(A real sweep also catches `RefusedException` per row: a value that doesn't authenticate at all,
such as a planted unsigned value on a key that requires signatures, is refused, not
`Rejected`.)

## The public surface

| Type | What it is | Members |
|---|---|---|
| `Bulla` | the configured instance | `sealer`, `opener`, `refresher`, `readerRefresher`, `streamSealer`, `streamOpener` (each for a `Kind` or a `RawKind`), `summary()`, `cbom(options)` |
| `Kind<R, V>` | what a value is | `of`, `ofString`, `ofBytes`; `.context`, `.contextUuid`, `.contextLong`, `.contextInt`, `.writtenBy`, `.unsigned`, `.previously` |
| `RawKind` | a kind whose reference is a caller-built `Context` and whose value is bytes | `Kind.raw()`; `.writtenBy`, `.unsigned`, `.previously` |
| `Sealer<R, V>` | this service's writing for one kind | `seal`, `vouch` |
| `Opener<R, V>` | this service's reading for one kind | `open`, `openDetailed` |
| `Refresher<R>` | this service's upkeep for one kind | `refresh`, `refreshHeader` |
| `StreamSealer<R>`, `StreamOpener<R>` | streamed and detached forms, for byte kinds | see Streams and detached envelopes |
| `Envelope` | the stored form, attached | `text()`, `bytes()`, `header()`, `fromText`, `fromBytes` |
| `DetachedHeader` | the header of a detached envelope | `text()`, `bytes()`, `header()`, `fromText`, `fromBytes` |
| `DetachedEnvelope` | record | `(DetachedHeader header, byte[] body)` |
| `SealingStream` | an `OutputStream` that seals as it is written | `finish()`; `close()` without `finish()` abandons |
| `DetachedSealing` | record | `(DetachedHeader header, SealingStream body)` |
| `OpeningStream` | an `InputStream` of plaintext | `result()` → `StreamResult` |
| `StreamResult` | sealed | `Unfinished()`, `Finished(writer, staleness, openedBy)` |
| `HeaderView` | the key-less view of a header | as today |
| `Context` | flat associated data | as today |
| `Opened<V>` | record | `(V value, Writer writer, Staleness staleness, OpenedBy openedBy)` |
| `OpenedBy` | record | `(String keyName, Optional<String> keyVersion)` |
| `Writer` | sealed | `Signed(identity, sid, alg)`, `Unsigned()` |
| `Staleness` | sealed | `Current()`, `Stale(Set<Reason> reasons)`, `Unmeasured()` |
| `Staleness.Reason` | enum | `CIPHER`, `SLOT_SET`, `DECRYPT_ONLY_KEY`, `SIGNER`, `CONTEXT` |
| `Refreshed<E>` | sealed; every arm generic in `E` | `Unchanged<E>()`, `Updated<E>(E)`, `Partial<E>(E, remaining)`, `Blocked<E>(remaining)`, `Rejected<E>(writer)` |
| `Remaining` | record | `(Staleness.Reason reason, Obstacle obstacle)` |
| `Obstacle` | sealed | `OutsideIdentity()`, `UnsignedValue()`, `NeedsReseal()`, `BodyRequired()`, `ForeignSlots()`, `SlotLimit()` |
| `RefreshOption` | enum | `DROP_FOREIGN_SLOTS`, `ALWAYS_REWRAP` |
| `ValueCodec<V>` | interface | `encode`, `decode`; `utf8()`, `bytes()`, `of(...)` |
| `StaleListener` | interface | `staleRead(StaleRead)`; `StaleListener.ignore()` |
| `StaleRead` | record | `(String purpose, Staleness.Stale stale, Writer writer)` |

Package placement, and whether `Bulla`'s methods take `Kind` and `RawKind` through overloads or
a sealed common supertype, are left to the builder.

## `Kind<R, V>`: what a value is

A description of one kind of value. It holds no keys and performs no operations; it is a
constant that writer and reader both build from. It is immutable; every builder method returns
a new kind.

- **`R`, the reference:** the identity of what the value belongs to, the information a reader
  has when it wants the value back (a tenant and an id). It is deliberately not the object that
  contains the value: a reader usually holds only the identity. An entity can serve as `R`.
  `Kind.of(purpose, R.class, codec)` takes the class so the chained calls infer `R`.
- **`V`, the value type,** with a `ValueCodec<V>` (see Codecs). `Kind.ofString(purpose, R.class)`
  and `Kind.ofBytes(purpose, R.class)` use the built-in codecs.
- **Purpose:** required. It names the kind of value (`plaid-access-token`) and must never change
  once data exists. It is written by the user, never derived from a class, field or column name,
  so refactors and renames cannot break stored values. It goes into the context under the key
  `purpose`, and it identifies the kind in errors, logs and metrics.
- **Context entries:** flat, one key per call. Each method takes a different function type, so
  the overloads never clash and a lambda is never ambiguous:
  - `.context(key, String value)`: a static value;
  - `.context(key, Function<R, String>)`;
  - `.contextUuid(key, Function<R, UUID>)`: the standard lowercase form;
  - `.contextLong(key, ToLongFunction<R>)` and `.contextInt(key, ToIntFunction<R>)`: decimal.
  There is deliberately no `toString()` fallback, since a record's or enum's `toString()`
  changes on a rename.
- **No other source of context.** No request-scoped, thread-local or ambient values. A tenant
  must be on `R`. This is an API rule Bulla can't enforce (a function could still read ambient
  state), and the docs say so. A version or sequence number on `R` is the natural place for
  rollback protection.
- **Who writes it** (see Identities): one of three states.
  - `.writtenBy("pricing-svc", ...)`: the writer signs as its identity from this list, and the
    reader accepts only these identities; unsigned values are refused.
  - `.unsigned()`: the writer never signs. The reader accepts unsigned values (subject to the
    opening key's signature policy) and also signed values from any trusted writer: the
    declaration is about what this kind's writer does, not a refusal of signatures. The docs
    say so plainly.
  - Neither: the writer signs as the service's default signer (`bulla.seal.signer`) if it has
    one; the reader accepts any trusted writer, subject to the opening key's signature policy.
- **Previous contexts:** `.previously(ref -> Context)` declares a context this kind's values
  were sealed under before (hand-built, or from before a context change). It may be called more
  than once; earlier declarations are tried first. See Changing a kind's context.

Validation, when the kind is built (`IllegalArgumentException`): a blank purpose; a purpose that
isn't printable (the identifier rule: no whitespace, control, format, separator, surrogate,
unassigned or private-use characters), is over 128 bytes in UTF-8, or is `raw` (RawKind's label),
named by rule, never echoed, since a purpose can't be tightened once data exists; a blank key;
a key declared twice; `purpose` used as a key; more entries than `Context` allows; an empty or
blank `writtenBy` name; both `writtenBy` and `unsigned`. At every operation: a context or
previous-context function returning `null`, or a string function returning a blank string, is
refused with an exception naming the purpose and the key (or "previous context"), never a
value; the null check runs before any conversion.

**Equality and identity.** Two kinds are equal when they have the same purpose, reference class,
writer rule, and context entries (each entry's key, its type, and its static value or function),
the same codec (by `equals`) and the same previous-context functions. Functions are compared by
identity. A purpose is unique per `Bulla`: it refuses to create a sealer, opener or refresher
for a kind whose purpose it has already seen on a kind that isn't equal to this one, naming the
purpose. A refused creation is not recorded. The record of kinds seen is thread-safe. Since
functions and codecs from `ValueCodec.of` are compared by identity, and whether the JVM reuses a
lambda instance is not something to rely on, kinds are meant to be constants, and the docs say
so: a kind rebuilt inside a method may be refused on its second use.

**Large values.** Streaming bypasses the codec, so only byte kinds stream (see Streams), and a
purpose can belong to only one kind. A value too large to hold in memory is therefore declared
as a byte kind from the start (`Kind.ofBytes`), with the application doing its own encoding
around the stream. The docs say so.

## `RawKind`: a caller-built context

`Kind.raw()` returns a `RawKind`, for bytes sealed under a context the caller builds: the CLI,
where the user types the context; data sealed earlier with a hand-built context; tools that
open envelopes they didn't define. Its reference is the `Context` itself and its value is
`byte[]`, with no purpose added and no codec work.

- It has `.writtenBy`, `.unsigned` and `.previously(Function<Context, Context>)` (mapping the
  current context to a previous one), and no context methods, so nothing it offers can fail for
  being unsupported.
- It is labelled `raw` in errors, logs and metrics, and is not entered in the purpose registry
  (it has no purpose, and its contexts are whatever the caller builds).
- A sealer, opener or refresher for it is `Sealer<Context, byte[]>`, `Opener<Context, byte[]>`
  and `Refresher<Context>`, the same types and rules as for any kind.

## `Envelope` and `DetachedHeader`: stored forms

`Envelope` is an immutable value wrapping attached-envelope bytes.

- `text()` (the `bulla1.` text form, for text columns, JSON and caches) and `bytes()` (raw, for
  binary columns, files and queues). The caller chooses the storage form at the edge.
- `Envelope.fromText(String)` and `Envelope.fromBytes(byte[])` rebuild one from storage. Both
  parse the header eagerly and decode strictly; malformed input, a detached header and a
  detached body are refused with `RefusedException` and its usual single message. `null` is a
  `NullPointerException`.
- `header()`: the key-less `HeaderView` (cipher, frame size, slots with their kids and
  algorithms, signer sid and algorithm). An application may copy, say, the slot kids into an
  indexed column to find rows still on an old key.
- It copies its bytes in and out. Equality is by bytes; `toString` never prints the envelope.

`DetachedHeader` is the same value type for the header of a detached envelope (text form,
bytes, view), refusing anything else the same way. `DetachedEnvelope(header, body)` pairs one
with its body.

## `Sealer`, `Opener` and `Refresher`

Built by the configured `Bulla`, each for one kind:

- `bulla.sealer(kind)`: `seal` and `vouch`.
- `bulla.opener(kind)`: `open` and `openDetailed`.
- `bulla.refresher(kind)`: `refresh` and `refreshHeader`.
- `bulla.readerRefresher(kind)`: the same, for a service that reads a kind someone else writes
  (see Creating a refresher).

They have no configuration methods: everything they need is on the kind and in the service's
configuration. All are immutable and thread-safe.

**Creating a sealer** is refused (`ConfigurationException`, naming the purpose and the
identities) when:

- the `Bulla` is open-only;
- the kind is `writtenBy` identities none of which, or more than one of which, are under this
  service's `signers` (the message says which);
- the kind is `.unsigned()`, or has no `writtenBy` and the service has no default signer, while
  a sealing key requires signatures.

**Creating an opener** is refused when none of the kind's `writtenBy` names is a configured
identity in either section. A listed identity that isn't configured is logged once at creation,
naming it; values it signed are refused here, which fails closed.

**Creating a refresher.** Refreshing moves values onto *this* service's seal policy: its sealing
keys and cipher. A rewrap writes a fresh slot for each sealing key, keeps foreign slots, and
drops slots for every other key this service configures, even active ones. On the writer that is
exactly right. On a reader with seal settings of its own it would quietly move the writer's
values onto the reader's keys and drop the writer's slot; the signature survives, so nothing
looks wrong, but the writer and other readers could no longer open them. So:

- `bulla.refresher(kind)` is refused on an open-only `Bulla`, and refused for a `writtenBy` kind
  when none of the kind's identities is under this service's `signers`. The message names
  `readerRefresher` and its precondition. It is allowed for kinds with no `writtenBy`, for
  `.unsigned()` kinds and for raw kinds, where the service is assumed to be the writer; the
  docs say in one line that a reader with seal settings of its own can still cut a writer off
  for those kinds, and each refresher logs, once at creation at `INFO`, the sealing keys and
  cipher it will move values onto.
- `bulla.readerRefresher(kind)`, also refused on an open-only `Bulla`, is the explicit opt-in for a reader that is meant to refresh,
  such as an ML-KEM reader holding the private key. Its precondition, stated in the docs and
  logged once at creation at `WARN` with this service's sealing keys and cipher: this service's
  sealing keys and cipher must be the writer's, or refreshing will cut the writer off. Fixes
  that need the writer's signature come back `OutsideIdentity()`.
- Either way, a `writtenBy` name that isn't configured here is logged once at creation, as for
  openers.

### Seal

`seal(ref, value)` refuses a `null` value (`NullPointerException`), encodes with the codec,
builds the context from the reference, and seals under the seal policy, signing as the writer
resolved above (or not signing). It returns an `Envelope`.

### Open

- `open(ref, envelope)` returns `V`.
- `openDetailed(ref, envelope)` returns `Opened<V>(value, writer, staleness, openedBy)`, for a
  reader that needs to know who wrote the value, which key and key version opened it, or the
  staleness directly. For a byte kind, `value` is a fresh array the caller owns.

Both build the context, authenticate under the kind's writer rule (enforced during
authentication; see Signing rules), compute staleness, report it (see The stale listener), and
only then decode. A refused value is never decoded or reported. If the kind has previous
contexts, a value that authenticates only under one of them opens too, and is stale with
`CONTEXT`. On an open-only `Bulla`, staleness is `Unmeasured()`.

### Vouch

`vouch(ref, envelope, reason)` is the deliberate escape hatch: it signs the value as this
sealer's identity whoever wrote it, and returns the new envelope with the context it was found
under (the kind's or a previous one).

- An existing signature from a trusted, non-forbidden signer is checked first; one from an
  unknown or forbidden signer is dropped unread. So vouching endorses the content, including a
  forgery signed by a compromised key, a value from a writer the kind doesn't accept, or an
  unsigned value.
- It doesn't apply the opening key's signature policy, so it can reach an unsigned value on a
  key whose policy is `required`.
- It requires a non-blank reason and an audit logger recording `INFO`. The audit record holds
  the purpose (or `raw`), the vouching sid, the previous writer (identity and sid, unsigned, or
  dropped unread), digests before and after, and the reason.
- On a sealer that doesn't sign it throws `IllegalStateException`.
- Nothing calls it automatically: not `refresh`, and the docs say a sweep must never vouch for
  `Rejected` or `UnsignedValue` results without a person deciding to.

## Refreshing

`refresher.refresh(ref, envelope, options...)` brings a value up to the current seal policy as
far as this service can, choosing the operations itself. It never calls the codec, so a sweep
survives codec or schema problems, and never reports to the stale listener.

**What it accepts.** It authenticates the value under the kind's context or a previous one,
accepting any trusted writer, and unsigned values per the opening key's signature policy, so it
sees the values it reports on. Only after the value has fully authenticated (header MAC, body,
and signature) does it check the kind's writer rule: a value from a writer the kind doesn't
accept (a writer outside `writtenBy`, or an unsigned value on a `writtenBy` kind) is
`Rejected(writer)`, and nothing is applied. It may be a planted value; the sweep reports it.
Because the writer in `Rejected` has been verified, it can't be used to pin a trusted identity
onto a suspicious-values list. A value that doesn't authenticate at all throws
`RefusedException`, as on open.

A `Rejected` value is left where it is, so if it sits on a decrypt-only key it holds that key
back from retirement until a person vouches for it or deletes it. The rotation docs say so.

**What it fixes.** It computes staleness and applies every fix this service can:

- moving a value off a previous context (`CONTEXT`);
- rewrapping onto the current sealing keys (`SLOT_SET`, `DECRYPT_ONLY_KEY`);
- re-encrypting under the current cipher (`CIPHER`), which also fixes slots and signer;
- re-signing (`SIGNER`, and whenever a context move or re-encrypt re-signs a signed value).

**Re-signing keeps the value's identity.** A signed value is re-signed with the signing key of
the configured signer identity that owns the writer's sid, whichever identity that is and
whatever the kind's own writer rule says. The process holds that key, so the value stays the
same identity's. A signed value whose writer is not one of this service's signer identities
can't be re-signed here (`OutsideIdentity`). Unsigned values stay unsigned.

A re-encrypt fixes cipher, slots and signer in one step; otherwise at most a context move, a
rewrap and a re-sign are needed. The implementation bounds the loop and throws
`IllegalStateException` if it doesn't converge, which would mean the fix and staleness logic
disagree. Refresh authenticates and unwraps once and applies its steps from that state.

**Body and slots.** For attached envelopes it always verifies the body (0.2 skipped that unless
asked; the migration notes say so). A rewrap writes a fresh slot for each current sealing key,
keeps foreign slots (keys this service doesn't configure), since they may be how another service
opens the value, and drops slots for every other configured key. `RefreshOption.DROP_FOREIGN_SLOTS`
drops foreign slots too. Forbidden slots are always dropped.

**`RefreshOption.ALWAYS_REWRAP`** treats every value as stale with `SLOT_SET`, so even a current
value is rewrapped: a fresh slot for each current sealing key, wrapped with that key's current
version. It is for backends such as OpenBao, whose key versions staleness deliberately ignores.
It never reports `Unchanged`; a rewrap it can't apply is reported like any `SLOT_SET` that can't
be fixed. Since every row it touches comes back `Updated`, a sweep using it should select only
rows still on an old version, which the docs show using `Envelope.header().slots()` and each
slot's key version (unauthenticated, but only used to choose rows; refresh authenticates).

**Outcome** (`Refreshed<E>`, where `E` is `Envelope` here and `DetachedHeader` for headers;
every arm is generic in `E`, so a switch over a `Refreshed<Envelope>` is exhaustive):

- `Unchanged()`: nothing was stale.
- `Updated(e)`: fixed; the value is now current.
- `Partial(e, remaining)`: some fixes applied; `remaining` (non-empty) is what this service
  couldn't fix.
- `Blocked(remaining)`: stale, and nothing could be applied.
- `Rejected(writer)`: authenticated, but written by a writer the kind doesn't accept.

**Remaining.** There is exactly one `Remaining(reason, obstacle)` per stale reason refresh
couldn't fix, carrying the first obstacle that applies, in this order, which is the order of
who can resolve it:

1. `OutsideIdentity()`: the fix must re-sign a value whose writer is not one of this service's
   signer identities. Only its writer can fix it.
2. `UnsignedValue()`: the target sealing keys require signatures and the value is unsigned;
   a person must decide to vouch for it.
3. `NeedsReseal()`: the fix changes the body of a detached value (see Streams), so it can only
   be done by opening and sealing the value again.
4. `BodyRequired()`: the fix is a rewrap that must verify the body first, and the body wasn't
   passed. Passing it resolves this.
5. `ForeignSlots()`: a cipher change is needed and foreign slots are present.
6. `SlotLimit()`: the rewrap would exceed eight slots.

Which obstacles can occur for which reason, from what each fix does in core:

| Reason | Fix | Possible obstacles |
|---|---|---|
| `CONTEXT` | move to the kind's context (re-signs a signed value) | `OutsideIdentity`, `NeedsReseal` (signed, detached) |
| `SLOT_SET`, `DECRYPT_ONLY_KEY` | rewrap | `UnsignedValue`, `BodyRequired` (detached), `SlotLimit` |
| `CIPHER` | re-encrypt | `OutsideIdentity`, `UnsignedValue`, `NeedsReseal` (detached), `ForeignSlots` |
| `SIGNER` | re-sign | `NeedsReseal` (detached) |

`SIGNER` never meets `OutsideIdentity`, since a signer-stale value's writer is by definition a
local identity's key. A context move doesn't change slots, so it never meets `UnsignedValue`
(as `Engine.recontext` doesn't check signing requirements today).

Example: a value on a decrypt-only key that also needs a cipher change but has foreign slots is
rewrapped off the retiring key (the urgent part) and comes back `Partial` with
`Remaining(CIPHER, ForeignSlots())`.

Obstacles are returned structurally by core, never parsed from exception messages. Transient
failures (a key service unreachable) throw `KeyServiceUnavailableException`, so a sweep can
retry. The caller owns the write and its concurrency: the docs show writing back only if the
stored value hasn't changed meanwhile (compare-and-set).

## Streams and detached envelopes

For byte kinds (`RawKind`, or a `Kind<R, byte[]>` whose codec is `ValueCodec.bytes()`; any other
codec is refused at creation, since streaming bypasses the codec), `bulla.streamSealer(kind)`
and `bulla.streamOpener(kind)` offer the forms that don't fit a single value in memory, with the
same writer rules and refusal behaviour.

`StreamSealer<R>`:

- `sealing(ref, OutputStream target)` returns a `SealingStream`, which seals an attached
  envelope as it is written. Only `finish()` completes the envelope; `close()` without `finish()`
  abandons it, as in 0.2, so a value whose source fails part-way (an exception inside
  try-with-resources) can never be sealed as a complete, signed, truncated envelope.
- `sealDetached(ref, byte[] body)` returns a `DetachedEnvelope`.
- `sealingDetached(ref, OutputStream bodyTarget)` returns a `DetachedSealing`: the
  `DetachedHeader`, available at once, and a `SealingStream` for the body, with the same
  `finish()` rule.

`StreamOpener<R>`:

- `opening(ref, InputStream source)` and `openingDetached(ref, DetachedHeader, InputStream body)`
  return an `OpeningStream`, an `InputStream` of the plaintext. Its `result()` returns
  `StreamResult.Unfinished()` until the stream has been read to its end (a read returning `-1`;
  reading exactly the expected length is not enough) and the signature verified, and
  `StreamResult.Finished(writer, staleness, openedBy)` after. The stale listener is called at
  that moment, on the reading thread. As in 0.2, a streamed read releases plaintext frame by
  frame, each authenticated, and a truncation or signature failure surfaces at the end as
  `RefusedException`.
- `openDetached(ref, DetachedEnvelope)` and `openVerified(ref, InputStream, long maxBytes)` read
  everything first and return `Opened<byte[]>`.

Detached bodies are bytes only; unlike 0.2's `Envelope.toText`, nothing offers a text form for a
body.

**Refreshing a detached header:** `refresher.refreshHeader(ref, header, options...)` and
`refreshHeader(ref, header, InputStream body, options...)` return `Refreshed<DetachedHeader>`,
taking the same `RefreshOption`s as `refresh`.

- Without the body, only fixes confined to the header apply: rewraps, and moving an unsigned
  value's context (which changes only the header MAC). A rewrap that must verify the body first
  (a signed value whose opening key requires signatures while a sealing key doesn't, which
  `Engine.mustVerifyBody` decides today) reports `BodyRequired()`. Without the body the writer
  can't be verified, so the kind's writer rule isn't checked and `Rejected` is never reported,
  not even for an unsigned value on a `writtenBy` kind (openers still refuse it): a rewrap
  carries the existing signature over unchanged, unverified, exactly as 0.2's `rewrapHeader`
  does, so every reader still checks it on open, and nothing is re-signed.
- A signed value read under a previous context is rewrapped with its header MAC under the
  context it authenticated with, and reports `Remaining(CONTEXT, NeedsReseal())`.
- With the body, the body and signature are verified first, so every rewrap applies and
  `Rejected` is reported as for attached values.
- Fixes that change the body (a re-encrypt, a re-sign, whose signature trailer lives after the
  frames, and a context move of a signed value) need a new body, which a header refresh can't
  produce even when it is given the body to read, so they report `NeedsReseal()`. Such values are
  fixed by opening and sealing them again, which the docs show. (0.2 supported these operations
  on attached envelopes only, too.)

## Identities: who signs and who is trusted

### Configuration

```yaml
bulla:
  deployment: prod
  seal:
    signer: vault                    # the default signer, for kinds with no writtenBy
  signers:                           # identities this service signs as
    vault:
      keys:
        - sid: vault-svc-2026
          alg: ML-DSA-65
          public-key: ${…}
          private-key-ref: openbao:transit/vault-signing   # or private-key
        - sid: vault-svc-2025        # an earlier key of the same identity
          alg: ML-DSA-65
          public-key: ${…}
  verifiers:                         # identities whose signatures this service accepts
    pricing-svc:
      keys:
        - sid: pricing-2026
          alg: ML-DSA-65
          public-key: ${…}
        - sid: pricing-2025
          alg: ML-DSA-65
          public-key: ${…}
```

- **An identity** is a name and a non-empty `keys` list; each key has `sid`, `alg` and
  `public-key`. Identity names are what kinds' `writtenBy` refers to, so across services they
  are a shared contract: the writer's `signers.pricing-svc` and the readers'
  `verifiers.pricing-svc`. Because a shared kind binds to whatever the local configuration calls
  that name, the docs recommend qualified names (`acme.pricing-svc`) for identities used across
  teams.
- **`signers`:** exactly one key in each identity carries private material (`private-key` or
  `private-key-ref`), and that key signs. Startup refuses none or more than one, naming the
  identity and the sids. The signing key's `public-key` stays required (readers verify with it,
  and startup checks the pair matches).
- **`verifiers`:** public keys only; private material is refused.
- **The trust list** is every key of every identity in both sections. A service trusts its own
  signers' keys without repeating them under `verifiers`.
- **Names and sids are unique.** An identity name appears once across both sections; a `sid`
  appears once across all identities. Both are refused at startup, naming the identities.
  Unique sids make lineages disjoint: no key belongs to two identities.
- **Keys are by `sid`,** which is permanent and is what envelopes carry. Pointing an existing sid
  at a different public key is a trust change the operator owns; the docs say never to do it.
- **Forbidden algorithms:** a signer identity whose signing key's `alg` is in `forbid.algs` is
  refused at startup. An earlier key under a forbidden alg is allowed (that is how an algorithm
  is retired), but values it signed don't open.
- **`source:` is reserved.** An identity with a `source` key is refused at startup with a message
  saying key sources are not supported yet.
- In the builder API, an identity holds a list of keys; key types clone their byte arrays and
  define equality by content. Type names are left to the builder.

### Startup rules

- An open-only `Bulla` refuses a non-empty `signers` section and seal settings.
- `deployment` is required when any identity is configured.
- Something must be able to open: at least one key, and if any key requires signatures, at least
  one trusted signer key (verifier keys count).
- The startup summary prints each identity and its sids; for each signer identity, "signs with
  `<sid>`; re-signs values from `<sids>`"; and how stale reads are reported (see The stale
  listener). The CBOM lists every key.

### Signing rules

- **The writer's identity.** On every open, core resolves a verified writer's sid to the
  identity that owns it and reports `Writer.Signed(identity, sid, alg)`.
- **Accepting.** A kind's writer rule is enforced during authentication, where an unconfigured
  signer is refused today, so a refusal by `writtenBy` has the same timing and KMS behaviour as
  any untrusted signer. A missing signature where the rule requires one is refused at the same
  point, before any slot is tried (the header shows it). The opening key's `required` signature
  policy is enforced after unwrap, as today.
- **Lineage.** A signer identity's lineage is its own `keys` list. Nothing else defines lineage,
  and no source can ever add to it.
- **Signer staleness, one rule on every path:** a value is stale with `SIGNER` if and only if its
  writer's sid is a non-signing key of a signer identity configured here.
  `Writer.Signed.identity` names that identity. Values signed by verifier identities, and
  unsigned values, are never signer-stale.
- **Re-signing stays within an identity:** a signed value is only ever re-signed by the signer
  identity that owns its writer's sid (see Refreshing). In core, the decision is made only after
  the value has fully authenticated, including its signature over the body; any attempt to
  re-sign outside the owning identity is a bug and throws `IllegalStateException`. Today's
  engine decides earlier (`Engine.resealed` calls `signingFor.apply(...)` before `verifyBody`;
  `Engine.reencrypt` calls `resigning(...)` before opening the body); the builder moves it after
  verification.
- **Rewrapping** carries the signature over unchanged and needs no signer.

### Rotating a signing key

Routine rotation:

1. **Trust the new key everywhere first.** Add its public key to the identity on every reader
   (under `verifiers`) and to the signer identity on every writer, without private material,
   and deploy. Writers still sign with the old key, so a rolling deploy never produces values
   some instances refuse.
2. **Switch the signing key.** On the writers, add the private material to the new key and
   remove it from the old one, and deploy. **Pause sweeps until every writer runs the new
   configuration:** an instance still signing with the old key would re-sign new values back.
3. **Sweep.** Values signed by the old key are signer-stale; `refresh` re-signs them with the
   new key, verifying with the old public key.
4. **Retire the old key.** When the sweep reports nothing signer-stale, remove the old key from
   writers and readers, and **destroy its private key** in its key service or secret store:
   while its public key is in the lineage, a leak would let forgeries be swept onto the new key.

After a compromise, anyone holding the leaked key can forge values that verify; a sweep would
re-sign them and `vouch` would endorse them, so neither may be used on that key's values.

- **A compromised earlier key:** remove it from every writer and reader in one change. Its
  values stop opening; signing is not interrupted.
- **A compromised signing key:** an identity can't run without one, so removal and replacement
  happen together, in two deploys.
  1. **Readers first,** in one change: remove the compromised key and add the new public key.
     Readers now refuse everything it signed, including values written until step 2 lands; that
     window is the price of not accepting forgeries, so keep it short.
  2. **Writers,** in one change: replace the compromised key with the new key, private material
     included.
- **Recovery:** from a source the operator trusts (re-sealing from the system of record, or
  restoring from a backup known to predate the compromise). Bulla cannot tell a genuine value
  from a forgery signed by the same key, so it offers no automatic recovery.

**Behaviour change.** Rotating by pointing `seal.signer` at a new entry now creates a new
identity, so old values are never signer-stale and never re-signed. The migration message, the
startup summary and the rotation docs steer to adding a key to the identity instead, and the
CHANGELOG says so plainly.

## Staleness

`Staleness` is one of:

- `Current()`;
- `Stale(reasons)`, with `reasons` a non-empty set of:
  - `CIPHER`: the data cipher is not the current seal cipher;
  - `SLOT_SET`: the slots for keys configured here are not exactly the current sealing keys;
  - `DECRYPT_ONLY_KEY`: a slot is for a decrypt-only or forbidden key;
  - `SIGNER`: the writer's sid is a non-signing key of a signer identity configured here;
  - `CONTEXT`: the value authenticated only under one of its kind's previous contexts;
- `Unmeasured()`: opened by an open-only service, which has no seal policy to measure against.

It says what is wrong, not what to do: `refresh` decides that.

### The stale listener

Staleness is reported by default, so the easy path can't drop it.

- A `Bulla` has one `StaleListener`, called with a `StaleRead(purpose, stale, writer)` after
  every successful, accepted open of a stale value, before decoding (for a stream, when it has
  been read to the end). `purpose` is `raw` for a `RawKind`. It is for metrics and alerts; it
  carries no reference, and sweeps find values by scanning storage, not from it.
- **With no listener configured,** Bulla logs stale reads: a count per purpose and reason, at
  `WARN`, never a value or reference. Counts accumulate, and the first stale read after a minute
  has passed since the last log line writes one line with everything counted since; there is no
  background thread, so counts gathered after the last line are not written at shutdown.
  `StaleListener.ignore()` turns reporting off explicitly.
- A listener that throws is logged (naming the purpose, never the value) and the open still
  succeeds.
- An open-only `Bulla` measures nothing (staleness is `Unmeasured()`), so it never calls a
  listener. Configuring one there is accepted, so a listener shared across profiles or the
  starter's default never stops a reader from starting.
- The startup summary says which is in effect: "stale reads: logged", "reported to <listener
  class>", "ignored", or "not measured (open-only)".
- A reader with seal settings of its own measures against its own policy, so it may log values
  only the writer can fix. The docs say a reader that doesn't refresh should set
  `StaleListener.ignore()` or run open-only.
- The Spring starter registers a Micrometer counter as the listener when Micrometer is present,
  tagged by purpose and reason; an application's own `StaleListener` bean replaces it. Without
  Micrometer the logging default applies.

### Who refreshes, per topology

- **Own data:** the application sweeps with a refresher per kind and watches the counter. With
  several signer identities, refresh re-signs each value with the identity that owns it, so one
  sweep covers all of them.
- **Writer and readers with local or KMS keys:** the writer sweeps. Readers can't tell when the
  writer's data is stale (an open-only reader measures nothing; a reader that also seals
  measures against its own policy and identities), so progress is measured on the writer.
- **ML-KEM (the writer holds only the public key):** the writer can't open, so it can't refresh.
  A reader holding the private key can refresh with `bulla.readerRefresher(kind)`, provided its
  sealing keys and cipher are the writer's (otherwise it would move values onto its own keys and
  cut the writer off): rewraps apply, and fixes that need the writer's signature come back
  `OutsideIdentity()`. A cipher or signer change needs the writer to seal again from the source.

## Changing a kind's context

Values sealed before a kind existed (Ledgerless's `table`/`column`/`id` contexts with no
`purpose`), or before its context changed, don't authenticate under the kind's context. The
kind declares the old ones:

```java
static final Kind<TokenRef, String> TOKEN =
    Kind.ofString("plaid-access-token", TokenRef.class)
        .contextUuid("id", TokenRef::id)
        .previously(ref -> Context.of("table", "items", "column", "token", "id", ref.id().toString()));
```

- **Reading:** openers authenticate under the kind's context or, failing that, each previous one
  in order. Slot unwrapping doesn't depend on the context (a slot's binding hash comes from the
  slot alone, `SlotCrypto.bindHash`, and `Engine.unlock` selects slots without it), so core
  unwraps once and checks the header MAC under each context in turn: an un-migrated value costs
  one key-service call. Only an authentication failure falls through;
  `KeyServiceUnavailableException` and `KeyUnusableException` propagate. A value that fails under
  all of them is refused.
- **A previous context equal to the current one** for some reference is skipped: it would try
  the same check twice. That is normal for a raw kind's mapping over mixed contexts (one that
  drops a `version` key, say, maps contexts without it to themselves).
- **Migrating:** a value read under a previous context is stale with `CONTEXT`, so the ordinary
  refresh sweep moves it (with any other fixes, in one write). Moving re-signs a signed value
  within its owning identity, so a value from outside this service's identities is
  `OutsideIdentity()`.
- **Unsigned values** stay unsigned when moved, since refresh never vouches. On a key whose
  signature policy is `optional`, they open and move (a context move doesn't touch slots); a
  rewrap onto current sealing keys that require signatures reports `UnsignedValue()`. On a key whose policy is `required` (it changed
  after sealing), the value can't be opened, but `vouch` can still reach it, so an operator who
  stands behind it vouches first and the sweep then moves it.
- **While a previous context is declared, its weaker binding still opens values.** If the new
  context adds, say, a tenant or a version for rollback protection, old-context values keep
  opening without it until the declaration is removed. So each sealer, opener and refresher
  created for a kind with previous contexts logs once per purpose and `Bulla`, at `WARN`, naming
  the purpose and saying the previous context should be removed when the sweep finishes. Raw kinds
  don't log it: their previous contexts are built per call (see Moving one value).
- **Finishing:** when the sweep reports nothing stale with `CONTEXT`, delete the `.previously`
  line from the kind, on writer and readers alike.

### Moving one value to another reference

Moving a single value to a different reference (another id or tenant) without decrypting it, as
0.2's `recontext` could, is done with a raw kind whose previous context is the value's current
one, refreshed under the new context:

```java
Context from = Context.of("purpose", "api-token", "tenant", oldTenant, "id", id);
Context to = Context.of("purpose", "api-token", "tenant", newTenant, "id", id);
Refreshed<Envelope> moved = bulla.refresher(Kind.raw().previously(c -> from)).refresh(to, env);
```

The value authenticates under `from`, is stale with `CONTEXT`, and is moved to `to`, re-signed
within its owning identity as any move is. This is the one supported way, and the docs show it;
the caller spells out both contexts in full, `purpose` included, which is the deliberate cost of
stepping outside a kind.

## Codecs

Core defines its own codec interface, so it depends on no codec library:

```java
public interface ValueCodec<V> {
  byte[] encode(V value);
  V decode(byte[] bytes);
}
```

- `ValueCodec.utf8()` (`String` as UTF-8) and `ValueCodec.bytes()` (`byte[]`, copied) each
  return one shared instance.
- `ValueCodec.of(encoder, decoder)` adapts any codec in one line, for example
  `ValueCodec.of(codec::encode, codec::decode)` for the `org.jwcarman.codec` library's
  `Codec<V>`.
- Bulla never passes `null` to `encode`. A codec returning `null`, or throwing, is a
  `CodecException` carrying the purpose and the cause's class name only. It never chains the
  cause, since codec messages (Jackson's especially) can quote the input. Decoding happens only
  after full authentication, so it is not an oracle.
- **Wiping:** Bulla zeroes the encoded bytes after sealing and the plaintext bytes after
  `decode` returns. `decode` must not keep a reference to its array; the docs say so.
- A codec is a storage format: once data exists it changes only through a migration, or by a
  codec that writes a version marker inside the plaintext (such as the codec library's
  `codec-versioned`).

## Errors

One sealed hierarchy, `BullaException`, named for what happened:

| Exception | When |
|---|---|
| `ConfigurationException` | startup, or creating a sealer, opener or refresher, with a message naming what to change |
| `RefusedException` | an envelope or header can't be opened or parsed; one message whatever the cause |
| `KeyServiceUnavailableException` | a key service can't be reached; retryable |
| `KeyUnusableException` | a key service refuses a key (disabled, destroyed, no permission) |
| `CodecException` | the codec failed; purpose and cause class only |

Add-on signature schemes and key wrappers report configuration problems with
`ConfigurationException` (`Engine.verifies` relies on that today with
`BullaConfigurationException`).

Plain Java exceptions are for programming errors only: `IllegalArgumentException` when a kind is
built wrongly or a context function returns null or blank; `NullPointerException` for null
arguments; `IllegalStateException` for `vouch` on a sealer that doesn't sign, a refresh that
doesn't converge, a re-sign outside the owning identity, and `openVerified` reading more than
`maxBytes`, as today.

## Spring

- The starter binds `signers` and `verifiers` with their `keys` lists and refuses `source:`.
- For 0.3 only, it keeps the old flat signer fields (`bulla.signers.x.sid`, `alg`, `public-key`,
  `private-key`, `private-key-ref`) bindable so startup can refuse them with a migration message
  instead of Spring's generic unknown-property error (`BullaProperties` uses
  `ignoreUnknownFields = false`). The message gives both choices: "if `x` is another service
  whose values this service accepts, move it to `bulla.verifiers.x.keys`; if it is an earlier
  key of one of this service's signers, add it to that signer's `keys`." Removed in 0.4.
- It registers the Micrometer stale listener when Micrometer is present and no `StaleListener`
  bean exists; otherwise the logging default applies. On an open-only service the listener is
  accepted and never called.
- No properties for kinds, sealers, openers or refreshers: applications build them from the
  `Bulla` bean, typically as `@Bean`s.

## Migration from 0.2

| 0.2 | This design |
|---|---|
| `bulla.seal(bytes, ctx)` | `bulla.sealer(Kind.raw()).seal(ctx, bytes)` |
| `bulla.open(bytes, ctx)` | `bulla.opener(Kind.raw()).openDetailed(ctx, env)` |
| `sealDetached`, `Detached` | `streamSealer(kind).sealDetached(ref, bytes)`, `DetachedEnvelope` |
| `sealing`, `SealingStream`, `finish()` | `streamSealer(kind).sealing(ref, out)`, `SealingStream`, `finish()`, unchanged |
| `sealingDetached`, `DetachedSealing` | `streamSealer(kind).sealingDetached(ref, out)`, `DetachedSealing` with a `DetachedHeader` and a `SealingStream` |
| `opening`, `openingDetached` | `streamOpener(kind).opening(...)`, `openingDetached(...)`, returning `OpeningStream` with `result()` |
| `openDetached(header, body, ctx)`, `openVerified` | `streamOpener(kind).openDetached(ref, detached)`, `openVerified(ref, in, max)` |
| `Envelope` utility class (`toText`, `fromText`, `header`) | `Envelope` and `DetachedHeader` value types; detached bodies have no text form |
| `Opened(bytes, writer, keyName, keyVersion, staleness)` | `Opened<V>(value, writer, staleness, openedBy)`; `bytes()` is `value()`; key name and version are `openedBy()` |
| `Staleness(stale, fix, reasons)`, `stale()`, `Fix` | `Current()` / `Stale(reasons)` / `Unmeasured()`; no `Fix` |
| `Opened.staleness()` throwing on open-only | `Unmeasured()` |
| `rewrap`, `reencrypt`, `resign` | `bulla.refresher(kind).refresh(ref, env)` (`readerRefresher` on a reader) |
| unconditional `rewrap` (onto new key versions) | `refresh(ref, env, ALWAYS_REWRAP)` |
| unconditional `reencrypt` (a new data key, cipher unchanged) | open and seal again |
| `resign` of a value signed by a different signer entry | add that key to the identity, then `refresh`; or `vouch` |
| `rewrapHeader(header, ctx, options)`, with or without a body | `refreshHeader(ref, header, options)`, `refreshHeader(ref, header, body, options)` |
| `recontext` (kind-wide) | `.previously(...)` on the kind or raw kind, plus `refresh` |
| `recontext` (one value to another reference) | a raw refresher with the old context as previous (see Moving one value) |
| `attest` | `Sealer.vouch` |
| `RewrapOption.VERIFY_BODY`, `DROP_FOREIGN` | `RefreshOption`: always verifies attached bodies; `DROP_FOREIGN_SLOTS`, `ALWAYS_REWRAP` |
| `IllegalStateException` from fix operations that can't proceed | `Obstacle`s in `Refreshed` |
| `Writer.Signed(sid, sigAlg)` | `Writer.Signed(identity, sid, alg)` |
| `configurationSummary()`, `ConfigurationSummary` | `summary()`, with identities, lineages and stale reporting |
| `BullaConfigurationException`, `EnvelopeOpenException` | `ConfigurationException`, `RefusedException` |
| (none) | `CodecException` |
| `BullaBuilder.signer(SignerConfig)`, `sealSigner(name)` | identities with key lists; `sealSigner` names an identity |
| `bulla.signers` (one key per entry) | `bulla.signers` and `bulla.verifiers`, identities with `keys` |
| rotating by pointing `seal.signer` at a new entry | adding a key to the identity (see Rotating) |
| rewrap reads only the header unless asked | refresh always verifies an attached body (a cost on large values; detached headers use `refreshHeader`) |

Every example moves:

- agility: `Migration`, `RecordController`.
- spring-boot: `ConnectionService`, `DemoKeys`, `EnvelopeView`.
- cli: every command that touches the API (`StoreCommands`, which prints the key name, now
  `openedBy().keyName()`; `RefreshCommand`, which switches on `Fix`, now on `Refreshed`;
  `AttestCommand`, `FileCommands`, `RetireCommand`, `InventoryCommands`, `CbomCommand`,
  `SetupCommands`) and its `Workspace` and `DemoKeys`. The CLI's `sign <alg>` demo switches
  `sealSigner` between separate signer entries; under identities those would never be
  signer-stale, so the demo becomes one identity whose key list grows, and the `CommandsTest`
  expectations for "re-signed" and "still stale" change with it.

## Verification-key sources (deferred)

Fetching verifier keys from X.509 or JWKS is deferred, SPI included. Core has no refresh
lifecycle, loads signature schemes only for algorithms configuration names, and summarises
static keys; and retention until swept, certificate expiry (the signature input carries no
signing time), empty or failed loads, startup without network and limits on which sids a source
may publish need deciding with an implementation in hand. This design keeps room: `source:` is
reserved, an identity already holds a list of keys, and sources can only ever add keys to
verifier identities, never to a signer's lineage.

Standards status as of December 2026: ML-DSA and SLH-DSA in X.509 are RFC 9881 and RFC 9909;
ML-DSA in JOSE/COSE is RFC 9964 (the `AKP` key type); SLH-DSA in JOSE/COSE is still a draft
covering only the two 128s sets. X.509 is the first candidate.

## Documentation

- Rewrite "Getting started" around a kind, a sealer, an opener and a refresher.
- A page per use case: own data, one writer and other readers (leading with `writtenBy`), bytes
  and streams (`Kind.raw()`, stream sealers, detached headers).
- API conventions: sealed outcomes, exhaustive switches, exceptions vs outcomes.
- Configuration: identities, `signers` and `verifiers`, qualified identity names, the migration
  from 0.2.
- Rotation: routine and after a compromise, the behaviour change, and `Rejected` values holding
  a key back from retirement.
- Keeping values current: the sweep with compare-and-set and a catch for `RefusedException`,
  `Rejected` and obstacles, who refreshes per topology, `readerRefresher` and its precondition,
  `ALWAYS_REWRAP` with row selection by key version, the stale listener and its defaults, and
  never vouching automatically.
- Streams: `finish()`, reading to the end before `result()`.
- Large values are byte kinds from the start.
- Changing a kind's context with `.previously`, its weaker binding while declared, unsigned
  legacy values, and moving one value to another reference.
- Why the data key is 32 bytes (strength, not size, is what it fixes; HKDF derives cipher keys
  of any length).
- The committed development key recipe (`application-dev.yml` plus `bulla.forbid.keys` in
  production), and that changing a kid's secret or a sid's public key makes old values fail like
  tampered ones.
- Migration from 0.2, from the table above.
- Every example (agility, cli, spring-boot) moves to the new API.

## Follow-ups (not designed here)

- **JPA module:** `@Sealed("purpose")` on an entity field becomes a kind built at startup
  (reference: the entity; context from `@Id` and `@TenantId`; codec from the field type), with
  optional fixing on load through a refresher and optimistic locking.
- **Verification-key sources** (`bulla-x509` first), with the SPI designed alongside.
- **Remove the 0.3 migration binding** in 0.4.
- **A bulk refresh job** (already planned as an add-on) built on `Refresher`.
- **Per-tenant keys:** a kind choosing its sealing key from the reference.
- **Public keys supplied by `PrivateKeyHolder`s** for held signing keys.
- **The relationship with `codec-crypto`.**
- **Identities for sealing keys:** rotating sealing keys today means renaming key entries;
  identities with key lists may be the model there too.

## Left to the builder

- Package layout; type names for identities and keys in the builder API; whether `Bulla` takes
  `Kind` and `RawKind` through overloads or a sealed common supertype.
- How core shares one authentication and unwrap across a refresh's steps and across candidate
  contexts.
- Test structure, provided every validation rule, every signing and ordering rule, every outcome
  case and obstacle (with its precedence), both rotation procedures' observable steps, and every
  row of the errors and migration tables is covered.

## Revision history

### Revision 7 (after the review of revision 6)

- **Refreshers can't cut a writer off:** refresh moves values onto this service's seal policy and
  drops other configured slots, so `bulla.refresher(kind)` is refused for a `writtenBy` kind
  this service doesn't sign for; `bulla.readerRefresher(kind)` is the explicit opt-in, with the
  precondition that the reader's sealing keys and cipher are the writer's (B1).
- **Streams keep `SealingStream.finish()`:** closing without it abandons, so a failure can't
  seal a truncated value (B2).
- **`Rejected` only after full verification;** a header-only refresh checks no writer rule and
  carries the signature over unverified; the sweep example catches `RefusedException` (S1).
- **Obstacles ordered by who can resolve them,** with a reason-by-obstacle table (S2).
- **`BodyRequired` split** from `NeedsReseal`; an unsigned context move applies without the body
  (S3).
- **`refreshHeader` takes options** (S4).
- **`ALWAYS_REWRAP` defined:** treats values as `SLOT_SET`, never `Unchanged`, with row selection
  by key version in the docs (S5).
- **Open-only services accept a listener and never call it;** a fourth summary state (S6).
- **An equal previous context is skipped,** not refused (S7).
- **Kind equality** includes the reference class and entry types; rebuilt kinds "may" be refused;
  large values are byte kinds (S8).
- **Migration table** gained unconditional `reencrypt`, cross-entry `resign`, `finish()`, header
  options and the full example list; moving one value to another reference is documented through
  a raw refresher (S9).
- Considers: every `Refreshed` arm generic; `OpeningStream.result()` returns a sealed
  `StreamResult` instead of throwing; `Opened<byte[]>` exempt from array copying; `Rejected`
  holds keys back from retirement; refresher creation logs unconfigured `writtenBy` names; the
  stale log's flush rule.

### Revision 6 (after the review of revision 5)

- **Refreshing is its own capability:** `bulla.refresher(kind)`, available on any service that
  can seal, for any kind; `Sealer` loses `refresh` (B1).
- **Re-signing keeps the owning identity:** refresh re-signs with the local signer identity that
  owns the writer's sid; `OtherIdentity` and `NoSigner` are gone (B2, and S7's re-encrypt case).
- **`Rejected(writer)`** is its own `Refreshed` arm; one `Remaining` per unfixed reason with a
  stated obstacle precedence (B3).
- **Detached headers:** `refreshHeader` with and without a body, `Refreshed<E>` generic over the
  stored form, a `DetachedHeader` type, and `BodyRequired` covering every fix that changes the
  body (B4).
- **Context methods with distinct names:** `context`, `contextUuid`, `contextLong`, `contextInt`
  (B5).
- **`ALWAYS_REWRAP`** for moving onto new key versions; `Opened` keeps the key name and version as
  `OpenedBy` (S1).
- **`Staleness.Unmeasured()`** for open-only services, instead of a throwing accessor (S2).
- **Stale reads are reported by default:** logged unless a listener is configured or reporting is
  explicitly ignored, and the summary says which (S3).
- **Several `.previously` entries**, `.previously` on raw kinds; moving one value to another
  reference is an accepted loss (S4).
- **Streams specified:** return types, `OpeningStream.opened()`, when the listener fires, byte
  kinds only (S5).
- **`RawKind`** is its own type with no context methods, labelled `raw` (S6).
- **`.unsigned()`** stated plainly; purpose unique per `Bulla` (S7, and a consider).
- **Migration:** refresh always verifies attached bodies; the table gained the missing rows (S8,
  S9).
- **`.previously` warns while declared**, and an equal previous context is refused (S10).
- **Vouch audits** the purpose and previous writer and is never automatic (S11).
- Considers taken: re-signing outside the identity is an `IllegalStateException`, not a public
  exception; `StaleRead` is metrics-only and carries the purpose; openers need only one listed
  writer configured; qualified identity names in the docs; `SIGNER` worded once.
- The data key stays 32 bytes, with the reasoning recorded.

### Revision 5

Designed the public API from first principles instead of as a layer over 0.2's: one API around
kinds; `writtenBy` on the kind; four verbs with the fix operations and `adopt` gone; sealed
`Staleness` with no `Fix`; the shared outcome vocabulary; one stale listener; exceptions renamed;
a migration table; three more convention rules.

### Revision 4

Folded in the third review of the layered design: one signer-staleness rule; the compromise
procedure as readers-then-writers; adoption outcomes; one unwrap for legacy contexts; `attest`
stated fully; duplicate-kind rules; unique identity names; the 0.3 migration binding; pausing
sweeps during a switch; destroying retired keys; codec nulls and wiping; parsing rules.

### Revision 3

Identities own a `keys` list, with exactly one private key signing and the list as lineage;
unique sids; both rotation procedures; refusal only after full authentication; the source SPI
deferred; startup rules for the split; the layer moved into core with its own codec interface.

### Revisions 1 and 2

A typed layer over the 0.2 API, the `signers`/`verifiers` split, lineage, and per-call signer
policy.
