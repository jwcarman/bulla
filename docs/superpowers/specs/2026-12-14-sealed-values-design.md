# Bulla's public API: kinds, sealers and openers

Status: draft, revision 5. Revision 4 designed a layer over today's API; this revision designs
Bulla's whole public API from first principles instead, keeping every mechanic underneath (the
byte format, slots, key backends, signatures, staleness, rotation). It needs a review and then
approval. The revision history is at the end.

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
is impossible to drop silently, and keeping values current is one verb. There is one way in,
for typed values and raw bytes alike.

## Use cases

1. **An application's own data at rest.** One application writes and reads its own values,
   typically in a database column. It holds a local or KMS key; signatures add little, since
   it is both writer and reader. What matters is that a value copied to another row or field
   doesn't open, and that rotation finishes.
2. **One writer, other readers.** A writer puts values somewhere the readers don't control: a
   cache, a queue, a shared table, object storage. Readers must be able to insist that a value
   was written by that writer. Writer and readers are separate services, possibly separate
   codebases.
3. **Bytes and streams.** Tools and services that seal files, blobs or streams with a context
   they build themselves, attached or detached.

All must stay storage-agnostic: Bulla never knows or cares where a value is kept.

## Goals, non-goals, anti-goals

Goals:

- One public API with a small vocabulary: four ideas (kind, envelope, sealer/opener,
  identity) and four verbs (`seal`, `open`, `refresh`, `vouch`).
- Seal and open typed values with no hand-built `Context`.
- One declaration of a value's purpose, context, encoding and writer, shared by writer and
  reader, so the two cannot disagree.
- Types that offer only what the service can do: a reader has no `seal` method.
- Every configuration mistake fails at startup or when a sealer or opener is created, not on
  first use.
- Reads have no side effects: opening never writes anything back.
- Staleness can't be silently dropped, and keeping values current is one call with a clear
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
- **Any byte format change.** Envelopes are byte-for-byte what they are today.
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
   the typed one beside it, each with its own vocabulary. Rejected for the anti-goal of two ways
   to do the same thing.
3. **One API built around kinds, with raw bytes as just another kind.** **Chosen.**

Also rejected along the way:

- **One combined object per value** with `seal`, `open` and `refresh`: a reader would hold a
  `seal` method it can't use.
- **A separate `bulla-values` module depending on the codec library**, or core depending on
  `codec-core`: a two-method codec interface in core avoids both.
- **A separate `Binding`** with the codec chosen per sealer or opener: the codec is part of the
  stored format, so it belongs on the kind.
- **Automatic fixing on read**: reads would write, racing concurrent updates and breaking
  read-only transactions, and values nobody reads would never be fixed.
- **Signer settings on sealers and openers** (`.signer`, `.signedBy`, `.unsigned`): who writes a
  kind is part of its format, so it is declared once on the kind (`writtenBy`).
- **Public fix operations** (`rewrap`, `reencrypt`, `resign`, `recontext`) and a `Fix` in
  `Staleness`: callers would choose an operation that Bulla can choose better. `refresh` decides.
- **A separate `adopt` verb** for moving values onto a kind's context: a value read under a
  previous context is just stale, so `refresh` moves it.
- **One signer or verifier entry per key, with lineage as references to other entries**, and
  **`current` / `previous` blocks**: replaced by identities that own a flat `keys` list.
- **"The first key in the list signs"**: reordering would silently change the signing key.

## API conventions

Every outcome type follows one rule:

- **A closed set of alternatives where any one carries data** is a sealed interface with one
  nested record per case; a case with no data is a record with no components. Callers switch
  exhaustively with no `default`, so a new case is a compile error.
- **A closed set of plain labels**, where no case carries data, is an enum.
- **A single shape** is a record. Records copy arrays in and out and define equality by
  content.

Three refinements keep the cases consistent:

- **Arms are alternatives that exclude each other.** Things that can be true together go in a
  set inside an arm (a value can be stale for several reasons at once, so `Stale` holds a set of
  reasons; it can't be both current and stale, so those are arms).
- **A collection inside an arm is never empty.** If emptiness means something, it is its own
  arm.
- **States are named for the state** (`Current`, `Stale`, `Signed`); **operation results are
  named for what happened**, in one vocabulary shared by every operation: `Unchanged`,
  `Updated`, `Partial`, `Blocked`.

And two boundaries:

- **Never** a flag plus fields that mean something only in some states, and never `null`
  standing for a case.
- **Exceptions are not outcomes.** A configuration mistake, an operation this service isn't
  configured for, a refused value and a key-service outage are exceptions, in one sealed
  hierarchy (see Errors).

## Overview

```java
// shared by writer and reader, typically in a small shared module
public static final Kind<QuoteRef, Quote> PRICE =
    Kind.of("quote-price", QuoteRef.class, QUOTE_CODEC)
        .context("tenant", QuoteRef::tenantId)
        .context("id", QuoteRef::id)
        .writtenBy("pricing-svc");

// writer
Sealer<QuoteRef, Quote> prices = bulla.sealer(PRICE);
Envelope env = prices.seal(ref, quote);                    // signs as pricing-svc
store.put(ref, env.text());

// reader
Opener<QuoteRef, Quote> prices = bulla.opener(PRICE);
Quote quote = prices.open(ref, Envelope.fromText(stored)); // accepts only pricing-svc

// keeping values current (a sweep on the writer)
switch (prices.refresh(ref, env)) {
  case Refreshed.Unchanged() -> { }
  case Refreshed.Updated(Envelope fresh) -> store.replaceIfUnchanged(ref, env, fresh);
  case Refreshed.Partial(Envelope fresh, List<Remaining> left) -> {
    store.replaceIfUnchanged(ref, env, fresh);
    residue.add(ref, left);
  }
  case Refreshed.Blocked(List<Remaining> left) -> residue.add(ref, left);
}
```

## The public surface

| Type | What it is | Members |
|---|---|---|
| `Bulla` | the configured instance | `sealer(kind)`, `opener(kind)`, `streamSealer(kind)`, `streamOpener(kind)`, `summary()`, `cbom(options)` |
| `Kind<R, V>` | what a value is | `of`, `ofString`, `ofBytes`, `raw()`; `.context(...)`, `.writtenBy(...)`, `.unsigned()`, `.previously(...)` |
| `Sealer<R, V>` | this service's writing for one kind | `seal`, `refresh`, `vouch` |
| `Opener<R, V>` | this service's reading for one kind | `open`, `openDetailed` |
| `StreamSealer<R>`, `StreamOpener<R>` | streamed and detached forms, for byte kinds | see Streams and detached envelopes |
| `Envelope` | the stored form, attached | `text()`, `bytes()`, `header()`, `fromText`, `fromBytes` |
| `DetachedEnvelope` | a header and a body kept apart | `header()`, `body()` |
| `HeaderView` | the key-less view of a header | as today |
| `Context` | flat associated data | as today |
| `Opened<V>` | record | `(V value, Writer writer, Staleness staleness)` |
| `Writer` | sealed | `Signed(identity, sid, alg)`, `Unsigned()` |
| `Staleness` | sealed | `Current()`, `Stale(Set<Reason> reasons)` |
| `Staleness.Reason` | enum | `CIPHER`, `SLOT_SET`, `DECRYPT_ONLY_KEY`, `SIGNER`, `CONTEXT` |
| `Refreshed` | sealed | `Unchanged()`, `Updated(envelope)`, `Partial(envelope, remaining)`, `Blocked(remaining)` |
| `Remaining` | record | `(Staleness.Reason reason, Obstacle obstacle)` |
| `Obstacle` | sealed | see Refresh |
| `ValueCodec<V>` | interface | `encode`, `decode`; `utf8()`, `bytes()`, `of(...)` |
| `StaleListener` | interface | `staleRead(StaleRead)` |
| `StaleRead` | record | `(Kind<?, ?> kind, Staleness.Stale stale, Writer writer)` |

Package placement is left to the builder.

## `Kind<R, V>`: what a value is

A description of one kind of value. It holds no keys and performs no operations; it is a
constant that writer and reader both build from. It is immutable; every builder method returns
a new kind.

- **`R`, the reference:** the identity of what the value belongs to, the information a reader
  has when it wants the value back (a tenant and an id). It is deliberately not the object that
  contains the value: a reader usually holds only the identity. An entity can serve as `R` when
  that is convenient. `Kind.of(purpose, R.class, codec)` takes the class so the chained
  `.context(...)` calls infer `R`.
- **`V`, the value type,** with a `ValueCodec<V>` (see Codecs). `Kind.ofString(purpose, R.class)`
  and `Kind.ofBytes(purpose, R.class)` use the built-in codecs.
- **Purpose:** required. It names the kind of value (`plaid-access-token`) and must never change
  once data exists. It is written by the user, never derived from a class, field or column name,
  so refactors and column renames cannot break stored values. It goes into the context under
  the key `purpose`.
- **Context entries:** flat, one key per call, each with a static string value or a function of
  `R`. Functions are typed: `Function<R, String>`, `Function<R, UUID>`, `ToLongFunction<R>` and
  `ToIntFunction<R>`, each with a defined canonical string form (a `UUID`'s standard lowercase
  form, a number's decimal form). There is deliberately no `toString()` fallback, since a
  record's or enum's `toString()` changes on a rename.
- **No other source of context.** No request-scoped, thread-local or ambient values. A tenant
  must be on `R`. This is an API rule Bulla can't enforce (a function could still read ambient
  state), and the docs say so. A version or sequence number on `R` is the natural place for
  rollback protection.
- **Who writes it** (see Identities): one of three states.
  - `.writtenBy("pricing-svc", ...)`: the writer signs as its identity from this list, and the
    reader accepts only these identities; unsigned values are refused.
  - `.unsigned()`: the writer never signs. The reader accepts a value unsigned or signed by any
    trusted writer, subject to the opening key's signature policy.
  - Neither: the writer signs as the service's default signer (`bulla.seal.signer`) if it has
    one; the reader accepts any trusted writer, subject to the opening key's signature policy.
- **Previous context:** `.previously(ref -> Context)` declares the context values of this kind
  were sealed under before (hand-built, or from before a context change). See Changing a kind's
  context.

**`Kind.raw()`** is the kind for bytes with a caller-built context: `Kind<Context, byte[]>`,
whose reference is the context itself, with no purpose added and the bytes codec. It supports
`.writtenBy` and `.unsigned` but not `.context` or `.previously`. It is how tools and
byte-level services use Bulla, with the same signer rules, staleness and refresh as everyone
else.

Validation, when the kind is built (`IllegalArgumentException`): a blank purpose; a blank key; a
key declared twice; `purpose` used as a key; more entries than `Context` allows; an empty or
blank `writtenBy` name; both `writtenBy` and `unsigned`. At every operation: a context function
(or the previous-context function) returning `null`, or a string function returning a blank
string, is refused with an exception naming the purpose and the key, never a value; the null
check runs before any conversion.

## `Envelope`: the stored form

An immutable value wrapping attached-envelope bytes.

- `text()` (the `bulla1.` text form, for text columns, JSON and caches) and `bytes()` (raw, for
  binary columns, files and queues). The caller chooses the storage form at the edge.
- `Envelope.fromText(String)` and `Envelope.fromBytes(byte[])` rebuild one from storage. Both
  parse the header eagerly and decode strictly; malformed input, a detached header and a
  detached body are refused with `RefusedException` and its usual single message. `null` is a
  `NullPointerException`.
- `header()`: the key-less `HeaderView` (cipher, frame size, slots with their kids and
  algorithms, signer sid and algorithm). Everything in the header is in the stored bytes, so a
  tool can read it later without keys, and an application may copy, say, the slot kids into an
  indexed column to find rows still on an old key.
- It copies its bytes in and out. Equality is by bytes; `toString` never prints the envelope.

`DetachedEnvelope(header, body)` is the same idea for a header and body stored apart; its
`header()` is the header bytes with the same view available.

## `Sealer` and `Opener`

Built by the configured `Bulla`:

- `bulla.sealer(kind)` returns a `Sealer` with `seal`, `refresh` and `vouch`.
- `bulla.opener(kind)` returns an `Opener` with `open` and `openDetailed`.

They have no configuration methods: everything they need is on the kind and in the service's
configuration. Both are immutable and thread-safe. A service that writes and reads builds both
from the same kind.

**Creating a sealer** is refused (`ConfigurationException`, naming the purpose and the
identities) when:

- the `Bulla` is open-only;
- the kind is `writtenBy` identities none of which, or more than one of which, are under this
  service's `signers` (the message says which);
- the kind is `.unsigned()`, or has no `writtenBy` and the service has no default signer, while
  a sealing key requires signatures.

**Creating an opener** is refused when a `writtenBy` name is not a configured identity in either
section.

**Duplicate kinds:** two kinds with the same purpose and the same context keys produce envelopes
that open under each other, so they must also agree on the codec and on who writes them. A
`Bulla` refuses to create a sealer or opener for a kind whose purpose and context keys match one
it has already seen but whose codec is not `equals` to that one's, or whose `writtenBy`
differs. The message names the purpose. A refused creation is not recorded. The record of kinds
seen is thread-safe. Because codecs built with `ValueCodec.of` are equal only to themselves, the
docs say to build each kind and its codec once, as constants.

### Seal

`seal(ref, value)` refuses a `null` value (`NullPointerException`), encodes with the codec,
builds the context from the reference, and seals under the seal policy, signing as the writer
resolved above (or not signing). It returns an `Envelope`.

### Open

- `open(ref, envelope)` returns `V`.
- `openDetailed(ref, envelope)` returns `Opened<V>(value, writer, staleness)`, for a reader that
  needs to know who wrote the value (a kind `writtenBy` several identities, or one that accepts
  unsigned values) or wants the staleness directly.

Both build the context, authenticate under the kind's writer rule (enforced during
authentication; see Signing rules), then compute staleness, report it to the stale listener if
the value is stale, and only then decode. A refused value is never decoded or reported. If the
kind has a previous context, a value that authenticates only under it opens too, and is
reported stale with `CONTEXT`.

`Opened.staleness()` on an open-only `Bulla` throws `IllegalStateException`: there is no seal
policy there to measure against, and asking is a misuse rather than a case.

### Refresh

`refresh(ref, envelope, options...)` brings a value up to the current seal policy, as far as
this service can, choosing the operations itself. It never calls the codec, so a sweep survives
codec or schema problems, and never calls the stale listener.

- It authenticates the value under the kind's context or its previous context, accepting any
  trusted writer, with unsigned values accepted per the opening key's signature policy: it must
  see the values it reports on, whatever the kind's writer rule says. (A value from a writer the
  kind doesn't accept is reported as an obstacle, not refused, so a sweep can find it.)
- It computes staleness and applies every fix this service can: moving a value off a previous
  context, rewrapping onto the current sealing keys, re-encrypting under the current cipher,
  re-signing with the current signing key. A re-encrypt fixes cipher, slots and signer in one
  step; otherwise at most a context move, a rewrap and a re-sign are needed. The implementation
  bounds the loop and throws `IllegalStateException` if it doesn't converge, which would mean
  the fix and staleness logic disagree.
- It always verifies the body. Foreign slots (keys this service doesn't configure) are kept,
  since they may be how another service opens the value, unless the caller passes
  `RefreshOption.DROP_FOREIGN_SLOTS`. Forbidden slots are not foreign and are always dropped.
- **Outcome** (`Refreshed`):
  - `Unchanged()`: nothing was stale.
  - `Updated(envelope)`: fixed; the value is now current.
  - `Partial(envelope, remaining)`: some fixes applied; `remaining` (non-empty) is what this
    service couldn't fix. Example: a value on a decrypt-only key that also needs a cipher change
    but has foreign slots is rewrapped off the retiring key (the urgent part) and reports
    `Remaining(CIPHER, ForeignSlots())`.
  - `Blocked(remaining)`: stale, and nothing could be applied.
- **`Remaining(reason, obstacle)`** says what is still stale and why. `Obstacle` is sealed:
  - `ForeignSlots()`: a cipher change is needed and foreign slots are present.
  - `UnsignedValue()`: a sealing key requires signatures and the value is unsigned; vouch for it
    first.
  - `SlotLimit()`: the fix would exceed eight slots.
  - `NoSigner()`: the fix must re-sign a signed value (a re-encrypt, a context move or a
    re-sign) and this sealer doesn't sign.
  - `OtherIdentity(String identity)`: the fix must re-sign a value written by another signer
    identity configured in this process. A sweep routes it to a sealer for a kind written by
    that identity.
  - `OutsideIdentity()`: the fix must re-sign a value whose writer is not one of this service's
    signer identities. Only its writer can fix it.
  - `NotAccepted(Writer writer)`: the value authenticated, but its writer is not one the kind
    accepts. Nothing is applied: it may be a planted value, and the sweep reports it.
  - `BodyRequired()`: a detached header needs a re-encrypt, which needs the body (header-only
    refresh; see Streams).
- Obstacles are returned structurally by core, never parsed from exception messages.
- **Transient failures** (a key service unreachable) throw `KeyServiceUnavailableException`
  unchanged, so a sweep can retry.
- **Cost:** a refresh authenticates and unwraps once and applies its steps from that state.
- The caller owns the write and its concurrency: the docs show writing back only if the stored
  value hasn't changed meanwhile (compare-and-set).

### Vouch

`vouch(ref, envelope, reason)` is the deliberate escape hatch: it signs the value as this
sealer's identity whoever wrote it, and returns the new envelope with the context it was found
under (kind or previous). An existing signature from a trusted, non-forbidden signer is checked
first; one from an unknown or forbidden signer is dropped unread. So vouching endorses the
content, including a forgery signed by a compromised key. It requires a non-blank reason and an
audit logger recording `INFO`, and it audits who vouched, for what, and why. On a sealer that
doesn't sign it throws `IllegalStateException`. `refresh` never vouches.

## Streams and detached envelopes

For byte kinds (`Kind<R, byte[]>`, including `Kind.raw()`), `bulla.streamSealer(kind)` and
`bulla.streamOpener(kind)` offer the forms that don't fit a single value in memory, with the
same writer rules, staleness and refusal behaviour:

- `StreamSealer`: `sealing(ref, OutputStream)` (attached, streamed), `sealDetached(ref, bytes)`
  and `sealingDetached(ref, OutputStream body)` (detached); and `refreshHeader(ref, header)`,
  which refreshes a detached header without its body. A header that needs a re-encrypt reports
  `BodyRequired()`.
- `StreamOpener`: `opening(ref, InputStream)` and `openingDetached(ref, header, InputStream
  body)` (streamed; staleness and writer available after the stream is fully read, as today),
  `openDetached(ref, DetachedEnvelope)` and `openVerified(ref, InputStream, maxBytes)`.

The exact method set mirrors today's core streaming and detached capabilities and is left to
the builder; nothing here changes their semantics.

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
  `verifiers.pricing-svc`.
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
  `<sid>`; re-signs values from `<sids>`". The CBOM lists every key.

### Signing rules

- **The writer's identity.** On every open, core resolves a verified writer's sid to the
  identity that owns it and reports `Writer.Signed(identity, sid, alg)`.
- **Accepting.** A kind's writer rule (`writtenBy`, `unsigned`, or neither) is enforced during
  authentication, where an unconfigured signer is refused today, so a refusal by `writtenBy` has
  the same timing and KMS behaviour as any untrusted signer. A missing signature where the rule
  requires one is refused at the same point, before any slot is tried (the header shows it).
  The opening key's `required` signature policy is enforced after unwrap, as today.
- **Lineage.** A signer identity's lineage is its own `keys` list: the signing key and its
  earlier keys. Nothing else defines lineage, and no source can ever add to it.
- **Signer staleness, one rule on every path:** a value is stale with `SIGNER` if and only if its
  writer's sid is a non-signing key of a signer identity configured here. `Writer.Signed.identity`
  names that identity, the only one that can fix it. Values signed by verifier identities, and
  unsigned values, are never signer-stale.
- **Re-signing stays within an identity.** Refresh re-signs (by re-signing, re-encrypting or
  moving context) only values whose writer is in the sealer's own identity; others become
  `OtherIdentity` or `OutsideIdentity` obstacles. In core this is enforced by the operation
  itself, and a violation that reaches it (a bug, or a future caller) throws
  `OutsideIdentityException`, only after the value has fully authenticated, including its
  signature over the body. Today's engine makes the re-sign decision earlier
  (`Engine.resealed` calls `signingFor.apply(...)` before `verifyBody`; `Engine.reencrypt`
  calls `resigning(...)` before opening the body); the builder moves it after verification.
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

## Staleness

`Staleness` is `Current()` or `Stale(reasons)`, with `reasons` a non-empty set of:

- `CIPHER`: the data cipher is not the current seal cipher.
- `SLOT_SET`: the slots for keys configured here are not exactly the current sealing keys.
- `DECRYPT_ONLY_KEY`: a slot is for a decrypt-only or forbidden key.
- `SIGNER`: the writer's sid is an earlier key of a signer identity configured here.
- `CONTEXT`: the value authenticated only under its kind's previous context.

It says what is wrong, not what to do: `refresh` decides that.

**The stale listener.** A `Bulla` takes at most one `StaleListener`, called with a
`StaleRead(kind, stale, writer)` after every successful, accepted open of a stale value, before
decoding. The writer tells a sweep which identity can fix a signer-stale value. A listener that
throws is logged (naming the purpose, never the value) and the open still succeeds. Configuring
one on an open-only `Bulla` is refused at startup, since it has nothing to measure. The Spring
starter registers a Micrometer counter as the listener when Micrometer is present, tagged by
purpose and reason, so counting stale reads needs no code; an application's own `StaleListener`
bean replaces it.

**Who sweeps, per topology:**

- **Own data:** the application sweeps with its own sealers and watches the counter. With more
  than one signer identity, the sweep keeps a sealer per identity and routes `OtherIdentity`
  results.
- **Writer and readers with local or KMS keys:** the writer sweeps. Readers can't tell when the
  writer's data is stale (an open-only reader has no staleness; a reader that also seals
  measures against its own policy and identities), so progress is measured on the writer.
- **ML-KEM (the writer holds only the public key):** the writer can't open, so it can't refresh.
  A reader holding the private key can rewrap (the signature is carried over) but can't re-sign
  or re-encrypt. A cipher or signer change needs the writer to seal again from the source.

## Changing a kind's context

Values sealed before a kind existed (Ledgerless's `table`/`column`/`id` contexts with no
`purpose`), or before its context changed, don't authenticate under the kind's context. The
kind declares the old one:

```java
static final Kind<TokenRef, String> TOKEN =
    Kind.ofString("plaid-access-token", TokenRef.class)
        .context("id", TokenRef::id)
        .previously(ref -> Context.of("table", "items", "column", "token", "id", ref.id()));
```

- **Reading:** openers authenticate under the kind's context or, failing that, the previous
  one. Slot unwrapping doesn't depend on the context (a slot's binding hash comes from the slot
  alone, `SlotCrypto.bindHash`), so core unwraps once and checks the header MAC under each
  context in turn: an un-migrated value costs one key-service call, not two. Only an
  authentication failure falls through; `KeyServiceUnavailableException` and
  `KeyUnusableException` propagate. A value that fails under both is refused.
- **Migrating:** a value read under the previous context is stale with `CONTEXT`, so the
  ordinary refresh sweep moves it (with any other fixes, in one write). Moving re-signs, so the
  signing rules apply: a value from another identity becomes an obstacle.
- **Unsigned values** stay unsigned when moved, since refresh never vouches. On a key whose
  signature policy is `optional`, they open and move; if the current sealing keys require
  signatures, refresh reports `UnsignedValue()` and an operator who stands behind the data
  vouches for it. On a key whose policy is `required` (it changed after sealing), the value
  can't be opened; `vouch` can still reach it (it doesn't apply the key's policy), so the
  operator vouches first and the sweep then moves it.
- **Finishing:** when the sweep reports nothing stale with `CONTEXT`, delete the `.previously`
  line from the kind, on writer and readers alike.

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
- The layer never passes `null` to `encode`. A codec returning `null`, or throwing, is a
  `CodecException` carrying the purpose and the cause's class name only. It never chains the
  cause, since codec messages (Jackson's especially) can quote the input. Decoding happens only
  after full authentication, so it is not an oracle.
- **Wiping:** the layer zeroes the encoded bytes after sealing and the plaintext bytes after
  `decode` returns. `decode` must not keep a reference to its array; the docs say so.
- A codec is a storage format: once data exists it changes only through a migration, or by a
  codec that writes a version marker inside the plaintext (such as the codec library's
  `codec-versioned`).

## Errors

One sealed hierarchy, `BullaException`, named for what happened:

| Exception | When |
|---|---|
| `ConfigurationException` | startup, or creating a sealer or opener, with a message naming what to change |
| `RefusedException` | an envelope can't be opened or parsed; one message whatever the cause |
| `KeyServiceUnavailableException` | a key service can't be reached; retryable |
| `KeyUnusableException` | a key service refuses a key (disabled, destroyed, no permission) |
| `CodecException` | the codec failed; purpose and cause class only |
| `OutsideIdentityException` | a re-sign would change who a value claims to be from; only after full authentication |

Plain Java exceptions are used only for programming errors: `IllegalArgumentException` when a
kind is built wrongly or a context function returns null or blank, `NullPointerException` for
null arguments, `IllegalStateException` for `vouch` on a sealer that doesn't sign or staleness
on an open-only service.

## Spring

- The starter binds `signers` and `verifiers` with their `keys` lists and refuses `source:`.
- For 0.3 only, it keeps the old flat signer fields (`bulla.signers.x.sid`, `alg`, `public-key`,
  `private-key`, `private-key-ref`) bindable so startup can refuse them with a migration message
  instead of Spring's generic unknown-property error (`BullaProperties` uses
  `ignoreUnknownFields = false`). The message gives both choices: "if `x` is another service
  whose values this service accepts, move it to `bulla.verifiers.x.keys`; if it is an earlier
  key of one of this service's signers, add it to that signer's `keys`." Removed in 0.4.
- It registers the Micrometer stale listener when Micrometer is present and no `StaleListener`
  bean exists.
- No properties for kinds, sealers or openers: applications build them from the `Bulla` bean,
  typically as `@Bean`s.

## Migration from 0.2

| 0.2 | This design |
|---|---|
| `bulla.seal(bytes, ctx)`, `bulla.open(bytes, ctx)` | `bulla.sealer(Kind.raw()).seal(ctx, bytes)`, `bulla.opener(Kind.raw()).openDetailed(ctx, env)` |
| `sealDetached`, `sealing`, `opening`, `openVerified`, … | `bulla.streamSealer(kind)`, `bulla.streamOpener(kind)` |
| `Envelope` utility class (`toText`, `fromText`, `header`) | `Envelope` value type (`text()`, `fromText`, `header()`) |
| `Opened` (bytes, writer, key name, key version, staleness) | `Opened<V>(value, writer, staleness)` (see below) |
| `Staleness(stale, fix, reasons)`, `Fix` | `Staleness.Current()` / `Stale(reasons)`; no `Fix` |
| `rewrap`, `rewrapHeader`, `reencrypt`, `resign` | `refresh`, `refreshHeader` |
| `recontext` | `Kind.previously` plus `refresh` |
| `attest` | `vouch` |
| `RewrapOption.VERIFY_BODY`, `DROP_FOREIGN` | always verifies; `RefreshOption.DROP_FOREIGN_SLOTS` |
| `Writer.Signed(sid, sigAlg)` | `Writer.Signed(identity, sid, alg)` |
| `configurationSummary()` | `summary()` |
| `BullaConfigurationException`, `EnvelopeOpenException` | `ConfigurationException`, `RefusedException` |
| `bulla.signers` (one key per entry) | `bulla.signers` and `bulla.verifiers`, identities with `keys` |
| rotating by pointing `seal.signer` at a new entry | adding a key to the identity (see Rotating) |

`Opened`'s key name and key version are dropped from the result; they describe the backend, not
the value, and belong in audit logging and the header view. If the builder finds a real use,
they go back as a nested record, not as loose fields.

**Behaviour change, stated plainly in the CHANGELOG:** rotating by pointing `seal.signer` at a
new entry now creates a new identity, so old values are never signer-stale and never re-signed.
The migration message, the startup summary ("re-signs values from") and the rotation docs all
steer to adding a key to the identity instead.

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

- Rewrite "Getting started" around a kind, a sealer and an opener.
- A page per use case: own data, one writer and other readers (leading with `writtenBy`), bytes
  and streams (`Kind.raw()`, stream sealers).
- API conventions: sealed outcomes, exhaustive switches, exceptions vs outcomes.
- Configuration: identities, `signers` and `verifiers`, the migration from 0.2.
- Rotation: routine and after a compromise, and the behaviour change.
- Keeping values current: the sweep with compare-and-set, obstacles and routing, who sweeps per
  topology, the stale counter.
- Changing a kind's context with `.previously`, including unsigned legacy values.
- The committed development key recipe (`application-dev.yml` plus `bulla.forbid.keys` in
  production), and that changing a kid's secret or a sid's public key makes old values fail like
  tampered ones.
- Migration from 0.2, from the table above.
- Every example (agility, cli, spring-boot) moves to the new API.

## Follow-ups (not designed here)

- **JPA module:** `@Sealed("purpose")` on an entity field becomes a kind built at startup
  (reference: the entity; context from `@Id` and `@TenantId`; codec from the field type), with
  optional fixing on load through `refresh` and optimistic locking.
- **Verification-key sources** (`bulla-x509` first), with the SPI designed alongside.
- **Remove the 0.3 migration binding** in 0.4.
- **A bulk refresh job** (already planned as an add-on) built on `Sealer.refresh`.
- **Per-tenant keys:** a kind choosing its sealing key from the reference.
- **Public keys supplied by `PrivateKeyHolder`s** for held signing keys.
- **The relationship with `codec-crypto`.**
- **Identities for sealing keys:** rotating sealing keys today means renaming key entries;
  identities with key lists may be the model there too.

## Left to the builder

- Package layout, and type names for identities and keys in the builder API.
- The exact stream and detached method set, mirroring today's capabilities.
- How core shares one authentication and unwrap across a refresh's steps and across candidate
  contexts.
- Test structure, provided every validation rule, every signing and ordering rule, every outcome
  case and obstacle, both rotation procedures' observable steps, and every row of the errors and
  migration tables is covered.

## Revision history

### Revision 5

Designed the public API from first principles instead of as a layer over 0.2's:

- One API: `Kind`, `Sealer`, `Opener`, `Envelope`; raw bytes are `Kind.raw()`; streams and
  detached forms come from stream sealers and openers for byte kinds.
- Who writes a kind is declared on the kind (`writtenBy`, `unsigned`), replacing signer settings
  on sealers and openers.
- Four verbs: `seal`, `open`, `refresh`, `vouch`. The fix operations and `adopt` are gone:
  refresh chooses operations, and a value read under `.previously` is stale with `CONTEXT`.
- `Staleness` is `Current` / `Stale(reasons)` with no `Fix`; `Refreshed` uses the shared
  vocabulary `Unchanged`, `Updated`, `Partial`, `Blocked`; new obstacles `NotAccepted` and
  `BodyRequired`.
- One stale listener per `Bulla`, with a Micrometer default in the starter.
- Exceptions renamed for what happened; a migration table from 0.2.
- API conventions gained three rules: arms exclude each other, collections in arms are never
  empty, states named for the state and results for what happened.

### Revision 4

Folded in the third review: one signer-staleness rule with the owning identity on the writer;
the compromise procedure as readers-then-writers; adoption outcomes; one unwrap for legacy
contexts; `attest` stated fully; duplicate-kind rules; unique identity names; the 0.3 migration
binding; pausing sweeps during a switch; destroying retired keys; `Remaining(reason, obstacle)`;
codec nulls and wiping; parsing rules; sealed `Staleness`.

### Revision 3

Identities own a `keys` list, with exactly one private key signing and the list as lineage;
unique sids; both rotation procedures; refusal only after full authentication; the source SPI
deferred; startup rules for the split; the layer moved into core with its own codec interface.

### Revisions 1 and 2

A typed layer (`SealedKind`, `Sealer`, `Opener`, `SealedEnvelope`) over the 0.2 API, the
`signers`/`verifiers` split, lineage, and per-call signer policy.
