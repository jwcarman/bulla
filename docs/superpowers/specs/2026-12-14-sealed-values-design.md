# Sealed values: sealing and opening application values without assembling contexts

Status: draft for approval, then review by Fable.

## Intent

Encrypting a value and storing it somewhere is the most common thing anyone will do with Bulla,
and today it takes more glue than it should. Ledgerless, the first outside adopter, sealed its
Plaid tokens with Bulla 0.2.0 and wrote the same small helpers every adopter will write: UTF-8
conversion around `seal` and `open`, a `Context.of("table", t, "column", c, "id", id)` builder,
and a wrapper that returns a `String` from `open`. That wrapper threw away
`Opened.staleness()`, so Ledgerless's key rotation can never finish: its old keys stay
`decrypt-only` forever. Bulla's own examples repeat the same glue (agility, cli).

This design adds a small layer over the core API so that the easy path is also the correct
one: values go in and come out typed, the context is declared once and always reconstructible,
signatures are checked the way the reader intends, and stale values get rewritten as they are
read.

## Use cases

1. **An application's own data at rest.** One application writes and reads its own values,
   typically in a database column. It holds a local or KMS key; signatures add little, since
   it is both writer and reader. What matters is that a value copied to another row or field
   doesn't open, and that rotation finishes.
2. **One writer, other readers.** A writer puts values somewhere the readers don't control: a
   cache, a queue, a shared table, object storage. Readers must be able to insist that a value
   was signed by that writer. Writer and readers are separate services, possibly separate
   codebases.

Both must stay storage-agnostic: Bulla never knows or cares where a value is kept.

## Goals, non-goals, anti-goals

Goals:

- Seal and open typed values with no hand-built `Context`.
- One declaration of a value's purpose and context that writer and reader build from, so the
  two cannot disagree.
- Types that offer only what the service can do: a reader has no `seal` method.
- Every configuration mistake (an unknown signer, a missing private key, sealing on an
  open-only service) fails when the sealer or opener is created, at startup, not on first use.
- Staleness can't be silently dropped: refreshing is one call, and stale reads are easy to
  count, so operators can see when a rotation isn't finished.
- Reads have no side effects: opening never writes anything back.
- Multi-tenancy is supported from the start, as ordinary context.

Non-goals:

- **JPA / Hibernate integration.** It is a follow-up module built on this design (see
  Follow-ups). This design must not prevent it, and nothing about it is designed here.
- **Per-tenant or per-value sealing keys.** The cipher and sealing keys stay the global seal
  policy (`bulla.seal.cipher`, `bulla.seal.keys`). See Follow-ups.
- **Migrating existing plaintext.** Encrypting an existing column is done with an explicit
  migration (a new column, a job that seals into it, then a switch); nothing opens plaintext
  on the fly.
- **Any byte format change.** Envelopes produced through this layer are ordinary envelopes,
  readable by the core API, the Python decoder and every existing tool.
- **Deciding the relationship with the `codec-crypto` module** of the codec library. Parked.

Anti-goals (would make this a failure even if it works):

- A context that can contain something not reconstructible at read time. Anything that varies
  must come from the reference object, never from the current request, thread or user.
- A derived context that silently changes on a refactor (a renamed field, class or column).
- An API whose easy path drops staleness, as Ledgerless's wrapper did.
- A reader that can call an operation it isn't configured for and fails only at runtime.

## Constraints

- Pre-1.0: the Java API may change in 0.x minor releases; the byte format is frozen at 0.1.0
  (`headerVersion` 1 / `dataVersion` 1) and must not change.
- `Context` is flat: string keys to string values, at most 32 entries and 4096 encoded bytes,
  sorted canonically by key, so insertion order never matters.
- Core's `open` reports every failure as one `EnvelopeOpenException` that says nothing about
  which check failed. This layer must not weaken that.
- The global seal policy (cipher, keys, signer) and the staleness model are unchanged except
  where this document says so (per-value signers, below).
- Repository rules: no warning suppressions, no star imports, JUnit 5 with snake_case names,
  `@DisplayNameGeneration(ReplaceUnderscores.class)` and `@Nested` grouping.

## Approaches considered

1. **Recipe only.** Document the helpers each application should write (string conversion,
   text form, context building, a staleness switch). Cheapest, but every adopter still writes
   and maintains the glue, and the staleness handling is exactly the part people skip.
   Rejected: the request is that this be as simple as possible for users.
2. **One combined object per value** (`Sealed<R, V>` with `seal`, `open`, `refresh`). Simple
   for use case 1, but a reader in use case 2 holds a `seal` method it can't use, which fails
   at runtime. Rejected.
3. **A shareable description plus separate `Sealer` and `Opener`, built from it by `Bulla`.**
   The description holds what both sides must agree on (purpose, context, codec) and has no
   operations; sealers and openers hold this service's capabilities. **Chosen.**

Automatic fixing on read (an opener that rewraps or re-signs a stale value and hands the
fresh envelope to a write-back callback) was considered and rejected. Reads would write, which
breaks read-only transactions, replicas and caches; a write-back races concurrent updates and
can overwrite a newer value with a refreshed old one unless every callback does a
compare-and-set; reads during rotation would make extra key-service calls; and values nobody
reads would never be fixed, so retiring an old key still needs a sweep. It also needed rules for
fix failures inside reads. Explicit refresh plus a stale-read notification (below) keeps reads
pure. Opportunistic fixing does fit the future JPA module, where a load runs in a transaction,
dirty tracking exists and optimistic locking handles the race.

An earlier variant had a separate `Binding` (purpose and context) with the codec chosen per
sealer or opener. It was dropped: the codec is part of the stored format just like the
context, so it belongs in the one shared description, and one fewer concept to learn.

## The design

### `SealedValue<R, V>`: the description

A description of one kind of value. It holds no keys and performs no operations; it is a
constant that writer and reader both build from, and that can live in a small shared module.

```java
public static final SealedValue<QuoteRef, Quote> PRICE =
    SealedValue.of("quote-price", QuoteRef.class, codecs.create(Quote.class))
        .context("tenant", QuoteRef::tenantId)
        .context("id", QuoteRef::id);
```

- **`R`, the reference:** the identity of what the value belongs to, the information a reader
  has when it wants the value back (a tenant and an id, say). It is deliberately not the object
  that contains the value: a reader usually holds only the identity. An entity can serve as
  `R` when that is convenient.
- **`V`, the value type,** with a `Codec<V>` from the codec library
  (`org.jwcarman.codec:codec-core`, which has no runtime dependencies).
- **Purpose:** required, the first argument. It names the kind of value
  (`plaid-access-token`) and must never change once data exists. It is written by the user,
  never derived from a class, field or column name, so refactors and column renames (including
  the usual migration that ends by renaming `x_sealed` back to `x`) cannot break stored values.
  It goes into the context under the key `purpose`.
- **Context entries:** flat, one key per call, each with either a static value
  (`.context("region", "eu")`) or a function of `R` (`.context("id", QuoteRef::id)`).
  Function results are converted with `String.valueOf` (so a `UUID` or `long` works).
- **No other source of context.** There is no hook for request-scoped, thread-local or ambient
  values. A tenant must be on `R`; an application whose rows don't carry the tenant (one
  database per tenant, say) wraps the row in a reference that does.

Validation:

- At declaration (when the description is built): the purpose is non-blank and a valid
  context value; keys are non-blank; a key declared twice is refused; `purpose` is reserved and
  can't be declared as an entry; the total entry count stays within `Context`'s limit.
- At seal and open: a function returning `null` or a blank string is refused with an error
  naming the purpose and the key, never a value.

A description is immutable; `.context(...)` returns a new description.

### `Envelope<V>`: what sealing returns

`Sealer.seal` returns an `Envelope<V>`, and `Opener.open` takes one. It is a value wrapping
the envelope bytes:

- `text()`: the `bulla1.` text form, for text columns, JSON and caches; `bytes()`: the raw
  bytes, for binary columns, files and queues. The caller chooses the storage form at the edge.
- `Envelope.fromText(String)` and `Envelope.fromBytes(byte[])` rebuild one from storage, typed
  by assignment (`Envelope<Quote> e = Envelope.fromText(s)`).
- `header()`: the key-less `HeaderView` (cipher, frame size, slots with their kids and
  algorithms, signer sid and algorithm). Everything in the header is in the stored bytes, so a
  tool can read it later without keys; an application may also copy, say, the slot kids into
  an indexed column to find rows still on an old key.

`V` is a compile-time aid only: nothing about it is stored. The purpose in the context is what
stops a value opening as the wrong kind.

`Envelope<V>` covers attached envelopes only; detached and streamed values stay on core's API.
Call: the existing `Envelope` utility class becomes this value type, and its container-level
statics (`toText(byte[])`, `fromText(String)` returning `byte[]`, `header(byte[])`, which also
accept detached headers and bodies) move unchanged to a new utility class, `Containers`. This is
an API change, noted in the CHANGELOG, and the CLI, examples and tools move to the new names;
`Bulla`'s byte-array methods are unchanged.

### `Sealer<R, V>` and `Opener<R, V>`: the operations

Built from a description by the configured `Bulla`:

```java
Sealer<QuoteRef, Quote> sealer = bulla.sealer(PRICE);
Envelope<Quote> sealed = sealer.seal(ref, quote);

Opener<QuoteRef, Quote> opener = bulla.opener(PRICE);
Quote quote = opener.open(ref, sealed);
```

`Sealer` has `seal` and `refresh` (below); `Opener` has `open` only. A service that both
writes and reads builds both from the same description. Both are immutable and thread-safe;
configuration methods return new instances.

`seal` encodes with the codec, builds the context from the reference, and calls core's seal.
`open` calls core's open, applies the reader's signer check (below), handles staleness (below)
and decodes. A decoding failure is reported separately from `EnvelopeOpenException` (an
exception naming the purpose and saying the value isn't a valid `V`), since it means a codec
or code change, not tampering; it must never include the plaintext.

### Signers

Configuration is unchanged in shape: `bulla.signers` is already a named map, so an
application with several signing identities just configures several entries.

**Sealer side, "sign as":**

- By default a sealer signs with the global `bulla.seal.signer`, or doesn't sign if none is
  configured (today's behaviour).
- `.signer("vault")` signs with a named entry instead. This is for applications with more
  than one identity, such as Spring Modulith modules that may later be extracted into their
  own services: if each module signs as itself from the start, extraction needs no resign and
  readers' trust lists are already right. Within one process this records provenance; it does
  not isolate modules from each other, since they share the private keys. The docs must say so.
- `.unsigned()` deliberately doesn't sign, even when a global signer exists.
- Refused at creation: a named signer that isn't configured or has no private key or key
  reference; a sealer that would be unsigned while a sealing key requires signatures; any
  sealer on an open-only `Bulla`.
- Call: core's startup rule is unchanged. A `Bulla` whose sealing keys require signatures still
  needs `bulla.seal.signer`, so plain `bulla.seal(byte[], Context)` keeps failing at startup,
  not at runtime. A sealer's `.signer(...)` only overrides it.

**Opener side, "accept from":**

- By default an opener accepts any configured signer. The configured signers are the reader's
  trust list; an open-only reader configures only the public keys of writers it trusts.
- `.verifiedBy("pricing-svc", ...)` narrows it: the value opens only if `Opened.writer()` is a
  signature by one of those entries' `sid`s. This is for deployments where writers are not
  equally trusted: a signer can sign any context, so without narrowing, any trusted writer can
  create any kind of value.
- An opener refuses unsigned values whenever it expects signatures: when it names
  `verifiedBy`, or when the opening key's policy is `required` (already enforced by core).
  `.allowUnsigned()` lets an opener with `verifiedBy` accept unsigned values; it is rarely
  right and the docs say so.
- Refused at creation: a `verifiedBy` name that isn't a configured signer.
- A refusal by the opener's own check is reported exactly like any other open failure (one
  `EnvelopeOpenException`, nothing saying which check failed).

**Core changes this needs:**

- Sealing with a named signer, and re-signing (`resign`, `reencrypt`) with a named signer, not
  only the global `seal.signer`.
- Staleness judged against the sealer's signer: a value signed by `vault` is not stale merely
  because the global signer is `app`. The `SIGNER` staleness reason must take the expected
  signer as input rather than reading the global one.

How core exposes these (new overloads, an options parameter, a per-call policy object) is left
to the builder, provided existing calls keep their behaviour.

### Stale values

Bulla reports staleness on every open; this layer makes it hard to ignore without making reads
write. Rotation finishes with a sweep, which is needed anyway: values nobody reads never get
fixed, and an old key can be retired only once everything has moved.

**Refresh, on the sealer.** Refreshing re-protects a value to today's policy, which is a
writer's job, so it lives on `Sealer`:

```java
Optional<Envelope<Upload>> fresh = sealer.refresh(ref, stored);
fresh.ifPresent(e -> store.replaceIfUnchanged(ref.id(), stored, e));
```

- `refresh` opens the value (with the same checks as `open`, under the default trust of any
  configured signer), and if it is stale applies the fix the staleness report names, opens the
  result again, and repeats until it is current or no fix applies (at most three steps:
  reencrypt, rewrap, resign). It returns the final envelope, or empty if nothing changed.
- Call: it always passes `VERIFY_BODY` and never `DROP_FOREIGN`. Foreign slots (keys this
  service doesn't configure) may be how another service opens the value, so a refresh never
  removes them.
- A fix that can't be applied (a key service unreachable, a reencrypt refused because of
  foreign slots, a resign with no signer) throws core's exception from `refresh`. A sweep job
  sees it; nothing is swallowed.
- The caller owns the write and its concurrency. The docs show writing back only if the stored
  value hasn't changed meanwhile (compare-and-set), as the agility example does.
- Re-signing uses the sealer's signer. **Open question for the reviewer and the maintainer:**
  which signed values count as stale for a signer? Today any value signed by someone other
  than the current signer is. That suits rotating one's own identity but would re-sign values
  from other trusted writers and break readers that narrow with `verifiedBy`. Proposed: signer
  entries gain a `state` like keys, where `verify-only` marks a retired identity; only values
  signed by a `verify-only` signer are stale for the signer, and values from other active
  signers are left alone. Rotating a signer then mirrors rotating a key: add the new one, mark
  the old one `verify-only`, sweep, then forbid the old one. Not yet decided.

**Stale-read notification, on the opener.** Informational only, with no fix and no write:

```java
Opener<UploadRef, Upload> uploads = bulla.opener(UPLOAD)
    .onStale((ref, staleness) -> staleReads.increment(staleness.fix().name()));
```

- `open` calls it when the value opened is stale, with the reference and the `Staleness`, then
  returns the value. It works on open-only services too: a reader can count stale values even
  though only the writer can fix them.
- If the callback throws, the exception propagates from `open`.
- The callback is a plain functional interface, so a future JPA layer can plug in
  opportunistic fixing (mark the entity dirty) there.

### Codecs

`SealedValue` takes a `Codec<V>` from `codec-core`. Two codecs are needed out of the box:
`String` as UTF-8 and `byte[]` as-is. `codec-core` doesn't have them today. Call: Bulla ships
them itself, so its release doesn't wait on a codec release; they can move into `codec-core`
later without changing Bulla's API. Overloads such as `SealedValue.ofString(purpose, R)` may use them as
defaults.

The docs say plainly that a codec is a storage format: once data exists, it changes only
through a migration, or by using `codec-versioned`, which writes a version marker inside the
plaintext and decodes by it.

### Placement and Spring

- The new types live in `bulla-core`, package `org.jwcarman.bulla`, with `codec-core` as a new
  dependency of `bulla-core`.
- The starter needs no new properties. Applications build sealers and openers from the `Bulla`
  bean, typically as `@Bean`s or in constructors; a `CodecFactory` bean from the codec starter
  supplies codecs.

### Errors at a glance

| Problem | When | Reported as |
|---|---|---|
| Blank purpose, duplicate or reserved key | building the description | `IllegalArgumentException` |
| Unknown signer, no private key, unsigned where required, sealing on open-only | creating the sealer or opener | `BullaConfigurationException`, naming the purpose and the entry |
| A context function returns null or blank | seal or open | an exception naming the purpose and key |
| Wrong context, tampering, untrusted or missing signature | open | `EnvelopeOpenException`, unchanged |
| Bytes don't decode as `V` | open | a decoding exception naming the purpose, never the value |

## Documentation

- A new page, "Sealing values", leading with use case 1 then use case 2, replacing the
  hand-built helpers in "Getting started" with the new layer (core's API stays documented as
  the layer beneath).
- A recipe for the committed development key: commit it in `application-dev.yml`, forbid its
  kid in production with `bulla.forbid.keys` (Ledgerless hand-wrote this guard).
- A note that changing a kid's secret makes old values fail like tampered ones.
- Update the agility and cli examples to the new layer where it simplifies them.

## Follow-ups (not designed here)

- **JPA module.** `@Sealed("purpose")` on an entity field becomes a `SealedValue` built at
  startup (reference: the entity; context from `@Id` and `@TenantId`; codec from the field
  type), with a sealer and opener per field. It may offer opportunistic fixing on load
  (refresh, then mark the entity dirty, relying on optimistic locking). This design keeps that
  possible: descriptions can be built from functions discovered at runtime, and `onStale` is a
  plain callback.
- **A bulk rewrap job** (already planned as an add-on) built on `Sealer.refresh`.
- **Per-tenant keys.** A description choosing its sealing key from the reference, with
  staleness judged per value. Not designed; nothing here prevents it.
- **The relationship with `codec-crypto`.**
- **The rotation design question from Ledgerless:** rotating today means renaming key entries,
  and code that looks keys up by entry name follows along.

## Left to the builder

- How core exposes per-call signers and signer-aware staleness, within the constraints above.
- The exact names of the decoding exception and the null-context exception.
- Whether `Envelope<V>` equality is by bytes (recommended) and its `toString` (must not print
  the whole envelope).
- Test structure, provided every validation rule and every row of the errors table is tested.
