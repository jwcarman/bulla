# Sealed values: sealing and opening application values without assembling contexts

Status: draft, revision 4 (after the third Fable review), for a check of the changes and then
approval. The revision history is at the end.

## Intent

Encrypting a value and storing it somewhere is the most common thing anyone will do with Bulla,
and today it takes more glue than it should. Ledgerless, the first outside adopter, sealed its
Plaid tokens with Bulla 0.2.0 and wrote the same small helpers every adopter will write: UTF-8
conversion around `seal` and `open`, a `Context.of("table", t, "column", c, "id", id)` builder,
and a wrapper that returns a `String` from `open`. That wrapper threw away
`Opened.staleness()`, so Ledgerless's key rotation can never finish. Bulla's own examples
repeat the same glue (agility, cli).

This design adds a small layer over the core API so that the easy path is also the correct
one: values go in and come out typed, the context is declared once and always reconstructible,
signatures are checked the way the reader intends, and staleness is impossible to drop
silently. It also reshapes how signers are configured, because per-value signers expose a flaw
in today's signer staleness rule (see Signers and verifiers), and it settles one convention for
outcome types across core.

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
- One declaration of a value's purpose, context and encoding that writer and reader build
  from, so the two cannot disagree.
- Types that offer only what the service can do: a reader has no `seal` method.
- Every configuration mistake fails when the sealer or opener is created, or at startup, not
  on first use.
- Reads have no side effects: opening never writes anything back.
- Staleness can't be silently dropped: refreshing is one explicit call with a clear outcome.
- Re-signing never changes who a value claims to be from: a service re-signs only values
  signed by an earlier key of the same identity.
- Configuration is explicit wherever security depends on it: which key signs, which keys
  belong to an identity, and which identities a reader accepts are all stated, never inferred
  from order or convention.
- One shape for outcomes everywhere (see API conventions), so a caller who learns one outcome
  type has learned them all.
- Multi-tenancy is supported from the start, as ordinary context.

Non-goals:

- **JPA / Hibernate integration.** A follow-up module built on this design (see Follow-ups).
- **Per-tenant or per-value sealing keys.** The cipher and sealing keys stay the global seal
  policy (`bulla.seal.cipher`, `bulla.seal.keys`).
- **Migrating existing plaintext.** Encrypting an existing column is an explicit migration (a
  new column, a job that seals into it, then a switch); nothing opens plaintext on the fly.
- **Any byte format change.** Envelopes produced through this layer are ordinary envelopes.
- **Remote verification-key sources** (X.509, JWKS). Deferred entirely, SPI included (see
  Verification-key sources); configuration reserves room for them.
- **Deciding the relationship with the `codec-crypto` module** of the codec library. Parked.

Anti-goals (would make this a failure even if it works):

- A context that can contain something not reconstructible at read time.
- A derived context that silently changes on a refactor (a renamed field, class, column or
  type).
- An API whose easy path drops staleness, as Ledgerless's wrapper did.
- A reader that can call an operation it isn't configured for and fails only at runtime.
- A sweep that re-signs another writer's values under the sweeper's identity.
- A rotation that quietly never finishes.

## Constraints

- Pre-1.0: the Java API and configuration may change in 0.x minor releases; the byte format is
  frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1) and must not change.
- `Context` is flat: string keys to string values, at most 32 entries and 4096 encoded bytes,
  sorted canonically by key, so insertion order never matters.
- Core's `open` reports every failure as one `EnvelopeOpenException` that says nothing about
  which check failed. Nothing here may weaken that, including through timing or KMS audit
  differences between refusal reasons, with one exception: a refusal decidable from the
  header bytes alone (an unknown or unaccepted signer id, a missing signature) may happen
  before any slot is tried, since it reveals nothing the bytes don't. Core already does this
  for unknown signers. Any new, distinguishable outcome is allowed only after the envelope has
  fully authenticated: header MAC, body, and signature (if any) all verified.
- No secret, plaintext or context value ever appears in an exception message or log.
- Repository rules: no warning suppressions, no star imports, JUnit 5 with snake_case names,
  `@DisplayNameGeneration(ReplaceUnderscores.class)` and `@Nested` grouping.

## Approaches considered

1. **Recipe only.** Document the helpers each application should write. Every adopter still
   writes the glue, and the staleness handling is the part people skip. Rejected.
2. **One combined object per value** with `seal`, `open` and `refresh`. A reader in use case 2
   would hold a `seal` method it can't use. Rejected.
3. **A shareable description plus separate `Sealer` and `Opener`, built from it by a
   configured `Bulla`.** The description holds what both sides must agree on; sealers and
   openers hold this service's capabilities. **Chosen.**

Also rejected:

- **A separate `bulla-values` module depending on the codec library's `codec-core`.** It kept
  core free of the dependency, but sealers and openers then couldn't be methods on `Bulla` (the
  modules would depend on each other), so they needed a separate factory, and Bulla's releases
  would follow the codec library's. A two-method codec interface in core avoids all three.
- **Moving the layer into core with `codec-core` as a dependency.** Core would lose its
  property of having no runtime dependencies, which matters for a crypto library.
- **A separate `Binding`** (purpose and context) with the codec chosen per sealer or opener:
  the codec is part of the stored format just like the context, so it belongs in the one
  description.
- **Automatic fixing on read** (an opener that rewraps or re-signs a stale value and hands it
  to a write-back callback). Reads would write, breaking read-only transactions, replicas and
  caches; a write-back races concurrent updates unless every callback does a compare-and-set;
  reads during rotation would make extra key-service calls; values nobody reads would never be
  fixed, so a sweep is needed anyway; and fix failures would need rules inside reads. It does
  fit the future JPA module, where loads run in a transaction with dirty tracking and
  optimistic locking.
- **A typed envelope (`Envelope<V>`)** replacing today's `Envelope` utility class: the type
  parameter is an unchecked assertion (`Envelope<Quote> e = Envelope.fromText(s)` compiles for
  any `V`), and it forced a breaking rename. An untyped value type beside `Envelope` is enough.
- **A `state` on signer entries** (`verify-only`): whether an entry can sign is a fact about it,
  so configuration says it structurally instead (two sections, below).
- **One key per signer or verifier entry, with lineage as a list of other entries' sids**
  (revision 2). Readers narrowed to an entry broke on every writer rotation, lineage needed
  cross-entry validation, and lineage fed from a key source turned key distribution into a
  signing oracle. Replaced by identities that own their keys.
- **`current` / `previous` blocks per signer.** Heavier configuration and a second shape that
  verifiers don't share. Replaced by one flat `keys` list.
- **"The first key in the list signs."** Reordering the list would silently change the signing
  key. Replaced by "the one key with private material signs", checked at startup.
- **Keeping `Staleness` as a flag plus fields** (`stale`, `fix` with a `NONE` value, `reasons`)
  while the new outcome types are sealed. Two styles for the same job in one API; see API
  conventions.

## Overview

```java
// shared by writer and reader
public static final SealedKind<QuoteRef, Quote> PRICE =
    SealedKind.of("quote-price", QuoteRef.class, QUOTE_CODEC)
        .context("tenant", QuoteRef::tenantId)
        .context("id", QuoteRef::id);

// writer
Sealer<QuoteRef, Quote> sealer = bulla.sealer(PRICE);
SealedEnvelope sealed = sealer.seal(ref, quote);
cache.put(key, sealed.text());

// reader
Opener<QuoteRef, Quote> opener = bulla.opener(PRICE).signedBy("pricing-svc");
Quote quote = opener.open(ref, SealedEnvelope.fromText(cache.get(key)));
```

Everything lives in **`bulla-core`**, which keeps its property of having no runtime
dependencies: values are encoded through a small codec interface of Bulla's own (see Codecs),
not through an external codec library. The signer changes (identities with keys, the
`signers`/`verifiers` split, lineage and the per-call signer policy) are also in `bulla-core`,
with their binding in `bulla-autoconfigure`, because both the layer and the existing core API
need them. Package placement (`org.jwcarman.bulla` or a subpackage) is left to the builder.

## API conventions

Every outcome type, in the new layer and in core, follows one rule:

- **A closed set of alternatives where any one carries data** is a sealed interface with one
  nested record per case. A case with no data is a record with no components, as
  `Writer.Unsigned` is today. Callers switch exhaustively with no `default`, so a new case is a
  compile error, not a silent fall-through.
- **A closed set of plain labels**, where no case carries data, is an enum.
- **A single shape** is a record. Records copy arrays in and out and define equality by
  content.
- **Never** a boolean or enum flag plus fields that mean something only in some states, and
  never `null` standing for a case.
- **Exceptions are not outcomes.** A configuration mistake, an operation this service isn't
  configured for, a refused value and a key-service outage stay exceptions, in the existing
  sealed `BullaException` hierarchy. `Opened.staleness()` on an open-only service keeps
  throwing for that reason: asking is a misuse, not a case to handle.

Where it applies:

| Type | Shape | Cases or components | New or changed |
|---|---|---|---|
| `Writer` | sealed | `Signed(identity, sid, sigAlg)`, `Unsigned()` | changed: `Signed` gains `identity` |
| `Staleness` | sealed | `Current()`, `Stale(Fix fix, Set<Reason> reasons)` | changed, see below |
| `Staleness.Fix` | enum | `REWRAP`, `REENCRYPT`, `RESIGN` | changed: `NONE` removed |
| `Staleness.Reason` | enum | `CIPHER`, `SLOT_SET`, `DECRYPT_ONLY_KEY`, `SIGNER` | unchanged |
| `Refreshed` | sealed | `Current()`, `Updated(envelope, remaining)`, `Blocked(remaining)` | new |
| `Remaining` | record | `(Staleness.Reason reason, Obstacle obstacle)` | new |
| `Obstacle` | sealed | see Refresh | new |
| `Adopted` | sealed | `Already()`, `Moved(envelope)`, `Blocked(obstacle)` | new |
| `OpenedValue<V>` | record | `(V value, Writer writer)` | new |
| `SealedEnvelope` | value type | bytes, with `text()`, `bytes()`, `header()` | new |

**`Staleness` changes shape.** Today it is a record of a `stale` flag, a `Fix` that is `NONE`
when not stale, and a set of reasons that is empty when not stale. It becomes a sealed
interface: `Current()` or `Stale(Fix fix, Set<Reason> reasons)`, with `reasons` non-empty, and
`Fix.NONE` removed. This is a breaking change to the core API (allowed pre-1.0): the examples
and docs that read `staleness().stale()` or compare against `Fix.NONE` change with it, and the
CHANGELOG says so.

**`Writer.Signed` gains `identity`**, the configured identity name that owns the sid (see
Lineage). Code that deconstructs `Signed(sid, sigAlg)` changes with it.

## `SealedKind<R, V>`: the description

A description of one kind of value. It holds no keys and performs no operations; it is a
constant that writer and reader both build from, and that can live in a small shared module.

- **`R`, the reference:** the identity of what the value belongs to, the information a reader
  has when it wants the value back (a tenant and an id). It is deliberately not the object that
  contains the value: a reader usually holds only the identity. An entity can serve as `R` when
  that is convenient.
- **`V`, the value type,** with a `ValueCodec<V>` (see Codecs).
- **Purpose:** required, the first argument. It names the kind of value
  (`plaid-access-token`) and must never change once data exists. It is written by the user,
  never derived from a class, field or column name, so refactors and column renames cannot
  break stored values. It goes into the context under the key `purpose`. A hand-built
  `Context.of("purpose", ...)` with the same entries is the same context: that is
  interoperability with the core API, not a collision.
- **Context entries:** flat, one key per call, each with either a static string value or a
  function of `R`. Functions are typed: `Function<R, String>`, `Function<R, UUID>`,
  `ToLongFunction<R>` and `ToIntFunction<R>`, each with a defined canonical string form
  (a `UUID`'s standard lowercase form, a number's decimal form). Anything else must be
  converted to a string by the caller; there is deliberately no `toString()` fallback, since a
  record's or enum's `toString()` changes on a rename.
- **No other source of context.** There is no hook for request-scoped, thread-local or ambient
  values. A tenant must be on `R`; an application whose rows don't carry the tenant wraps the
  row in a reference that does. This is an API rule, not something Bulla can enforce: a
  function or the caller's construction of `R` could still read ambient state, and the docs
  say so. (A version or sequence number on `R` is the natural place for rollback protection,
  and the docs mention it.)

Validation:

- When the description is built: the purpose is non-blank; keys are non-blank; a key declared
  twice is refused; `purpose` is reserved; the entry count stays within `Context`'s limit.
  Reported as `IllegalArgumentException`.
- At seal, open, refresh, adopt and attest: a function returning `null`, or a string function
  returning a blank string, is refused with an exception naming the purpose and the key, never
  a value. The null check runs before any conversion. The same applies to a legacy-context
  function (see Adoption), named as the legacy context.

A description is immutable; `.context(...)` returns a new description. Kinds are meant to be
constants (see Duplicate kinds).

## `SealedEnvelope`: what sealing returns

`Sealer.seal` returns a `SealedEnvelope`, and `Opener.open` takes one. It is an untyped value
wrapping attached-envelope bytes:

- `text()` (the `bulla1.` text form, for text columns, JSON and caches) and `bytes()` (raw, for
  binary columns, files and queues). The caller chooses the storage form at the edge.
- `SealedEnvelope.fromText(String)` and `SealedEnvelope.fromBytes(byte[])` rebuild one from
  storage. Both parse the header eagerly. Malformed input, a detached header and a detached
  body are refused with `EnvelopeOpenException` and its usual single message, as
  `Envelope.fromText` and `Envelope.header` do today; `null` is a `NullPointerException`.
  `fromText` decodes strictly, as `Envelope.fromText` does.
- `header()`: the key-less `HeaderView` (cipher, frame size, slots with their kids and
  algorithms, signer sid and algorithm). Everything in the header is in the stored bytes, so a
  tool can read it later without keys; an application may also copy, say, the slot kids into
  an indexed column to find rows still on an old key.
- It copies its bytes in and out. Equality is by bytes; `toString` never prints the envelope.

Today's `Envelope` utility class is unchanged. Detached and streamed values stay on the core
API.

## `Sealer<R, V>` and `Opener<R, V>`: the operations

Built from a description by the configured `Bulla`:

- `bulla.sealer(kind)` returns a `Sealer` with `seal`, `refresh`, `adopt` and `attest`.
- `bulla.opener(kind)` returns an `Opener` with `open` and `openWithWriter`.

A service that both writes and reads builds both from the same description. Sealers and openers
are immutable and thread-safe; configuration methods return new instances.

**Seal:** refuses a `null` value (`NullPointerException`), encodes with the codec, builds the
context from the reference, and seals through core with the sealer's signer policy (below).

**Open:** builds the context and opens through core with the opener's signer policy (below),
which core enforces during authentication. Only after a successful open does it notify
`onStale` (if set and the value is stale) and then decode. A refused value is never decoded or
reported to `onStale`.

- `open(ref, envelope)` returns `V`.
- `openWithWriter(ref, envelope)` returns `OpenedValue<V>(value, writer)`, for a reader that
  needs to know who signed: a default opener that accepts unsigned values, or a `.signedBy`
  opener that accepts more than one identity. `writer` is `Writer.Signed` with the identity
  name, or `Writer.Unsigned`.

**Duplicate kinds:** two kinds with the same purpose and the same context keys produce
envelopes that open under each other, so they must also agree on the codec, or a value written
through one is read through the other's codec. A `Bulla` therefore refuses to create a sealer
or opener for a kind whose purpose and context keys match one it has already seen but whose
codec is not `equals` to that one's. The message names the purpose. Kinds with the same purpose
but different context keys produce different contexts and are allowed. A refused creation is
not recorded. The record of kinds seen is the only mutable state this adds to `Bulla`, and it
is thread-safe. Because codecs built with `ValueCodec.of` are equal only to themselves, the
docs say to build each kind and its codec once, as constants; a kind rebuilt inside a method is
refused on the second creation.

**Codec errors:**

- A decoding failure throws a dedicated exception (name left to the builder) carrying the
  purpose and the cause's class name only. It never chains the codec's exception, since codec
  messages (Jackson's especially) can quote the input. It is reachable only after full
  authentication, so it is not an oracle.
- An encoding failure on seal is reported the same way.
- A codec returning `null` from `encode` or `decode` is reported the same way.
- There is no pass-through for transient codec failures: core knows no codec library's
  exception types, so every codec exception is reported this way.

## Signers and verifiers

### Why the configuration changes

Today one map, `bulla.signers`, holds both the identities a service signs as (entries with a
private key) and the identities it trusts (entries with only a public key), one key per entry.
Signer staleness is "signed by anyone other than the current `seal.signer`", and `resign`,
`reencrypt` and `recontext` re-sign any verified signed envelope with `seal.signer`.

That has two problems:

- **Laundering.** With more than one writer in the trust list, a sweep re-signs other writers'
  values as itself: a value planted by writer B (trusted for something else) under another
  kind's context is refused by readers that insist on writer A, until A's sweep re-signs it as
  A, after which they accept it.
- **Rotation breaks narrowed readers.** An entry is one key, so after a writer rotates, a
  reader that accepts only that writer's entry refuses either the old values or the new ones
  until its code changes.

Both are fixed by making an entry an **identity that owns its keys over time**.

### Configuration

```yaml
bulla:
  deployment: prod
  seal:
    signer: vault                    # the default identity for sealers that don't name one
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
        - { sid: pricing-2026, alg: ML-DSA-65, public-key: ${…} }
        - { sid: pricing-2025, alg: ML-DSA-65, public-key: ${…} }
```

- **One shape for both sections:** an identity is a name and a non-empty `keys` list; each key
  has `sid`, `alg` and `public-key`.
- **`signers`:** exactly one key in each identity carries private material (`private-key` or
  `private-key-ref`), and that key is the one the identity signs with. Startup refuses an
  identity with none or with more than one, naming the identity and the sids involved. The
  signing key's `public-key` stays required (it is what readers verify with, and startup
  checks the pair matches). Improvement noted for later: a `PrivateKeyHolder` could supply the
  public key of a held key.
- **`verifiers`:** public keys only. A key with private material under `verifiers` is refused at
  startup.
- **The trust list** is every key of every identity in both sections. An application trusts its
  own signers' keys without repeating them under `verifiers`.
- **Names and sids are unique.** An identity name appears once across both sections, so
  `.signedBy("x")` is never ambiguous (today `BullaBuilder.checkSigners` enforces unique
  names; the rule extends across the split). A `sid` appears at most once across all
  identities in both sections. Both are refused at startup, naming the identities. Since
  lineage is a signer's own key list, unique sids alone make lineages disjoint: no key can
  belong to two identities.
- **Keys are by `sid`.** A `sid` is permanent and is what envelopes carry. Pointing an existing
  `sid` at a different public key is a trust change the operator owns: values signed by the old
  key stop verifying, and values signed by the new one are accepted as that identity. The docs
  say never to do it.
- **Names vs sids:** `seal.signer`, `.signer(...)` and `.signedBy(...)` take identity names,
  which may be renamed freely; lineage and staleness work on sids, which may not.
- **Forbidden algorithms:** a signer identity whose signing key's `alg` is in `forbid.algs` is
  refused at startup, for every signer identity, not only `seal.signer` (today
  `BullaBuilder.resolveSealSigner` checks only that one). An earlier key under a forbidden alg
  is allowed in configuration, since that is how an algorithm is retired, but values it signed
  don't open, as today.
- **`source:` is reserved.** An identity with a `source` key is refused at startup with a
  message saying key sources are not supported yet. See Verification-key sources.
- This replaces today's single `bulla.signers` map; the core builder's `SignerConfig` becomes
  an identity holding a list of keys (key types clone their byte arrays and define equality by
  content, as `SignerConfig` does today). It is a breaking configuration change; see Migrating
  configuration.

### Migrating configuration

`BullaProperties` binds with `ignoreUnknownFields = false`, so an old-style entry
(`bulla.signers.x.sid`, `alg`, `public-key`, `private-key`, `private-key-ref`) would fail in
Spring's binder with a generic unknown-property error before Bulla could explain anything. For
one release (0.3), those fields stay bindable on a signer entry solely so startup can refuse
them with a migration message that gives both choices:

> `bulla.signers.x` now holds an identity with a `keys` list. If `x` is another service whose
> values this service accepts, move it to `bulla.verifiers.x.keys`. If it is an earlier key of
> one of this service's signers, add it to that signer's `keys`.

The second choice matters: moving an earlier key of this service to `verifiers` makes it a
different identity, so its values would never be signer-stale and never re-signed (see
Rotating a signing key). The binding is removed in 0.4; a follow-up tracks that.

### Startup rules for the split

In addition to the rules above:

- An open-only `Bulla` refuses a non-empty `signers` section, as it refuses seal settings today.
- `deployment` is required when any identity is configured, in either section.
- The "something can open" check (`BullaBuilder.checkSomethingOpens`, `Policy.hasTrustedSigner`)
  counts verifier keys as trusted signers, as it counts public-only signer entries today.
- The startup summary prints each identity and its sids; for each signer identity it prints
  "signs with `<sid>`; re-signs values from `<sids>`", so a lineage that is missing a key is
  visible. The CBOM lists every key.

### Lineage and signer staleness

A signer identity's **lineage** is its own `keys` list: the signing key plus its earlier keys.
There is no separate lineage setting, no reference to another identity, and nothing fed from a
source.

**The writer's identity.** On every open, core resolves a verified writer's sid to the identity
that owns it and reports it as `Writer.Signed.identity()`.

**One rule for signer staleness,** on every path (core `open`, `Opener`, `refresh`, and the
staleness core reports from any operation): a value is signer-stale if and only if its writer's
sid is a non-signing key of a signer identity configured here. `Writer.Signed.identity()` names
that identity, which is the only one that can fix it; since sids are unique, at most one
identity qualifies. A value signed by a verifier identity's key is never signer-stale here. An
unsigned value is never signer-stale.

**Who may re-sign:**

- An identity **re-signs only values from its own lineage.** `resign`, `reencrypt` and
  `recontext` take the identity to sign as (per call, default `seal.signer`; see Per-call signer
  policy). A value whose writer is outside that identity is refused with a distinct outcome: an
  exception naming the operation and saying the writer is outside the identity, never the sids.
- **Ordering:** that refusal is raised only after the value has fully authenticated, including
  its signature over the body. Until then every failure stays `EnvelopeOpenException`, so the
  distinct outcome reveals nothing about a value that wouldn't have opened. Today's code does
  the re-sign decision earlier, and the builder must move it: `Engine.resealed` calls
  `signingFor.apply(...)` before `verifyBody`, and `Engine.reencrypt` calls `resigning(...)`
  before the body is opened. `reencrypt`'s documented promise that every refusal happens before
  the body is decrypted gets this one stated exception.
- `rewrap` is unaffected: it carries the signature over unchanged.

**`attest`** is the deliberate escape hatch, and it is broader than re-signing:

- It replaces the existing signature with the sign-as identity's, or adds one to an unsigned
  value. An existing signature from a trusted, non-forbidden signer is checked first; one from an
  unknown or forbidden signer is dropped unread (`Engine.vouchedSignature`). So attesting vouches
  for the content whoever wrote it, including a forgery signed by a compromised key.
- Core's `attest` gains the sign-as identity per call (default `seal.signer`), and still
  requires a reason and an audit logger recording `INFO`.
- The layer exposes it as `Sealer.attest(ref, envelope, reason)`, which builds the kind's
  context and signs as the sealer's identity, so no one has to hand-build a context to use it.
  On an `.unsigned()` sealer it throws `IllegalStateException` naming the purpose. `refresh`
  and `adopt` never call it.

### Rotating a signing key

Routine rotation (scheduled, nothing compromised):

1. **Trust the new key everywhere first.** Generate the new key pair. Add its public key to the
   identity on every reader (under `verifiers`) and to the signer identity on every writer
   instance, without private material, and deploy. Writers still sign with the old key. This
   phase exists so a rolling deploy never produces values that some instances refuse.
2. **Switch the signing key.** On the writers, add the private material to the new key and
   remove it from the old one, and deploy. The startup summary shows the new signing sid.
   **Pause sweeps until every writer instance runs the new configuration:** an instance still
   signing with the old key sees new-key values as signer-stale and would re-sign them back.
3. **Sweep.** Values signed by the old key are now signer-stale; `Sealer.refresh` re-signs them
   with the new key (verifying with the old public key; the old private key isn't needed).
4. **Retire the old key.** When the sweep reports nothing signer-stale for that identity,
   remove the old key from writers and readers. **Destroy the old private key** in its key
   service or secret store, not just its configuration: while the old public key is in the
   lineage, a leak of its private key would let forgeries be swept onto the new key.

Rotation after a compromise is different. Anyone holding the leaked private key can forge
values under its sid, and they verify; a sweep would re-sign the forgeries with the new key,
and `attest` would vouch for them. Neither may be used on values signed by that key.

- **If the compromised key is an earlier key** (not the current signing key): remove it from
  every writer and reader in one change. Values it signed stop opening at each instance as soon
  as that instance is deployed. Signing is not interrupted.
- **If the compromised key is the current signing key:** an identity can't run without a
  signing key, so removal and replacement happen together, in two deploys.
  1. **Readers first,** in one change: remove the compromised key and add the new public key.
     From this deploy on, readers refuse everything the compromised key signed, including new
     values the writers produce until step 2 lands. That refusal window is the price of not
     accepting forgeries meanwhile; keep it short.
  2. **Writers,** in one change: replace the compromised key with the new key, private material
     included. Values written during the window were signed by the compromised key and are
     recovered like the rest.
- **Recovering affected values:** from a source the operator trusts, by re-sealing from the
  system of record or restoring from a backup known to predate the compromise. Bulla cannot
  tell a genuine value from a forgery signed by the same key, so it offers no automatic
  recovery.

**Behaviour change.** Today a deployment rotates by pointing `seal.signer` at a different entry.
Under this design that makes a new identity, not a new key of the same one: values signed by
the old identity are no longer signer-stale and can no longer be re-signed, so the rotation
would quietly never finish. The CHANGELOG says this plainly, the migration message and note
show the `keys` list, the startup summary prints what each identity re-signs, and the rotation
page leads with the procedures above.

### Per-call signer policy (core)

Both the layer and the lineage rules need core to accept a signer policy per call rather than
reading only global settings. It carries:

- **sign as:** the signer identity to use (default `seal.signer`), or none. It decides what
  re-signing and attesting act on; it does not change staleness, which follows the one rule
  above.
- **accept from:** the trust list restricted to named identities (all of each identity's keys),
  or the full list, and whether an unsigned value is acceptable (required, or per the opening
  key's signature policy).

Core enforces "accept from" during authentication, exactly where an unconfigured signer is
refused today, so a refusal by an opener's narrowing has the same timing and KMS behaviour as
any other untrusted signer. An **unsigned value under a policy that requires a signature** is
refused at the same point, before any slot is tried: the header shows that no signature is
present, so refusing early reveals nothing the bytes don't (see Constraints). The existing
refusal of unsigned values by a key's `required` signature policy stays where it is, after
unwrap.

How core exposes the policy (an options parameter, overloads, a policy object) is left to the
builder; existing calls keep their behaviour apart from the lineage rules above.

### On the sealer

- Default: sign as the `seal.signer` identity, or don't sign if none is configured.
- `.signer("vault")`: sign as a named identity. For applications with more than one identity,
  such as Spring Modulith modules that may later be extracted into their own services. Within
  one process this records provenance; it does not isolate modules from each other, since they
  share the private keys. The docs say so.
- `.unsigned()`: deliberately don't sign, even when a global signer exists.
- A sealer's `refresh` and `adopt` accept from the full trust list, with unsigned values
  accepted per the opening key's signature policy, whatever the sealer itself signs with: they
  must be able to see the values they report on.
- Refused at creation (`BullaConfigurationException`, naming the purpose and the identity): a
  name that isn't under `signers` (including a name that is under `verifiers`); a sealer that
  would be unsigned while a sealing key requires signatures; any sealer on an open-only `Bulla`.
- Core's startup rule is unchanged: a `Bulla` whose sealing keys require signatures still needs
  `seal.signer`.

### On the opener

One setting with three states:

- **default:** follow the opening key's signature policy (`required` keys refuse unsigned
  values; `optional` keys accept them); any trusted writer.
- **`.signed()`:** any trusted writer; unsigned values refused regardless of key policy.
- **`.signedBy("pricing-svc", ...)`:** only writers whose `sid` is a key of one of the named
  identities (from either section); unsigned values refused. Because an identity owns all its
  keys, a reader narrowed this way survives the writer's rotation with a configuration change
  (step 1 above) and no code change.

Narrowing matters when writers are not equally trusted: a signer can sign any context, so
without it any trusted writer can create any kind of value. The use-case-2 docs lead with
`.signedBy`. A name that is not a configured identity is refused at creation.

## Verification-key sources (deferred)

Fetching verifier keys from somewhere other than static configuration (an X.509 certificate
chain, a JWKS endpoint) is deferred, SPI included. Core isn't shaped for it yet: it has no
refresh lifecycle (no scheduler, no `close()`), signature schemes are loaded only for
algorithms static configuration names, and the configuration summary and CBOM assume static
keys. Several rules also need deciding with a real implementation in hand: retention of keys
until values are swept, certificate expiry (the signature input carries no signing time),
empty or failed loads, startup without network, and limiting which sids a source may publish.

What this design fixes now so sources can be added later without breaking anything:

- Configuration reserves `source:` on an identity (refused today).
- An identity already holds a list of keys, which is the shape a source fills.
- **Sources never define lineage.** Only signer identities have lineage, signer identities are
  always static (they hold private material), and a source can only add keys to a verifier
  identity. Letting a source add a key to a signer's lineage would let whoever controls key
  distribution have the signer re-sign values under its real key.

Standards status as of December 2026, for the follow-up: ML-DSA and SLH-DSA in X.509 are RFC
9881 and RFC 9909 (all parameter sets Bulla supports); ML-DSA in JOSE/COSE is RFC 9964 (the
`AKP` key type); SLH-DSA in JOSE/COSE is still a draft and registers only the two 128s sets.
X.509 is the first candidate for that reason.

## Stale values

Bulla reports staleness on every open; this layer makes it hard to ignore without making reads
write. Rotation finishes with a sweep, which is needed anyway: values nobody reads never get
fixed, and an old key can be retired only once everything has moved.

### Refresh, on the sealer

```java
switch (sealer.refresh(ref, stored)) {
  case Refreshed.Current() -> { }
  case Refreshed.Updated(SealedEnvelope fresh, List<Remaining> remaining) -> {
    store.replaceIfUnchanged(ref.id(), stored, fresh);
    if (!remaining.isEmpty()) residue.add(ref, remaining);
  }
  case Refreshed.Blocked(List<Remaining> remaining) -> residue.add(ref, remaining);
}
```

- `refresh` authenticates the value (see On the sealer for what it accepts), computes staleness
  by the one rule, and applies every fix this sealer, as configured, can apply. At most two
  steps are needed (a reencrypt makes cipher, slots and signer current in one step; otherwise a
  rewrap then a resign). The implementation bounds the loop and throws `IllegalStateException`
  if it doesn't converge, which would indicate core's fix and staleness logic disagreeing.
- It always passes `VERIFY_BODY` and never `DROP_FOREIGN`. Foreign slots (keys this service
  doesn't configure) may be how another service opens the value, so a refresh never removes
  them. Forbidden slots are not foreign and are dropped by rewrap, as today.
- **Outcome** (`Refreshed`, sealed):
  - `Current()`: nothing was stale.
  - `Updated(SealedEnvelope envelope, List<Remaining> remaining)`: at least one fix was applied.
    `remaining` is empty when the value is now fully current, and otherwise lists what this
    sealer couldn't fix. Example: a value on a decrypt-only key that also needs a cipher change
    but has foreign slots. Refresh still rewraps it off the retiring key (the urgent part) and
    reports `Remaining(CIPHER, ForeignSlots())`.
  - `Blocked(List<Remaining> remaining)`: stale, and nothing could be applied; `remaining` is
    non-empty.
- **`Remaining(Staleness.Reason reason, Obstacle obstacle)`** says what is still stale and why
  this sealer couldn't fix it. `Obstacle` is sealed:
  - `ForeignSlots()`: a cipher change is needed and foreign slots are present.
  - `UnsignedValue()`: a sealing key requires signatures and the value is unsigned; attest it
    first.
  - `SlotLimit()`: the fix would exceed eight slots.
  - `NoSigner()`: the fix would re-sign (a reencrypt of a signed value, or a resign) and this
    sealer is `.unsigned()`.
  - `OtherIdentity(String identity)`: signer-stale, or needing a re-encrypt, for another signer
    identity configured in this process. A sweep routes it to that identity's sealer.
  - `OutsideIdentity()`: the fix would re-sign a value whose writer is not a signer identity
    configured here (a verifier). This service can never fix it; its writer must.
- Reasons and obstacles are returned structurally by core's refresh operation, never parsed
  from exception messages.
- **Transient failures** (a key service unreachable) throw core's exception
  (`KeyServiceUnavailableException`), unchanged, so a sweep can retry.
- **Cost:** a refresh should authenticate and unwrap once where possible. Core gains an
  operation that authenticates once, computes staleness under the per-call policy, applies the
  steps it can and returns the result with structural reasons. The exact shape is left to the
  builder.
- `refresh` never invokes the codec, so a sweep survives codec or schema problems, and it never
  fires `onStale`.
- The caller owns the write and its concurrency. The docs show writing back only if the stored
  value hasn't changed meanwhile (compare-and-set), as the agility example does.

### Adoption of existing data

Values sealed before this layer existed (Ledgerless's `table`/`column`/`id` contexts, with no
`purpose`) don't open through a kind. Moving them is a migration with three parts.

**Reading during the migration.** An opener can be given a legacy context for the duration:

```java
static final Function<TokenRef, Context> LEGACY =
    ref -> Context.of("table", "items", "column", "token", "id", ref.id());

Opener<TokenRef, String> tokens = bulla.opener(TOKEN).legacyContext(LEGACY);
```

- `open` authenticates under the kind's context or, failing that, the legacy one. The function
  returns a whole `Context`, because legacy contexts are whatever the application built by hand.
- **Cost:** slot unwrapping doesn't depend on the context (a slot's binding hash is built from
  the slot alone, `SlotCrypto.bindHash`), so core gains an open that takes candidate contexts,
  unwraps once, and checks the header MAC under each in order, using the first that verifies.
  A value not yet adopted costs one key-service call, not two.
- The fallback applies only to an authentication failure. `KeyServiceUnavailableException` and
  `KeyUnusableException` propagate as usual. A value that fails under both contexts throws
  `EnvelopeOpenException`.
- The signer policy and `onStale` apply whichever context matched.
- The docs say to remove the fallback when the adoption sweep is done.

**Adopting.** `sealer.adopt(ref, stored, legacyContext)` takes the same function and returns
`Adopted`, sealed:

- `Already()`: the value already authenticates under the kind's context (checked first, with
  the same single unwrap); nothing changed. A restarted sweep recognises finished rows instead
  of reporting them as tampered.
- `Moved(SealedEnvelope envelope)`: moved to the kind's context through core's `recontext`.
- `Blocked(Obstacle obstacle)`: authenticates under the legacy context but this sealer can't
  move it, because `recontext` must re-sign a signed value and can't: `NoSigner()` for an
  `.unsigned()` sealer or a service with no signer; `OtherIdentity(name)` or
  `OutsideIdentity()` for a value whose writer is not this sealer's identity (refused only after
  full authentication, as above).
- Anything that authenticates under neither context throws `EnvelopeOpenException`.

`adopt` only changes the context. The sweep refreshes each `Moved` envelope before writing it
back, so one compare-and-set write per row does both.

**Unsigned legacy values.** An unsigned value stays unsigned when adopted, even by a signing
sealer, since `adopt` never attests. Two cases:

- On a key whose signature policy is `optional`: it opens and adopts. If the current sealing
  keys require signatures, `refresh` then reports `Remaining(…, UnsignedValue())`, and an
  operator who vouches for the data attests it with `Sealer.attest`.
- On a key whose policy is `required` (the policy changed after the value was sealed): core
  refuses it on open, so neither the legacy read nor `adopt` can reach it. An operator who
  vouches for it attests it first under the legacy context through core's `attest`, then adopts
  it. The docs show both.

**Finishing.** Run adoption as a sweep with the compare-and-set write, then remove the opener's
`legacyContext`.

### Stale-read notification, on the opener

```java
Opener<UploadRef, Upload> uploads = bulla.opener(UPLOAD)
    .onStale((ref, stale, writer) -> staleReads.increment(stale.fix().name()));
```

- The callback receives the reference, the `Staleness.Stale` and the `Writer` (whose identity
  names who can fix a signer-stale value).
- Informational only: no fix, no write. `open` calls it after a successful, accepted open when
  the value is stale, then decodes and returns the value.
- **What it measures against:** this service's own configuration. Cipher and slot staleness are
  judged against this service's seal policy, and signer staleness by the one rule. So it agrees
  with what `refresh` on the owning identity's sealer would do.
- Refused at creation on an open-only `Bulla`: core has no seal policy there to measure
  staleness against, and `Opened.staleness()` throws.
- If the callback throws, the exception is logged (naming the purpose, never the value) and
  `open` still returns: a broken metrics hook must not fail reads.
- The callback is a plain functional interface, so a future JPA layer can build opportunistic
  fixing on top of it.

### Who sweeps, per topology

- **Own data (use case 1):** the application sweeps with its own sealer and can count stale
  reads with `onStale`. With more than one signer identity, the sweep holds a sealer per
  identity and routes `OtherIdentity(name)` results to the named one.
- **Writer and readers with local or KMS keys:** the writer sweeps. Readers can't tell when the
  writer's data is stale: an open-only reader has no staleness at all, and a reader that also
  seals measures against its own seal policy and identities, not the writer's. Progress is
  measured on the writer, from its sweep's outcomes.
- **ML-KEM (the writer holds only the public key):** the writer can't open, so it can't
  refresh. A reader holding the private key can rewrap (the signature is carried over) but
  can't re-sign or re-encrypt, since those need the writer's signing key. A cipher or signer
  change therefore needs the writer to seal the values again from their source. The docs state
  this.

## Codecs

Core defines its own two-method codec interface, so it depends on no codec library:

```java
public interface ValueCodec<V> {
  byte[] encode(V value);
  V decode(byte[] bytes);
}
```

- Core ships `ValueCodec.utf8()` (`String` as UTF-8) and `ValueCodec.bytes()` (`byte[]`,
  copied). Each returns a single shared instance, so kinds built with them compare equal.
  `SealedKind.ofString(purpose, R)` and `ofBytes` use them.
- `ValueCodec.of(encoder, decoder)` builds one from two functions, so any codec library adapts
  in one line with no adapter module, for example
  `ValueCodec.of(codec::encode, codec::decode)` for the `org.jwcarman.codec` library's
  `Codec<V>`.
- The layer never passes `null` to `encode` (seal refuses a `null` value first). A codec
  returning `null` is a codec error.
- **Wiping:** the layer zeroes the encoded bytes after sealing them, and the plaintext bytes
  after `decode` returns, as `Engine` does for plaintext. `decode` receives an array it must not
  keep a reference to; the docs say so.

The docs say plainly that a codec is a storage format: once data exists, it changes only
through a migration, or by using a codec that writes a version marker inside the plaintext and
decodes by it (such as the codec library's `codec-versioned`).

## Spring

- The starter needs nothing new for the layer: applications build sealers and openers from the
  `Bulla` bean, typically as `@Bean`s. No properties for kinds, sealers or openers.
- It binds the new `signers` and `verifiers` sections, with their `keys` lists, refuses
  `source:` as described, and keeps the old signer fields bindable for 0.3 only to give the
  migration message.

## Errors at a glance

| Problem | When | Reported as |
|---|---|---|
| Blank purpose, duplicate or reserved key | building the kind | `IllegalArgumentException` |
| Unknown identity, a verifier named as a sealer's signer, unsigned where required, sealing on open-only, `onStale` on open-only, duplicate kind with a different codec | creating the sealer or opener | `BullaConfigurationException`, naming the purpose and the identity |
| Signer identity with no or several private keys, private material under `verifiers`, a repeated identity name or `sid`, a forbidden alg on a signing key, a `source:` entry, `signers` on open-only, identities without `deployment` | startup | `BullaConfigurationException`, naming the identities and sids |
| Old-style signer fields (0.3 only) | startup | `BullaConfigurationException` with the migration message |
| A context or legacy-context function returns null or blank | seal, open, refresh, adopt, attest | an exception naming the purpose and key |
| A `null` value | seal | `NullPointerException` |
| Malformed stored envelope | `SealedEnvelope.fromText`, `fromBytes` | `EnvelopeOpenException`, unchanged |
| Wrong context, tampering, untrusted, unaccepted or missing signature | open, refresh, adopt | `EnvelopeOpenException`, unchanged |
| Re-sign outside the identity (core API), after full authentication | resign, reencrypt, recontext | a dedicated exception naming the operation |
| Value only partly fixable, or not at all, as configured | refresh | `Refreshed.Updated` with remaining, or `Refreshed.Blocked` |
| Value can't be moved, as configured | adopt | `Adopted.Blocked(obstacle)` |
| `attest` on an `.unsigned()` sealer | attest | `IllegalStateException`, naming the purpose |
| Key service unreachable | refresh, seal, open, adopt, attest | core's `KeyServiceUnavailableException` |
| Bytes don't decode as `V`, `V` doesn't encode, or a codec returns null | open, seal | the codec-error exception: purpose and cause class only |

## Documentation

- A new page, "Sealing values", leading with use case 1 then use case 2 (with `.signedBy`),
  replacing the hand-built helpers in "Getting started".
- A short page on the API conventions: sealed outcomes, exhaustive switches, exceptions vs
  outcomes.
- The configuration page: identities with `keys`, the `signers`/`verifiers` split, and the
  migration from today's `bulla.signers`.
- The rotation page: routine signing-key rotation and rotation after a compromise, as above,
  and the behaviour change.
- Adopting existing data: `legacyContext`, the adoption sweep (adopt, then refresh, one write),
  and attesting unsigned legacy values.
- A recipe for the committed development key: commit it in `application-dev.yml` and forbid its
  kid in production with `bulla.forbid.keys`.
- A note that changing a kid's secret, or pointing a sid at a different public key, makes old
  values fail like tampered ones.
- The sweep pattern with compare-and-set, and who sweeps per topology.
- Update every page and example that reads `Staleness` or deconstructs `Writer.Signed` (agility
  `Migration` and `RecordController`, cli `StoreCommands` and `RefreshCommand`, spring-boot
  `ConnectionService` and its README, `docs/operations.md`, `docs/configuration.md`,
  `docs/concepts/key-rotation.md`, `docs/examples.md`), and move the agility and cli examples to
  the new layer where it simplifies them.

## Follow-ups (not designed here)

- **JPA module.** `@Sealed("purpose")` on an entity field becomes a `SealedKind` built at startup
  (reference: the entity; context from `@Id` and `@TenantId`; codec from the field type), with a
  sealer and opener per field, and may offer opportunistic fixing on load (refresh, then mark
  the entity dirty, relying on optimistic locking). This design keeps that possible: kinds can
  be built from functions discovered at runtime, and `onStale` is a plain callback.
- **Verification-key sources** (`bulla-x509` first, then perhaps `bulla-jwks`), with the SPI
  designed alongside the first implementation.
- **Remove the 0.3 migration binding** for old-style signer fields in 0.4.
- **A bulk rewrap job** (already planned as an add-on) built on `Sealer.refresh`.
- **Per-tenant keys:** a kind choosing its sealing key from the reference, with staleness
  judged per value.
- **Public keys supplied by `PrivateKeyHolder`s** for held signing keys.
- **The relationship with `codec-crypto`.**
- **Ledgerless's rotation question:** rotating sealing keys today means renaming key entries,
  and code that looks keys up by entry name follows along. Identities with key lists may be
  the model for sealing keys too.

## Left to the builder

- How core exposes the per-call signer policy, the single-authentication refresh operation and
  the candidate-context open, within the constraints above.
- Exception names (codec error, null context value, re-sign outside the identity) and final
  names for `openWithWriter`, `OpenedValue`, `Remaining` and the `Obstacle` cases.
- The names of the identity and key types in core's builder API.
- Test structure, provided every validation rule, every lineage and ordering rule, every
  outcome case, both rotation procedures' observable steps, and every row of the errors table
  is tested.

## Revision history

### Revision 4 (after the third review)

- **API conventions:** one rule for outcome types. `Staleness` becomes sealed (`Current` /
  `Stale`), `Fix.NONE` goes, `Writer.Signed` gains `identity`, and `Refreshed`, `Adopted` and
  `Obstacle` follow the same rule (and the owner's request that sealed types not be a one-off).
- **One signer-staleness rule** for every path, with the owning identity reported on the writer;
  `OtherIdentity(name)` routes values to the right sealer; core `resign`, `reencrypt`,
  `recontext` and `attest` take the sign-as identity (B1).
- **Compromise rotation** rewritten as readers-then-writers for a compromised signing key, one
  change for a compromised earlier key, with the refusal window stated (B2).
- **Adoption:** `Adopted.Blocked(obstacle)`; refresh and adopt accept unsigned values per key
  policy; the unsigned-on-required case; adopt takes the same legacy-context function; adopt then
  refresh in one write (S1).
- **Legacy fallback:** one unwrap with candidate contexts; fallback only on authentication
  failure; null rule for the legacy function (S2).
- **`attest`:** what it really drops, its use after a compromise ruled out, `Sealer.attest`,
  and the sign-as identity in core (S3).
- **Duplicate kinds:** corrected rationale, `equals` on codecs, singleton built-in codecs, kinds
  as constants (S4).
- **Identity names unique across sections** (S5).
- **Migration:** old signer fields bindable for 0.3 only, to give a two-choice migration
  message; the summary prints what each identity re-signs (S6).
- **Routine rotation:** pause sweeps during the switch; destroy the old private key (S7).
- **`Remaining(reason, obstacle)`** instead of reusing `Staleness.Reason` (S8).
- Considers taken: the header-only refusal exception in Constraints (C1); codec nulls and
  wiping (C2); `openWithWriter` (C3); forbidden signing algorithms refused at startup for every
  identity (C4); `SealedEnvelope` parsing (C5); the `Engine` sites to reorder for N5.

### Revision 3 (after the second review)

- Signers and verifiers are identities that own a `keys` list; exactly one key of a signer
  identity has private material and signs. Lineage is that list. `lineage` and `lineage-from`
  are gone.
- Sids are unique across all identities, which makes lineages disjoint.
- Both rotation procedures, the trust-first phase, and a behaviour-change note.
- The outside-identity refusal comes only after full authentication.
- `onStale` measures against this service's own identities; the topology claim about readers
  was corrected.
- `Refreshed.Updated` carries remaining reasons; `Blocked` means nothing could be applied.
- Adoption gained a read path, a restart-safe outcome, and a stated unsigned case.
- The key-source SPI is deferred; `source:` is reserved; sources can never define lineage.
- Startup rules for the split.
- The layer moved into `bulla-core` with Bulla's own `ValueCodec`, so `bulla.sealer(kind)` and
  `bulla.opener(kind)` work directly; the separate module and its codec-library dependency are
  gone.
