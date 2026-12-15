# Sealed values: sealing and opening application values without assembling contexts

Status: draft, revision 2 (after the first Fable review), for a second review and then approval.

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
in today's signer staleness rule (see Signers and verifiers).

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
- Every configuration mistake fails when the sealer or opener is created, at startup, not on
  first use.
- Reads have no side effects: opening never writes anything back.
- Staleness can't be silently dropped: refreshing is one explicit call with a clear outcome,
  and stale reads are easy to count.
- Re-signing never changes who a value claims to be from, except within one identity's own
  lineage.
- Multi-tenancy is supported from the start, as ordinary context.

Non-goals:

- **JPA / Hibernate integration.** A follow-up module built on this design (see Follow-ups).
- **Per-tenant or per-value sealing keys.** The cipher and sealing keys stay the global seal
  policy (`bulla.seal.cipher`, `bulla.seal.keys`).
- **Migrating existing plaintext.** Encrypting an existing column is an explicit migration (a
  new column, a job that seals into it, then a switch); nothing opens plaintext on the fly.
- **Any byte format change.** Envelopes produced through this layer are ordinary envelopes.
- **Remote verification-key sources** (X.509, JWKS). The SPI is designed here; the sources
  are follow-up modules.
- **Deciding the relationship with the `codec-crypto` module** of the codec library. Parked.

Anti-goals (would make this a failure even if it works):

- A context that can contain something not reconstructible at read time.
- A derived context that silently changes on a refactor (a renamed field, class, column or
  type).
- An API whose easy path drops staleness, as Ledgerless's wrapper did.
- A reader that can call an operation it isn't configured for and fails only at runtime.
- A sweep that re-signs another writer's values under the sweeper's identity.

## Constraints

- Pre-1.0: the Java API and configuration may change in 0.x minor releases; the byte format is
  frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1) and must not change.
- `Context` is flat: string keys to string values, at most 32 entries and 4096 encoded bytes,
  sorted canonically by key, so insertion order never matters.
- Core's `open` reports every failure as one `EnvelopeOpenException` that says nothing about
  which check failed. Nothing here may weaken that, including through timing or KMS audit
  differences between refusal reasons.
- No secret, plaintext or context value ever appears in an exception message or log.
- Repository rules: no warning suppressions, no star imports, JUnit 5 with snake_case names,
  `@DisplayNameGeneration(ReplaceUnderscores.class)` and `@Nested` grouping.

## Approaches considered

1. **Recipe only.** Document the helpers each application should write. Every adopter still
   writes the glue, and the staleness handling is the part people skip. Rejected.
2. **One combined object per value** with `seal`, `open` and `refresh`. A reader in use case 2
   would hold a `seal` method it can't use. Rejected.
3. **A shareable description plus separate `Sealer` and `Opener`, built from it by `Bulla`.**
   The description holds what both sides must agree on; sealers and openers hold this
   service's capabilities. **Chosen.**

Also rejected:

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
- **A `state` on signer entries** (`verify-only`): whether an entry can sign is already a fact
  about it (it has a private key or not), so configuration says it structurally instead (two
  sections, below).

## Overview

```java
// shared by writer and reader
public static final SealedKind<QuoteRef, Quote> PRICE =
    SealedKind.of("quote-price", QuoteRef.class, codecs.create(Quote.class))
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

The new types live in a new module, **`bulla-values`**, which depends on `bulla-core` and on
`org.jwcarman.codec:codec-core` (no runtime dependencies of its own). `bulla-core` stays free
of the codec dependency. The signer changes (per-call signer policy, signer lineage, the
`signers`/`verifiers` split and the verification-key source SPI) are in `bulla-core` and
`bulla-autoconfigure`, because both the layer and the core API need them.

## `SealedKind<R, V>`: the description

A description of one kind of value. It holds no keys and performs no operations; it is a
constant that writer and reader both build from, and that can live in a small shared module.

- **`R`, the reference:** the identity of what the value belongs to, the information a reader
  has when it wants the value back (a tenant and an id). It is deliberately not the object that
  contains the value: a reader usually holds only the identity. An entity can serve as `R` when
  that is convenient.
- **`V`, the value type,** with a `Codec<V>` from `codec-core`.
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
- At seal and open: a function returning `null`, or a string function returning a blank
  string, is refused with an exception naming the purpose and the key, never a value. The null
  check runs before any conversion.

A description is immutable; `.context(...)` returns a new description.

## `SealedEnvelope`: what sealing returns

`Sealer.seal` returns a `SealedEnvelope`, and `Opener.open` takes one. It is an untyped value
wrapping attached-envelope bytes:

- `text()` (the `bulla1.` text form, for text columns, JSON and caches) and `bytes()` (raw, for
  binary columns, files and queues). The caller chooses the storage form at the edge.
- `SealedEnvelope.fromText(String)` and `SealedEnvelope.fromBytes(byte[])` rebuild one from
  storage. `fromText` decodes strictly, as `Envelope.fromText` does today.
- `header()`: the key-less `HeaderView` (cipher, frame size, slots with their kids and
  algorithms, signer sid and algorithm). Everything in the header is in the stored bytes, so a
  tool can read it later without keys; an application may also copy, say, the slot kids into
  an indexed column to find rows still on an old key.
- Equality is by bytes; `toString` never prints the envelope.

Today's `Envelope` utility class is unchanged. Detached and streamed values stay on the core
API.

## `Sealer<R, V>` and `Opener<R, V>`: the operations

Built from a description by the configured `Bulla`:

- `bulla.sealer(kind)` returns a `Sealer` with `seal`, `refresh` and `adopt`.
- `bulla.opener(kind)` returns an `Opener` with `open`.

A service that both writes and reads builds both from the same description. Both are
immutable and thread-safe; configuration methods return new instances.

**Seal:** encodes with the codec, builds the context from the reference, and seals through core
with the sealer's signer policy (below).

**Open:** builds the context and opens through core with the opener's signer policy (below),
which core enforces during authentication, before any slot is tried. Only after a successful
open does it notify `onStale` (if set and the value is stale) and then decode. A refused value
is never decoded or reported to `onStale`.

**Duplicate kinds:** a `Bulla` refuses to create a sealer or opener for a kind whose purpose it
has already seen with a different set of context keys or a different codec instance, since two
such kinds produce interchangeable envelopes. The message names the purpose.

**Codec errors:**

- A decoding failure throws a dedicated exception (name left to the builder) carrying the
  purpose and the cause's class name only. It never chains the codec's exception, since codec
  messages (Jackson's especially) can quote the input. It is reachable only after full
  authentication, so it is not an oracle.
- An encoding failure on seal is reported the same way.
- The codec library's `TransientCodecException` passes through unchanged, since it is not a
  statement about the value.

## Signers and verifiers

### Why the configuration changes

Today one map, `bulla.signers`, holds both the identities a service signs as (entries with a
private key) and the identities it trusts (entries with only a public key). Signer staleness is
"signed by anyone other than the current `seal.signer`", and `resign`, `reencrypt` and
`recontext` re-sign any verified signed envelope with `seal.signer`.

With more than one writer in the trust list, that lets a sweep launder values: a value planted
by writer B (trusted for something else) under another kind's context is refused by readers
that insist on writer A, until A's sweep re-signs it as A, after which they accept it. The fix
is to re-sign only within one identity's lineage, and that needs configuration to say which
identities are "me, earlier" and which are someone else.

### Configuration

```yaml
bulla:
  seal:
    signer: vault                    # the default signer for sealers that don't name one
  signers:                           # identities this service signs as
    vault:
      sid: vault-svc-2026
      alg: ML-DSA-65
      public-key: ${…}
      private-key-ref: openbao:transit/vault-signing   # or private-key
      lineage: [vault-svc-2025]      # this identity's earlier sids (proposal, see below)
  verifiers:                         # identities whose signatures this service accepts
    vault-2025:
      sid: vault-svc-2025
      alg: ML-DSA-65
      public-key: ${…}
    pricing-svc:
      source: x509                   # a sourced verifier (follow-up module)
      trust-anchor: /etc/pki/internal-ca.pem
      certificates: https://pricing.internal/certs.pem
```

- **`signers`:** a private key or private-key reference is required; an entry without one is
  refused at startup. `public-key` stays required for now (it is what readers verify with, and
  startup checks the pair matches). Improvement noted for later: a `PrivateKeyHolder` could
  supply the public key of a held key.
- **`verifiers`:** public keys only; an entry with a private key is refused at startup. Each
  entry is either static (`sid`, `alg`, `public-key`) or sourced (`source: <type>` plus that
  type's settings).
- **The trust list** is every signer's and every verifier's keys. An application trusts its own
  signers without repeating them under `verifiers`. An open-only service has no `signers`
  section.
- A `sid` that appears in two entries (across both sections and every source's current set) is
  refused, at startup or, for a source, at refresh (the refresh is rejected and the last good
  set kept).
- This replaces today's single `bulla.signers` map; the core builder's `SignerConfig` splits
  accordingly. It is a breaking configuration change, called out in the CHANGELOG with a
  migration note.

### Lineage (proposal; the second review should test it)

A signer's **lineage** is its own current `sid` plus its earlier `sid`s. Two ways to state the
earlier ones, both supported:

- **Inline:** `lineage: [vault-svc-2025]`, each naming a `sid` that must be in the trust list
  (typically a static verifier entry kept after retirement).
- **By source:** `lineage-from: vault-history`, naming a verifier entry whose every published
  `sid` belongs to this identity. This suits sourced verifiers, which naturally publish one
  identity's keys over time (an X.509 source lists every certificate for one subject; a JWKS
  lists current and recent keys).

Rules, enforced in core:

- A value is **signer-stale for a signer** if and only if its verified writer's `sid` is in that
  signer's lineage and is not its current `sid`. Values from any other trusted writer are never
  signer-stale for it.
- A signer **re-signs only values from its own lineage.** `resign`, `reencrypt` and `recontext`
  of a value signed by someone outside the signer's lineage are refused with a distinct
  outcome (not `EnvelopeOpenException`, since the value authenticated; an exception naming the
  operation and saying the writer is outside the signer's lineage, never the sids). `rewrap`
  is unaffected: it carries the signature over unchanged.
- An unsigned value is never signer-stale. Re-signing it is `attest`, as today.
- This applies to the core API too: with `seal.signer` as the signer. **Behaviour change:**
  deployments that rotate by switching `seal.signer` to a new entry must now put the old `sid`
  in the new signer's lineage, or old values stop being reported signer-stale. CHANGELOG entry
  required.

Rotating a signer becomes: add the new signer with the old `sid` in its lineage, move the old
entry from `signers` to `verifiers` (dropping its private key), sweep, then remove the old
verifier entry. (Signers can't be forbidden by `sid`; retiring one means removing its entry.)

### Per-call signer policy (core)

Both the layer and the fixes above need core to accept a signer policy per call rather than
reading only global settings. It carries:

- **sign as:** the signer to use (default `seal.signer`), or none;
- **accept from:** the trust list restricted to named entries, or the full list, and whether an
  unsigned value is acceptable;
- **lineage:** derived from the sign-as signer, for staleness and re-signing.

Core enforces "accept from" during authentication, exactly where an unconfigured signer is
refused today, so a refusal by an opener's narrowing has the same timing and KMS behaviour as
any other untrusted signer. How core exposes the policy (an options parameter, overloads, a
policy object) is left to the builder; existing calls keep their behaviour apart from the
lineage change above.

### On the sealer

- Default: sign with `seal.signer`, or don't sign if none is configured.
- `.signer("vault")`: sign with a named entry. For applications with more than one identity,
  such as Spring Modulith modules that may later be extracted into their own services. Within
  one process this records provenance; it does not isolate modules from each other, since they
  share the private keys. The docs say so.
- `.unsigned()`: deliberately don't sign, even when a global signer exists.
- Refused at creation (`BullaConfigurationException`, naming the purpose and the entry): a
  signer name that isn't in `signers`; a sealer that would be unsigned while a sealing key
  requires signatures; any sealer on an open-only `Bulla`.
- Core's startup rule is unchanged: a `Bulla` whose sealing keys require signatures still needs
  `seal.signer`.

### On the opener

One setting with three states:

- **default:** follow the opening key's signature policy (`required` keys refuse unsigned
  values; `optional` keys accept them); any trusted writer.
- **`.signed()`:** any trusted writer; unsigned values refused regardless of key policy.
- **`.signedBy("pricing-svc", ...)`:** only writers whose `sid` belongs to the named entries
  (signer or verifier entries; for a sourced verifier, every `sid` it currently publishes);
  unsigned values refused.

Narrowing matters when writers are not equally trusted: a signer can sign any context, so
without it any trusted writer can create any kind of value. The use-case-2 docs lead with
`.signedBy`. A name that is not a configured entry is refused at creation.

## Verification-key sources (SPI)

```java
public interface VerificationKeySource {
  /** The source type this implements, such as "x509" or "jwks". */
  String type();

  /** Loads the current set; called at startup and on refresh, never while verifying. */
  List<VerificationKey> load(String verifierName, KeySettings settings);
}

public record VerificationKey(String sid, String alg, byte[] publicKey) {}
```

- Discovered with `ServiceLoader`, like the other SPIs in `org.jwcarman.bulla.spi`; settings
  are passed through like key backends' settings.
- **Static** is built in. `x509` and `jwks` are follow-up modules (`bulla-x509`, `bulla-jwks`).
  Standards status as of December 2026: ML-DSA and SLH-DSA in X.509 are RFC 9881 and RFC 9909
  (all parameter sets Bulla supports); ML-DSA in JOSE/COSE is RFC 9964 (the `AKP` key type);
  SLH-DSA in JOSE/COSE is still a draft and registers only the two 128s sets. X.509 is the
  first candidate for that reason.
- **Bulla's side of the contract:** verification never calls a source. Bulla loads at startup
  and on a refresh schedule (the `refresh` setting, with a default left to the builder) and
  verifies against the cached set. A failed first load fails startup, naming the verifier. A
  failed refresh keeps the last good set and logs, naming the verifier. Bulla validates every
  returned key: the `alg` is a known signature scheme, the public key decodes for it, and no
  `sid` collides with another entry's.
- **The algorithm is pinned per `sid` by the source**, never taken from the envelope, as today.
- **Trust:** a source is a trust anchor. Whoever controls it can add keys every reader accepts
  for that entry. `.signedBy` narrows to an entry, not to particular keys, so it does not
  contain a compromised source. The security docs say so; each source module documents its own
  transport and pinning.

## Stale values

Bulla reports staleness on every open; this layer makes it hard to ignore without making reads
write. Rotation finishes with a sweep, which is needed anyway: values nobody reads never get
fixed, and an old key can be retired only once everything has moved.

### Refresh, on the sealer

```java
Refreshed r = sealer.refresh(ref, stored);
switch (r) {
  case Refreshed.Current c -> { }
  case Refreshed.Updated u -> store.replaceIfUnchanged(ref.id(), stored, u.envelope());
  case Refreshed.Blocked b -> residue.add(ref, b.reason());
}
```

- `refresh` authenticates the value under the sealer's signer policy, with "accept from" the
  full trust list, and computes staleness against the global seal policy and the sealer's
  signer lineage.
- If stale, it applies the fixes needed to make it current. At most two steps are needed
  (a reencrypt makes cipher, slots and signer current in one step; otherwise a rewrap then a
  resign). The implementation bounds the loop and throws `IllegalStateException` if the value
  is still stale after the bound, which would indicate core's fix and staleness logic
  disagreeing.
- It always passes `VERIFY_BODY` and never `DROP_FOREIGN`. Foreign slots (keys this service
  doesn't configure) may be how another service opens the value, so a refresh never removes
  them. Forbidden slots are not foreign and are dropped by rewrap, as today.
- **Outcome:** `Refreshed` is a sealed interface with three cases: `Current` (nothing to do),
  `Updated(SealedEnvelope)`, and `Blocked(Reason)` for values that can never be fixed by this
  service as configured. Reasons include: a cipher change needed while foreign slots are
  present; a signature-requiring sealing key and an unsigned value (attest it first); a fix
  that would exceed eight slots; a re-sign or re-encrypt of a value from outside the signer's
  lineage. A sweep can finish and report the residue.
- **Transient failures** (a key service unreachable) throw core's exception
  (`KeyServiceUnavailableException`), unchanged, so a sweep can retry.
- **Cost:** a refresh should authenticate and unwrap once where possible. Core gains an
  operation that authenticates once, computes staleness under the per-call policy and applies
  the needed steps, or at minimum fix operations return the resulting staleness so the loop
  needs no extra open. The exact shape is left to the builder.
- `refresh` never invokes the codec, so a sweep survives codec or schema problems, and it never
  fires `onStale`.
- The caller owns the write and its concurrency. The docs show writing back only if the stored
  value hasn't changed meanwhile (compare-and-set), as the agility example does.
- An `.unsigned()` sealer never re-signs: a signed value is not signer-stale for it, rewrap
  keeps the signature, and a needed reencrypt of a signed value is `Blocked` rather than
  stripping the signature.

### Adoption of existing data

Values sealed before this layer existed (Ledgerless's `table`/`column`/`id` contexts, with no
`purpose`) don't open through a kind. `sealer.adopt(ref, stored, legacyContext)` moves one to
the kind's context through core's `recontext` and returns the new envelope. `recontext`
re-signs, so adopting is subject to the lineage rule: a value signed by someone outside the
sealer's lineage is refused. Adoption is a migration, run as a sweep with the same
compare-and-set write.

### Stale-read notification, on the opener

```java
Opener<UploadRef, Upload> uploads = bulla.opener(UPLOAD)
    .onStale((ref, staleness) -> staleReads.increment(staleness.fix().name()));
```

- Informational only: no fix, no write. `open` calls it after a successful, accepted open when
  the value is stale, then decodes and returns the value.
- Refused at creation on an open-only `Bulla`: core has no seal policy there to measure
  staleness against, and `Opened.staleness()` throws.
- If the callback throws, the exception is logged (naming the purpose, never the value) and
  `open` still returns: a broken metrics hook must not fail reads.
- The callback is a plain functional interface, so a future JPA layer can build opportunistic
  fixing on top of it.

### Who sweeps, per topology

- **Own data (use case 1):** the application sweeps with its own sealer.
- **Writer and readers with local or KMS keys:** the writer sweeps; readers can count stale
  reads but cannot fix.
- **ML-KEM (the writer holds only the public key):** the writer can't open, so it can't
  refresh. A reader holding the private key can rewrap (the signature is carried over) but
  can't re-sign or re-encrypt, since those need the writer's signing key. A cipher or signer
  change therefore needs the writer to seal the values again from their source. The docs state
  this.

## Codecs

`SealedKind` takes a `Codec<V>` from `codec-core`. `bulla-values` ships two: `String` as UTF-8
and `byte[]` as-is, so its release doesn't wait on a codec release; they can move into
`codec-core` later without changing Bulla's API. `SealedKind.ofString(purpose, R)` and
`ofBytes` use them.

The docs say plainly that a codec is a storage format: once data exists, it changes only
through a migration, or by using `codec-versioned`, which writes a version marker inside the
plaintext and decodes by it.

## Spring

- The starter binds the new `signers` and `verifiers` sections, including `source` and its
  pass-through settings, and registers any `VerificationKeySource` beans alongside the
  `ServiceLoader` ones.
- No properties for kinds, sealers or openers: applications build them from the `Bulla` bean,
  typically as `@Bean`s, with a `CodecFactory` bean from the codec starter supplying codecs.

## Errors at a glance

| Problem | When | Reported as |
|---|---|---|
| Blank purpose, duplicate or reserved key | building the kind | `IllegalArgumentException` |
| Unknown or wrong-section signer or verifier name, unsigned where required, sealing on open-only, `onStale` on open-only, duplicate kind | creating the sealer or opener | `BullaConfigurationException`, naming the purpose and the entry |
| Signer without private key, verifier with one, `sid` collision, bad lineage reference, failed first source load | startup | `BullaConfigurationException`, naming the entry |
| A context function returns null or blank | seal, open, refresh, adopt | an exception naming the purpose and key |
| Wrong context, tampering, untrusted, unaccepted or missing signature | open | `EnvelopeOpenException`, unchanged |
| Re-sign outside lineage (core API) | resign, reencrypt, recontext | a dedicated exception naming the operation |
| Value can't be fixed as configured | refresh | `Refreshed.Blocked(reason)` |
| Key service unreachable | refresh, seal, open | core's `KeyServiceUnavailableException` |
| Bytes don't decode as `V`, or `V` doesn't encode | open, seal | the codec-error exception: purpose and cause class only |

## Documentation

- A new page, "Sealing values", leading with use case 1 then use case 2 (with `.signedBy`),
  replacing the hand-built helpers in "Getting started".
- The configuration page: the `signers`/`verifiers` split, lineage and signer rotation, and
  verification-key sources, with the trust-anchor warning.
- A recipe for the committed development key: commit it in `application-dev.yml` and forbid its
  kid in production with `bulla.forbid.keys`.
- A note that changing a kid's secret makes old values fail like tampered ones.
- The sweep pattern with compare-and-set, and who sweeps per topology.
- Update the agility and cli examples to the new layer where it simplifies them.

## Follow-ups (not designed here)

- **JPA module.** `@Sealed("purpose")` on an entity field becomes a `SealedKind` built at startup
  (reference: the entity; context from `@Id` and `@TenantId`; codec from the field type), with a
  sealer and opener per field, and may offer opportunistic fixing on load (refresh, then mark
  the entity dirty, relying on optimistic locking). This design keeps that possible: kinds can
  be built from functions discovered at runtime, and `onStale` is a plain callback.
- **`bulla-x509` and `bulla-jwks`** verification-key sources.
- **A bulk rewrap job** (already planned as an add-on) built on `Sealer.refresh`.
- **Per-tenant keys:** a kind choosing its sealing key from the reference, with staleness
  judged per value.
- **Public keys supplied by `PrivateKeyHolder`s** for held signing keys.
- **The relationship with `codec-crypto`.**
- **Ledgerless's rotation question:** rotating keys today means renaming key entries, and code
  that looks keys up by entry name follows along.

## Left to the builder

- How core exposes the per-call signer policy and the single-authentication refresh operation,
  within the constraints above.
- Exception names (codec error, null context value, re-sign outside lineage) and the
  `Refreshed.Blocked` reason type.
- The verification-key source refresh default and scheduling mechanism.
- Test structure, provided every validation rule, every lineage rule and every row of the
  errors table is tested.
