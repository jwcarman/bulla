# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
Changes to the envelope byte format are always called out separately, with the format
version they introduce.

## [Unreleased]

### Added

- `Bulla.hasKeyFor(Header)`: whether a key configured here matches one of a header's slots, without
  decrypting or calling a key service. It tells a record whose key is gone from a damaged one. It
  is a hint, since the header is unauthenticated until the envelope is opened.
- `Header.dataSection()`: the header's bytes that say how the body is encrypted, for an application
  that signs a body it stores apart from its header. They stay the same across rewraps.

### Documentation

- Corrected two claims. A body stored apart from its header is not bound to one data key: whoever
  seals it can make it open as different plaintexts under different headers. And a backend that
  repeats a KWK can repeat a (key, nonce) pair when one envelope is rewrapped to the same key. The
  byte format is unchanged.

## [0.3.3] - 2026-12-16

### Breaking changes

- `bulla-hibernate`: the refresh sweep pages by id instead of by offset.
  `BullaHibernate.refresh(em, entity, offset, limit)` is replaced by `refresh(em, entity, limit)`
  for the first batch and `refresh(em, entity, after, limit)` for each next one, and
  `RefreshBatch.next()` (an offset) by `after()`, the id of the last row the batch read:

  ```java
  var batch = transactions.execute(tx -> sealed.refresh(em, Customer.class, 500));
  while (batch.after().isPresent()) {
    var after = batch.after().get();
    batch = transactions.execute(tx -> sealed.refresh(em, Customer.class, after, 500));
  }
  ```

  This breaks a patch release on purpose: the offset form can't be used safely (see Fixed).

### Fixed

- `bulla-hibernate`: a row deleted while the refresh sweep ran could make it miss another row. Each
  batch started at an offset into the rows in id order, so deleting a row an earlier batch had read
  moved every later row up one place, and the row at the boundary was never read: it stayed sealed
  under the old key, with no batch counting it. A sweep that finished could leave values that stop
  opening once the old key is dropped. Each batch now starts after the last id the batch before it
  read, so rows added or deleted meanwhile can't shift it. A sweep run with 0.3.0 or 0.3.2 while
  rows were being deleted may have missed rows: sweep again with 0.3.3 before dropping an old key.

### Documentation

- The Hibernate guide says to sweep every tenant, and to drop an old key only after a sweep reports
  no `blocked` values and no `refused()` rows.

## [0.3.2] - 2026-12-15

0.3.1 was never published: its release failed before reaching Maven Central, and its tag stays
behind. 0.3.2 is the first release with this fix.

### Fixed

- `bulla-hibernate`: with more than one `@Sealed` field, an application whose Hibernate setup uses a
  bean container for custom types (Spring Boot does, through `SpringBeanContainer` and
  `hibernate.cdi.extensions`) sealed every field under the purpose of the last `@Sealed` field
  Hibernate set up, but opened each under its own, so rows failed to load right after they were
  saved, and two sealed columns of one row shared a purpose (an envelope copied between them would
  open). Each `@Sealed` field now gets its own type, whose purpose is fixed when it is created.
  Values written by 0.3.0 in an affected application were sealed under another field's purpose, so
  they don't open as their own field after the upgrade: open each with the kind of the field
  Hibernate set up last (`BullaHibernate.kind(entity, field)`) and save it again. Applications
  with a single `@Sealed` field, or that bootstrap Hibernate without a bean container, were not affected.

## [0.3.0] - 2026-12-15

Bulla's public API is replaced by kinds, sealers, openers and refreshers: one way in, for typed
values and raw bytes alike, with four verbs (`seal`, `open`, `refresh`, `endorse`) that are the
same in every size, and plain words for an envelope's two parts, its header and its body. The
byte format is unchanged (`headerVersion` 1 / `dataVersion` 1): every envelope 0.2.0 wrote opens
under the same context. Pre-1.0, the old API is removed, not deprecated.
[Migrating from 0.2](docs/migrating-from-0.2.md) says where each call and setting goes.

### Added

- **Kinds.** `Kind<R, V>` declares one kind of value once, for writer and readers alike: its
  purpose (put into the context under `purpose`), its reference type `R`, its codec, its context
  entries (`context`, `contextUuid`, `contextLong`, `contextInt`, each read from the reference),
  who writes it (`writtenBy(identities...)` or `unsigned()`), and the contexts its values were
  sealed under before (`previously`). `Kind.ofString` and `Kind.ofBytes` use the built-in codecs.
  A purpose names one kind per `Bulla`, and is checked when the kind is built: printable (no
  spaces), at most 128 bytes in UTF-8 (`Kind.MAX_PURPOSE_BYTES`), and not `raw`. `Kind.raw()`
  returns a `RawKind`, for bytes under a context the caller builds, labelled `raw`.
- **`ValueCodec<V>`** (`encode`, `decode`; `utf8()`, `bytes()`, `of(encoder, decoder)`), with
  `CodecException`, which carries the purpose and the cause's class name only.
- **`Bulla.sealer`, `opener`, `refresher` and `readerRefresher`**, each for a `Kind` or a
  `RawKind`. The object you call holds the keys the operation needs: a `Sealer` seals and
  endorses, an `Opener` opens, a `Refresher` refreshes. Each is immutable and thread-safe, and
  each configuration mistake fails when it is created, with a `ConfigurationException` naming the
  purpose.
- **`Envelope`, `Header` and `Body`.** An envelope has two parts: a header (the key slots, the
  data section and the header MAC) and a body (the encrypted frames, followed by the sealed
  signature when the envelope is signed). `envelope.header()`, `envelope.body()` and
  `Envelope.of(header, body)` split and join them, for a header stored apart from its body (in a
  database row, say, with the body in object storage). All three have the same four methods,
  `bytes()`, `text()`, `fromBytes` and `fromText` (`bulla1.` text form, now for a body too), are
  equal by content, and never print their bytes. Each stored part says which part it is, so
  `Header.fromBytes` given a body, or `Body.fromBytes` given a header or a whole envelope, is
  refused with a message naming the part. `Header` reads without keys (`cipher()`,
  `frameSize()`, `slots()`, `signed()`, `signer()`, `sid()` and the versions); everything on it is
  a claim until the envelope is opened. `Header.fromStream(in)` reads only the header off a
  whole-envelope stream, leaving it at the body, or off a stream holding a stored header.
- **`open` returns `Opened<V>(value, provenance, staleness, openedBy)`**: the value; who wrote it,
  `Provenance.Signed(identity, sid, alg)` or `Provenance.Unsigned()`; whether it is stale; and
  `OpenedBy(keyName, keyVersion)`, the configured key that opened it and the version the backend
  used to unwrap the data key (some backends, such as Azure Key Vault and OpenBao, name that
  version in the slot or its ciphertext, but it is the version the key service decrypted with).
  Nothing extra is computed for any of it.
- **`RejectedWriterException`**, a new `BullaException`: thrown by `open` and `refresh` when a
  value authenticated in full but its writer isn't one the kind accepts. `provenance()` names the
  verified writer and is safe to log; a person decides whether to endorse the value or delete it.
  Everything else that doesn't authenticate is `RefusedException`.
- **`refresh` returns a sealed `RefreshOutcome<E>`**: `Current()`, nothing was stale;
  `Replaced(replacement, remaining)`, store the replacement with compare-and-set, with
  `remaining` listing what this service couldn't fix (empty when it fixed everything); or
  `Blocked(remaining)`, stale with nothing applied (`remaining` never empty). `E` is `Envelope` in
  memory and `Header` when streamed or header-only. Refresh brings a value up to the current
  seal policy in one pass, choosing the fixes itself (a context move, a rewrap, a re-encrypt, a
  re-sign), and never calls the codec. Each `Remaining(reason, obstacle)` names an `Obstacle`:
  `OutsideIdentity`, `UnsignedValue`, `NeedsBody`, `NeedsInMemoryRefresh`, `ForeignSlots` or
  `SlotLimit`. `RefreshOption` has `DROP_FOREIGN_SLOTS` and `ALWAYS_REWRAP` (rewraps even a
  current value, onto each sealing key's current version).
- **Refresh leftovers are reported for you.** Every `Replaced` with reasons remaining, and every
  `Blocked`, goes to the stale listener as a `RefreshLeftover(purpose, remaining)` through the
  new default method `StaleListener.refreshLeftover` (existing listeners keep compiling): logged
  by default on `org.jwcarman.bulla.stale`, counted by purpose, reason and obstacle, and with the
  starter and Micrometer counted in **`bulla.refresh.leftovers`**, tagged `purpose`, `reason` and
  `obstacle`. A sweep no longer needs a table of what it couldn't fix.
- **`Sealer.endorse(ref, envelope, reason)`** signs a value as the sealer's identity whoever
  wrote it, for data whose provenance a person established some other way, and returns the new
  `Envelope`. It replaces only the signature and the header MAC, verifies an existing signature
  from a trusted signer first, needs a one-line reason, and logs one audit record on
  `org.jwcarman.bulla.audit` (`endorse kind="…" sid=… previous=… header=… out=… reason="…"`).
  Nothing calls it automatically. It throws `IllegalStateException` for an `unsigned()` kind and
  `ConfigurationException` when the settings give the sealer no signing key or the audit logger
  doesn't record `INFO`.
- **The four verbs, streamed.** Each verb has a streamed overload on the same object, for values
  of any size: `sealer.seal(ref, out, body -> ...)`, `opener.open(ref, in, body -> ...)`,
  `refresher.refresh(ref, in, out, options...)` and `sealer.endorse(ref, in, out, reason)`, each
  returning the `Header` where the in-memory form returns an `Envelope`. For a header stored apart
  from its body: `sealer.sealBody(ref, bodyOut, body -> ...)`, `opener.openBody(ref, header,
  bodyIn, body -> ...)`, `refresher.refreshHeader(ref, header, options...)` (the body untouched)
  and `refresher.refreshBody(ref, header, bodyIn, bodyOut, options...)`. The lambdas are
  `BodyWriter` and `BodyReader<T>`, which may throw `IOException`; what a `BodyReader` returns
  becomes `Opened.value()` (`body -> body.transferTo(out)` gives `Opened<Long>`). A streamed open
  checks the whole envelope, signature included, before it returns, whatever the lambda read, and
  a writer the kind doesn't accept is known from the header, so the reader is never called and
  nothing is handed out before `RejectedWriterException`; a streamed refresh checks the whole
  envelope before it answers `Current` or `Blocked`, and writes only for `Replaced`;
  `refreshBody` and `sealBody` always write the body in its stored form (`Body.bytes()`).
  Streamed `seal` and `open` are on `ByteSealer<R>` and `ByteOpener<R>` (a `Sealer<R, byte[]>`
  and an `Opener<R, byte[]>` that also stream), which `bulla.sealer` and `bulla.opener` return for
  a `ByteKind<R>` (what `Kind.ofBytes` returns) or a `RawKind`, so streaming a value kind doesn't
  compile. Streamed methods declare plain `IOException` and pass I/O failures through untouched.
  A failure at the end (a bad signature, `RejectedWriterException`) can come after output was
  written: discard it.
- **`bulla-test`**, a test kit to add at test scope: `TestBulla.create()` builds a `Bulla` with
  no configuration and throwaway random keys; `TestBulla.signingAs(identity)` also signs as an
  identity with an in-memory `ML-DSA-65` key, for `writtenBy` kinds and `endorse`;
  `sealStale(kind, ref, value)` seals under a retired key, for testing refresh sweeps; and
  `RecordingStaleListener` remembers stale reads and refresh leftovers. It replaces
  `Bulla.forTests()`, which was briefly on this branch and never released: core has no test kit.
- **`bulla-hibernate`**, sealed fields for Hibernate 7 entities. A `@Sealed("purpose")` `String`
  field's column holds only an envelope, bound to the row's id (simple, `@IdClass` or
  `@EmbeddedId`) and, with `@TenantId` or tenant-per-connection, its tenant. Values are sealed as
  Hibernate binds them and opened on load, so the entity and Hibernate's snapshot hold plaintext
  and dirty checking works as usual. A sealed field bound to anything but a row being written (a
  query parameter, a bulk update) is refused, so a search by a sealed value fails loudly instead of
  matching nothing. Envers audit rows are sealed like the entity's and opened when read back.
  `BullaHibernate.refresh(em, Entity.class, offset, limit)` sweeps stale values in batches with
  compare-and-set, returning a `RefreshBatch` that lists rows it couldn't open; `kind` and `rowKey`
  give direct access for adopting existing data. `assertBindingsUnchanged()` checks each purpose's
  binding against a committed `bulla-bindings.txt`, so a renamed id or tenant can't strand stored
  values. Unsafe mappings are refused when the session factory is built, naming the entity and
  field: database-generated ids, property access, a sealed field in an embeddable, the
  second-level cache, `@OptimisticLocking` on all or dirty fields, a column too short for its
  envelopes, one purpose bound two ways. A value that can't be opened fails the load with a
  `SealedFieldException` naming the entity, field and row. `bulla-autoconfigure` installs it in
  Spring Boot when the module is on the classpath. See [Hibernate](docs/hibernate.md).
- **`readerRefresher`**, for a reader meant to refresh a kind someone else writes, such as an
  ML-KEM reader holding the private key; its sealing keys and cipher must be the writer's, which
  it logs at creation.
- **Stale reads are reported by default.** A `Bulla` has one `StaleListener`
  (`BullaBuilder.staleListener`), called with a `StaleRead(purpose, stale, provenance)` on every
  accepted open of a stale value. Without one, Bulla logs a count per purpose and reason on the
  `org.jwcarman.bulla.stale` logger, at most one line a minute; `StaleListener.ignore()` turns
  reporting off. The startup summary has a `stale reads:` line (`logged`, `reported to <class>`,
  `ignored` or `not measured (open-only)`), and the actuator endpoint a `staleReads` field.
- **The startup summary has a `default signer:` line** for a sealing instance. It names the
  `seal.signer` identity or, without one, says that kinds without `writtenBy` seal unsigned or,
  when a sealing key requires signatures, can't seal under that key. Refusing such a sealer now
  says how to fix it: name a writer with `writtenBy(...)` or set `seal.signer`.
- **The starter counts stale reads in Micrometer**, in the counter `bulla.stale.reads`, tagged
  `purpose` and `reason` (the `Staleness.Reason` name in lower case), when Micrometer and a
  `MeterRegistry` bean are present. An application `StaleListener` bean replaces it; two need one
  marked `@Primary`.
- **Previous contexts.** A value that authenticates only under one of its kind's previous
  contexts opens, is stale with `Reason.CONTEXT`, and is moved by `refresh`. A kind with previous
  contexts logs a reminder, once per purpose, to remove them when the sweep is done.
- **Writer rules.** An opener for a `writtenBy` kind accepts only those identities: any other
  writer, and an unsigned value, throws `RejectedWriterException` after the value authenticated
  in full.
- **Agent-facing documentation**: an [`llms.txt`](llms.txt) index of the docs, and a Claude Code
  skill, [`skills/bulla/SKILL.md`](skills/bulla/SKILL.md), with setup, the four operations in
  both sizes, a sweep, the error rules and the mistakes to avoid. Every public entry point's
  Javadoc has a short working example, and every exception message names its fix.
- Documentation: guides for [your own data](docs/guides/own-data.md),
  [one writer and other readers](docs/guides/writer-and-readers.md),
  [bytes and streams](docs/guides/bytes-and-streams.md),
  [keeping values current](docs/guides/keeping-values-current.md) and
  [changing a kind's context](docs/guides/changing-context.md); a
  [Migrating from 0.2](docs/migrating-from-0.2.md) page; signing-key rotation, routine and after a
  compromise, in [Key Rotation](docs/concepts/key-rotation.md); a committed development key recipe
  in [Where secrets live](docs/secrets.md).
- A CycloneDX 1.6 CBOM of the configuration, `Bulla.cbom()`, served at `/actuator/bulla/cbom` as
  `application/vnd.cyclonedx+json`: a selector on the existing `bulla` endpoint with its access and
  exposure. `bulla.cbom.include-key-refs` (default `false`), or `CbomOption.INCLUDE_KEY_REFS` in plain Java,
  adds each key's `kid` and `private-key-ref`.
- A CycloneDX SBOM for each published module, `<module>-<version>-cyclonedx.json` (test scope
  excluded), signed and published to Maven Central next to the jar and attached to the GitHub
  release.
- `examples/agility`: a service moves its records from an OpenBao Transit key to an HSM key (a
  SoftHSM token) by configuration alone, in three stages: add the new key and make the old one
  `decrypt-only`, rewrap every stale record, then forbid the old key and stop OpenBao. It runs
  with Docker alone (`docker compose up`), and its CBOM shows the custody change.
- `examples/hibernate`: a Spring Boot patient service for several clinics whose SSNs are
  `@Sealed` entity fields, bound to each patient's id and clinic. It corrects an SSN and reads its
  Envers history opened while `patient_aud` holds only envelopes, reseals stale SSNs with the
  refresh sweep after a key rotation, and checks its bindings file in a test. `spring-boot:run`
  starts its Postgres with Docker Compose.

### Changed

- **Packages.** `org.jwcarman.bulla` holds what an everyday seal or open touches; keys,
  identities, codecs and other settings are in `org.jwcarman.bulla.config`, every exception in
  `org.jwcarman.bulla.error`, and refresh results and stale-read reporting in
  `org.jwcarman.bulla.refresh`.
- With no key configured, `BullaBuilder.build()` now names what to add (`key(KeyConfig)`, or with
  the starter `bulla.keys.<name>` with `alg`, `kid` and its material) instead of only saying that a
  key is required. The check runs after every `BullaBuilderCustomizer`, so keys added by a
  customizer alone still count.
- `BullaConfigurationException` is now `ConfigurationException` and `EnvelopeOpenException` is now
  `RefusedException`. Every Bulla exception is a `BullaException`: `RefusedException`,
  `RejectedWriterException`, `KeyServiceUnavailableException`, `KeyUnusableException`,
  `ConfigurationException` and `CodecException`. Parsing failures (malformed input, the wrong
  part) say what was wrong; once keys are involved, a refusal is deliberately vague.
- Signers are identities with key lists. `SignerConfig` is replaced by `Identity` (a name and a
  list of `IdentityKey`s) and `IdentityKey` (`verifying`, `signing` and `held` factories); with the
  starter, `bulla.signers.<name>.keys[]` takes `sid`, `alg`, `public-key` and `private-key` or
  `private-key-ref` per key. A signer has exactly one key with private material, its signing key;
  its other keys are earlier keys. The 0.2 flat form (`bulla.signers.<name>.sid` and the rest) fails
  startup with a message that says where each entry moves. `sealSigner` names an identity, the
  default signer for kinds with no `writtenBy`.
- `seal.signer` is no longer required when a sealing key requires signatures. It is the default
  signer, for kinds with no `writtenBy`; a kind that would seal unsigned while a sealing key
  requires signatures has its sealer refused at creation, naming the purpose. Startup still
  refuses such a key when no signer identity is configured at all.
- `bulla.verifiers.<name>.keys[]` (`BullaBuilder.verifier(Identity)`) lists the identities whose
  signatures this service accepts, public keys only. An open-only service lists its writers there
  and refuses `bulla.signers`. Identity names are unique across both sections, and a `sid` belongs
  to one identity. `source` is reserved on both and refused for now.
- `Writer` is now `Provenance`, and its signed case gains the writer's identity:
  `Provenance.Signed(identity, sid, alg)` and `Provenance.Unsigned()`.
- A value is signer-stale (`Reason.SIGNER`) exactly when an earlier key of one of this service's
  signer identities signed it, and `refresh` re-signs it with that identity's signing key, never
  another identity's. Values a verifier identity signed are never signer-stale; a fix that must
  re-sign a value whose writer is not a signer identity here is left with `OutsideIdentity`.
- `Bulla.configurationSummary()` is now `Bulla.summary()`. The startup summary, the `bulla`
  actuator endpoint and the CBOM list every identity key with its identity:
  `ConfigurationSummary.Signer` gains `identity` and `section` (in place of `name`) and the roles
  `sign` and `earlier`; a CBOM signer's `bom-ref` is `signer:<sid>`. The summary says, for each
  signer identity, the key it signs with and the keys whose values it re-signs.
- `Staleness` is a sealed interface: `Current()`, `Stale(reasons)` (a non-empty set of `Reason`)
  and `Unmeasured()`, which an open-only service reports in place of the old throwing accessor.
  `Staleness.Fix` and `stale()` are gone: `Staleness` says what is wrong, and `refresh` decides
  what to do. `Reason` gains `CONTEXT`.
- `Opened` is generic, `Opened<V>(value, provenance, staleness, openedBy)`, and is what `open`
  always returns; `bytes()`, `keyName()` and `keyVersion()` are gone (the key is
  `openedBy().keyName()` and `openedBy().keyVersion()`). An `Opened<byte[]>`'s array is handed
  over fresh and is not copied, so two of them are equal only if they share the array.
- `Envelope` is a value: an immutable wrapper over a whole envelope's bytes, rebuilt by
  `Envelope.fromText` / `Envelope.fromBytes`, which parse eagerly and decode strictly. Malformed
  input, a stored header and a stored body are refused with `RefusedException`; `null` is a
  `NullPointerException`. `Envelope.toText` and the static `Envelope.header(byte[])` are gone.
- `attest` is now `Sealer.endorse(ref, envelope, reason)`: it signs as the sealer's identity, and
  its audit record names the kind and the previous writer.
- On an open-only service, creating a sealer or refresher fails with a `ConfigurationException`,
  where 0.2's operations threw `IllegalStateException` on use.
- The examples (spring-boot, pq-intake, cli and agility) use kinds, sealers, openers and
  refreshers. The CLI example's `attest` command is now `endorse`. The agility example's records
  now carry their kind's purpose in their context, so records written by an earlier version of
  it don't open (`docker compose down -v` clears them).

### Removed

- `Bulla.seal`, `open`, `sealDetached`, `sealing`, `sealingDetached`, `openDetached`, `opening`,
  `openingDetached` and `openVerified`: use a sealer or an opener for a kind or `Kind.raw()`, in
  memory or streamed. `openVerified(in, maxBytes)` becomes
  `opener.open(ref, Envelope.fromBytes(in.readAllBytes())).value()` for small values, or the
  streamed `open`.
- `Bulla.rewrap`, `rewrapHeader`, `recontext`, `reencrypt` and `resign`, and `RewrapOption`
  (`VERIFY_BODY`, `DROP_FOREIGN`): `Refresher.refresh`, `refreshHeader` and `refreshBody` choose
  and apply the fixes, with `RefreshOption`. A kind-wide context change is `.previously(...)`
  plus `refresh`; moving one value to another reference is a raw refresher with the old context
  as previous. A re-encrypt with the cipher unchanged is an open and a seal.
- `Bulla.attest`: use `Sealer.endorse`.
- `Bulla.configurationSummary()`: use `Bulla.summary()`.
- `SignerConfig`, `Staleness.Fix`, `Detached`, and `IllegalStateException`s from fix operations
  that couldn't proceed (now `Obstacle`s in a `RefreshOutcome`).

### Since the revision 7 preview

The kinds API went through a preview (revision 7 of its design) on this branch before it was
redesigned; it was never released. For code written against the preview:

- `Sealer.vouch` is `Sealer.endorse`, and its audit record starts `endorse`; with no signing key
  in the settings it throws `ConfigurationException`, not `IllegalStateException`.
- `opener.open` returns `Opened<V>`, and `openDetailed` is gone: add `.value()`.
  `Opened(value, writer, staleness, openedBy)` is `Opened(value, provenance, staleness,
  openedBy)`, and `Writer` is `Provenance`. `OpenedBy` stays.
- `Refreshed<E>` (`Unchanged`, `Updated`, `Partial`, `Blocked`, `Rejected`) is `RefreshOutcome<E>`
  (`Current`, `Replaced`, `Blocked`): `Updated` and `Partial` are both `Replaced`, and `Rejected`
  is `RejectedWriterException`. `Obstacle.NeedsReseal` and `Obstacle.BodyRequired` are
  `Obstacle.NeedsBody`, and `Obstacle.NeedsInMemoryRefresh` is new.
- `bulla.streamSealer(kind)` and `bulla.streamOpener(kind)`, `StreamSealer`, `StreamOpener`,
  `SealingStream`, `OpeningStream` and `StreamResult` are removed: use the streamed overloads of
  `seal`, `open`, `refresh` and `endorse` with `BodyWriter` and `BodyReader`.
- `DetachedHeader`, `DetachedEnvelope` and `DetachedSealing` are removed: use `Header`, `Body`,
  `Envelope.of(header, body)`, `sealBody`, `openBody`, `refreshHeader` and `refreshBody`.
  `HeaderView` is `Header`.
- `openVerified(ref, in, maxBytes)` is removed: use `open(ref, Envelope.fromBytes(...))` for
  small values, or the streamed `open`.
- `StaleRead`'s third component is `provenance`, and `StaleListener` gains `refreshLeftover`.

### Behaviour changes

- Rotating a signer by pointing `seal.signer` at a new `bulla.signers` entry now creates a new
  identity: the old identity's values are never signer-stale and never re-signed. To rotate, add
  the new key to the identity's `keys` (with the private key) and keep the old key, public key only,
  as an earlier key.
- `refresh` always verifies a value's body and signature before it changes anything; 0.2's
  `rewrap` read only the header unless asked with `VERIFY_BODY`. That costs a full read of large
  values. `refreshHeader`, for a header stored apart from its body, still reads only the header.
- Re-signing keeps a value's identity: 0.2's `resign` and `reencrypt` signed with `seal.signer`;
  `refresh` re-signs only with the identity that owns the writer's key, and only `endorse` signs
  as someone else.
- Opening reports stale values by default (logged, or counted in Micrometer with the starter),
  and refreshing reports what it couldn't fix the same way.

## [0.2.0] - 2026-12-14

The byte format is unchanged (`headerVersion` 1 / `dataVersion` 1): every new
suite is a new id in the same format. Two key-service ids are renamed, though, so a 0.1.0
envelope whose only slots use them doesn't open under 0.2.0 until it is rewrapped (below).

### Breaking changes

- **Every key-service id now names its cipher.** `AWS-KMS-SHA256` is now
  `AWS-KMS-AES-256-GCM-SHA256`, and `OPENBAO-TRANSIT-SHA256` is split into
  `OPENBAO-AES-256-GCM-SHA256` (an `aes256-gcm96` Transit key) and
  `OPENBAO-CHACHA20-POLY1305-SHA256` (a `chacha20-poly1305` key). The old ids are gone, with no
  alias. The rule: an id names the step distinctive to its key type, plus the declared hash; a
  key service that wraps the key itself has its cipher named; Bulla's own AES-256-GCM slot wrap
  is never repeated; custody is never in an id. `KeyAlgs.AWS_KMS_SHA256` and
  `KeyAlgs.OPENBAO_TRANSIT_SHA256` are replaced by `AWS_KMS_AES_256_GCM_SHA256`,
  `OPENBAO_AES_256_GCM_SHA256` and `OPENBAO_CHACHA20_POLY1305_SHA256`.
  Migration: the id is in every slot and bound into it, so slots written under an old id don't
  open under 0.2.0. Before upgrading, `rewrap` such envelopes under 0.1.0 onto a key whose id
  0.2.0 keeps (`LOCAL-HKDF-SHA256`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`); after
  upgrading, change `alg` in configuration to the new id and rewrap them back onto the KMS or
  Transit key.
- **Key-wrapper classes have one nested class per id.** `new AwsKmsKeyWrapper(...)` is now
  `new AwsKmsKeyWrapper.Sha256(...)` or `.Sha384(...)`, and the OpenBao wrapper (renamed, see
  below) is `new OpenBaoKeyWrapper.Aes256GcmSha256(...)`, `.Aes256GcmSha384(...)` or
  `.ChaCha20Poly1305Sha256(...)`, with the same constructor arguments. The new GCP, Azure and
  PKCS#11 wrappers follow the same pattern. Migration: construct the nested class of each id
  you use; a Spring bean that replaces a default must be declared with that nested type, or the
  default stays and the two clash.
- **`allow.ciphers` is an exact allowlist, and `forbid.ciphers` is removed.** Unset, every
  built-in cipher is allowed and no add-on is, as before. Set, exactly the listed ciphers seal
  and open, built-ins included, so a built-in added by a later release can't slip in.
  `seal.cipher` must be one of them: naming an add-on there no longer allows it.
  `BullaBuilder.forbidCipher` and `ConfigurationSummary.Restrictions.forbidCiphers` are gone,
  and the startup summary has no `forbid.ciphers` line. A configuration that still sets
  `bulla.forbid.ciphers`, from any property source (environment variables and system
  properties included), fails startup naming the replacement. Migration: replace
  `forbid.ciphers: [X]` with an `allow.ciphers` list of every cipher you still need,
  `seal.cipher` included; in plain Java, replace `forbidCipher(x)` with an `allowCipher(id)` per
  cipher you keep.
- **OpenBao startup reads the Transit key.** The token needs `read` on `<mount>/keys/<key>`,
  and startup refuses a key whose type is not the one the id names (so `aes128-gcm96` and
  `xchacha20-poly1305` keys are refused), a derived key and a convergent key. A sealed,
  throttled or unreachable OpenBao still doesn't stop startup, though an address that doesn't
  answer delays it by up to the call's time budget per key; the check then runs before the
  key's first call. A custom `HttpTransport` now also receives this `GET`, with an empty body.
  Migration: add `path "<mount>/keys/<key>" { capabilities = ["read"] }` to the policy.
- **OpenBao is configured once, per application, not per key.** `OpenBaoTransitKeyWrapper` is
  renamed `OpenBaoKeyWrapper`, pairing with `OpenBaoKeyHolder`. The server, namespace and login
  move from each key's settings to `bulla.openbao` (`address`, `namespace`, `ca-cert`, `token`,
  `token-file`, and `auth.method`, `auth.mount`, `auth.role-id`, `auth.secret-id`,
  `auth.secret-id-file`, `auth.role`, `auth.service-account-token-file`). Each unset setting falls
  back to the variable OpenBao's `bao` CLI and Go client read (`BAO_ADDR`, `BAO_TOKEN`,
  `BAO_NAMESPACE`, `BAO_CACERT`, or their `VAULT_*` names), then to the Go client's default
  (`https://127.0.0.1:8200`). A key's only setting is `key`, now the Transit key's path
  `<mount>/keys/<name>`; the old per-key `address`, `mount`, `namespace`, `auth`, `token`,
  `token-file`, `role-id`, `secret-id`, `secret-id-file`, `role`, `service-account-token-file`
  and `auth-mount` fail startup as unknown. An OpenBao `private-key-ref` drops the address:
  `openbao:<mount>/keys/<name>/versions/<n>`. The wrapper constructors take an `OpenBaoClient`
  in place of `(HttpTransport, Clock)`; their no-argument forms, and `OpenBaoKeyHolder`'s, share
  one client from the environment. `OpenBaoKeyHolder(Map)` is gone, and the holder is now found
  through `ServiceLoader` (Spring Boot registers one over its `OpenBaoClient` bean).
  `HttpTransport` moved to `org.jwcarman.bulla.openbao.client`, and `HttpTransport.jdk()` is
  gone (the client builds its own JDK transport; pass one to `OpenBaoClient.Builder.transport`
  to replace it). Spring Boot's default AES-256-GCM-SHA256 wrapper bean is renamed
  `openBaoAes256GcmSha256KeyWrapper` (was `openBaoTransitKeyWrapper`), matching its siblings.
  The format is unchanged: a slot's `kid` and Transit ciphertext are as before, so stored envelopes open as they did.
  Migration: move the server and login settings of your OpenBao keys (they must now be the same
  for all of them) to `bulla.openbao`, with `auth:` becoming `auth.method:` and `auth-mount:`
  `auth.mount:`; set each key's `key` to `<mount>/keys/<name>` (`transit/keys/<name>` for the
  default mount); change `openbao:https://host:8200/transit/keys/k/versions/1` references to
  `openbao:transit/keys/k/versions/1`; and replace an `OpenBaoKeyHolder` bean or a custom-
  transport wrapper bean with an `OpenBaoClient` bean (or `bulla.openbao.ca-cert` for a private
  CA). In plain Java, build an `OpenBaoClient` and pass it to each wrapper and holder.

### Added

- **An OpenBao client in `bulla-openbao`**, `org.jwcarman.bulla.openbao.client`:
  `OpenBaoClient` (immutable, thread-safe, configured with `builder()` or `fromEnvironment()`
  from `BAO_ADDR`, `BAO_TOKEN`, `BAO_NAMESPACE` and `BAO_CACERT` with `VAULT_*` fallbacks, as
  OpenBao's Go client reads them), `Auth` (token, token file, AppRole, Kubernetes), `Transit`
  (data keys, decrypt, sign, key metadata) and `OpenBaoException`. It depends on nothing else in
  Bulla and adds no dependency. Spring Boot builds one `OpenBaoClient` bean from
  `bulla.openbao.*` and the environment; a bean of your own replaces it, and `bulla.openbao.*`
  is then unused. An unusable value (say an `http` `VAULT_ADDR` set for another tool) fails
  each call, naming its variable, not startup, so it stops only an application that has an
  OpenBao key or signer.
- **CNSA 2.0 suites in `bulla-core`**, on the JDK alone:
  - `AES-256-GCM-SHA384` (`Ciphers.AES_256_GCM_SHA384`): AES-256-GCM with every data-layer
    derivation, the header MAC, the key commitment and the signature body hash on SHA-384, so
    `commit` and `hdrMac` are 48 bytes;
  - `ML-KEM-1024-SHA384` (`KeyAlgs.ML_KEM_1024_SHA384`): ML-KEM-1024 with its key-wrapping
    key derived by HKDF-SHA384, and SHA-384 as the slot hash;
  - `LOCAL-HKDF-SHA384` (`KeyAlgs.LOCAL_HKDF_SHA384`): the local master-key suite on
    HKDF-SHA384, and `KeyConfig.local(name, alg, kid, secret)` to choose it
    (`local(name, kid, secret)` still means `LOCAL-HKDF-SHA256`);
  - the [CNSA 2.0 profile](docs/cnsa.md) page: `AES-256-GCM-SHA384` + `ML-KEM-1024-SHA384` +
    `ML-DSA-87`, pinned with `allow.ciphers`, with migration by `rewrap` and `reencrypt`.
- **A SHA-384 id for every key service**, for the CNSA 2.0 profile:
  `AWS-KMS-AES-256-GCM-SHA384`, `GCP-KMS-AES-256-GCM-SHA384`, `AZURE-KV-AES-256-GCM-SHA384`,
  `OPENBAO-AES-256-GCM-SHA384` and `PKCS11-SP800-108-HMAC-SHA384`. Each calls its service as
  its `-SHA256` sibling does and changes only the declared suite hash (slot wrap, slot id and a
  48-byte binding hash); the PKCS#11 one runs its KDF with HMAC-SHA384 (`CKM_SHA384_HMAC`) and
  keeps the leftmost 256 bits. `forbid.algs` treats each id separately. There are no SHA-384
  ids for X-Wing, HQC or ChaCha20-Poly1305.
- **`KeyAlgs` constants for the Google Cloud KMS and Azure Key Vault ids**:
  `GCP_KMS_AES_256_GCM_SHA256`, `GCP_KMS_AES_256_GCM_SHA384`, `AZURE_KV_AES_256_GCM_SHA256` and
  `AZURE_KV_AES_256_GCM_SHA384`, so that every key-wrapper id in `bulla-core` and the service
  modules has one.
- **`bulla-gcp-kms`: Google Cloud KMS** (`GCP-KMS-AES-256-GCM-SHA256` and `-SHA384`). A Cloud
  KMS symmetric key, named by its crypto key resource name, encrypts each slot's fresh 32-byte
  key-wrapping key with the envelope's binding hash as associated data; `Decrypt` finds the key
  version in the ciphertext, so rotation needs no configuration change. A disabled key version
  is `KeyUnusableException`, told apart from a damaged ciphertext by Cloud KMS's
  `PreconditionFailure` detail, and every response CRC32C is checked. Uses `google-cloud-kms`
  2.108.0 over HTTP/JSON with Application Default Credentials, without the gRPC transport's
  runtime or Conscrypt, so TLS is the JDK's.
- **`bulla-azure-keyvault`: Azure Key Vault** (`AZURE-KV-AES-256-GCM-SHA256` and `-SHA384`). An
  AES-256 key in a Premium vault (`oct-HSM`) or a Managed HSM, named by its URL without a
  version, encrypts each slot's fresh key-wrapping key with `A256GCM` and the binding hash as
  AAD; the slot keeps the key version, the HSM's IV, the tag and the ciphertext, so rotation
  needs no configuration change. Startup checks only the URL and never calls Key Vault. A
  disabled key (403 `KeyDisabled`) is `KeyUnusableException`, never tampering. Uses
  `azure-security-keyvault-keys` 4.13.2 and `azure-identity` 1.19.1 with
  `DefaultAzureCredential`, over the JDK's HTTP client in place of Netty, with the SDK's local
  cryptography off; needs only `Key Vault Crypto User`.
- **`bulla-pkcs11`: keys held in an HSM through PKCS#11** (`PKCS11-SP800-108-HMAC-SHA256` and
  `-SHA384`). A 256-bit HMAC key that never leaves the HSM derives each slot's key-wrapping key
  with the NIST SP 800-108 counter-mode KDF (one block) over a 32-byte random `salt` stored in
  the slot and the envelope's binding hash; core wraps the data key under it as for every
  backend. Settings `library`, `slot`, `key-label` and `pin` (a secret, never logged or shown).
  Uses the JDK's own `SunPKCS11` through a private provider instance per key that is never
  registered globally, and has no dependencies beyond `bulla-core`. After a token failure the
  key logs in again on the same provider, at most once every 30 seconds, and a PIN the token
  refuses is never retried. Tested against SoftHSM2, which CI installs.
- **`bulla-bouncycastle`**, a module for algorithms the JDK lacks, on Bouncy Castle's
  lightweight API. It needs `bcprov-jdk18on` 1.87 or later, and refuses startup on an older one
  (`needs bcprov-jdk18on 1.87 or later`), since HQC's bytes changed in 1.87: an application
  whose BOM manages an older Bouncy Castle (Spring Cloud 2026.0.0 manages 1.86) must pin
  `bcprov-jdk18on` 1.87 in its own `dependencyManagement`. It never registers a JCE provider. It adds no data
  ciphers: Bulla never reuses a nonce under a key, so they would add no security. The
  [Bouncy Castle page](docs/bouncycastle.md) says when to choose each algorithm.
  - **SLH-DSA signatures (FIPS 205)**: all 12 parameter sets, `SLH-DSA-SHA2-128s` ...
    `SLH-DSA-SHAKE-256f` (`SlhDsaScheme.Sha2Small128.ALG_ID` ...), pure with the empty context
    and hedged signing, found through `ServiceLoader`. Keys are base64 in FIPS 205's raw
    encodings. Tested against NIST ACVP sigGen and sigVer vectors, with signatures of up to
    49,856 bytes (`-256f`) streaming and detached.
  - **X-Wing hybrid key wrapper**: `X-WING-DRAFT-11-SHA256` (`XWingKeyWrapper.ALG_ID`),
    ML-KEM-768 + X25519, pinned to draft-connolly-cfrg-xwing-kem-11, whose test vectors it
    passes. It works like ML-KEM: a base64 1216-byte `public-key` and an optional 32-byte
    `private-key` (the seed) or `private-key-ref`, writer-only without either, and signatures
    required by default. Each slot stores a 1120-byte `kemct`.
  - **HQC key wrappers**: `HQC-128-20261012-SHA256`, `HQC-192-20261012-SHA256` and
    `HQC-256-20261012-SHA256` (`HqcKeyWrapper.Hqc128.ALG_ID` ...), NIST's code-based backup KEM,
    pinned to the HQC team's specification of 2026-10-12, whose known-answer tests they pass.
    They work like ML-KEM: a base64 `public-key` (2241 / 4514 / 7237 bytes) and an optional
    32-byte `private-key` (the seed); each slot stores a `kemct` (4433 / 8978 / 14421 bytes).
  - X-Wing and HQC are **provisional**: the bytes of these ids never change, so their envelopes
    always open. At the final standard a new id is added, an alias if its bytes match,
    otherwise a move by `rewrap`; the old ids keep opening for a transition period and are
    removed only with notice. FIPS 207 is expected to change HQC's bytes, so expect a rewrap.
- **Private keys held in a key service** (`private-key-ref`), with no new algorithm ids and no
  format change: a key or signer names where its private key lives in place of `private-key`,
  only decapsulation or signing happens there, and slots and signatures are the ordinary ones
  of the id, so writers seal and verifiers verify with the public key alone. Startup
  decapsulates or signs once with each held key to check it against its `public-key`, and
  refuses one that doesn't match (`does not match`) or can't be reached
  (`private-key-ref could not be checked`), naming the entry and keeping the holder's
  exception as the cause.
  - AWS KMS (`bulla-aws-kms`, `AwsKmsKeyHolder`, reference: a key ARN): ML-KEM-768/1024 keys
    (`Decapsulate`) and ML-DSA signers (`Sign` with `EXTERNAL_MU`). An X-Wing key naming an
    AWS key ARN fails startup: AWS KMS has no X-Wing.
  - Google Cloud KMS (`bulla-gcp-kms`, `GcpKmsKeyHolder`, reference: a crypto key version):
    ML-KEM-768/1024 and X-Wing (`KEM_XWING`) keys (`Decapsulate`), ML-DSA signers on a
    `PQ_SIGN_ML_DSA_*_EXTERNAL_MU` version (`AsymmetricSign` with an externally computed mu; a
    pure version is refused at startup, naming the algorithm needed), and `SLH-DSA-SHA2-128s`
    signers on a pure `PQ_SIGN_SLH_DSA_SHA2_128S` version (an envelope whose encoded context is
    over about 64 KB can't be signed this way).
  - OpenBao Transit (`bulla-openbao`, `OpenBaoKeyHolder`, reference:
    `openbao:<mount>/keys/<name>/versions/<n>`): ML-DSA signers on `mldsa-*` keys
    (OpenBao 2.7), pinned to the key version; startup refuses a Transit key of another type.
    The holder uses the application's one OpenBao client (`bulla.openbao`, or `BAO_ADDR` and
    `BAO_TOKEN`). OpenBao has no ML-KEM.
  - PKCS#11 holds no private keys: its HMAC key never leaves the HSM, and there is no
    `private-key-ref`.
  - The `PrivateKeyHolder` SPI behind them, in `bulla-core`: `BullaBuilder.privateKeyHolder`,
    `KeyConfig.mlKemHeld(name, alg, kid, publicKey, privateKeyRef)`,
    `SignerConfig.privateKeyRef()` (the five-argument constructor stays), and
    `KeyRef.privateKeyHolder()` (the four-argument constructor stays), with
    `PrivateKeyHolder.decapsulateHeld` and `checkHeld`, so an add-on KEM wrapper accepts
    `private-key-ref` as ML-KEM and X-Wing do. `PrivateKeyHolder` is provisional: it may change
    in a later release.
- **Spring Boot**: auto-configurations for Google Cloud KMS (both wrappers and the holder) and
  Azure Key Vault (both wrappers), one default bean per id for every key service, each replaced
  by a bean of its own nested type; `private-key-ref` bound on keys and signers, and every
  `PrivateKeyHolder` bean registered with the builder; the PKCS#11 settings `library`, `slot`,
  `key-label` and `pin` bound as typed properties. `bulla-bom` lists `bulla-gcp-kms`,
  `bulla-azure-keyvault`, `bulla-pkcs11` and `bulla-bouncycastle`.
- **Test vectors**: `aes256gcmsha384-mlkem1024sha384-signed-attached` (all SHA-384, signed by
  ML-DSA-87), `aes256gcm-mlkem1024sha384-unsigned-attached` (a SHA-384 slot under a SHA-256
  data suite) and `aes256gcmsha384-localsha384-unsigned-attached` (all SHA-384, local key) in
  `bulla-core`; `aes256gcm-local-signed-slhdsa-sha2-128s-attached`,
  `aes256gcm-xwingdraft11-signed-attached` and `aes256gcm-hqc192-20261012-signed-attached` in
  `bulla-bouncycastle/src/test/resources/vectors/` (not reproducible: signing is hedged and
  encapsulation random).
- The Python decoder and reference sealer (`tools/bulla-py`) open and reproduce the SHA-384
  suites and their vectors. They don't open the `bulla-bouncycastle` algorithms, which
  `cryptography` lacks; those vectors are skipped, and its README lists the gaps.

### Changed

- **One time budget for the network key services** (AWS KMS, Google Cloud KMS, Azure Key Vault
  and OpenBao): 10 seconds per attempt and about 30 seconds per call, retries included, so a
  hung service fails a call within about 30 seconds and an open falls through to the next
  slot. PKCS#11 has no such bound: a call to a hung HSM lasts as long as the vendor's PKCS#11
  library lets it. OpenBao now retries a request once, after 250 milliseconds,
  on 429, 5xx and network or timeout errors (logins too), with a 10-second deadline per request
  instead of 30. AWS KMS already had these bounds; Google Cloud KMS and Azure Key Vault (one
  retry) are built to them.
- A key or signer whose `alg` belongs to a Bulla module that isn't on the class path now names
  it (`alg <id> needs the module <module>`) for every id 0.2.0 adds, signers' SLH-DSA ids
  included, instead of `alg <id> is unknown`.
- The `SignatureScheme` SPI is no longer provisional: SLH-DSA in `bulla-bouncycastle`
  implements it. `DataCipher` stays provisional until an add-on data cipher ships.

### Documentation

- New pages: [CNSA 2.0 profile](docs/cnsa.md), [Bouncy Castle algorithms](docs/bouncycastle.md),
  [Google Cloud KMS](docs/backends/gcp-kms.md), [Azure Key Vault](docs/backends/azure-keyvault.md)
  and [PKCS#11](docs/backends/pkcs11.md); held-key sections on the AWS KMS, Cloud KMS and
  OpenBao pages.
- [Key backends](docs/backends/index.md) lists every module with its ids and held keys in one
  table, and says how an id is named.
- The CLI example has a narrated walkthrough video pipeline (VHS and ffmpeg, with `say` or
  ElevenLabs), in `examples/cli/docs/video/`.
- The README has a Maven Central badge.

## [0.1.0] - 2026-12-13

### Added

The first release. The byte format is frozen at 0.1.0 (`headerVersion` 1 / `dataVersion` 1,
readable forever), pinned by the published test vectors; the Java API may change in 0.x minor
releases until 1.0. The design and the code have not been independently audited.

- **Core format and API** (`bulla-core`, no dependencies beyond the JDK): self-describing
  envelopes with AES-256-GCM-SHA256 or ChaCha20-Poly1305-SHA256 data in 64 KiB frames (any valid frame size
  opens), a fresh data key per value, key commitment, context binding through one header MAC, up to 8 key slots per envelope, and
  one generic `EnvelopeOpenException` for every failed check. `Bulla.builder()`, `KeyConfig`,
  `SignerConfig`, allow and forbid lists (`forbid.keys`, `forbid.algs`, `forbid.ciphers`; a
  signer is retired by removing its entry), `decrypt-only` keys and stale reporting on open.
  `KeyConfig.local`, `KeyConfig.mlKem` and `KeyConfig.mlKemWriterOnly` build the common keys
  in one line (`withState`, `withSignatures` adjust them), and `KeyAlgs` holds the key
  algorithm ids beside `Ciphers` and `SignatureSchemes`.
- **Suites named by id, hash included, in both layers:** a data cipher declares the data
  layer's hash (`DataCipher.hash()`, a `SuiteHash`), used for every derivation from the data
  key, the header MAC and the signature's body hash; it sets the length of the header's
  `commit` and `hdrMac` (32 bytes for SHA-256, 48 for SHA-384), and an envelope whose fields
  are any other length does not open. A key wrapper declares its slot suite's hash
  (`KeyWrapper.hash()`), used for the slot's wrap derivation and the bind hash sent to the
  key service. Every id ends in the hash it declares: `AES-256-GCM-SHA256`,
  `ChaCha20-Poly1305-SHA256`, `LOCAL-HKDF-SHA256`, `ML-KEM-768-SHA256`, `ML-KEM-1024-SHA256`,
  `AWS-KMS-SHA256` and `OPENBAO-TRANSIT-SHA256`. A CNSA 2.0 suite, planned for 0.2.0, is a
  new slot id and a new cipher id, never a new format version; the key layer moves to it by
  rewrap alone. The spec lists what format v1 fixes (§6.7).
- **Keys:** local keys (`LOCAL-HKDF-SHA256`) and ML-KEM-768/1024 (`ML-KEM-768-SHA256`,
  `ML-KEM-1024-SHA256`, named for the HKDF-SHA256 that derives the key-wrapping key),
  including writer-only keys.
- **Writer signatures:** ML-DSA-44/65/87 over the header and every frame of the body,
  sign-then-encrypt in a trailer after the final frame, kept valid across rewraps, with
  per-key signature policy (required by default for ML-KEM).
- **Streaming:** framed `sealing()` and `opening()` with truncation detection, and
  `openVerified()` for a fully verified buffered read, which returns an `Opened` as `open`
  does. `sealing()` returns a
  `SealingStream`: only its `finish()` writes the final frame and any writer signature.
  Closing it without `finish()` (for example when the value's source throws inside
  try-with-resources) abandons the envelope, so an aborted write never leaves a truncated
  envelope that opens, attached or detached, and is never signed. A failed write, flush or
  finish wipes the held plaintext and the keys at once. An opening stream drops its held
  plaintext on any terminal failure, and its `available()` is 0 once it is closed or has
  failed.
- **Detached and text forms:** header and body stored apart (`sealDetached`,
  `sealingDetached`, `openDetached`, `openingDetached`, `rewrapHeader`), the `bulla1.` text
  form, and `Envelope.header()` to inspect an envelope without keys (names, slot field and signature
  byte lengths; never values; unauthenticated until opened).
- **Maintenance operations:** `rewrap` (data untouched), `recontext`, `reencrypt`, `resign`
  and `attest`. `rewrap`, `rewrapHeader` and `reencrypt` take `RewrapOption` flags
  (`DROP_FOREIGN`, `VERIFY_BODY`) as varargs. Moving unsigned data onto a key that requires
  signatures is `rewrap(attest(...))`. When the key that opened a signed envelope requires
  signatures and a sealing key does not, `rewrap` verifies the signature over the body first,
  and the header-only `rewrapHeader` refuses, so a public-key holder's forgery cannot be moved
  onto a key that accepts unsigned envelopes. Keep a key's signature policy the same in every
  service that uses it.
- **Open-only mode:** `BullaBuilder.openOnly()` and `bulla.open-only: true` configure a
  service that opens envelopes and never seals one, such as an ML-KEM reader holding only
  its writer's ML-DSA public key. No seal setting may be set, no key need be `active`,
  signers need only public keys, and a writer-only key is refused. Every operation that
  produces an envelope, and `Opened.staleness()`, throws `IllegalStateException`.
- **Startup summary:** every successful build logs one `INFO` record on the
  `org.jwcarman.bulla.config` logger with the mode, cipher, each key's role, alg and `kid`,
  public-key fingerprints, signers, forbid lists and non-secret backend details, through the
  new `KeyWrapper.describe` hook, whose default is empty, so a backend that doesn't override
  it never shows its key ids (the built-in backends show the `kid`). It never shows a
  secret, a hash of one, a full ARN or an account id. Names, `sid`s, the deployment and each
  description are quoted, and a description keeps at most 256 code points. Raise the logger's
  level to silence it.
  `KeyWrapper.canOpen(KeyRef)` lets a wrapper mark a writer-only key.
- **Configuration summary model:** `Bulla.configurationSummary()` returns the same redacted
  summary as a `ConfigurationSummary` record (header, keys, signers, restrictions), computed
  once and shared. It holds raw strings; the log escapes and quotes them, and JSON does its
  own escaping. The log is rendered from it, so no view can show what another redacts.
  `KeyWrapper.describe` must be cheap, thread-safe and free of I/O; when it throws, startup
  logs one warning naming the key.
- **Actuator endpoint:** `bulla-autoconfigure` adds a read-only `bulla` actuator endpoint
  that serves the configuration summary as JSON. Its default access is `none`: it needs
  `management.endpoint.bulla.access=read-only` and `bulla` in
  `management.endpoints.web.exposure.include`. Actuator is an optional dependency of
  `bulla-autoconfigure`, and the starter never brings it, so an application without it is
  unaffected. Keep it on the management port or behind Spring Security. The example application turns it on in
  its `demo` profile only.
- **Pluggable algorithms:** the `KeyWrapper`, `DataCipher` and `SignatureScheme` SPIs, by
  `ServiceLoader` or on the builder; add-on ciphers are used only once allowed. A key
  wrapper declares its own capabilities (`sealsWithPublicKey()`, `allowsEquivalents()`), so
  an add-on KEM gets the same `required` signature default and startup warning as ML-KEM.
  Each SPI has a retention contract: an implementation never keeps a call's arguments
  beyond the call, though caches of configuration or of the key service's own state are
  allowed.
  `DataCipher` and `SignatureScheme` are provisional until 0.2.0; `KeyWrapper` is stable.
- **Algorithm availability check:** `DataCipher`, `KeyWrapper` and `SignatureScheme` gain a
  default `checkAvailable()`, which looks the algorithm up and nothing else (no key material,
  no I/O). At startup Bulla checks, once each, the format's own AES-256-GCM (slot wrap and
  signature box) and SHA-256 (fingerprints and audit digests), every enabled cipher that is not forbidden, and the alg
  of every configured key and the scheme of every configured signer, forbidden or not. A
  missing one refuses startup with a `BullaConfigurationException` naming it and the fix:
  add the cipher to `forbid.ciphers`, or remove the keys or signers that use the alg. A
  security provider without ChaCha20-Poly1305 (BC-FIPS in approved mode, for one) therefore
  needs `forbid.ciphers: ChaCha20-Poly1305-SHA256`; on a standard JDK nothing changes.
  `BullaConfigurationException` gains a constructor that keeps a cause.
- **AWS KMS** (`bulla-aws-kms`): any number of keys, multi-Region equivalents, `call-as`
  aliases, encryption-context binding.
- **OpenBao Transit** (`bulla-openbao`): token, AppRole and Kubernetes auth, associated-data
  binding.
- **Spring Boot** (`bulla-autoconfigure`, `bulla-spring-boot-starter`): `bulla.*`
  properties bound into one `Bulla` bean, backends on the classpath, failure analysis for
  misspelled properties, audit logging. `bulla-bom` for version alignment.
- **A runnable Spring Boot example** (`examples/spring-boot`, never
  published): access tokens sealed in a database column and bound to their row, key, cipher
  and signer rotation driven by the staleness report, and two OpenBao profiles on a Docker
  Compose dev server: Transit as a key service, and KV as a secrets manager through Spring
  Cloud Vault. No profile has a key in its configuration. Both OpenBao profiles are tested end
  to end against a real OpenBao with Testcontainers.
  With no profile chosen it runs a zero-setup demo: a local key, an ML-KEM-768 key pair and
  an ML-DSA-65 signer generated in memory at startup, a "Try it in 60 seconds" walkthrough
  (envelope inspection, context binding, tampering, restart), and an explorer page that
  draws each envelope's header, slots, signature and frames. The production-shaped
  configuration is the explicit `env` profile.
- **A post-quantum intake example** (`examples/pq-intake`, never published): a write-only
  intake that seals submissions to an ML-KEM-768 public key and signs them with ML-DSA-65,
  and cannot open any of them, and an open-only reader that requires signatures and opens
  only what the intake signed. Each loads its keys from its own OpenBao KV secret through
  Spring Cloud Vault, with a token that can read nothing else. Tested end to end against a
  real OpenBao with Testcontainers, forgers included.
- **Where secrets live** (`docs/secrets.md`): keeping secrets and private keys out of
  configuration with Spring Cloud Vault (OpenBao or Vault KV), Spring Cloud AWS, `configtree:`
  mounted secrets or environment variables, with tested examples. No documentation example
  holds key material any more.
- `OpenBaoLiveTest` runs in every build against an OpenBao container (Testcontainers, test
  scope only), instead of only when `BULLA_OPENBAO_LIVE` is set; `BAO_ADDR` still points it
  at a server of your own. The build now needs Docker.
- **Test vectors** for every cipher, key scheme and form, signed and unsigned, with tamper
  vectors, published as the format contract.
- **An independent Python decoder** (`tools/bulla-py`) that opens every vector from the
  specification alone.
- **Fuzzing** of the parsers and open paths with Jazzer and ClusterFuzzLite.
- **Limits:** headers up to 512 KiB, slot field values up to 65535 bytes, up to 8 slots,
  frames of 4 KiB to 4 MiB, signatures up to 65517 bytes; each is checked before anything is
  allocated. Forbid-list entries must look like an algorithm id, and an id in the wrong list
  or differing from a known one only in case refuses startup. An algorithm missing from the
  security providers is a `BullaConfigurationException` naming it, never the generic
  tampering error.

[Unreleased]: https://github.com/jwcarman/bulla/compare/0.3.3...HEAD
[0.3.3]: https://github.com/jwcarman/bulla/releases/tag/0.3.3
[0.3.2]: https://github.com/jwcarman/bulla/releases/tag/0.3.2
[0.3.0]: https://github.com/jwcarman/bulla/releases/tag/0.3.0
[0.2.0]: https://github.com/jwcarman/bulla/releases/tag/0.2.0
[0.1.0]: https://github.com/jwcarman/bulla/releases/tag/0.1.0
