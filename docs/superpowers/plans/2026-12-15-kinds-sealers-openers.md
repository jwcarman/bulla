# Kinds, sealers, openers and refreshers: implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or
> superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`)
> syntax for tracking.

**Goal:** Replace Bulla's 0.2 public API with the kind / sealer / opener / refresher API of the
approved design, keeping the byte format and every mechanic underneath.

**Architecture:** Core's `Engine` keeps doing all cryptography on bytes. It gains candidate
contexts, writer rules, identity-aware signing, and one-pass `refresh` / `refreshHeader` / `vouch`
operations that return structured outcomes. The public layer (`Kind`, `RawKind`, `Sealer`,
`Opener`, `Refresher`, streams, value types) is thin: it builds contexts, applies codecs, and
reports staleness. The old byte-level `Bulla` methods are removed once everything uses the new
layer.

**Tech stack:** Java 25 (records, sealed interfaces, pattern switches, unnamed variables), Maven,
JUnit 5, AssertJ, Spring Boot 4.2 (starter only), Micrometer (optional, starter only).

**Spec:** `docs/superpowers/specs/2026-12-14-sealed-values-design.md` (revision 7, approved).
Executors read the spec section a task names before writing code. The spec is the authority on
behaviour; this plan is the authority on names, files and order.

## Global constraints

- The byte format must not change: `headerVersion` 1, `dataVersion` 1, a 32-byte data key. Every
  existing test vector (`VectorCatalog`, `Vectors`, `docs/format/vectors.md`) must still open.
- `bulla-core` keeps zero runtime dependencies.
- No `@SuppressWarnings`, no star imports, no fully-qualified type names in code.
- Tests: JUnit 5, snake_case method names, `@DisplayNameGeneration(ReplaceUnderscores.class)`,
  `@Nested` grouping, one throwing call per exception-assertion lambda.
- No secret, plaintext, context value or reference ever appears in an exception message or log.
- Opening reports every refusal as one `RefusedException` with its single message; nothing may
  distinguish refusal reasons except the header-only refusals the spec's Constraints allow.
- All public types live in `org.jwcarman.bulla` unless this plan says otherwise; internals stay
  under `org.jwcarman.bulla.internal`.
- License header on every new file, copied from an existing file.
- Commit after each task with a message in the repository's style (imperative, sentence case),
  ending with `Co-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>`. Never push.
- Each task ends with `./mvnw -q -B verify` green for the modules it names. A module a later task
  owns may be red in between, and its task says so.

## Review focus

1. **Refresh on a value whose writer this service can't re-sign,** under each stale reason: it must
   report `OutsideIdentity` and never re-sign under another identity (Task 7 tests).
2. **A `writtenBy` refusal must happen before any slot is tried** (no key-wrapper call), with the
   same exception and message as any untrusted signer (Task 6 tests, using a counting wrapper).
3. **A previous context that equals the current one** (raw identity mappings) must be skipped, not
   tried twice or refused (Task 6 tests).
4. **Closing a `SealingStream` without `finish()` inside try-with-resources after an exception**
   must not leave a complete envelope (Task 10 tests).
5. **A kind rebuilt with equal parts but a different reference class or entry type** must be
   refused as a duplicate purpose, and an equal constant must be accepted every time (Task 5 / 6
   tests).

---

### Task 1: Rename the exceptions

**Files:** every module. `BullaConfigurationException` → `ConfigurationException`,
`EnvelopeOpenException` → `RefusedException` (same packages, same constructors, same single
message). `KeyServiceUnavailableException`, `KeyUnusableException`, `BullaException` stay.
Update every reference in main and test code of all modules, the examples, `docs/` and `README.md`
(prose too). Do not touch the CHANGELOG's released sections.

- [ ] Rename with `git mv` and update references (`grep -rl` across the repo, excluding `target/`).
- [ ] `./mvnw -q -B verify` (whole build) passes.
- [ ] Commit: "Rename the configuration and open exceptions".

### Task 2: Identities

**Spec:** "Identities: who signs and who is trusted" (all of it except Rotating), "Signing rules"
first three bullets, Staleness `SIGNER`.

**Files:**
- Create `bulla-core/.../IdentityKey.java`: `public record IdentityKey(String sid, String alg,
  byte[] publicKey, Optional<byte[]> privateKey, Optional<String> privateKeyRef)` — clones arrays
  in and out, content equality, `toString` without key material; factories
  `IdentityKey.verifying(sid, alg, publicKey)`, `IdentityKey.signing(sid, alg, publicKey,
  privateKey)`, `IdentityKey.held(sid, alg, publicKey, privateKeyRef)`.
- Create `bulla-core/.../Identity.java`: `public record Identity(String name, List<IdentityKey>
  keys)` (non-empty list, copied).
- Delete `SignerConfig.java`.
- Modify `BullaBuilder`: `signer(Identity)` (exactly one key with private material, else
  `ConfigurationException` naming the identity and the sids), `verifier(Identity)` (private
  material refused), `sealSigner(String identityName)`; names unique across both sections; sids
  unique across all identities; a signer whose signing key's alg is forbidden is refused; earlier
  keys under a forbidden alg allowed. `deployment` required when any identity is configured.
- Modify `internal/engine/TrustedSigner`: add `String identity` and `boolean signerIdentity`
  (the identity is under `signers`) and `boolean signingKey` (this key holds the private
  material).
- Modify `internal/engine/Policy`: `Optional<TrustedSigner> trustedSigner(String sid)` unchanged;
  add `Optional<TrustedSigner> signingKeyOf(String identity)` (the signing key of a signer
  identity), `Optional<String> identityOf(String sid)`.
- Modify `Writer`: `Signed(String identity, String sid, String alg)`.
- Modify `internal/engine/StaleCheck`: `SIGNER` iff the writer's sid is a non-signing key of a
  signer identity (`signerIdentity && !signingKey`).
- Modify `internal/engine/Engine`: `resigning` signs with `policy.signingKeyOf(identity of the
  writer's sid)`; a signed value whose sid has no signer identity here throws
  `IllegalStateException` (temporary until Task 7 turns it into an obstacle).
- Modify `StartupSummary` / `ConfigurationSummary`: each identity with its sids; per signer
  identity "signs with `<sid>`; re-signs values from `<sids>`".
- Modify `bulla-autoconfigure` `BullaProperties`: `bulla.signers.<name>.keys[]` and
  `bulla.verifiers.<name>.keys[]` with `sid`, `alg`, `public-key`, `private-key`,
  `private-key-ref`; `source` bindable and refused ("key sources are not supported yet"); the old
  flat fields (`bulla.signers.x.sid`, `alg`, `public-key`, `private-key`, `private-key-ref`)
  bindable and refused with the spec's migration message (Spring section, verbatim).
- Update `docs/configuration.md` signer sections and every config file in `examples/`.
- Tests: migrate every `SignerConfig` use; add `BullaBuilderTest` nested groups `Identities`
  covering each startup rule above; `StaleCheck`/`ResignAttestTest`: a value signed by an earlier
  key of the identity is `SIGNER`-stale, a value signed by a verifier identity never is;
  `BullaAutoConfigurationTest`: both new sections bind, `source` and flat fields are refused with
  the messages.

- [ ] Write the failing builder and stale-check tests.
- [ ] Implement core changes; migrate core tests; core green.
- [ ] Implement the autoconfigure binding and migrate example configs; whole build green.
- [ ] Commit: "Configure signers and verifiers as identities with key lists".

### Task 3: Sealed `Staleness` and generic `Opened`

**Spec:** Staleness; Open (`openDetailed`); the public surface table rows for `Opened`, `OpenedBy`,
`Staleness`.

**Files:**
- Rewrite `Staleness.java`: `public sealed interface Staleness` with `record Current()`,
  `record Stale(Set<Reason> reasons)` (non-empty, unmodifiable `EnumSet` copy), `record
  Unmeasured()`; `enum Reason { CIPHER, SLOT_SET, DECRYPT_ONLY_KEY, SIGNER, CONTEXT }`. No `Fix`.
- Create `OpenedBy.java`: `public record OpenedBy(String keyName, Optional<String> keyVersion)`.
- Rewrite `Opened.java`: `public record Opened<V>(V value, Writer writer, Staleness staleness,
  OpenedBy openedBy)`; javadoc states the `Opened<byte[]>` exemption (array handed over once,
  reference equality).
- `StaleCheck.check` returns `Staleness`; open-only returns `Unmeasured()`.
- `Bulla.open`/`openDetached`/`openVerified` (still present until Task 11) return
  `Opened<byte[]>`.
- Migrate every consumer in all modules and examples (`opened.bytes()` → `value()`, `keyName()`
  → `openedBy().keyName()`, `staleness().stale()` → pattern match, `Fix` switches → reasons).

- [ ] Failing tests in `OpenedTest`: `Staleness.Stale` refuses an empty set; open-only gives
  `Unmeasured()`; `openedBy` carries the key name and version.
- [ ] Implement; migrate; whole build green.
- [ ] Commit: "Make staleness a sealed type and Opened generic".

### Task 4: `Envelope`, `DetachedHeader` and `DetachedEnvelope` value types

**Spec:** "`Envelope` and `DetachedHeader`: stored forms".

**Files:**
- Rewrite `Envelope.java` as `public final class Envelope`: `static Envelope fromText(String)`,
  `static Envelope fromBytes(byte[])`, `String text()`, `byte[] bytes()`, `HeaderView header()`,
  content `equals`/`hashCode`, `toString()` = `"Envelope[" + length + " bytes]"`. Eager parse;
  anything but an attached envelope → `RefusedException`; `null` → `NullPointerException`.
- Create `DetachedHeader.java`, same shape, accepting only a detached header.
- Create `DetachedEnvelope.java`: `public record DetachedEnvelope(DetachedHeader header, byte[]
  body)` with array copying and content equality. Delete `Detached.java`.
- `DetachedSealing` becomes `public record DetachedSealing(DetachedHeader header, SealingStream
  body)`.
- Old `Bulla` methods switch to these types where they took or returned envelope bytes (Task 11
  removes them).
- Migrate consumers in all modules and examples.

- [ ] Failing `EnvelopeTest` / `DetachedHeaderTest`: round trips through text and bytes; refuses
  the other forms and garbage with `RefusedException`; copies arrays; `toString` hides bytes.
- [ ] Implement; migrate; whole build green.
- [ ] Commit: "Make envelopes and detached headers value types".

### Task 5: `ValueCodec`, `Kind` and `RawKind`

**Spec:** "`Kind<R, V>`", "`RawKind`", "Codecs".

**Files:**
- Create `ValueCodec.java`: `public interface ValueCodec<V> { byte[] encode(V value); V
  decode(byte[] bytes); static ValueCodec<String> utf8(); static ValueCodec<byte[]> bytes();
  static <V> ValueCodec<V> of(Function<V, byte[]> encoder, Function<byte[], V> decoder); }` —
  `utf8()` and `bytes()` return shared singletons; `bytes()` copies.
- Create `CodecException.java` (extends `BullaException`): message names the purpose and the
  cause's class name only, no chained cause.
- Create `Kind.java`: `public final class Kind<R, V>` with
  `static <R, V> Kind<R, V> of(String purpose, Class<R> referenceType, ValueCodec<V> codec)`,
  `static <R> Kind<R, String> ofString(String purpose, Class<R> referenceType)`,
  `static <R> Kind<R, byte[]> ofBytes(String purpose, Class<R> referenceType)`,
  `static RawKind raw()`;
  `Kind<R, V> context(String key, String value)`,
  `Kind<R, V> context(String key, Function<R, String> value)`,
  `Kind<R, V> contextUuid(String key, Function<R, UUID> value)`,
  `Kind<R, V> contextLong(String key, ToLongFunction<R> value)`,
  `Kind<R, V> contextInt(String key, ToIntFunction<R> value)`,
  `Kind<R, V> writtenBy(String... identities)`, `Kind<R, V> unsigned()`,
  `Kind<R, V> previously(Function<R, Context> previous)`;
  accessors `String purpose()`, `Class<R> referenceType()`, `ValueCodec<V> codec()`,
  `WriterRule writerRule()`, `boolean hasPrevious()`; package-private
  `Context contextFor(R ref)` and `List<Context> previousContextsFor(R ref)`.
  Validation per the spec (IllegalArgumentException at build; at use: null → exception naming
  purpose and key, checked before conversion; blank string → same). Equality per the spec
  (purpose, reference class, writer rule, entries with key + type + static value or function
  identity, codec `equals`, previous functions identity).
- Create `WriterRule.java`: `public sealed interface WriterRule` with `record WrittenBy(Set<String>
  identities)`, `record Unsigned()`, `record AnyTrusted()`.
- Create `RawKind.java`: `public final class RawKind` with `writtenBy`, `unsigned`,
  `previously(Function<Context, Context>)`, `writerRule()`, `hasPrevious()`, label `"raw"`.
- Tests: `KindTest`, `RawKindTest`, `ValueCodecTest` covering every validation rule and the
  equality rule (Review focus 5).

- [ ] Failing tests; implement; core green.
- [ ] Commit: "Add kinds, raw kinds and value codecs".

### Task 6: Engine candidate contexts and writer rules; `Sealer` and `Opener`; stale listener

**Spec:** "`Sealer`, `Opener` and `Refresher`" (creation rules, Seal, Open), "Signing rules"
(Accepting), "Changing a kind's context" (Reading, equal context skipped, WARN), "The stale
listener", "Equality and identity" (purpose registry).

**Files:**
- `internal/engine/Engine`:
  - `Authenticated authenticate(Parsed parsed, List<Context> candidates, WriterRule rule)`:
    header-only writer-rule refusals before any slot (unknown/forbidden signer, a signer outside
    `WrittenBy`, an unsigned header under `WrittenBy`), unlock once, MAC checked under each
    candidate in order skipping candidates equal to an earlier one, the index of the matching
    candidate recorded. Only an authentication failure falls through.
  - `byte[] seal(byte[] plaintext, Context ctx, SignAs signAs)` with
    `sealed interface SignAs { record Identity(String name); record None(); }`.
  - `OpenResult open(byte[] envelope, List<Context> candidates, WriterRule rule)` returning
    `record OpenResult(byte[] plaintext, Writer writer, Staleness staleness, OpenedBy openedBy)`;
    staleness adds `CONTEXT` when the matching candidate isn't the first.
  - Detached and verified-stream variants with the same parameters.
- Create `Sealer.java`: `public final class Sealer<R, V>`: `Envelope seal(R ref, V value)`;
  `vouch` comes in Task 9.
- Create `Opener.java`: `public final class Opener<R, V>`: `V open(R ref, Envelope envelope)`,
  `Opened<V> openDetailed(R ref, Envelope envelope)`.
- Create `StaleListener.java`: `public interface StaleListener { void staleRead(StaleRead read);
  static StaleListener ignore(); }`; `StaleRead.java`: `public record StaleRead(String purpose,
  Staleness.Stale stale, Writer writer)`.
- `internal/engine/StaleLog`: the default listener (counts per purpose and reason, one `WARN`
  line on the first stale read a minute or more after the last line, no thread).
- `Bulla`: `<R, V> Sealer<R, V> sealer(Kind<R, V>)`, `Sealer<Context, byte[]> sealer(RawKind)`,
  `opener` likewise; a thread-safe purpose registry (refused creation not recorded); the WARN for
  previous contexts once per purpose (not for raw kinds); the opener's once-per-creation log of
  unconfigured `writtenBy` names.
- `BullaBuilder.staleListener(StaleListener)`; open-only accepts it and never calls it; summary
  line "stale reads: logged | reported to <class> | ignored | not measured (open-only)".
- Tests: `SealerOpenerTest` (round trips for typed, string, bytes and raw kinds; every creation
  refusal; `writtenBy` acceptance and refusal; Review focus 2 with a counting key wrapper; previous
  contexts in order, `CONTEXT` staleness, equal candidate skipped (Review focus 3); codec failure
  is `CodecException` without the cause; refused value never decoded or reported), and
  `StaleListenerTest` (called once per stale open before decode, throwing listener logged and the
  open succeeds, default log rate limit and content, `ignore()`, open-only).

- [ ] Failing tests; implement; core green.
- [ ] Commit: "Seal and open through kinds, with writer rules and stale reporting".

### Task 7: Refresh for attached envelopes

**Spec:** "Refreshing" (all of it), "Creating a refresher", "Who refreshes, per topology".

**Files:**
- Create `Refreshed.java`: `public sealed interface Refreshed<E>` with `record Unchanged<E>()`,
  `record Updated<E>(E value)`, `record Partial<E>(E value, List<Remaining> remaining)` (non-empty),
  `record Blocked<E>(List<Remaining> remaining)` (non-empty), `record Rejected<E>(Writer writer)`.
- Create `Remaining.java` (`record Remaining(Staleness.Reason reason, Obstacle obstacle)`),
  `Obstacle.java` (`sealed interface Obstacle` with `OutsideIdentity()`, `UnsignedValue()`,
  `NeedsReseal()`, `BodyRequired()`, `ForeignSlots()`, `SlotLimit()`), `RefreshOption.java`
  (`enum RefreshOption { DROP_FOREIGN_SLOTS, ALWAYS_REWRAP }`). Delete `RewrapOption.java` when
  Task 11 removes its last user.
- `internal/engine/Engine.refresh(byte[] envelope, List<Context> candidates, WriterRule rule,
  Set<RefreshOption> options)` returning `Refreshed<byte[]>`, in one pass:
  1. authenticate accepting any trusted writer; verify the whole body and signature;
  2. writer rule → `Rejected(writer)`, nothing applied;
  3. reasons = staleness (+`CONTEXT` if a previous candidate matched, +`SLOT_SET` with
     `ALWAYS_REWRAP`); none → `Unchanged`;
  4. if `CIPHER` and no obstacle (`OutsideIdentity` for a signed value whose sid has no signer
     identity here; `UnsignedValue`; `ForeignSlots` unless `DROP_FOREIGN_SLOTS`): re-encrypt from
     the plaintext already opened, under the first candidate, signing as the owning identity;
     otherwise compute each remaining reason's fix and first obstacle using the spec's table and
     precedence, and build one new header: rewrapped slots if the rewrap applies, the first
     candidate's context if the move applies, a new signature by the owning identity's signing
     key if `SIGNER` or a signed move applies (frames kept, new trailer), the old signature
     section otherwise;
  5. recheck the result's staleness against the unfixed reasons and throw
     `IllegalStateException` on a mismatch.
  Re-signing outside the owning identity is an `IllegalStateException`. Remove the Task 2
  temporary exception.
- Create `Refresher.java`: `public final class Refresher<R>`: `Refreshed<Envelope> refresh(R ref,
  Envelope envelope, RefreshOption... options)`; `refreshHeader` comes in Task 8.
- `Bulla.refresher(Kind)` / `refresher(RawKind)` and `readerRefresher(...)` with the spec's
  creation rules and logs (INFO with seal keys and cipher; WARN for `readerRefresher`).
- Tests: `RefreshTest`, replacing `RewrapTest`, `ReencryptTest` and the resign half of
  `ResignAttestTest` (port each behaviour they pin that still exists — slot order, foreign slots
  kept, forbidden dropped, eight-slot limit, mustVerifyBody, ML-KEM reader — to refresh
  outcomes), plus one test per row of the reason-by-obstacle table, precedence, `Rejected` after
  verification, Review focus 1, `ALWAYS_REWRAP` on a current value, and a single KMS unwrap per
  refresh (counting wrapper).

- [ ] Failing tests; implement; core green.
- [ ] Commit: "Refresh values in one pass with structured outcomes".

### Task 8: Refresh for detached headers

**Spec:** Streams section, "Refreshing a detached header" and its bullets.

**Files:** `Engine.refreshHeader(byte[] header, Optional<InputStream> body, List<Context>
candidates, WriterRule rule, Set<RefreshOption> options)` returning `Refreshed<byte[]>`;
`Refresher.refreshHeader(R ref, DetachedHeader header, RefreshOption... options)` and
`refreshHeader(R ref, DetachedHeader header, InputStream body, RefreshOption... options)` returning
`Refreshed<DetachedHeader>`. Tests in `RefreshHeaderTest`: rewrap without body; `BodyRequired`
for `mustVerifyBody` without body and applied with body; `NeedsReseal` for cipher, signer and
signed moves (with and without body); unsigned move applied header-only; no `Rejected` without the
body (even unsigned on a `writtenBy` kind); `Rejected` with the body; signed value under a previous
context rewrapped under its old context with `Remaining(CONTEXT, NeedsReseal())`; options honoured.

- [ ] Failing tests; implement; core green.
- [ ] Commit: "Refresh detached headers, with and without their bodies".

### Task 9: Vouch

**Spec:** "Vouch".

**Files:** `Engine.vouch(byte[] envelope, List<Context> candidates, String identity, String
label, String reason)`; `Sealer.vouch(R ref, Envelope envelope, String reason)`;
`AuditLog.vouched(label, sid, previousWriter, digestBefore, digestAfter, reason)` where previous
writer is `identity/sid`, `unsigned` or `dropped unread`. Port the attest half of
`ResignAttestTest` to `VouchTest`; add: result keeps the context it was found under; non-signing
sealer → `IllegalStateException`; audit fields.

- [ ] Failing tests; implement; core green.
- [ ] Commit: "Vouch for values with a fuller audit record".

### Task 10: Streams

**Spec:** "Streams and detached envelopes".

**Files:** `StreamSealer<R>` (`SealingStream sealing(R ref, OutputStream target)`,
`DetachedEnvelope sealDetached(R ref, byte[] body)`, `DetachedSealing sealingDetached(R ref,
OutputStream bodyTarget)`); `StreamOpener<R>` (`OpeningStream opening(R ref, InputStream source)`,
`OpeningStream openingDetached(R ref, DetachedHeader header, InputStream body)`, `Opened<byte[]>
openDetached(R ref, DetachedEnvelope detached)`, `Opened<byte[]> openVerified(R ref, InputStream
source, long maxBytes)`); `OpeningStream extends InputStream` with `StreamResult result()`;
`StreamResult` sealed: `Unfinished()`, `Finished(Writer writer, Staleness staleness, OpenedBy
openedBy)`. `Bulla.streamSealer` / `streamOpener` for `RawKind` and for `Kind<R, byte[]>` whose
codec is `ValueCodec.bytes()` (any other codec → `ConfigurationException`). Listener called once
at end of stream on the reading thread. Port `StreamingTest` and `DetachedTest`; add Review focus 4.

- [ ] Failing tests; implement; core green.
- [ ] Commit: "Stream and detach byte kinds".

### Task 11: Remove the 0.2 API and finish core

**Files:** remove from `Bulla` every 0.2 operation (`seal`, `open`, `sealDetached`, `sealing`,
`sealingDetached`, `openDetached`, `opening`, `openingDetached`, `openVerified`, `rewrap`,
`rewrapHeader` ×2, `recontext`, `reencrypt`, `resign`, `attest`) and the matching public `Engine`
methods; delete `RewrapOption`; rename `configurationSummary()` → `summary()`. Migrate every
remaining core test through a test helper `Ops` in `src/test` (`Ops.seal(bulla, bytes, ctx)` →
raw sealer, etc.) where the test is about mechanics, not API. Everything outside core may be red
until Tasks 12–15.

- [ ] Remove; migrate; core green (`./mvnw -q -B verify -pl bulla-core`).
- [ ] Commit: "Remove the 0.2 operations from Bulla".

### Task 12: Starter and add-on modules

**Files:** `bulla-autoconfigure` (`BullaAutoConfiguration` passes a `StaleListener` bean if one
exists, else a Micrometer listener when a `MeterRegistry` bean exists — counter
`bulla.stale.reads` tagged `purpose` and `reason` — else nothing (logging default); endpoint and
CBOM use `summary()`), `bulla-spring-boot-starter`, add-on modules' tests and code. Tests: the
Micrometer listener counts, an application listener wins, open-only with Micrometer starts.

- [ ] Failing tests; implement; `./mvnw -q -B verify -pl '!examples,!examples/agility,!examples/cli,!examples/spring-boot,!examples/pq-intake'` green.
- [ ] Commit: "Report stale reads to Micrometer from the starter".

### Task 13: Agility, spring-boot and pq-intake examples

Move each to kinds, sealers, openers and refreshers (spec: Migration from 0.2 list). Keep every
existing example test's intent; update READMEs that show code.

- [ ] Migrate; their modules green.
- [ ] Commit: "Move the examples to kinds, sealers and openers".

### Task 14: CLI example

Move every command (spec list) to the new API; the `sign <alg>` demo becomes one identity whose
key list grows; `RefreshCommand` switches on `Refreshed`; `AttestCommand` uses `vouch`. Update
`CommandsTest` expectations as the spec describes.

- [ ] Migrate; `./mvnw -q -B verify` (whole build) green.
- [ ] Commit: "Move the CLI to kinds, sealers and openers".

### Task 15: Documentation and changelog

Per the spec's Documentation section: rewrite `docs/getting-started.md`; use-case pages (own
data, writer and readers, bytes and streams) under `docs/concepts/` or a new `docs/guides/`
added to `mkdocs.yml`; update `configuration.md`, `concepts/key-rotation.md`,
`concepts/signatures.md`, `spring-boot.md`, `operations.md`, `README.md`; a "Migrating from 0.2"
page from the spec's table; CHANGELOG `[Unreleased]` entries (Changed / Removed / Added, the
behaviour change about rotating by pointing `seal.signer` at a new entry, refresh always verifying
attached bodies). Block-style YAML only.

- [ ] Write; `mkdocs build --strict` if available, else check links by grep.
- [ ] Commit: "Document kinds, sealers, openers and refreshers".
