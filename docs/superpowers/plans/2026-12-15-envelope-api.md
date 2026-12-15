# Envelope API (revision 8) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Replace revision 7's public API on branch `kinds-api` with revision 8's: `Envelope`/`Header`/`Body`, `open` returning `Opened<V>` with `Provenance`, a sealed `RefreshOutcome<E>`, `endorse`, `RejectedWriterException`, and streamed lambda overloads of the four verbs.

**Architecture:** Public types in `org.jwcarman.bulla` stay thin adapters over `internal.engine.Engine`. The engine gains one streaming body pipeline (verify old frames and signature while writing a rewrapped, re-signed or re-encrypted body); the in-memory refresh and endorse run through it over byte streams, so one code path serves both sizes. Each task leaves the whole build green: it updates every caller (tests, examples, docs snippets that are compiled) of what it changes.

**Tech Stack:** Java 25, Maven (`./mvnw`), JUnit 5 + AssertJ, Spring Boot 4.2.0 (autoconfigure, examples), MkDocs (docs).

**Spec:** `docs/superpowers/specs/2026-12-15-envelope-api-design.md` (revision 8), amending `docs/superpowers/specs/2026-12-14-sealed-values-design.md` (revision 7). Read revision 8 in full; read the revision 7 sections it does not supersede only as needed.

## Global Constraints

- The byte format does not change: no header field, container form, test vector (`.vec`), `headerVersion` or `dataVersion` changes. `VectorTest` and the vectors CI job must pass untouched.
- Never suppress warnings (`@SuppressWarnings`, etc.); fix the cause.
- No star imports, regular or static. No fully-qualified type names in code.
- Tests: JUnit 5, snake_case method names, `@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)`, `@Nested` classes; one throwing call per `assertThatThrownBy` lambda (Sonar S5778).
- Every new file carries the repository's license header (copy it from an existing file; `license-maven-plugin` checks it).
- `toString()` of `Envelope`, `Header`, `Body`, `Opened` and every result type never prints key material, plaintext or envelope bytes.
- Rule 5 of the spec: programming errors are `IllegalArgumentException`/`IllegalStateException`/`NullPointerException`; data, settings and environment problems are the sealed `BullaException` hierarchy (unchecked); normal situations are arms.
- Every public entry point's javadoc has a short working example; every new exception message names its fix (setting, method or docs page).
- Streamed methods declare `throws IOException` and pass plain I/O failures through untouched.
- "Detached", "attached" and "trailer" do not appear in public API names, javadoc or user docs (the format spec `docs/format/spec.md` keeps them).
- Verify each task with `./mvnw -q -B verify` from the repository root (exit 0, no test failures).

## Review Focus

1. A whole-envelope stream read with `Header.fromStream` and then passed to `openBody` must open; the same `Header` taken from `env.header()` with a stored `Body` stream must open too (Task 1 and Task 5 pin both).
2. A streamed open whose lambda reads only part of the body still checks the signature, and a body truncated anywhere (mid-frame, mid-signature, zero bytes) throws `RefusedException` (Task 5).
3. A streamed refresh or endorse that fails at the end (bad signature, `RejectedWriterException`) has already written output: the javadoc says to discard it, and a test pins that the exception is thrown after bytes reached `out` (Task 4).
4. A non-byte kind passed to a streamed overload fails with `IllegalStateException` naming `ValueCodec.bytes()` before any byte is read or written (Task 5).
5. `Header.fromBytes` given body bytes, and `Body.fromBytes` given header or envelope bytes, are refused with a message naming the part (Task 1).

---

### Task 1: `Header` and `Body` as storable parts

**Files:**
- Create: `bulla-core/src/main/java/org/jwcarman/bulla/Header.java`, `Body.java`
- Modify: `Envelope.java` (`header()` returns `Header`; add `body()`, `of(Header, Body)`), `DetachedHeader.java` (its `header()` returns `Header` until Task 5 deletes it), every `HeaderView` caller in `bulla-core`, `bulla-autoconfigure`, `examples/*`, `bulla-autoconfigure/src/test/resources/examples`
- Delete: `HeaderView.java`, `HeaderViews.java` (move what they hold into `Header`), `HeaderViewTest.java` (its cases move to `HeaderTest`)
- Test: `bulla-core/src/test/java/org/jwcarman/bulla/HeaderTest.java`, `BodyTest.java`, `EnvelopeTest.java`

**Interfaces:**
- Produces:
  - `public final class Header`: `static Header fromBytes(byte[])`, `static Header fromText(String)`, `static Header fromStream(InputStream) throws IOException`, `byte[] bytes()`, `String text()`, `boolean signed()`, `Optional<String> sid()`, plus every accessor `HeaderView` had (`headerVersion()`, `dataVersion()`, `cipher()`, `frameSize()`, `slots()` returning `List<Header.Slot>`, `signer()` returning `Optional<Header.Signer>`, and its field view), keeping `HeaderView`'s names and nested record shapes (`SlotView` → `Header.Slot`, `SignerView` → `Header.Signer`, `FieldView` → `Header.Field`).
  - `public final class Body`: `static Body fromBytes(byte[])`, `static Body fromText(String)`, `byte[] bytes()`, `String text()`.
  - `Envelope`: `Header header()`, `Body body()`, `static Envelope of(Header, Body)`.
  - Package-private on `Header`: `boolean followedByBody()` — true only when `fromStream` read the header out of a whole-envelope stream, so the stream continues with the raw body rather than a stored body container. Task 5's `openBody` reads it. It is not part of `equals`.

Rulings for this task:
- `Header.bytes()` is the format's header-only container (form 1); `Body.bytes()` is the body container (form 2); `text()` is `bulla1.` + base64url of those bytes (extend `internal.header.TextForm` to any form if it isn't already).
- `Header.fromStream(in)` reads magic, version and form: form 0 → reads the header and returns with `in` at the body (`followedByBody() == true`); form 1 → reads the header container; anything else → `RefusedException`. It reads at most the format's 512 KiB header limit and never reads past the header. It does not close `in`.
- `signed()` is `signer().isPresent()`; `sid()` is the signer's sid.
- Equality by content of `bytes()`; `toString()` gives the cipher, slot count and whether signed, never bytes.

- [ ] **Step 1: Write the failing tests**

`HeaderTest` (nested by method), at least:
```java
@Test void round_trips_through_bytes_and_text() {
  Header h = sealed().header();
  assertThat(Header.fromBytes(h.bytes())).isEqualTo(h);
  assertThat(Header.fromText(h.text())).isEqualTo(h);
  assertThat(h.text()).startsWith("bulla1.");
}
@Test void refuses_a_body_with_a_message_naming_the_part() {
  byte[] body = sealed().body().bytes();
  assertThatThrownBy(() -> Header.fromBytes(body))
      .isInstanceOf(RefusedException.class).hasMessageContaining("body");
}
@Test void reads_the_header_off_a_whole_envelope_stream_and_stops_at_the_body() throws IOException {
  Envelope env = sealed();
  var in = new ByteArrayInputStream(env.bytes());
  Header h = Header.fromStream(in);
  assertThat(h).isEqualTo(env.header());
  assertThat(h.followedByBody()).isTrue();
  assertThat(in.readAllBytes()).isEqualTo(rawBody(env));   // the bytes after the header
}
@Test void reads_a_stored_header_off_a_stream() throws IOException {
  Header h = sealed().header();
  Header read = Header.fromStream(new ByteArrayInputStream(h.bytes()));
  assertThat(read).isEqualTo(h);
  assertThat(read.followedByBody()).isFalse();
}
@Test void signed_reflects_the_signer() { /* unsigned kind → false, empty sid; signed → true, sid present */ }
@Test void to_string_never_prints_bytes() { /* no base64 of bytes(), no hex */ }
```
`BodyTest`: round trip through bytes and text; `Body.fromBytes(env.header().bytes())` and `Body.fromBytes(env.bytes())` refused naming the part. `EnvelopeTest`: `Envelope.of(env.header(), env.body())` equals `env` and opens.

- [ ] **Step 2: Run to see them fail** — `./mvnw -q -B test -pl bulla-core -Dtest='HeaderTest,BodyTest,EnvelopeTest'`: compilation fails (types missing).
- [ ] **Step 3: Implement** `Header`, `Body`, the `Envelope` changes; move `HeaderView`/`HeaderViews` content into `Header`; update every caller and the `HeaderViewTest` cases into `HeaderTest`.
- [ ] **Step 4: Verify** — `./mvnw -q -B verify` exits 0.
- [ ] **Step 5: Commit** — "Add Header and Body as the envelope's storable parts".

---

### Task 2: `open` returns `Opened<V>` with `Provenance`; `RejectedWriterException`

**Files:**
- Create: `Provenance.java`, `RejectedWriterException.java`
- Modify: `Opened.java` (`record Opened<V>(V value, Provenance provenance, Staleness staleness, OpenedBy openedBy)`), `Opener.java` (`open` returns `Opened<V>`; delete `openDetailed`), `BullaException.java` (permits), `StaleRead.java` (`writer` → `provenance`), `StreamOpener.java`, `StreamResult.java`, `Refreshed.java` (`Rejected(Provenance)` until Task 3), engine types that produce `Writer`, every caller
- Delete: `Writer.java` (`OpenedBy` stays: the user restored it during review)
- Test: `OpenedTest.java`, `SealerOpenerTest.java`, `ExceptionsTest.java`

**Interfaces:**
- Produces:
  - `public sealed interface Provenance { record Signed(String identity, String sid, String alg) implements Provenance {} record Unsigned() implements Provenance {} }` — `Writer`'s cases renamed; same fields as `Writer.Signed` had (keep its field names if they differ, and note it in the report).
  - `public Opened<V> Opener.open(R ref, Envelope envelope)`.
  - `public final class RejectedWriterException extends BullaException` with `public Provenance provenance()`; message: `kind '<purpose>': written by <identity or "an unsigned writer">, which the kind does not accept; a person can endorse it with Sealer.endorse(...) or delete it`.
  - `StaleRead(String purpose, Staleness.Stale stale, Provenance provenance)`.

Rulings:
- The engine already distinguishes "authenticated but writer not accepted" from "doesn't authenticate"; `open` now throws `RejectedWriterException` for the first and keeps `RefusedException` (no detail) for the second. Order of checks is unchanged: the writer rule is applied only after everything authenticates.
- `Opened.toString()` never prints the value.

- [ ] **Step 1: Write the failing tests**
```java
@Test void open_returns_the_value_its_provenance_and_staleness() {
  Opened<String> o = opener.open(ref, sealer.seal(ref, "secret"));
  assertThat(o.value()).isEqualTo("secret");
  assertThat(o.provenance()).isEqualTo(new Provenance.Signed("api", "api-2026", "ML-DSA-65"));
  assertThat(o.staleness()).isInstanceOf(Staleness.Current.class);
}
@Test void a_writer_the_kind_does_not_accept_throws_rejected_writer_with_its_provenance() {
  Envelope fromOther = otherWritersSealer.seal(ref, "x");          // authenticates, wrong writer
  assertThatThrownBy(() -> opener.open(ref, fromOther))
      .isInstanceOfSatisfying(RejectedWriterException.class,
          e -> assertThat(e.provenance()).isEqualTo(new Provenance.Signed("other", ...)));
}
@Test void a_tampered_value_is_refused_not_rejected() {
  assertThatThrownBy(() -> opener.open(ref, tampered)).isExactlyInstanceOf(RefusedException.class);
}
@Test void unsigned_value_on_a_written_by_kind_is_rejected_with_unsigned_provenance() { ... }
```
- [ ] **Step 2: Run to see them fail** — `./mvnw -q -B test -pl bulla-core -Dtest='SealerOpenerTest,OpenedTest'`.
- [ ] **Step 3: Implement**; update every caller (`.value()` where `open` was used, `open` where `openDetailed` was, `provenance()` where `writer()` was, `RejectedWriterException` where tests expected `RefusedException` for a writer-rule refusal).
- [ ] **Step 4: Verify** — `./mvnw -q -B verify` exits 0.
- [ ] **Step 5: Commit** — "Open returns Opened with Provenance; reject untrusted writers by name".

---

### Task 3: `RefreshOutcome`, refresh leftovers reported, and `endorse`

**Files:**
- Create: `RefreshOutcome.java`, `RefreshLeftover.java`
- Modify: `Refresher.java` (return `RefreshOutcome<Envelope>` / `RefreshOutcome<DetachedHeader>` until Task 5), `Obstacle.java` (`NeedsReseal` + `BodyRequired` → `NeedsBody`), `internal/engine/RefreshPlan.java`, `Engine.java`, `StaleListener.java`, `internal/engine/StaleLog.java`, `bulla-autoconfigure` Micrometer listener, `Sealer.java` (`vouch` → `endorse`), `internal/engine/AuditLog.java` (record says `endorse`), every caller incl. `examples/cli` (`AttestCommand`), `examples/spring-boot`, `examples/agility`
- Delete: `Refreshed.java`
- Test: `RefreshTest.java`, `RefreshHeaderTest.java`, `VouchTest.java` → rename `EndorseTest.java`, `StaleListenerTest.java`, autoconfigure Micrometer test

**Interfaces:**
- Produces:
  - `public sealed interface RefreshOutcome<E> { record Current<E>() ...; record Replaced<E>(E replacement, List<Remaining> remaining) ...; record Blocked<E>(List<Remaining> remaining) ... }` — `Blocked.remaining` never empty; `Replaced.remaining` may be empty; lists copied.
  - `Obstacle`: `OutsideIdentity`, `UnsignedValue`, `NeedsBody`, `ForeignSlots`, `SlotLimit` (in that order of precedence, as revision 7's order with `NeedsBody` in the place `NeedsReseal` held).
  - `public record RefreshLeftover(String purpose, List<Remaining> remaining)` (non-empty, copied).
  - `StaleListener`: `default void refreshLeftover(RefreshLeftover leftover) {}` — stays a `@FunctionalInterface`.
  - `public Envelope Sealer.endorse(R ref, Envelope envelope, String reason)`.
- Consumes: `Provenance`, `RejectedWriterException` (Task 2).

Rulings:
- `refresh` throws `RejectedWriterException` where it returned `Rejected` (same check, same point: after the whole body and signature verify).
- After every `Replaced` with non-empty `remaining` and every `Blocked`, the `Refresher` reports one `RefreshLeftover` through the same `StaleReporter` path (a throwing listener is logged without its message, as for stale reads). `StaleLog` logs leftovers on `org.jwcarman.bulla.stale` at `WARNING` with the same rate limiting as stale reads, counting by purpose, reason and obstacle, never a value or reference. The Micrometer listener counts `bulla.refresh.leftovers` tagged `purpose`, `reason`, `obstacle`.
- `endorse` failures (spec "Endorse"): blank or multi-line reason → `IllegalArgumentException`; kind is `unsigned()` → `IllegalStateException` (message: the kind is unsigned, so there is no identity to endorse as); the settings give no signing key (open-only, or no signer for a kind without `writtenBy`) → `ConfigurationException` naming `bulla.seal.signer` / `writtenBy(...)`; audit logger not recording `INFO` → `ConfigurationException` naming the `org.jwcarman.bulla.audit` logger. Its behaviour is otherwise revision 7's `vouch`.
- The audit line's verb becomes `endorse`.

- [ ] **Step 1: Write the failing tests** — port every `Refreshed` case in `RefreshTest`/`RefreshHeaderTest` to the new arms (`Unchanged`→`Current`, `Updated`→`Replaced` with empty remaining, `Partial`→`Replaced` with remaining, `Blocked`→`Blocked`, `Rejected`→`assertThatThrownBy(...).isInstanceOf(RejectedWriterException.class)`, `NeedsReseal`/`BodyRequired`→`NeedsBody`), and add:
```java
@Test void a_partial_refresh_reports_its_leftovers_to_the_listener() {
  var heard = new ArrayList<RefreshLeftover>();
  Bulla bulla = builderWith(listener(heard::add)) ...;        // listener overriding refreshLeftover
  var outcome = refresher.refresh(ref, onRetiringKeyWithForeignSlotsNeedingCipherChange);
  assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
  assertThat(heard).singleElement().satisfies(l ->
      assertThat(l.remaining()).containsExactly(new Remaining(Reason.CIPHER, new Obstacle.ForeignSlots())));
}
@Test void a_current_value_reports_nothing() { ... }
```
`EndorseTest`: every `VouchTest` case renamed, plus `endorsing_with_an_unsigned_kind_is_a_programming_error` (`IllegalStateException`) and `endorsing_without_a_configured_signer_is_a_configuration_error` (`ConfigurationException`, message contains `bulla.seal.signer`).
- [ ] **Step 2: Run to see them fail** — `./mvnw -q -B test -pl bulla-core -Dtest='RefreshTest,RefreshHeaderTest,EndorseTest,StaleListenerTest'`.
- [ ] **Step 3: Implement**; update every caller (sweeps in examples become the spec's `instanceof RefreshOutcome.Replaced(var fresh, var _)` loop with the two catches).
- [ ] **Step 4: Verify** — `./mvnw -q -B verify` exits 0.
- [ ] **Step 5: Commit** — "Refresh returns a sealed RefreshOutcome; rename vouch to endorse".

---

### Task 4: One streaming body pipeline in the engine

Use the most capable model for this task.

**Files:**
- Create: `bulla-core/src/main/java/org/jwcarman/bulla/internal/engine/BodyRewrite.java` (or a name the implementer prefers, in `internal.engine`)
- Modify: `internal/engine/Engine.java`
- Test: `bulla-core/src/test/java/org/jwcarman/bulla/internal/engine/StreamingRefreshTest.java`, plus the existing `RefreshTest`, `RefreshHeaderTest`, `EndorseTest`, `TamperTest`, `BodySignatureTest`, `VectorTest` unchanged in behaviour

**Interfaces:**
- Produces (internal, used by Task 5):
  - `RefreshOutcome<byte[]> Engine.refresh(InputStream envelope, OutputStream out, List<Context> candidates, WriterRule rule, Set<RefreshOption> options) throws IOException` — whole envelope in, whole envelope out; `Replaced` carries the new **header container bytes** (form 1); writes to `out` only for `Replaced`.
  - `RefreshOutcome<byte[]> Engine.refreshBody(byte[] header, InputStream body, OutputStream bodyOut, List<Context> candidates, WriterRule rule, Set<RefreshOption> options) throws IOException` — header container + body container in, new body container out; `Replaced` carries the new header container bytes; `body` is a body container stream, or (when the header came from a whole-envelope stream) the raw body, chosen by a `boolean rawBody` parameter if needed.
  - `byte[] Engine.endorse(InputStream envelope, OutputStream out, List<Context> candidates, String identity, String label, String reason) throws IOException` — returns the new header container bytes.
  - The in-memory `Engine.refresh(byte[], ...)` and `Engine.vouch`/`endorse(byte[], ...)` keep their signatures and results but run through the streaming pipeline over `ByteArrayInputStream`/`ByteArrayOutputStream`.

Rulings:
- The pipeline authenticates the header (MAC, slot unwrap) first, plans the fixes from the header (revision 7's `RefreshPlan`, now with `NeedsBody`), then — only if the plan applies — writes the new header and streams the body: each old frame is authenticated before anything derived from it is written; frames are copied unchanged for a rewrap or re-sign, decrypted and re-sealed for a re-encrypt; the body hash is computed as frames pass; at the end the old signature is decrypted and verified, the writer rule is applied, and only then is the new sealed signature (re-sign, re-encrypt of a signed value, endorse) or the old one (rewrap) written.
- A failure at the end (bad old signature → `RefusedException`; writer not accepted → `RejectedWriterException`) throws after bytes have reached `out`. Javadoc on the three methods says the caller must discard the output.
- `Current` and `Blocked` write nothing to `out`. They are decided from the header, but like `open` the streamed refresh then reads the rest of the body and checks every frame, the signature and the writer rule before returning, so every size gives the same answer for the same envelope (a forged body is `RefusedException`, an unaccepted writer `RejectedWriterException`). The cheap no-body path is `refreshHeader`.
- Memory stays bounded by the format: at most one frame, the held-back sealed signature, and the header, whatever the body size.
- `recheck` (the result's staleness equals what the plan left) still runs, on the new header.

- [ ] **Step 1: Write the failing tests** — `StreamingRefreshTest` (nested by fix):
```java
@Test void a_rewrap_streams_the_frames_through_unchanged_and_keeps_the_signature() throws IOException {
  var out = new ByteArrayOutputStream();
  var outcome = engine.refresh(in(onRetiringKey), out, candidates, rule, Set.of());
  assertThat(outcome).isInstanceOf(RefreshOutcome.Replaced.class);
  assertThat(framesOf(out.toByteArray())).isEqualTo(framesOf(onRetiringKey));
  assertThat(engine.open(out.toByteArray(), candidates, rule).staleness()).isInstanceOf(Staleness.Current.class);
}
@Test void a_re_encrypt_streams_a_large_body_in_bounded_memory() { /* 64 MiB body via a generating InputStream; out discards; asserts Replaced and that no array over 4 MiB + 64 KiB was allocated by checking peak via a counting stream wrapper */ }
@Test void a_current_value_writes_nothing() { ... assertThat(out.size()).isZero(); }
@Test void a_forged_signature_throws_after_output_was_written() {
  var out = new ByteArrayOutputStream();
  assertThatThrownBy(() -> engine.refresh(in(badSignatureOnRetiringKey), out, candidates, rule, Set.of()))
      .isInstanceOf(RefusedException.class);
  assertThat(out.size()).isPositive();
}
@Test void a_writer_the_kind_does_not_accept_throws_rejected_writer_at_the_end() { ... }
@Test void in_memory_and_streamed_refresh_produce_envelopes_that_open_identically() { ... }
@Test void endorse_streams_the_same_frames_with_a_new_signature() { ... }
```
- [ ] **Step 2: Run to see them fail** — `./mvnw -q -B test -pl bulla-core -Dtest='StreamingRefreshTest'`.
- [ ] **Step 3: Implement** the pipeline; switch the in-memory refresh and endorse onto it; delete the attached-only code paths it replaces (`Body.Attached`, `rebuilt`'s attached branch) when nothing else uses them.
- [ ] **Step 4: Verify** — `./mvnw -q -B verify` exits 0; `RefreshTest`, `RefreshHeaderTest`, `EndorseTest`, `TamperTest`, `VectorTest` pass unchanged.
- [ ] **Step 5: Commit** — "Refresh and endorse through one streaming body pipeline".

---

### Task 5: Streamed overloads of the four verbs; remove the old streaming and detached types

**Files:**
- Create: `bulla-core/src/main/java/org/jwcarman/bulla/BodyWriter.java`, `BodyReader.java` (the two lambda interfaces)
- Modify: `Sealer.java`, `Opener.java`, `Refresher.java`, `Bulla.java` (remove `streamSealer`/`streamOpener`), `Engine.java`, callers in `examples/cli` (`FileCommands`, etc.), `examples/pq-intake`, tests
- Delete: `StreamSealer.java`, `StreamOpener.java`, `SealingStream.java`, `OpeningStream.java`, `StreamResult.java`, `DetachedHeader.java`, `DetachedEnvelope.java`, `DetachedSealing.java`, `DetachedHeaderTest.java`, `DetachedEnvelopeTest.java`, `StreamTest.java` (its cases move to `StreamedSealOpenTest`)
- Test: `bulla-core/src/test/java/org/jwcarman/bulla/StreamedSealOpenTest.java`, `StreamedRefreshTest.java`

**Interfaces:**
- Consumes: `Header`, `Body`, `Header.followedByBody()` (Task 1); `Opened`, `Provenance` (Task 2); `RefreshOutcome`, `endorse` (Task 3); the engine streaming methods (Task 4).
- Produces:
  - `@FunctionalInterface public interface BodyWriter { void write(OutputStream body) throws IOException; }`
  - `@FunctionalInterface public interface BodyReader<T> { T read(InputStream body) throws IOException; }`
  - `Sealer`: `Header seal(R ref, OutputStream out, BodyWriter writer) throws IOException`; `Header sealBody(R ref, OutputStream bodyOut, BodyWriter writer) throws IOException`; `Header endorse(R ref, InputStream in, OutputStream out, String reason) throws IOException`.
  - `Opener`: `<T> Opened<T> open(R ref, InputStream in, BodyReader<T> reader) throws IOException`; `<T> Opened<T> openBody(R ref, Header header, InputStream bodyIn, BodyReader<T> reader) throws IOException`.
  - `Refresher`: `RefreshOutcome<Header> refresh(R ref, InputStream in, OutputStream out, RefreshOption... options) throws IOException`; `RefreshOutcome<Header> refreshHeader(R ref, Header header, RefreshOption... options)`; `RefreshOutcome<Header> refreshBody(R ref, Header header, InputStream bodyIn, OutputStream bodyOut, RefreshOption... options) throws IOException`.

Rulings:
- Streamed `seal`, `sealBody`, `open` and `openBody` require a byte kind (`RawKind`, or a kind whose codec is `ValueCodec.bytes()`); otherwise `IllegalStateException` before any byte is read or written: `kind '<purpose>' encodes values with its codec, which streaming bypasses; stream with a RawKind or a kind built with ValueCodec.bytes()`. Streamed `refresh` and `endorse` never touch the codec and accept any kind.
- Bulla never closes the caller's streams. `out`/`bodyOut` receive exactly one envelope or body container; if the lambda or a read throws, the partial output is the caller's to discard (javadoc says so) and no complete-looking envelope is ever produced (the signature is written last, and only on success).
- `open`/`openBody`: Bulla hands the lambda an `InputStream` of authenticated plaintext; after the lambda returns, Bulla drains the rest, verifies the end and the signature, applies the writer rule, reports staleness to the listener, and returns `Opened<T>` with the lambda's value. If the lambda throws, its exception propagates and nothing is reported.
- `openBody(ref, header, bodyIn, ...)`: if `header.followedByBody()`, `bodyIn` is the raw body; otherwise it is a body container (`Body.bytes()` or what `sealBody` wrote).
- `sealBody` writes a body container to `bodyOut` and returns the header to store apart; `Envelope.of(header, Body.fromBytes(bodyOutBytes))` equals what `seal` would have produced in shape and opens.
- Streamed `refresh` writes to `out` only for `Replaced`; `refreshBody` writes to `bodyOut` only for `Replaced`; `refreshHeader` never reads a body and reports `NeedsBody` for fixes that need one; it never throws `RejectedWriterException` (it can't verify the writer).

- [ ] **Step 1: Write the failing tests** — `StreamedSealOpenTest`:
```java
@Test void seals_and_opens_a_stream() throws IOException {
  var out = new ByteArrayOutputStream();
  Header h = sealer.seal(ref, out, body -> body.write(RECORD));
  assertThat(Envelope.fromBytes(out.toByteArray()).header()).isEqualTo(h);
  Opened<byte[]> o = opener.open(ref, new ByteArrayInputStream(out.toByteArray()), InputStream::readAllBytes);
  assertThat(o.value()).isEqualTo(RECORD);
}
@Test void transfer_to_gives_the_byte_count() { /* Opened<Long> value == RECORD.length */ }
@Test void a_lambda_that_stops_early_still_has_the_signature_checked() { /* tamper the sealed signature; lambda reads 1 byte; open throws RefusedException */ }
@Test void a_body_truncated_mid_frame_mid_signature_or_empty_is_refused() { /* three cases */ }
@Test void a_header_read_off_the_stream_opens_the_rest_with_open_body() throws IOException {
  var in = new ByteArrayInputStream(envelopeBytes);
  Header h = Header.fromStream(in);
  assertThat(opener.openBody(ref, h, in, InputStream::readAllBytes).value()).isEqualTo(RECORD);
}
@Test void a_stored_header_and_body_open_with_open_body() { /* sealBody → Body bytes → openBody(ref, h, bodyStream, ...) */ }
@Test void a_non_byte_kind_is_refused_before_anything_is_written() {
  var out = new ByteArrayOutputStream();
  assertThatThrownBy(() -> stringSealer.seal(ref, out, body -> body.write(1)))
      .isInstanceOf(IllegalStateException.class).hasMessageContaining("ValueCodec.bytes()");
  assertThat(out.size()).isZero();
}
@Test void callers_streams_are_never_closed() { /* ClosableSink records close() */ }
@Test void staleness_is_reported_once_after_the_end() { ... }
```
`StreamedRefreshTest`: `refresh(ref, in, out)` `Replaced` opens; `refreshHeader` on a header needing a cipher change → `Replaced`/`Blocked` with `NeedsBody`; `refreshBody` applies it; streamed `endorse` of an unsigned value opens as `Provenance.Signed`. Port `StreamTest`, `DetachedHeaderTest` and `DetachedEnvelopeTest` cases to the new API.
- [ ] **Step 2: Run to see them fail** — `./mvnw -q -B test -pl bulla-core -Dtest='StreamedSealOpenTest,StreamedRefreshTest'`.
- [ ] **Step 3: Implement**; delete the old types; update every caller (examples, autoconfigure tests, docs snippet resources); replace `openVerified` uses with `open(ref, Envelope.fromBytes(...))` or the streamed `open`.
- [ ] **Step 4: Verify** — `./mvnw -q -B verify` exits 0; `grep -rn "Detached\|StreamSealer\|StreamOpener\|SealingStream\|OpeningStream\|openVerified" --include=*.java .` finds nothing outside `internal` format code.
- [ ] **Step 5: Commit** — "Stream through the four verbs; remove the streaming and detached types".

---

### Task 6: `Bulla.forTests()`

**Files:**
- Modify: `Bulla.java`
- Test: `bulla-core/src/test/java/org/jwcarman/bulla/ForTestsTest.java`

**Interfaces:**
- Produces: `public static Bulla forTests()` — a sealing `Bulla` with one fresh random `LOCAL-HKDF-SHA256` key (32 random bytes from `SecureRandom`), deployment `test`, no signer, `StaleListener.ignore()`. Each call has a new key. Javadoc: for unit tests only; values it seals open only in the same `Bulla`; production configuration is the builder or the starter.

- [ ] **Step 1: Write the failing test**
```java
@Test void seals_and_opens_with_no_configuration() {
  Bulla bulla = Bulla.forTests();
  Kind<String, String> kind = Kind.ofString("test.value", String.class).context("id", id -> id);
  assertThat(bulla.opener(kind).open("1", bulla.sealer(kind).seal("1", "v")).value()).isEqualTo("v");
}
@Test void each_instance_has_its_own_key() {
  /* a value from one forTests() instance is refused by another */
}
```
- [ ] **Step 2–4:** run (fails), implement, `./mvnw -q -B verify`.
- [ ] **Step 5: Commit** — "Add Bulla.forTests() for zero-configuration unit tests".

---

### Task 7: Docs, migration guide, changelog, and agent-facing docs

**Files:**
- Modify: `README.md`, `CHANGELOG.md` (Unreleased), `docs/getting-started.md`, `docs/concepts/envelopes.md`, `docs/concepts/key-rotation.md`, `docs/concepts/signatures.md`, `docs/guides/*.md`, `docs/operations.md`, `docs/security.md`, `docs/faq.md`, `docs/spring-boot.md`, `docs/examples.md`, `docs/migrating-from-0.2.md`, `examples/*/README.md`, `mkdocs.yml` (nav, if pages are renamed)
- Create: `llms.txt` (repository root), `skills/bulla/SKILL.md`
- Test: `bulla-autoconfigure/src/test/java/org/jwcarman/bulla/autoconfigure/DocsExamplesTest.java`, `bulla-core/src/test/java/org/jwcarman/bulla/ReadmeExampleTest.java`

Rulings:
- Docs teach the rules of the spec's "The rules" section and use only the revision 8 vocabulary: envelope, header, body, seal/open/refresh/endorse, provenance, staleness, refresh outcome. `docs/guides/bytes-and-streams.md` becomes the streamed-API guide (lambda forms, `Header.fromStream` + `openBody`, header and body stored apart, the discard-on-failure rule); `docs/concepts/envelopes.md` explains header and body with the signature sealed at the end of the body.
- `docs/guides/keeping-values-current.md` shows the spec's sweep verbatim and the leftover reporting.
- The migration guide maps 0.2 names to revision 8 names (`attest` → `endorse`, detached forms → `Header`/`Body`, `openVerified` → `open(ref, Envelope.fromBytes(...))` or the streamed `open`, etc.).
- `llms.txt` (llmstxt.org format: H1, one-line summary blockquote, then sections of links with one-line descriptions) points to the docs pages for setup, the four operations, streaming, sweeps, errors.
- `skills/bulla/SKILL.md` (Claude Code skill: front matter `name: bulla`, `description:` saying when to use it) gives an agent: setup (starter or builder, `Bulla.forTests()`), the four operations in both sizes, the sweep, the error rules, and the five mistakes to avoid (ignoring `staleness`, swallowing `RefusedException`/`RejectedWriterException`, endorsing automatically, buffering large values in memory, using a non-byte kind for streaming).
- Docs build: `mkdocs build --strict` (venv per `docs/requirements.txt`) with no warnings.

- [ ] **Step 1:** Update `DocsExamplesTest`/`ReadmeExampleTest` for any snippet whose text changes, so they fail until the docs match.
- [ ] **Step 2:** Rewrite the pages.
- [ ] **Step 3: Verify** — `./mvnw -q -B verify` exits 0; `mkdocs build --strict -d <scratch>/site` exits 0 with no warnings; `grep -rni "detached\|openDetailed\|vouch\|Refreshed\b\|StreamSealer\|HeaderView" docs README.md examples --include=*.md | grep -v "docs/format/\|docs/superpowers/\|migrating-from-0.2"` finds nothing.
- [ ] **Step 4: Commit** — "Document the revision 8 API".

### Task 8: ByteKind, ByteSealer and ByteOpener

Spec: "The streamed API" (amended). Added at the user's request.

**Interfaces:**
- `public final class ByteKind<R> extends Kind<R, byte[]>`; `Kind` becomes `public sealed class Kind<R, V> permits ByteKind`. `ByteKind` overrides every builder (`context`, `contextUuid`, `contextLong`, `contextInt`, `writtenBy`, `unsigned`, `previously`) with a covariant `ByteKind<R>` return. `Kind.ofBytes(purpose, type)` returns `ByteKind<R>`.
- `public final class ByteSealer<R> extends Sealer<R, byte[]>` holding streamed `seal(R, OutputStream, BodyWriter)` and `sealBody(R, OutputStream, BodyWriter)`; `Sealer` becomes `sealed ... permits ByteSealer` and loses those two overloads. Streamed `endorse` stays on `Sealer`.
- `public final class ByteOpener<R> extends Opener<R, byte[]>` holding streamed `open(R, InputStream, BodyReader<T>)` and `openBody(R, Header, InputStream, BodyReader<T>)`; `Opener` loses them.
- `Bulla`: `ByteSealer<R> sealer(ByteKind<R>)`, `ByteOpener<R> opener(ByteKind<R>)`, `ByteSealer<Context> sealer(RawKind)`, `ByteOpener<Context> opener(RawKind)` (the `Kind<R, V>` overloads stay). Same for any Spring/autoconfigure factory that hands out sealers/openers.
- `Binding.requireBytes()` and its `IllegalStateException` are deleted; its tests become compile-time facts (delete the runtime-refusal tests; add none that need reflection).

Rulings:
- `equals`/`hashCode`/`toString` of a `ByteKind` behave as the `Kind<R, byte[]>` it replaces would (a `ByteKind` never equals a non-byte `Kind`).
- A `ByteKind`'s envelopes are byte-identical to today's `Kind.ofBytes` envelopes: add a test sealing with the new type and opening with a value-kind `Kind.of(purpose, type, ValueCodec.bytes())` built the same way, and the reverse.
- Update every caller: tests, backends, autoconfigure, examples, docs, README, CHANGELOG (one line), `llms.txt` and the skill (show `ByteKind` wherever streaming appears; the "streaming needs a byte kind" gotcha becomes "streaming is on `ByteSealer`/`ByteOpener`").
- Also fix Task 7's carried nits: `llms.txt` Errors link → `.../guides/own-data/index.md#api-conventions`; in `skills/bulla/SKILL.md` move the test-kit paragraph below the `Bulla.forTests()` snippet and link the ML-KEM key page (`https://jwcarman.github.io/bulla/backends/ml-kem/#generating-keys`); wrap the long CHANGELOG line near 84.

- [ ] **Step 1: Write the failing tests** — `ByteKindTest`: builders return `ByteKind`; same context and purpose as the equivalent `Kind`; cross-type envelope interchange both ways; `bulla.sealer(Kind.ofBytes(...))` is a `ByteSealer`.
- [ ] **Step 2: Implement**, then port callers.
- [ ] **Step 3: Verify** — `./mvnw -q -B verify`; `-Plicense validate`; strict mkdocs build; snippet compile check of `llms.txt` and the skill.
- [ ] **Step 4: Commit** — "Stream only where the value is bytes".

### Task 9: Organize the public API into packages

Spec: "Packages". Added at the user's request after Task 7; runs after Task 8.

**Files:** every public type in `bulla-core/src/main/java/org/jwcarman/bulla/` listed in the spec's table moves to its package (tests move with the types they test); imports update across bulla-core, every backend module, bulla-autoconfigure (incl. `src/test/resources/examples`), examples/*, docs, README, CHANGELOG, `llms.txt` and the skill.

Rulings:
- Use `git mv` so history follows the files.
- Package-private members that callers in another package now need (for example `RefusedException(String)`, reporter or binding plumbing) are never made public on the API type: route them through a class in `org.jwcarman.bulla.internal` (an accessor installed by the API type, or move the plumbing) and say which in the report.
- Types the spec's table doesn't list (package-private helpers) stay where their only callers are.
- Javadoc `{@link}`s and `package-info.java` for each new package (one paragraph on what the package is for).
- The CHANGELOG entry for this revision gains one line naming the new packages.

- [ ] **Step 1:** Move the types and fix compilation module by module (`./mvnw -q -B -pl bulla-core test-compile`, then the rest).
- [ ] **Step 2: Verify** — `./mvnw -q -B verify` exits 0; `./mvnw -B -Plicense validate` succeeds; strict mkdocs build exits 0; `git grep -n -E "import org\.jwcarman\.bulla\.(Obstacle|RefreshOutcome|BullaException|KeyConfig|StaleListener)\b"` finds nothing.
- [ ] **Step 3: Commit** — "Organize the public API into packages".
