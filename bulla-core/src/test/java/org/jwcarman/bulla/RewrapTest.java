/*
 * Copyright © 2026 James Carman
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.jwcarman.bulla;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.assertOpenFails;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.kemWriterOnly;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.withSignatures;
import static org.jwcarman.bulla.EngineFixtures.withState;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.ScriptedKeyWrapper.Outcome;
import org.jwcarman.bulla.Staleness.Fix;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RewrapTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig C = ConfigFixtures.local("c");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig Y = ConfigFixtures.local("y");
  private static final KeyConfig KEM = kem("k", "ML-KEM-768", KEM_768);
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Staleness CURRENT = new Staleness(false, Fix.NONE, Set.of());

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  private static Header header(byte[] envelope) {
    return Envelopes.header(envelope);
  }

  private static List<String> kids(byte[] envelope) {
    return header(envelope).slots().stream().map(Slot::kid).toList();
  }

  private static Bulla signedLocal() {
    return builder().key(A).signer(writer()).sealSigner("writer").build();
  }

  /** Asserts that everything but the key section and the header MAC is byte-identical. */
  private static void assertDataUntouched(byte[] before, byte[] after) {
    assertThat(header(after).data()).isEqualTo(header(before).data());
    assertThat(header(after).signature()).isEqualTo(header(before).signature());
    assertThat(Envelopes.body(after)).isEqualTo(Envelopes.body(before));
  }

  /** A body that must never be touched. */
  private static final class UntouchableStream extends InputStream {

    private boolean touched;

    @Override
    public int read() {
      touched = true;
      throw new AssertionError("the body was read");
    }

    @Override
    public int read(byte[] b, int off, int len) {
      touched = true;
      throw new AssertionError("the body was read");
    }

    @Override
    public void close() {
      touched = true;
    }
  }

  /** A body whose reads fail. */
  private static final class FailingStream extends InputStream {

    @Override
    public int read() throws IOException {
      throw new IOException("disk on fire");
    }

    @Override
    public void close() {
      // Nothing to release.
    }
  }

  /** A body that serves its first {@code limit} bytes, then fails. */
  private static final class FailingAfter extends InputStream {

    private final ByteArrayInputStream in;
    private int left;

    FailingAfter(byte[] data, int limit) {
      in = new ByteArrayInputStream(data);
      left = limit;
    }

    @Override
    public int read() throws IOException {
      if (left == 0) {
        throw new IOException("disk on fire");
      }
      left--;
      return in.read();
    }

    @Override
    public void close() {
      // Nothing to release.
    }
  }

  /** Eight LOCAL keys k0..k7, all sealing keys. */
  private static List<KeyConfig> eightKeys() {
    return IntStream.range(0, 8).mapToObj(i -> ConfigFixtures.local("k" + i)).toList();
  }

  private static byte[] sealedUnderEight(List<KeyConfig> eight) {
    var sealer = builder();
    eight.forEach(sealer::key);
    return sealer
        .sealKeys("k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7")
        .build()
        .seal(PLAINTEXT, CTX);
  }

  @Nested
  class Moving_keys {

    @Test
    void rewrap_local_to_mlkem_to_scripted_keeps_body_and_signature_bytes() {
      byte[] local = signedLocal().seal(PLAINTEXT, CTX);
      var toKem = builder().key(A).key(KEM).sealKeys("k").signer(writer()).sealSigner("writer");
      var toScripted =
          builder()
              .key(KEM)
              .key(SCRIPTED)
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper())
              .signer(writer())
              .sealSigner("writer");

      var scripted = toScripted.build();

      byte[] onKem = toKem.build().rewrap(local, CTX);
      byte[] onScripted = scripted.rewrap(onKem, CTX);

      assertThat(kids(onKem)).containsExactly("k-kid");
      assertThat(kids(onScripted)).containsExactly("s-kid");
      assertDataUntouched(local, onKem);
      assertDataUntouched(local, onScripted);
      assertThat(header(local).signature()).isInstanceOf(SignatureSection.Present.class);
      Opened opened = scripted.open(onScripted, CTX);
      assertThat(opened.bytes()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
      assertThat(opened.keyName()).isEqualTo("s");
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void adding_seal_key_then_rewrap_adds_slot_without_touching_body() {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);
      var bulla = builder().key(A).key(B).sealKeys("a", "b").build();

      byte[] rewrapped = bulla.rewrap(envelope, CTX);

      assertThat(kids(rewrapped)).containsExactly("a-kid", "b-kid");
      assertDataUntouched(envelope, rewrapped);
      assertThat(bulla.open(rewrapped, CTX).staleness()).isEqualTo(CURRENT);
      assertThat(builder().key(B).build().open(rewrapped, CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void slots_already_present_for_sealing_keys_are_rewrapped_too() {
      var sealer = builder().key(SCRIPTED).key(B).sealKeys("s", "b");
      byte[] envelope = sealer.keyWrapper(new ScriptedKeyWrapper()).build().seal(PLAINTEXT, CTX);
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(SCRIPTED).key(B).sealKeys("s", "b").keyWrapper(backend).build();

      byte[] rewrapped = bulla.rewrap(envelope, CTX);

      assertThat(backend.recoveries()).containsExactly("s");
      assertThat(backend.newKwkCalls()).isEqualTo(1);
      assertThat(kids(rewrapped)).containsExactly("s-kid", "b-kid");
      assertThat(header(rewrapped).slots().getLast().ek())
          .isNotEqualTo(header(envelope).slots().getLast().ek());
      assertDataUntouched(envelope, rewrapped);
    }

    static Stream<Named<Bulla>> droppingA() {
      return Stream.of(
          named(
              "rewrap drops decrypt only slot",
              builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build()),
          named(
              "rewrap drops a forbidden slot",
              builder().key(A).key(B).sealKeys("b").forbidKid("a-kid").build()),
          named(
              "rewrap drops a slot for a configured key no longer sealed with",
              builder().key(A).key(B).sealKeys("b").build()));
    }

    @ParameterizedTest
    @MethodSource("droppingA")
    void slots_that_are_not_for_current_or_foreign_keys_are_dropped(Bulla bulla) {
      byte[] envelope = builder().key(A).key(B).sealKeys("a", "b").build().seal(PLAINTEXT, CTX);

      byte[] rewrapped = bulla.rewrap(envelope, CTX);

      assertThat(kids(rewrapped)).containsExactly("b-kid");
      assertThat(bulla.open(rewrapped, CTX).staleness()).isEqualTo(CURRENT);
    }

    static Stream<Arguments> sealFailures() {
      return Stream.of(
          Arguments.of(Outcome.UNAVAILABLE, KeyServiceUnavailableException.class),
          Arguments.of(Outcome.UNUSABLE, KeyUnusableException.class));
    }

    @ParameterizedTest
    @MethodSource("sealFailures")
    void a_key_service_failure_while_wrapping_surfaces_unchanged(
        Outcome outcome, Class<? extends Throwable> expected) {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);
      var backend = new ScriptedKeyWrapper().failOnSeal(outcome);
      var bulla = builder().key(A).key(SCRIPTED).sealKeys("s").keyWrapper(backend).build();

      assertThatThrownBy(() -> bulla.rewrap(envelope, CTX)).isExactlyInstanceOf(expected);
    }

    @Test
    void the_header_mac_is_recomputed_for_the_same_context() {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);
      var bulla = builder().key(A).key(B).sealKeys("b").build();

      byte[] rewrapped = bulla.rewrap(envelope, CTX);

      assertThat(header(rewrapped).hdrMac()).isNotEqualTo(header(envelope).hdrMac());
      assertThat(bulla.open(rewrapped, CTX).bytes()).isEqualTo(PLAINTEXT);
      assertOpenFails(bulla, rewrapped, OTHER_CTX);
    }
  }

  @Nested
  class Foreign_slots {

    private final byte[] envelope =
        builder().key(X).key(A).key(Y).sealKeys("x", "a", "y").build().seal(PLAINTEXT, CTX);
    private final Bulla bulla = builder().key(A).key(C).sealKeys("c", "a").build();

    @Test
    void rewrap_keeps_foreign_slot_bytes() {
      byte[] rewrapped = bulla.rewrap(envelope, CTX);

      List<Slot> before = header(envelope).slots();
      assertThat(header(rewrapped).slots())
          .extracting(Slot::kid)
          .containsExactly("c-kid", "a-kid", "x-kid", "y-kid");
      assertThat(header(rewrapped).slots().subList(2, 4))
          .containsExactly(before.getFirst(), before.getLast());
      assertThat(builder().key(X).build().open(rewrapped, CTX).bytes()).isEqualTo(PLAINTEXT);
      assertThat(builder().key(Y).build().open(rewrapped, CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void rewrap_drop_foreign_removes_them() {
      byte[] rewrapped = bulla.rewrap(envelope, CTX, Set.of(Slots.DROP_FOREIGN));

      assertThat(kids(rewrapped)).containsExactly("c-kid", "a-kid");
      assertOpenFails(builder().key(X).build(), rewrapped, CTX);
      assertThat(bulla.open(rewrapped, CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_sorted_option_set_works() {
      byte[] rewrapped = bulla.rewrap(envelope, CTX, new TreeSet<>(Set.of(Slots.DROP_FOREIGN)));

      assertThat(kids(rewrapped)).containsExactly("c-kid", "a-kid");
    }

    @Test
    void too_many_slots_is_only_reported_after_the_header_authenticates() {
      List<KeyConfig> eight = eightKeys();
      byte[] full = sealedUnderEight(eight);
      byte[] tampered = Envelopes.tamperedNonce(full);
      var rewrapper = builder().key(eight.getFirst()).key(C).sealKeys("k0", "c").build();

      assertGeneric(() -> rewrapper.rewrap(full, OTHER_CTX));
      assertGeneric(() -> rewrapper.rewrap(tampered, CTX));
    }

    @Test
    void more_than_eight_slots_is_refused_before_any_backend_call() {
      List<KeyConfig> eight = eightKeys();
      byte[] full = sealedUnderEight(eight);
      var backend = new ScriptedKeyWrapper();
      var rewrapper =
          builder()
              .key(eight.getFirst())
              .key(SCRIPTED)
              .sealKeys("k0", "s")
              .keyWrapper(backend)
              .build();

      assertThatThrownBy(() -> rewrapper.rewrap(full, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the rewrapped envelope would have 9 slots, more than 8; drop the slots for keys"
                  + " not configured here with Slots.DROP_FOREIGN")
          .hasNoCause();
      assertThat(backend.newKwkCalls()).isZero();
      assertThat(kids(rewrapper.rewrap(full, CTX, Set.of(Slots.DROP_FOREIGN))))
          .containsExactly("k0-kid", "s-kid");
    }
  }

  @Nested
  class Signatures {

    @Test
    void rewrap_unsigned_onto_required_refused() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
      var backend = new ScriptedKeyWrapper();
      var bulla =
          builder()
              .key(A)
              .key(withSignatures(SCRIPTED, SignaturePolicy.REQUIRED))
              .sealKeys("s")
              .keyWrapper(backend)
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertThatThrownBy(() -> bulla.rewrap(unsigned, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "unsigned envelope cannot be rewrapped onto a key that requires signatures; use"
                  + " attest or migrate")
          .hasNoCause();
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void unsigned_onto_required_is_only_reported_after_the_header_authenticates() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
      byte[] tampered = Envelopes.tamperedNonce(unsigned);
      var bulla =
          builder()
              .key(A)
              .key(withSignatures(SCRIPTED, SignaturePolicy.REQUIRED))
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper())
              .signer(writer())
              .sealSigner("writer")
              .build();

      assertGeneric(() -> bulla.rewrap(unsigned, OTHER_CTX));
      assertGeneric(() -> bulla.rewrap(tampered, CTX));
    }

    @Test
    void a_verify_only_service_rewraps_a_signed_envelope_and_keeps_the_signature() {
      byte[] signed = signedLocal().seal(PLAINTEXT, CTX);
      var bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();

      byte[] rewrapped = bulla.rewrap(signed, CTX);

      assertThat(kids(rewrapped)).containsExactly("b-kid");
      assertDataUntouched(signed, rewrapped);
      assertThat(bulla.open(rewrapped, CTX).writer())
          .isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
    }

    @Test
    void an_unsigned_envelope_moves_onto_optional_keys_and_stays_unsigned() {
      byte[] unsigned = builder().key(A).build().seal(PLAINTEXT, CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").signer(writer()).sealSigner("writer").build();

      byte[] rewrapped = bulla.rewrap(unsigned, CTX);

      assertThat(header(rewrapped).signature()).isEqualTo(new SignatureSection.Absent());
      assertThat(bulla.open(rewrapped, CTX).writer()).isEqualTo(new Writer.Unsigned());
    }

    @Test
    void a_signature_a_configured_signer_did_not_make_is_carried_over_but_never_opens() {
      byte[] signed = signedLocal().seal(PLAINTEXT, CTX);
      var stranger = ConfigFixtures.signer("other", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      var bulla = builder().key(A).key(B).sealKeys("b").signer(stranger).build();

      byte[] rewrapped = bulla.rewrap(signed, CTX);

      assertDataUntouched(signed, rewrapped);
      assertGeneric(() -> bulla.open(rewrapped, CTX));
    }

    @Test
    void verifying_the_body_checks_the_signature_too() {
      byte[] signed = signedLocal().seal(PLAINTEXT, CTX);
      var stranger = ConfigFixtures.signer("other", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      var bulla = builder().key(A).key(B).sealKeys("b").signer(stranger).build();
      Set<Verify> verify = Set.of(Verify.BODY);

      assertGeneric(() -> bulla.rewrap(signed, CTX, verify));
    }

    @Test
    void a_signature_from_an_unconfigured_signer_fails_generically() {
      byte[] signed = signedLocal().seal(PLAINTEXT, CTX);
      var stranger = ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
      var bulla = builder().key(A).key(B).sealKeys("b").signer(stranger).build();

      assertGeneric(() -> bulla.rewrap(signed, CTX));
    }
  }

  @Nested
  class Detached_headers {

    private final Bulla sealer = builder().key(A).build();
    private final Detached detached = sealer.sealDetached(PLAINTEXT, CTX);
    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();

    @Test
    void rewrap_does_not_read_detached_body() {
      byte[] rewrapped;
      try (var body = new UntouchableStream()) {
        rewrapped = bulla.rewrapHeader(detached.header(), body, CTX, Set.of());

        assertThat(body.touched).isFalse();
      }
      assertThat(Envelopes.header(rewrapped).slots())
          .extracting(Slot::kid)
          .containsExactly("b-kid");
      assertThat(bulla.openDetached(rewrapped, detached.body(), CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void the_header_alone_can_be_rewrapped() {
      byte[] rewrapped = bulla.rewrapHeader(detached.header(), CTX);

      assertThat(bulla.openDetached(rewrapped, detached.body(), CTX).bytes()).isEqualTo(PLAINTEXT);
      assertThat(Envelopes.header(rewrapped).data())
          .isEqualTo(Envelopes.header(detached.header()).data());
    }

    @Test
    void foreign_slots_of_a_detached_header_can_be_dropped() {
      byte[] twoSlots =
          builder().key(A).key(X).sealKeys("a", "x").build().sealDetached(PLAINTEXT, CTX).header();

      byte[] kept = bulla.rewrapHeader(twoSlots, CTX, Set.of());
      byte[] dropped = bulla.rewrapHeader(twoSlots, CTX, Set.of(Slots.DROP_FOREIGN));

      assertThat(Envelopes.header(kept).slots())
          .extracting(Slot::kid)
          .containsExactly("b-kid", "x-kid");
      assertThat(Envelopes.header(dropped).slots()).extracting(Slot::kid).containsExactly("b-kid");
    }

    @Test
    void verify_body_and_drop_foreign_combine_on_a_detached_header() {
      Detached twoSlots =
          builder().key(A).key(X).sealKeys("a", "x").build().sealDetached(PLAINTEXT, CTX);
      byte[] rewrapped;
      try (var body = new OneByteInputStream(twoSlots.body())) {
        rewrapped =
            bulla.rewrapHeader(
                twoSlots.header(), body, CTX, Set.of(Verify.BODY, Slots.DROP_FOREIGN));

        assertThat(body.remaining()).isZero();
      }

      assertThat(Envelopes.header(rewrapped).slots())
          .extracting(Slot::kid)
          .containsExactly("b-kid");
      assertThat(bulla.openDetached(rewrapped, twoSlots.body(), CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_sorted_slots_set_works_for_a_detached_header() {
      byte[] twoSlots =
          builder().key(A).key(X).sealKeys("a", "x").build().sealDetached(PLAINTEXT, CTX).header();

      byte[] dropped = bulla.rewrapHeader(twoSlots, CTX, new TreeSet<>(Set.of(Slots.DROP_FOREIGN)));

      assertThat(Envelopes.header(dropped).slots()).extracting(Slot::kid).containsExactly("b-kid");
    }

    @Test
    void verify_body_reads_the_whole_body_and_leaves_it_open() {
      byte[] rewrapped;
      try (var body = new OneByteInputStream(detached.body())) {
        rewrapped = bulla.rewrapHeader(detached.header(), body, CTX, Set.of(Verify.BODY));

        assertThat(body.remaining()).isZero();
        assertThat(body.closed()).isFalse();
      }
      assertThat(bulla.openDetached(rewrapped, detached.body(), CTX).bytes()).isEqualTo(PLAINTEXT);
    }

    static Stream<Named<byte[]>> wrongBodies() {
      Bulla sealer = builder().key(A).build();
      Detached detached = sealer.sealDetached(PLAINTEXT, CTX);
      return Stream.of(
          named("a body from another envelope", sealer.sealDetached(PLAINTEXT, CTX).body()),
          named("an attached envelope", sealer.seal(PLAINTEXT, CTX)),
          named("an empty body", new byte[0]),
          named("a tampered body", Envelopes.flip(detached.body(), detached.body().length - 1)));
    }

    @ParameterizedTest
    @MethodSource("wrongBodies")
    void verify_body_refuses_a_body_that_does_not_open(byte[] wrong) {
      byte[] header = detached.header();
      var body = new ByteArrayInputStream(wrong);
      var options = Set.of(Verify.BODY);

      assertGeneric(() -> bulla.rewrapHeader(header, body, CTX, options));
    }

    @Test
    void a_failing_body_prefix_read_is_unchecked() {
      byte[] header = detached.header();
      var options = Set.of(Verify.BODY);

      try (var body = new FailingStream()) {
        assertThatThrownBy(() -> bulla.rewrapHeader(header, body, CTX, options))
            .isExactlyInstanceOf(UncheckedIOException.class)
            .hasRootCauseMessage("disk on fire");
      }
    }

    @Test
    void a_body_read_failing_mid_frames_is_unchecked() {
      byte[] header = detached.header();
      var options = Set.of(Verify.BODY);

      try (var body = new FailingAfter(detached.body(), 100)) {
        assertThatThrownBy(() -> bulla.rewrapHeader(header, body, CTX, options))
            .isExactlyInstanceOf(UncheckedIOException.class)
            .hasRootCauseMessage("disk on fire");
      }
    }

    @Test
    void an_attached_envelope_is_not_a_detached_header() {
      byte[] attached = sealer.seal(PLAINTEXT, CTX);

      assertGeneric(() -> bulla.rewrapHeader(attached, CTX));
    }

    @Test
    void a_detached_header_is_not_an_attached_envelope() {
      byte[] header = detached.header();

      assertGeneric(() -> bulla.rewrap(header, CTX));
    }
  }

  @Nested
  class Verifying_the_body {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);
    private final byte[] tampered = Envelopes.flip(envelope, envelope.length - 1);

    @Test
    void rewrap_verify_body_reads_and_detects_tampered_body() {
      var options = Set.of(Verify.BODY);

      assertThatCode(() -> bulla.rewrap(tampered, CTX)).doesNotThrowAnyException();
      assertGeneric(() -> bulla.rewrap(tampered, CTX, options));
    }

    @Test
    void verify_body_accepts_an_intact_body() {
      byte[] rewrapped = bulla.rewrap(envelope, CTX, Set.of(Verify.BODY, Slots.DROP_FOREIGN));

      assertDataUntouched(envelope, rewrapped);
      assertThat(bulla.open(rewrapped, CTX).bytes()).isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Refusals {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);

    @Test
    void a_wrong_context_fails_generically() {
      assertGeneric(() -> bulla.rewrap(envelope, OTHER_CTX));
    }

    @Test
    void a_tampered_header_fails_generically() {
      byte[] tampered = Envelopes.tamperedNonce(envelope);

      assertGeneric(() -> bulla.rewrap(tampered, CTX));
    }

    @Test
    void no_usable_slot_fails_generically() {
      var stranger = builder().key(C).build();

      assertGeneric(() -> stranger.rewrap(envelope, CTX));
    }

    @Test
    void nulls_are_refused() {
      Set<RewrapOption> none = Set.of();

      assertThatThrownBy(() -> bulla.rewrap(envelope, CTX, (Set<RewrapOption>) null))
          .isInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> bulla.rewrapHeader(envelope, null, CTX, none))
          .isInstanceOf(NullPointerException.class);
    }
  }

  @Nested
  class A_forgery_under_a_key_that_requires_signatures {

    private static final byte[] EVIL = plaintext(100);
    private final KeyConfig intake = kem("intake", "ML-KEM-768", KEM_768);
    private final Bulla service =
        builder().key(A).key(intake).sealKeys("a").signer(writer()).build();

    /** Someone who holds only intake's public key and fakes the writer's signature. */
    private Bulla forger() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      return builder()
          .key(kemWriterOnly("intake", "ML-KEM-768", KEM_768))
          .signer(impostor)
          .sealSigner("writer")
          .build();
    }

    /**
     * The review's attack: the service rewraps the forgery onto a key that accepts unsigned
     * envelopes, then the forger strips the signature and recomputes the MAC under the data key
     * they chose (read back here through intake's private key only for brevity).
     */
    private Opened laundered(byte[] forged) {
      byte[] dek = Envelopes.dek(forged, intake);
      byte[] rewrapped = service.rewrap(forged, CTX);
      return service.open(Envelopes.stripped(rewrapped, CTX, dek), CTX);
    }

    @Test
    void is_never_moved_onto_a_key_that_accepts_unsigned_envelopes() {
      byte[] forged = forger().seal(EVIL, CTX);

      assertGeneric(() -> laundered(forged));
    }

    private Bulla writerToIntake() {
      return builder()
          .key(kemWriterOnly("intake", "ML-KEM-768", KEM_768))
          .signer(writer())
          .sealSigner("writer")
          .build();
    }

    @Test
    void a_genuine_envelope_is_verified_and_moved() {
      byte[] genuine = writerToIntake().seal(EVIL, CTX);

      byte[] rewrapped = service.rewrap(genuine, CTX);

      assertThat(kids(rewrapped)).containsExactly("a-kid");
      assertThat(service.open(rewrapped, CTX).writer())
          .isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
    }

    @Test
    void a_detached_header_alone_is_refused_because_the_signature_needs_the_body() {
      byte[] header = writerToIntake().sealDetached(EVIL, CTX).header();

      assertThatThrownBy(() -> service.rewrapHeader(header, CTX))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage(
              "the envelope's key requires signatures and a sealing key does not, so its"
                  + " signature must be verified over the body first; pass the body to"
                  + " rewrapHeader")
          .hasNoCause();
    }

    @Test
    void a_detached_header_with_its_body_is_verified_and_moved() {
      Detached genuine = writerToIntake().sealDetached(EVIL, CTX);
      Detached forged = forger().sealDetached(EVIL, CTX);
      var genuineBody = new ByteArrayInputStream(genuine.body());
      var forgedBody = new ByteArrayInputStream(forged.body());
      byte[] forgedHeader = forged.header();

      byte[] rewrapped = service.rewrapHeader(genuine.header(), genuineBody, CTX, Set.of());

      assertThat(service.openDetached(rewrapped, genuine.body(), CTX).writer())
          .isEqualTo(new Writer.Signed("writer-sid", "ML-DSA-65"));
      assertGeneric(() -> service.rewrapHeader(forgedHeader, forgedBody, CTX, Set.of()));
    }

    @Test
    void the_body_is_not_read_when_every_sealing_key_requires_signatures() {
      var strict =
          builder().key(intake).sealKeys("intake").signer(writer()).sealSigner("writer").build();
      byte[] header = forger().sealDetached(EVIL, CTX).header();
      var body = new UntouchableStream();

      assertThat(strict.rewrapHeader(header, body, CTX, Set.of())).isNotEmpty();
      assertThat(body.touched).isFalse();
    }
  }
}
