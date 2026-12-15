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
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Named.named;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.DSA_44;
import static org.jwcarman.bulla.EngineFixtures.DSA_65;
import static org.jwcarman.bulla.EngineFixtures.DSA_65_OTHER;
import static org.jwcarman.bulla.EngineFixtures.KEM_768;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.OTHER_CTX;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.kem;
import static org.jwcarman.bulla.EngineFixtures.kemWriterOnly;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshHeaderTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Staleness CURRENT = new Staleness.Current();
  private static final Writer WRITER = new Writer.Signed("writer", "writer-sid", "ML-DSA-65");
  private static final Writer PARTNER = new Writer.Signed("partner", "partner-sid", "ML-DSA-65");
  private static final Obstacle OUTSIDE = new Obstacle.OutsideIdentity();
  private static final Obstacle RESEAL = new Obstacle.NeedsReseal();
  private static final Obstacle BODY = new Obstacle.BodyRequired();

  /** Refreshes a header without its body or with it, so a test can run both ways. */
  private static Refreshed<DetachedHeader> refresh(
      Refresher<Context> refresher,
      Context ref,
      DetachedEnvelope detached,
      boolean withBody,
      RefreshOption... options) {
    return withBody
        ? refresher.refreshHeader(
            ref, detached.header(), new ByteArrayInputStream(detached.body()), options)
        : refresher.refreshHeader(ref, detached.header(), options);
  }

  private static Header header(DetachedHeader header) {
    return Envelopes.header(header.bytes());
  }

  private static List<String> kids(DetachedHeader header) {
    return header(header).slots().stream().map(Slot::kid).toList();
  }

  private static String sid(DetachedHeader header) {
    return ((SignatureSection.Present) header(header).signature()).sid();
  }

  private static Remaining remaining(Reason reason, Obstacle obstacle) {
    return new Remaining(reason, obstacle);
  }

  private static <E> Refreshed.Blocked<E> blocked(Remaining... remaining) {
    return new Refreshed.Blocked<>(List.of(remaining));
  }

  private static DetachedHeader updated(Refreshed<DetachedHeader> refreshed) {
    if (refreshed instanceof Refreshed.Updated<DetachedHeader> updated) {
      return updated.value();
    }
    throw new AssertionError("expected Updated but was " + refreshed);
  }

  private static Refreshed.Partial<DetachedHeader> partial(Refreshed<DetachedHeader> refreshed) {
    if (refreshed instanceof Refreshed.Partial<DetachedHeader> partial) {
      return partial;
    }
    throw new AssertionError("expected Partial but was " + refreshed);
  }

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  /** Asserts that only the key section and the header MAC changed. */
  private static void assertDataUntouched(DetachedHeader before, DetachedHeader after) {
    assertThat(header(after).data()).isEqualTo(header(before).data());
    assertThat(header(after).signature()).isEqualTo(header(before).signature());
  }

  private static Refresher<Context> raw(Bulla bulla) {
    return bulla.refresher(Kind.raw());
  }

  /** A raw refresher whose previous context is {@link EngineFixtures#OTHER_CTX}. */
  private static Refresher<Context> movingFromOther(Bulla bulla) {
    return bulla.refresher(Kind.raw().previously(_ -> OTHER_CTX));
  }

  private static Bulla signedLocal() {
    return builder().key(A).signer(writer()).sealSigner("writer").build();
  }

  private static Identity partner() {
    return ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  private static Identity partnerVerifier() {
    return ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  /** The identity {@code writer} after rotating onto {@code signingKey}; its old key is earlier. */
  private static Identity rotatedWriter(IdentityKey signingKey) {
    return Identity.of(
        "writer", signingKey, ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65));
  }

  private static Opened<byte[]> open(Bulla bulla, DetachedHeader header, byte[] body, Context ctx) {
    return bulla.openDetached(header, body, ctx);
  }

  @Nested
  class Rewraps {

    private final DetachedEnvelope detached = signedLocal().sealDetached(PLAINTEXT, CTX);
    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();

    @Test
    void apply_without_the_body_carrying_the_signature_over_unchanged() {
      DetachedHeader refreshed = updated(raw(bulla).refreshHeader(CTX, detached.header()));

      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertDataUntouched(detached.header(), refreshed);
      Opened<byte[]> opened = open(bulla, refreshed, detached.body(), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.writer()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void apply_with_the_body_reading_all_of_it_and_leaving_it_open() {
      DetachedHeader refreshed;
      try (var body = new OneByteInputStream(detached.body())) {
        refreshed = updated(raw(bulla).refreshHeader(CTX, detached.header(), body));

        assertThat(body.remaining()).isZero();
        assertThat(body.closed()).isFalse();
      }
      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertDataUntouched(detached.header(), refreshed);
      assertThat(open(bulla, refreshed, detached.body(), CTX).staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_current_header_is_unchanged_either_way() {
      var current = bulla.sealDetached(PLAINTEXT, CTX);
      var refresher = raw(bulla);

      assertThat(refresh(refresher, CTX, current, false)).isEqualTo(new Refreshed.Unchanged<>());
      assertThat(refresh(refresher, CTX, current, true)).isEqualTo(new Refreshed.Unchanged<>());
    }
  }

  @Nested
  class Body_required {

    private final KeyConfig intake = kem("intake", "ML-KEM-768-SHA256", KEM_768);
    private final Bulla service =
        builder().key(A).key(intake).sealKeys("a").signer(writer()).build();
    private final DetachedEnvelope genuine =
        builder()
            .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
            .signer(writer())
            .sealSigner("writer")
            .build()
            .sealDetached(PLAINTEXT, CTX);

    /** Someone who holds only intake's public key and fakes the writer's signature. */
    private DetachedEnvelope forged() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      return builder()
          .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
          .signer(impostor)
          .sealSigner("writer")
          .build()
          .sealDetached(PLAINTEXT, CTX);
    }

    @Test
    void blocks_a_rewrap_that_must_verify_the_body_when_it_is_not_passed() {
      assertThat(raw(service).refreshHeader(CTX, genuine.header()))
          .isEqualTo(blocked(remaining(Reason.SLOT_SET, BODY)));
    }

    @Test
    void the_rewrap_applies_when_the_body_is_passed() {
      DetachedHeader refreshed = updated(refresh(raw(service), CTX, genuine, true));

      assertThat(kids(refreshed)).containsExactly("a-kid");
      assertThat(open(service, refreshed, genuine.body(), CTX).writer()).isEqualTo(WRITER);
    }

    @Test
    void a_forged_signature_is_refused_when_the_body_is_passed() {
      var forged = forged();
      var refresher = raw(service);

      assertGeneric(() -> refresh(refresher, CTX, forged, true));
    }

    @Test
    void a_forged_signature_is_never_moved_without_the_body() {
      assertThat(raw(service).refreshHeader(CTX, forged().header()))
          .isEqualTo(blocked(remaining(Reason.SLOT_SET, BODY)));
    }
  }

  @Nested
  class Needs_reseal {

    private DetachedEnvelope sealedWith(String cipher, Context ctx) {
      return builder()
          .key(A)
          .sealCipher(cipher)
          .signer(writer())
          .sealSigner("writer")
          .build()
          .sealDetached(PLAINTEXT, ctx);
    }

    @Test
    void for_a_cipher_change_either_way() {
      var detached = sealedWith(Ciphers.CHACHA20_POLY1305, CTX);
      var refresher = raw(signedLocal());

      for (boolean withBody : List.of(false, true)) {
        assertThat(refresh(refresher, CTX, detached, withBody))
            .isEqualTo(blocked(remaining(Reason.CIPHER, RESEAL)));
      }
    }

    @Test
    void for_a_cipher_change_of_an_unsigned_value() {
      var detached =
          builder()
              .key(A)
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .build()
              .sealDetached(PLAINTEXT, CTX);

      assertThat(raw(builder().key(A).build()).refreshHeader(CTX, detached.header()))
          .isEqualTo(blocked(remaining(Reason.CIPHER, RESEAL)));
    }

    @Test
    void a_cipher_change_still_lets_the_rewrap_through_either_way() {
      var detached = sealedWith(Ciphers.CHACHA20_POLY1305, CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").signer(writer()).sealSigner("writer").build();

      for (boolean withBody : List.of(false, true)) {
        var refreshed = partial(refresh(raw(bulla), CTX, detached, withBody));

        assertThat(refreshed.remaining()).containsExactly(remaining(Reason.CIPHER, RESEAL));
        assertThat(kids(refreshed.value())).containsExactly("b-kid");
        assertDataUntouched(detached.header(), refreshed.value());
        assertThat(open(bulla, refreshed.value(), detached.body(), CTX).staleness())
            .isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER)));
      }
    }

    @Test
    void for_a_re_sign_either_way() {
      var detached = sealedWith(Ciphers.AES_256_GCM, CTX);
      var bulla =
          builder()
              .key(A)
              .signer(rotatedWriter(ConfigFixtures.signingKey("writer-44", "ML-DSA-44", DSA_44)))
              .sealSigner("writer")
              .build();

      for (boolean withBody : List.of(false, true)) {
        assertThat(refresh(raw(bulla), CTX, detached, withBody))
            .isEqualTo(blocked(remaining(Reason.SIGNER, RESEAL)));
      }
    }

    @Test
    void for_a_signed_move_either_way() {
      var detached = sealedWith(Ciphers.AES_256_GCM, OTHER_CTX);

      for (boolean withBody : List.of(false, true)) {
        assertThat(refresh(movingFromOther(signedLocal()), CTX, detached, withBody))
            .isEqualTo(blocked(remaining(Reason.CONTEXT, RESEAL)));
      }
    }

    @Test
    void a_signed_value_under_a_previous_context_is_rewrapped_under_that_context() {
      var detached = sealedWith(Ciphers.AES_256_GCM, OTHER_CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").signer(writer()).sealSigner("writer").build();

      for (boolean withBody : List.of(false, true)) {
        var refreshed = partial(refresh(movingFromOther(bulla), CTX, detached, withBody));

        assertThat(refreshed.remaining()).containsExactly(remaining(Reason.CONTEXT, RESEAL));
        DetachedHeader value = refreshed.value();
        assertThat(kids(value)).containsExactly("b-kid");
        assertDataUntouched(detached.header(), value);
        assertThat(open(bulla, value, detached.body(), OTHER_CTX).writer()).isEqualTo(WRITER);
        byte[] body = detached.body();
        assertGeneric(() -> open(bulla, value, body, CTX));
      }
    }

    @Test
    void outside_identity_comes_first() {
      var detached = sealedWith(Ciphers.CHACHA20_POLY1305, OTHER_CTX);
      var reader =
          builder()
              .key(A)
              .verifier(writerVerifier())
              .signer(ConfigFixtures.signer("reader", "reader-sid", "ML-DSA-65", DSA_65_OTHER))
              .sealSigner("reader")
              .build();

      assertThat(movingFromOther(reader).refreshHeader(CTX, detached.header()))
          .isEqualTo(
              blocked(remaining(Reason.CIPHER, OUTSIDE), remaining(Reason.CONTEXT, OUTSIDE)));
    }
  }

  @Nested
  class Unsigned_moves {

    private final DetachedEnvelope detached =
        builder().key(A).build().sealDetached(PLAINTEXT, OTHER_CTX);

    @Test
    void apply_to_the_header_alone_either_way() {
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(A).keyWrapper(backend).build();

      for (boolean withBody : List.of(false, true)) {
        DetachedHeader refreshed =
            updated(refresh(movingFromOther(bulla), CTX, detached, withBody));

        assertThat(header(refreshed).slots()).isEqualTo(header(detached.header()).slots());
        assertDataUntouched(detached.header(), refreshed);
        Opened<byte[]> opened = open(bulla, refreshed, detached.body(), CTX);
        assertThat(opened.value()).isEqualTo(PLAINTEXT);
        byte[] body = detached.body();
        assertGeneric(() -> open(bulla, refreshed, body, OTHER_CTX));
      }
      assertThat(backend.newKwkCalls()).isZero();
    }
  }

  @Nested
  class Writer_rules {

    private final ScriptedKeyWrapper backend = new ScriptedKeyWrapper();
    private final Bulla bulla =
        builder()
            .key(A)
            .key(SCRIPTED)
            .sealKeys("s")
            .keyWrapper(backend)
            .signer(writer())
            .verifier(partnerVerifier())
            .build();
    private final Refresher<Context> writtenByWriter =
        bulla.refresher(Kind.raw().writtenBy("writer"));
    private final DetachedEnvelope unsigned = builder().key(A).build().sealDetached(PLAINTEXT, CTX);
    private final DetachedEnvelope partners =
        builder()
            .key(A)
            .signer(partner())
            .sealSigner("partner")
            .build()
            .sealDetached(PLAINTEXT, CTX);

    @Test
    void are_not_checked_without_the_body_even_for_an_unsigned_value() {
      DetachedHeader refreshed = updated(writtenByWriter.refreshHeader(CTX, unsigned.header()));

      assertThat(kids(refreshed)).containsExactly("s-kid");
      assertThat(header(refreshed).signature()).isEqualTo(new SignatureSection.Absent());
    }

    @Test
    void are_not_checked_without_the_body_and_the_writers_signature_is_carried_over() {
      DetachedHeader refreshed = updated(writtenByWriter.refreshHeader(CTX, partners.header()));

      assertThat(sid(refreshed)).isEqualTo("partner-sid");
      assertDataUntouched(partners.header(), refreshed);
    }

    @Test
    void reject_an_unsigned_value_once_the_body_is_verified() {
      assertThat(refresh(writtenByWriter, CTX, unsigned, true))
          .isEqualTo(new Refreshed.Rejected<>(new Writer.Unsigned()));
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void reject_a_trusted_writer_the_kind_does_not_accept_once_the_body_is_verified() {
      assertThat(refresh(writtenByWriter, CTX, partners, true))
          .isEqualTo(new Refreshed.Rejected<>(PARTNER));
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void a_forged_body_throws_rather_than_rejects() {
      byte[] body = partners.body();
      var forged = new ByteArrayInputStream(Envelopes.flip(body, body.length - 1));
      var header = partners.header();

      assertGeneric(() -> writtenByWriter.refreshHeader(CTX, header, forged));
    }

    @Test
    void an_accepted_writer_is_refreshed_with_the_body() {
      var detached = signedLocal().sealDetached(PLAINTEXT, CTX);

      DetachedHeader refreshed = updated(refresh(writtenByWriter, CTX, detached, true));

      assertThat(open(bulla, refreshed, detached.body(), CTX).writer()).isEqualTo(WRITER);
    }
  }

  @Nested
  class Options {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final DetachedEnvelope twoSlots =
        builder().key(A).key(X).sealKeys("a", "x").build().sealDetached(PLAINTEXT, CTX);

    @Test
    void foreign_slots_are_kept_unless_dropped_either_way() {
      for (boolean withBody : List.of(false, true)) {
        DetachedHeader kept = updated(refresh(raw(bulla), CTX, twoSlots, withBody));
        DetachedHeader dropped =
            updated(refresh(raw(bulla), CTX, twoSlots, withBody, RefreshOption.DROP_FOREIGN_SLOTS));

        assertThat(kids(kept)).containsExactly("b-kid", "x-kid");
        assertThat(kids(dropped)).containsExactly("b-kid");
      }
    }

    @Test
    void always_rewrap_rewraps_a_current_header_either_way() {
      var backend = new ScriptedKeyWrapper().versions("v2", "v1");
      var detached =
          builder()
              .key(SCRIPTED)
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper().versions("v1", "v1"))
              .build()
              .sealDetached(PLAINTEXT, CTX);
      var refresher = raw(builder().key(SCRIPTED).sealKeys("s").keyWrapper(backend).build());

      for (boolean withBody : List.of(false, true)) {
        assertThat(refresh(refresher, CTX, detached, withBody))
            .isEqualTo(new Refreshed.Unchanged<>());
        DetachedHeader refreshed =
            updated(refresh(refresher, CTX, detached, withBody, RefreshOption.ALWAYS_REWRAP));

        assertThat(header(refreshed).slots().getFirst().keyVersion()).hasValue("v2");
        assertDataUntouched(detached.header(), refreshed);
      }
      assertThat(backend.newKwkCalls()).isEqualTo(2);
    }
  }

  @Nested
  class Bodies {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final DetachedEnvelope detached = builder().key(A).build().sealDetached(PLAINTEXT, CTX);

    static Stream<Named<byte[]>> wrongBodies() {
      Bulla sealer = builder().key(A).build();
      DetachedEnvelope detached = sealer.sealDetached(PLAINTEXT, CTX);
      return Stream.of(
          named("a body from another envelope", sealer.sealDetached(PLAINTEXT, CTX).body()),
          named("an attached envelope", sealer.seal(PLAINTEXT, CTX).bytes()),
          named("an empty body", new byte[0]),
          named("a tampered body", Envelopes.flip(detached.body(), detached.body().length - 1)));
    }

    @ParameterizedTest
    @MethodSource("wrongBodies")
    void a_body_that_does_not_belong_to_the_header_is_refused(byte[] wrong) {
      var refresher = raw(bulla);
      var header = detached.header();
      var body = new ByteArrayInputStream(wrong);

      assertGeneric(() -> refresher.refreshHeader(CTX, header, body));
    }

    @Test
    void the_body_is_read_through_a_single_unwrap() {
      var backend = new ScriptedKeyWrapper();
      var onScripted =
          builder()
              .key(SCRIPTED)
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper())
              .signer(writer())
              .sealSigner("writer")
              .build()
              .sealDetached(PLAINTEXT, CTX);
      var counting =
          builder().key(SCRIPTED).key(B).sealKeys("b").keyWrapper(backend).signer(writer()).build();

      updated(refresh(raw(counting), CTX, onScripted, true));

      assertThat(backend.recoveries()).containsExactly("s");
    }
  }

  @Nested
  class Refusals {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final DetachedEnvelope detached = builder().key(A).build().sealDetached(PLAINTEXT, CTX);

    @Test
    void a_wrong_reference_throws_the_single_refusal_either_way() {
      var refresher = raw(bulla);
      var header = detached.header();
      var body = new ByteArrayInputStream(detached.body());

      assertGeneric(() -> refresher.refreshHeader(OTHER_CTX, header));
      assertGeneric(() -> refresher.refreshHeader(OTHER_CTX, header, body));
    }

    @Test
    void an_unknown_signer_throws_the_single_refusal() {
      var stranger = ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
      var header =
          builder()
              .key(A)
              .signer(stranger)
              .sealSigner("other")
              .build()
              .sealDetached(PLAINTEXT, CTX)
              .header();
      var refresher = raw(bulla);

      assertGeneric(() -> refresher.refreshHeader(CTX, header));
    }

    @Test
    void nulls_are_refused() {
      var refresher = raw(bulla);
      var header = detached.header();
      InputStream body = new ByteArrayInputStream(detached.body());
      InputStream noBody = null;
      RefreshOption[] none = null;

      assertThatThrownBy(() -> refresher.refreshHeader(null, header))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, header, none))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, header, (RefreshOption) null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, header, noBody))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(null, header, body))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, null, body))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, header, body, none))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }
}
