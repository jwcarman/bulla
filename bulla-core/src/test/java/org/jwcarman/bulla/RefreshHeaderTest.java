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
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.util.List;
import java.util.Set;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshHeaderTest {

  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Staleness CURRENT = new Staleness.Current();
  private static final Provenance WRITER =
      new Provenance.Signed("writer", "writer-sid", "ML-DSA-65");
  private static final Obstacle OUTSIDE = new Obstacle.OutsideIdentity();
  private static final Obstacle NEEDS_BODY = new Obstacle.NeedsBody();
  private static final Obstacle NEEDS_IN_MEMORY_REFRESH = new Obstacle.NeedsInMemoryRefresh();

  private static List<Slot> slots(Header header) {
    return Envelopes.header(header.bytes()).slots();
  }

  private static SignatureSection signature(Header header) {
    return Envelopes.header(header.bytes()).signature();
  }

  private static List<String> kids(Header header) {
    return slots(header).stream().map(Slot::kid).toList();
  }

  private static String sid(Header header) {
    return ((SignatureSection.Present) signature(header)).sid();
  }

  private static Remaining remaining(Reason reason, Obstacle obstacle) {
    return new Remaining(reason, obstacle);
  }

  private static <E> RefreshOutcome.Blocked<E> blocked(Remaining... remaining) {
    return new RefreshOutcome.Blocked<>(List.of(remaining));
  }

  private static Header updated(RefreshOutcome<Header> refreshed) {
    if (refreshed instanceof RefreshOutcome.Replaced<Header>(var value, var remaining)
        && remaining.isEmpty()) {
      return value;
    }
    throw new AssertionError("expected a complete replacement but was " + refreshed);
  }

  private static RefreshOutcome.Replaced<Header> partial(RefreshOutcome<Header> refreshed) {
    if (refreshed instanceof RefreshOutcome.Replaced<Header> partial
        && !partial.remaining().isEmpty()) {
      return partial;
    }
    throw new AssertionError("expected a partial replacement but was " + refreshed);
  }

  private static void assertGeneric(ThrowingCallable call) {
    assertThatThrownBy(call)
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage(OPEN_FAILURE)
        .hasNoCause();
  }

  /** Asserts that only the key section and the header MAC changed. */
  private static void assertDataUntouched(Header before, Header after) {
    assertThat(Envelopes.header(after.bytes()).data())
        .isEqualTo(Envelopes.header(before.bytes()).data());
    assertThat(signature(after)).isEqualTo(signature(before));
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

  private static Opened<byte[]> open(Bulla bulla, Header header, byte[] body, Context ctx) {
    return Ops.openBody(bulla, header, body, ctx);
  }

  @Nested
  class Rewraps {

    private final Ops.Stored stored = Ops.sealBody(signedLocal(), PLAINTEXT, CTX);
    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();

    @Test
    void apply_without_the_body_carrying_the_signature_over_unchanged() {
      Header refreshed = updated(raw(bulla).refreshHeader(CTX, stored.header()));

      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertDataUntouched(stored.header(), refreshed);
      Opened<byte[]> opened = open(bulla, refreshed, stored.body(), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_current_header_is_unchanged() {
      var current = Ops.sealBody(bulla, PLAINTEXT, CTX);

      assertThat(raw(bulla).refreshHeader(CTX, current.header()))
          .isEqualTo(new RefreshOutcome.Current<>());
    }

    @Test
    void a_header_taken_from_an_envelope_refreshes_the_same() {
      Envelope envelope = Ops.seal(signedLocal(), PLAINTEXT, CTX);

      Header refreshed = updated(raw(bulla).refreshHeader(CTX, envelope.header()));

      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertThat(open(bulla, refreshed, envelope.body().bytes(), CTX).value()).isEqualTo(PLAINTEXT);
    }
  }

  @Nested
  class Needs_in_memory_refresh {

    private final KeyConfig intake = kem("intake", "ML-KEM-768-SHA256", KEM_768);
    private final Bulla service =
        builder().key(A).key(intake).sealKeys("a").signer(writer()).build();
    private final Ops.Stored genuine =
        Ops.sealBody(
            builder()
                .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
                .signer(writer())
                .sealSigner("writer")
                .build(),
            PLAINTEXT,
            CTX);

    /** Someone who holds only intake's public key and fakes the writer's signature. */
    private Ops.Stored forged() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      return Ops.sealBody(
          builder()
              .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
              .signer(impostor)
              .sealSigner("writer")
              .build(),
          PLAINTEXT,
          CTX);
    }

    @Test
    void blocks_a_rewrap_that_must_verify_the_body() {
      assertThat(raw(service).refreshHeader(CTX, genuine.header()))
          .isEqualTo(blocked(remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH)));
    }

    @Test
    void a_forged_signature_is_never_rewrapped() {
      assertThat(raw(service).refreshHeader(CTX, forged().header()))
          .isEqualTo(blocked(remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH)));
    }

    @Test
    void the_documented_remedy_moves_the_value() {
      Refresher<Context> refresher = raw(service);
      assertThat(refresher.refreshHeader(CTX, genuine.header()))
          .isEqualTo(blocked(remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH)));

      Envelope whole = Envelope.of(genuine.header(), Body.fromBytes(genuine.body()));
      Envelope moved = Ops.replaced(refresher.refresh(CTX, whole));

      assertThat(kids(moved.header())).containsExactly("a-kid");
      assertThat(Ops.open(service, moved, CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void the_streamed_refresh_of_the_whole_envelope_needs_the_in_memory_refresh_too()
        throws IOException {
      Envelope whole = Envelope.of(genuine.header(), Body.fromBytes(genuine.body()));
      var out = new ByteArrayOutputStream();

      RefreshOutcome<Header> streamed =
          raw(service).refresh(CTX, new ByteArrayInputStream(whole.bytes()), out);

      assertThat(streamed)
          .isEqualTo(
              new RefreshOutcome.Blocked<Header>(
                  List.of(new Remaining(Reason.SLOT_SET, NEEDS_IN_MEMORY_REFRESH))));
      assertThat(out.size()).isZero();
    }

    @Test
    void no_body_is_needed_when_every_sealing_key_requires_signatures() {
      var strict =
          builder().key(intake).sealKeys("intake").signer(writer()).sealSigner("writer").build();

      Header refreshed =
          updated(raw(strict).refreshHeader(CTX, forged().header(), RefreshOption.ALWAYS_REWRAP));

      assertThat(kids(refreshed)).containsExactly("intake-kid");
    }
  }

  @Nested
  class Needs_body {

    private Ops.Stored sealedWith(String cipher, Context ctx) {
      return Ops.sealBody(
          builder().key(A).sealCipher(cipher).signer(writer()).sealSigner("writer").build(),
          PLAINTEXT,
          ctx);
    }

    @Test
    void for_a_cipher_change() {
      var stored = sealedWith(Ciphers.CHACHA20_POLY1305, CTX);

      assertThat(raw(signedLocal()).refreshHeader(CTX, stored.header()))
          .isEqualTo(blocked(remaining(Reason.CIPHER, NEEDS_BODY)));
    }

    @Test
    void for_a_cipher_change_of_an_unsigned_value() {
      var stored =
          Ops.sealBody(
              builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build(), PLAINTEXT, CTX);

      assertThat(raw(builder().key(A).build()).refreshHeader(CTX, stored.header()))
          .isEqualTo(blocked(remaining(Reason.CIPHER, NEEDS_BODY)));
    }

    @Test
    void a_cipher_change_still_lets_the_rewrap_through() {
      var stored = sealedWith(Ciphers.CHACHA20_POLY1305, CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").signer(writer()).sealSigner("writer").build();

      var refreshed = partial(raw(bulla).refreshHeader(CTX, stored.header()));

      assertThat(refreshed.remaining()).containsExactly(remaining(Reason.CIPHER, NEEDS_BODY));
      assertThat(kids(refreshed.replacement())).containsExactly("b-kid");
      assertDataUntouched(stored.header(), refreshed.replacement());
      assertThat(open(bulla, refreshed.replacement(), stored.body(), CTX).staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER)));
    }

    @Test
    void for_a_re_sign() {
      var stored = sealedWith(Ciphers.AES_256_GCM, CTX);
      var bulla =
          builder()
              .key(A)
              .signer(rotatedWriter(ConfigFixtures.signingKey("writer-44", "ML-DSA-44", DSA_44)))
              .sealSigner("writer")
              .build();

      assertThat(raw(bulla).refreshHeader(CTX, stored.header()))
          .isEqualTo(blocked(remaining(Reason.SIGNER, NEEDS_BODY)));
    }

    @Test
    void for_a_signed_move() {
      var stored = sealedWith(Ciphers.AES_256_GCM, OTHER_CTX);

      assertThat(movingFromOther(signedLocal()).refreshHeader(CTX, stored.header()))
          .isEqualTo(blocked(remaining(Reason.CONTEXT, NEEDS_BODY)));
    }

    @Test
    void a_signed_value_under_a_previous_context_is_rewrapped_under_that_context() {
      var stored = sealedWith(Ciphers.AES_256_GCM, OTHER_CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").signer(writer()).sealSigner("writer").build();

      var refreshed = partial(movingFromOther(bulla).refreshHeader(CTX, stored.header()));

      assertThat(refreshed.remaining()).containsExactly(remaining(Reason.CONTEXT, NEEDS_BODY));
      Header value = refreshed.replacement();
      assertThat(kids(value)).containsExactly("b-kid");
      assertDataUntouched(stored.header(), value);
      assertThat(open(bulla, value, stored.body(), OTHER_CTX).provenance()).isEqualTo(WRITER);
      byte[] body = stored.body();
      assertGeneric(() -> open(bulla, value, body, CTX));
    }

    @Test
    void outside_identity_comes_first() {
      var stored = sealedWith(Ciphers.CHACHA20_POLY1305, OTHER_CTX);
      var reader =
          builder()
              .key(A)
              .verifier(writerVerifier())
              .signer(ConfigFixtures.signer("reader", "reader-sid", "ML-DSA-65", DSA_65_OTHER))
              .sealSigner("reader")
              .build();

      assertThat(movingFromOther(reader).refreshHeader(CTX, stored.header()))
          .isEqualTo(
              blocked(remaining(Reason.CIPHER, OUTSIDE), remaining(Reason.CONTEXT, OUTSIDE)));
    }
  }

  @Nested
  class Unsigned_moves {

    private final Ops.Stored stored = Ops.sealBody(builder().key(A).build(), PLAINTEXT, OTHER_CTX);

    @Test
    void apply_to_the_header_alone() {
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(A).keyWrapper(backend).build();

      Header refreshed = updated(movingFromOther(bulla).refreshHeader(CTX, stored.header()));

      assertThat(slots(refreshed)).isEqualTo(slots(stored.header()));
      assertDataUntouched(stored.header(), refreshed);
      Opened<byte[]> opened = open(bulla, refreshed, stored.body(), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      byte[] body = stored.body();
      assertGeneric(() -> open(bulla, refreshed, body, OTHER_CTX));
      assertThat(backend.newKwkCalls()).isZero();
    }
  }

  @Nested
  class Writer_rules {

    private final Bulla bulla =
        builder()
            .key(A)
            .key(SCRIPTED)
            .sealKeys("s")
            .keyWrapper(new ScriptedKeyWrapper())
            .signer(writer())
            .verifier(partnerVerifier())
            .build();
    private final Refresher<Context> writtenByWriter =
        bulla.refresher(Kind.raw().writtenBy("writer"));

    @Test
    void are_not_checked_even_for_an_unsigned_value() {
      var unsigned = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX);

      Header refreshed = updated(writtenByWriter.refreshHeader(CTX, unsigned.header()));

      assertThat(kids(refreshed)).containsExactly("s-kid");
      assertThat(signature(refreshed)).isEqualTo(new SignatureSection.Absent());
    }

    @Test
    void are_not_checked_and_the_writers_signature_is_carried_over() {
      var partners =
          Ops.sealBody(
              builder().key(A).signer(partner()).sealSigner("partner").build(), PLAINTEXT, CTX);

      Header refreshed = updated(writtenByWriter.refreshHeader(CTX, partners.header()));

      assertThat(sid(refreshed)).isEqualTo("partner-sid");
      assertDataUntouched(partners.header(), refreshed);
    }
  }

  @Nested
  class Options {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final Ops.Stored twoSlots =
        Ops.sealBody(builder().key(A).key(X).sealKeys("a", "x").build(), PLAINTEXT, CTX);

    @Test
    void foreign_slots_are_kept_unless_dropped() {
      Header kept = updated(raw(bulla).refreshHeader(CTX, twoSlots.header()));
      Header dropped =
          updated(
              raw(bulla).refreshHeader(CTX, twoSlots.header(), RefreshOption.DROP_FOREIGN_SLOTS));

      assertThat(kids(kept)).containsExactly("b-kid", "x-kid");
      assertThat(kids(dropped)).containsExactly("b-kid");
    }

    @Test
    void always_rewrap_rewraps_a_current_header() {
      var backend = new ScriptedKeyWrapper().versions("v2", "v1");
      var stored =
          Ops.sealBody(
              builder()
                  .key(SCRIPTED)
                  .sealKeys("s")
                  .keyWrapper(new ScriptedKeyWrapper().versions("v1", "v1"))
                  .build(),
              PLAINTEXT,
              CTX);
      var refresher = raw(builder().key(SCRIPTED).sealKeys("s").keyWrapper(backend).build());

      assertThat(refresher.refreshHeader(CTX, stored.header()))
          .isEqualTo(new RefreshOutcome.Current<>());
      Header refreshed =
          updated(refresher.refreshHeader(CTX, stored.header(), RefreshOption.ALWAYS_REWRAP));

      assertThat(slots(refreshed).getFirst().keyVersion()).hasValue("v2");
      assertDataUntouched(stored.header(), refreshed);
      assertThat(backend.newKwkCalls()).isEqualTo(1);
    }
  }

  @Nested
  class Refusals {

    private final Bulla bulla = builder().key(A).key(B).sealKeys("b").build();
    private final Ops.Stored stored = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX);

    @Test
    void a_wrong_reference_throws_the_single_refusal() {
      var refresher = raw(bulla);
      var header = stored.header();

      assertGeneric(() -> refresher.refreshHeader(OTHER_CTX, header));
    }

    @Test
    void an_unknown_signer_throws_the_single_refusal() {
      var stranger = ConfigFixtures.signer("other", "other-sid", "ML-DSA-65", DSA_65_OTHER);
      var header =
          Ops.sealBody(
                  builder().key(A).signer(stranger).sealSigner("other").build(), PLAINTEXT, CTX)
              .header();
      var refresher = raw(bulla);

      assertGeneric(() -> refresher.refreshHeader(CTX, header));
    }

    @Test
    void nulls_are_refused() {
      var refresher = raw(bulla);
      var header = stored.header();
      RefreshOption[] none = null;

      assertThatThrownBy(() -> refresher.refreshHeader(null, header))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, header, none))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refreshHeader(CTX, header, (RefreshOption) null))
          .isExactlyInstanceOf(NullPointerException.class);
    }
  }
}
