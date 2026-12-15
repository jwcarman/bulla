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
import static org.jwcarman.bulla.EngineFixtures.KEM_1024;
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
import static org.jwcarman.bulla.EngineFixtures.writerVerifier;

import java.security.GeneralSecurityException;
import java.util.List;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.logging.Level;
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
import org.jwcarman.bulla.Staleness.Reason;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.Identity;
import org.jwcarman.bulla.config.IdentityKey;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.config.KeyState;
import org.jwcarman.bulla.config.SignaturePolicy;
import org.jwcarman.bulla.config.ValueCodec;
import org.jwcarman.bulla.error.ConfigurationException;
import org.jwcarman.bulla.error.KeyServiceUnavailableException;
import org.jwcarman.bulla.error.KeyUnusableException;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.error.RejectedWriterException;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;
import org.jwcarman.bulla.refresh.Obstacle;
import org.jwcarman.bulla.refresh.RefreshOption;
import org.jwcarman.bulla.refresh.RefreshOutcome;
import org.jwcarman.bulla.refresh.Remaining;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class RefreshTest {

  private static final String LOGS = Bulla.class.getName();
  private static final byte[] PLAINTEXT = plaintext(10_000);
  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig C = ConfigFixtures.local("c");
  private static final KeyConfig X = ConfigFixtures.local("x");
  private static final KeyConfig Y = ConfigFixtures.local("y");
  private static final KeyConfig SCRIPTED = ScriptedKeyWrapper.key("s");
  private static final Staleness CURRENT = new Staleness.Current();
  private static final Provenance WRITER =
      new Provenance.Signed("writer", "writer-sid", "ML-DSA-65");
  private static final Obstacle OUTSIDE = new Obstacle.OutsideIdentity();
  private static final Obstacle UNSIGNED = new Obstacle.UnsignedValue();
  private static final Obstacle FOREIGN = new Obstacle.ForeignSlots();
  private static final Obstacle LIMIT = new Obstacle.SlotLimit();

  /** Another service's own signer identity, with its own key pair. */
  private static Identity reader() {
    return ConfigFixtures.signer("reader", "reader-sid", "ML-DSA-65", DSA_65_OTHER);
  }

  /** The identity {@code writer} after rotating onto {@code signingKey}; its old key is earlier. */
  private static Identity rotatedWriter(IdentityKey signingKey) {
    return Identity.of(
        "writer", signingKey, ConfigFixtures.verifyingKey("writer-sid", "ML-DSA-65", DSA_65));
  }

  private static Header header(byte[] envelope) {
    return Envelopes.header(envelope);
  }

  private static List<String> kids(byte[] envelope) {
    return header(envelope).slots().stream().map(Slot::kid).toList();
  }

  private static String sid(byte[] envelope) {
    return ((SignatureSection.Present) header(envelope).signature()).sid();
  }

  private static Envelope env(byte[] bytes) {
    return Envelope.fromBytes(bytes);
  }

  private static Remaining remaining(Reason reason, Obstacle obstacle) {
    return new Remaining(reason, obstacle);
  }

  private static byte[] updated(RefreshOutcome<Envelope> refreshed) {
    if (refreshed instanceof RefreshOutcome.Replaced<Envelope>(var value, var remaining)
        && remaining.isEmpty()) {
      return value.bytes();
    }
    throw new AssertionError("expected a complete replacement but was " + refreshed);
  }

  private static RefreshOutcome.Replaced<Envelope> partial(RefreshOutcome<Envelope> refreshed) {
    if (refreshed instanceof RefreshOutcome.Replaced<Envelope> partial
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

  /** Asserts that everything but the key section and the header MAC is byte-identical. */
  private static void assertDataUntouched(byte[] before, byte[] after) {
    assertThat(header(after).data()).isEqualTo(header(before).data());
    assertThat(header(after).signature()).isEqualTo(header(before).signature());
    assertThat(Envelopes.body(after)).isEqualTo(Envelopes.body(before));
  }

  /** Asserts that only the signature section, the trailer and the header MAC changed. */
  private static void assertOnlySignatureChanged(byte[] before, byte[] after) {
    assertThat(header(after).data()).isEqualTo(header(before).data());
    assertThat(header(after).slots()).isEqualTo(header(before).slots());
    assertThat(Envelopes.frames(after)).isEqualTo(Envelopes.frames(before));
    assertThat(header(after).signature()).isNotEqualTo(header(before).signature());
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

  private static List<Remaining> remainingOf(RefreshOutcome<Envelope> refreshed) {
    return switch (refreshed) {
      case RefreshOutcome.Replaced<Envelope> replaced -> replaced.remaining();
      case RefreshOutcome.Blocked<Envelope> blocked -> blocked.remaining();
      default -> throw new AssertionError("expected something to remain but was " + refreshed);
    };
  }

  /** A value and a refresher that can't apply everything to it, and what remains. */
  private record Obstructed(Refresher<Context> refresher, Envelope envelope, Remaining remaining) {}

  @Test
  void the_nonce_tamper_still_parses_and_changes_only_the_nonce_prefix() {
    byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();

    byte[] tampered = Envelopes.tamperedNonce(envelope);

    assertThat(header(tampered).slots()).isEqualTo(header(envelope).slots());
    assertThat(header(tampered).data().noncePrefix())
        .isNotEqualTo(header(envelope).data().noncePrefix());
    assertThat(header(tampered).data().commit()).isEqualTo(header(envelope).data().commit());
  }

  @Nested
  class Authentication_comes_first {

    static Stream<Named<Obstructed>> obstructions() {
      List<KeyConfig> eight =
          IntStream.range(0, 8).mapToObj(i -> ConfigFixtures.local("k" + i)).toList();
      var underEight = builder();
      eight.forEach(underEight::key);
      var full =
          Ops.seal(
              underEight.sealKeys("k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7").build(),
              PLAINTEXT,
              CTX);
      var requiring =
          builder()
              .key(A)
              .key(withSignatures(SCRIPTED, SignaturePolicy.REQUIRED))
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper())
              .signer(writer())
              .sealSigner("writer")
              .build();
      var reader =
          builder()
              .key(A)
              .key(B)
              .sealKeys("b")
              .verifier(writerVerifier())
              .signer(reader())
              .sealSigner("reader")
              .build();
      var writersChacha =
          builder()
              .key(A)
              .key(B)
              .sealKeys("b")
              .sealCipher(Ciphers.CHACHA20_POLY1305)
              .signer(writer())
              .sealSigner("writer")
              .build();
      var withForeign =
          builder().key(A).key(X).sealKeys("a", "x").sealCipher(Ciphers.CHACHA20_POLY1305).build();
      var dropping =
          builder()
              .key(A)
              .key(SCRIPTED)
              .sealKeys("a", "s")
              .keyWrapper(new ScriptedKeyWrapper())
              .build();
      return Stream.of(
          named(
              "the slot limit",
              new Obstructed(
                  raw(builder().key(eight.getFirst()).key(C).sealKeys("k0", "c").build()),
                  full,
                  remaining(Reason.SLOT_SET, LIMIT))),
          named(
              "an unsigned value onto keys that require signatures",
              new Obstructed(
                  raw(requiring),
                  Ops.seal(builder().key(A).build(), PLAINTEXT, CTX),
                  remaining(Reason.SLOT_SET, UNSIGNED))),
          named(
              "a writer outside this service's identities",
              new Obstructed(
                  raw(reader),
                  Ops.seal(writersChacha, PLAINTEXT, CTX),
                  remaining(Reason.CIPHER, OUTSIDE))),
          named(
              "foreign slots on a cipher change",
              new Obstructed(
                  raw(dropping),
                  Ops.seal(withForeign, PLAINTEXT, CTX),
                  remaining(Reason.CIPHER, FOREIGN))));
    }

    @ParameterizedTest
    @MethodSource("obstructions")
    void an_obstacle_is_reported_only_for_a_value_that_authenticates(Obstructed obstructed) {
      var refresher = obstructed.refresher();
      var envelope = obstructed.envelope();
      var tampered = env(Envelopes.tamperedNonce(envelope.bytes()));

      assertThat(remainingOf(refresher.refresh(CTX, envelope)))
          .containsExactly(obstructed.remaining());
      assertGeneric(() -> refresher.refresh(OTHER_CTX, envelope));
      assertGeneric(() -> refresher.refresh(CTX, tampered));
    }

    @Test
    void a_value_with_no_slot_for_a_key_here_throws_the_single_refusal() {
      var envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
      var stranger = raw(builder().key(C).build());

      assertGeneric(() -> stranger.refresh(CTX, envelope));
    }
  }

  @Nested
  class Outcomes {

    @Test
    void a_current_value_is_unchanged() {
      var bulla = signedLocal();
      var envelope = Ops.seal(bulla, PLAINTEXT, CTX);

      assertThat(raw(bulla).refresh(CTX, envelope)).isEqualTo(new RefreshOutcome.Current<>());
    }

    @Test
    void a_stale_value_is_updated_and_opens_current() {
      var envelope = Ops.seal(signedLocal(), PLAINTEXT, CTX);
      var bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, envelope));

      Opened<byte[]> opened = Ops.open(bulla, env(refreshed), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_value_that_does_not_authenticate_throws_the_single_refusal() {
      var bulla = signedLocal();
      var envelope = Ops.seal(bulla, PLAINTEXT, CTX);
      var refresher = raw(bulla);

      assertGeneric(() -> refresher.refresh(OTHER_CTX, envelope));
    }

    @Test
    void a_tampered_header_throws_the_single_refusal() {
      var bulla = signedLocal();
      var tampered = env(Envelopes.tamperedNonce(Ops.seal(bulla, PLAINTEXT, CTX).bytes()));
      var refresher = raw(bulla);

      assertGeneric(() -> refresher.refresh(CTX, tampered));
    }

    @Test
    void refresh_never_calls_the_codec() {
      record Ref(String id) {}
      var broken =
          Kind.of(
                  "broken",
                  Ref.class,
                  ValueCodec.<String>of(
                      _ -> {
                        throw new AssertionError("encoded");
                      },
                      _ -> {
                        throw new AssertionError("decoded");
                      }))
              .context("id", Ref::id);
      byte[] envelope =
          Ops.seal(builder().key(A).build(), PLAINTEXT, Context.of("purpose", "broken", "id", "1"))
              .bytes();
      var bulla = builder().key(A).key(B).sealKeys("b").build();

      byte[] refreshed = updated(bulla.refresher(broken).refresh(new Ref("1"), env(envelope)));

      assertThat(kids(refreshed)).containsExactly("b-kid");
    }

    @Test
    void refresh_never_reports_to_the_stale_listener() {
      var reads = new AtomicInteger();
      var envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").staleListener(_ -> reads.incrementAndGet()).build();

      updated(raw(bulla).refresh(CTX, envelope));

      assertThat(reads).hasValue(0);
    }

    @Test
    void refresh_on_nulls_is_refused() {
      var bulla = signedLocal();
      var envelope = Ops.seal(bulla, PLAINTEXT, CTX);
      var refresher = raw(bulla);
      RefreshOption[] none = null;

      assertThatThrownBy(() -> refresher.refresh(null, envelope))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refresh(CTX, null))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refresh(CTX, envelope, none))
          .isExactlyInstanceOf(NullPointerException.class);
      assertThatThrownBy(() -> refresher.refresh(CTX, envelope, (RefreshOption) null))
          .isExactlyInstanceOf(NullPointerException.class);
    }

    @Test
    void a_blocked_outcome_refuses_an_empty_remaining_list() {
      List<Remaining> none = List.of();

      assertThatThrownBy(() -> new RefreshOutcome.Blocked<Envelope>(none))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }
  }

  @Nested
  class Writers_the_kind_does_not_accept {

    private final Bulla bulla =
        builder()
            .key(A)
            .key(B)
            .sealKeys("b")
            .signer(writer())
            .verifier(
                ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER))
            .build();

    @Test
    void a_trusted_writer_the_kind_does_not_accept_throws_after_verification() {
      var partner = ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
      var backend = new ScriptedKeyWrapper();
      var envelope =
          Ops.seal(builder().key(A).signer(partner).sealSigner("partner").build(), PLAINTEXT, CTX);
      var watched =
          builder()
              .key(A)
              .key(SCRIPTED)
              .sealKeys("s")
              .keyWrapper(backend)
              .signer(writer())
              .verifier(
                  ConfigFixtures.verifyOnly("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER))
              .build();

      var refresher = watched.refresher(Kind.raw().writtenBy("writer"));

      assertThatThrownBy(() -> refresher.refresh(CTX, envelope))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e ->
                  assertThat(e.provenance())
                      .isEqualTo(new Provenance.Signed("partner", "partner-sid", "ML-DSA-65")));
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void an_unsigned_value_on_a_written_by_kind_throws() {
      var envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);

      var refresher = bulla.refresher(Kind.raw().writtenBy("writer"));

      assertThatThrownBy(() -> refresher.refresh(CTX, envelope))
          .isInstanceOfSatisfying(
              RejectedWriterException.class,
              e -> assertThat(e.provenance()).isEqualTo(new Provenance.Unsigned()));
    }

    @Test
    void
        a_forged_body_under_a_writer_the_kind_does_not_accept_throws_refused_rather_than_rejected() {
      var partner = ConfigFixtures.signer("partner", "partner-sid", "ML-DSA-65", DSA_65_OTHER);
      byte[] genuine =
          Ops.seal(builder().key(A).signer(partner).sealSigner("partner").build(), PLAINTEXT, CTX)
              .bytes();
      var forged = env(Envelopes.flip(genuine, genuine.length - 1));
      var refresher = bulla.refresher(Kind.raw().writtenBy("writer"));

      assertGeneric(() -> refresher.refresh(CTX, forged));
    }

    @Test
    void an_unknown_signer_throws_the_single_refusal() {
      var stranger = ConfigFixtures.signer("stranger", "stranger-sid", "ML-DSA-65", DSA_65_OTHER);
      var envelope =
          Ops.seal(
              builder().key(A).signer(stranger).sealSigner("stranger").build(), PLAINTEXT, CTX);
      var refresher = bulla.refresher(Kind.raw().writtenBy("writer"));

      assertGeneric(() -> refresher.refresh(CTX, envelope));
    }

    @Test
    void an_accepted_writer_is_refreshed() {
      var envelope = Ops.seal(signedLocal(), PLAINTEXT, CTX);

      byte[] refreshed =
          updated(bulla.refresher(Kind.raw().writtenBy("writer")).refresh(CTX, envelope));

      assertThat(kids(refreshed)).containsExactly("b-kid");
    }
  }

  @Nested
  class Rewrap {

    @Test
    void the_header_mac_is_recomputed_for_the_same_context() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      var bulla = builder().key(A).key(B).sealKeys("b").build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(header(refreshed).hdrMac()).isNotEqualTo(header(envelope).hdrMac());
      assertThat(Ops.open(bulla, env(refreshed), CTX).value()).isEqualTo(PLAINTEXT);
      assertOpenFails(bulla, refreshed, OTHER_CTX);
    }

    @Test
    void moves_keys_keeping_data_signature_and_body() {
      byte[] envelope = Ops.seal(signedLocal(), PLAINTEXT, CTX).bytes();
      var bulla = builder().key(A).key(B).sealKeys("b").signer(writer()).build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertDataUntouched(envelope, refreshed);
      assertThat(Ops.open(bulla, env(refreshed), CTX).provenance()).isEqualTo(WRITER);
    }

    @Test
    void writes_a_fresh_slot_per_sealing_key_in_order_then_keeps_foreign_slots() {
      byte[] envelope =
          Ops.seal(builder().key(X).key(A).key(Y).sealKeys("x", "a", "y").build(), PLAINTEXT, CTX)
              .bytes();
      var bulla = builder().key(A).key(C).sealKeys("c", "a").build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      List<Slot> before = header(envelope).slots();
      assertThat(kids(refreshed)).containsExactly("c-kid", "a-kid", "x-kid", "y-kid");
      assertThat(header(refreshed).slots().subList(2, 4))
          .containsExactly(before.getFirst(), before.getLast());
      assertThat(Ops.open(builder().key(X).build(), env(refreshed), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void drop_foreign_slots_drops_them() {
      byte[] envelope =
          Ops.seal(builder().key(X).key(A).sealKeys("x", "a").build(), PLAINTEXT, CTX).bytes();
      var bulla = builder().key(A).key(C).sealKeys("c", "a").build();

      byte[] refreshed =
          updated(raw(bulla).refresh(CTX, env(envelope), RefreshOption.DROP_FOREIGN_SLOTS));

      assertThat(kids(refreshed)).containsExactly("c-kid", "a-kid");
      assertOpenFails(builder().key(X).build(), refreshed, CTX);
    }

    @Test
    void foreign_slots_alone_do_not_make_a_value_stale() {
      var envelope = Ops.seal(builder().key(X).key(A).sealKeys("x", "a").build(), PLAINTEXT, CTX);
      var bulla = builder().key(A).build();

      assertThat(raw(bulla).refresh(CTX, envelope, RefreshOption.DROP_FOREIGN_SLOTS))
          .isEqualTo(new RefreshOutcome.Current<>());
    }

    @Test
    void slots_already_present_for_sealing_keys_are_rewrapped_too() {
      var sealer = builder().key(SCRIPTED).key(B).sealKeys("s", "b");
      byte[] envelope =
          Ops.seal(sealer.keyWrapper(new ScriptedKeyWrapper()).build(), PLAINTEXT, CTX).bytes();
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(SCRIPTED).key(B).key(C).sealKeys("s", "b").keyWrapper(backend);

      byte[] refreshed =
          updated(raw(bulla.build()).refresh(CTX, env(envelope), RefreshOption.ALWAYS_REWRAP));

      assertThat(backend.recoveries()).containsExactly("s");
      assertThat(backend.newKwkCalls()).isEqualTo(1);
      assertThat(kids(refreshed)).containsExactly("s-kid", "b-kid");
      assertThat(header(refreshed).slots().getLast().ek())
          .isNotEqualTo(header(envelope).slots().getLast().ek());
    }

    static Stream<Named<Bulla>> droppingA() {
      return Stream.of(
          named(
              "a decrypt only slot",
              builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build()),
          named(
              "a forbidden slot", builder().key(A).key(B).sealKeys("b").forbidKid("a-kid").build()),
          named(
              "a slot for a configured key no longer sealed with",
              builder().key(A).key(B).sealKeys("b").build()));
    }

    @ParameterizedTest
    @MethodSource("droppingA")
    void drops(Bulla bulla) {
      byte[] envelope =
          Ops.seal(builder().key(A).key(B).sealKeys("a", "b").build(), PLAINTEXT, CTX).bytes();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertThat(Ops.open(bulla, env(refreshed), CTX).staleness()).isEqualTo(CURRENT);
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
      var envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
      var backend = new ScriptedKeyWrapper().failOnSeal(outcome);
      var refresher = raw(builder().key(A).key(SCRIPTED).sealKeys("s").keyWrapper(backend).build());

      assertThatThrownBy(() -> refresher.refresh(CTX, envelope)).isExactlyInstanceOf(expected);
    }

    @Test
    void more_than_eight_slots_is_blocked_by_the_slot_limit_before_any_backend_call() {
      List<KeyConfig> eight =
          IntStream.range(0, 8).mapToObj(i -> ConfigFixtures.local("k" + i)).toList();
      var sealer = builder();
      eight.forEach(sealer::key);
      var full =
          Ops.seal(
              sealer.sealKeys("k0", "k1", "k2", "k3", "k4", "k5", "k6", "k7").build(),
              PLAINTEXT,
              CTX);
      var backend = new ScriptedKeyWrapper();
      var refresher =
          raw(
              builder()
                  .key(eight.getFirst())
                  .key(SCRIPTED)
                  .sealKeys("k0", "s")
                  .keyWrapper(backend)
                  .build());

      assertThat(refresher.refresh(CTX, full))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.SLOT_SET, LIMIT))));
      assertThat(backend.newKwkCalls()).isZero();
      assertThat(kids(updated(refresher.refresh(CTX, full, RefreshOption.DROP_FOREIGN_SLOTS))))
          .containsExactly("k0-kid", "s-kid");
    }

    @Test
    void an_unsigned_value_onto_keys_that_require_signatures_is_blocked() {
      var unsigned = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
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

      assertThat(raw(bulla).refresh(CTX, unsigned))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.SLOT_SET, UNSIGNED))));
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void an_unsigned_value_moves_onto_optional_keys_and_stays_unsigned() {
      var unsigned = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
      var bulla =
          builder().key(A).key(B).sealKeys("b").signer(writer()).sealSigner("writer").build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, unsigned));

      assertThat(header(refreshed).signature()).isEqualTo(new SignatureSection.Absent());
      assertThat(Ops.open(bulla, env(refreshed), CTX).provenance())
          .isEqualTo(new Provenance.Unsigned());
    }

    @Test
    void the_body_is_always_verified_so_a_signature_a_configured_signer_did_not_make_is_refused() {
      var signed = Ops.seal(signedLocal(), PLAINTEXT, CTX);
      var stranger = ConfigFixtures.signer("other", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      var refresher = raw(builder().key(A).key(B).sealKeys("b").signer(stranger).build());

      assertGeneric(() -> refresher.refresh(CTX, signed));
    }

    @Test
    void a_tampered_body_is_refused() {
      byte[] signed = Ops.seal(signedLocal(), PLAINTEXT, CTX).bytes();
      var tampered = env(Envelopes.flip(signed, signed.length - Envelopes.body(signed).length));
      var refresher = raw(builder().key(A).key(B).sealKeys("b").signer(writer()).build());

      assertGeneric(() -> refresher.refresh(CTX, tampered));
    }
  }

  @Nested
  class A_forgery_under_a_key_that_requires_signatures {

    private final KeyConfig intake = kem("intake", "ML-KEM-768-SHA256", KEM_768);
    private final Bulla service =
        builder().key(A).key(intake).sealKeys("a").signer(writer()).build();

    /** Someone who holds only intake's public key and fakes the writer's signature. */
    private Bulla forger() {
      var impostor = ConfigFixtures.signer("writer", "writer-sid", "ML-DSA-65", DSA_65_OTHER);
      return builder()
          .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
          .signer(impostor)
          .sealSigner("writer")
          .build();
    }

    @Test
    void is_never_moved_onto_a_key_that_accepts_unsigned_envelopes() {
      var forged = Ops.seal(forger(), PLAINTEXT, CTX);
      var refresher = raw(service);

      assertGeneric(() -> refresher.refresh(CTX, forged));
    }

    @Test
    void a_genuine_envelope_is_verified_and_moved() {
      var genuine =
          Ops.seal(
              builder()
                  .key(kemWriterOnly("intake", "ML-KEM-768-SHA256", KEM_768))
                  .signer(writer())
                  .sealSigner("writer")
                  .build(),
              PLAINTEXT,
              CTX);

      byte[] refreshed = updated(raw(service).refresh(CTX, genuine));

      assertThat(kids(refreshed)).containsExactly("a-kid");
      assertThat(Ops.open(service, env(refreshed), CTX).provenance()).isEqualTo(WRITER);
    }
  }

  @Nested
  class Reencrypt {

    private final byte[] chacha =
        Ops.seal(
                builder()
                    .key(A)
                    .sealCipher(Ciphers.CHACHA20_POLY1305)
                    .signer(writer())
                    .sealSigner("writer")
                    .build(),
                PLAINTEXT,
                CTX)
            .bytes();

    @Test
    void changes_cipher_data_key_and_body() {
      var bulla = signedLocal();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(chacha)));

      assertThat(header(refreshed).data().enc()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(header(refreshed).data().frameSize()).isEqualTo(65_536);
      assertThat(header(refreshed).data().commit()).isNotEqualTo(header(chacha).data().commit());
      assertThat(header(refreshed).data().noncePrefix())
          .isNotEqualTo(header(chacha).data().noncePrefix());
      assertThat(Envelopes.body(refreshed)).isNotEqualTo(Envelopes.body(chacha));
      Opened<byte[]> opened = Ops.open(bulla, env(refreshed), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void rebuilds_slots_for_the_sealing_keys_only() {
      var bulla =
          builder()
              .key(withState(A, KeyState.DECRYPT_ONLY))
              .key(B)
              .sealKeys("b")
              .signer(writer())
              .build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(chacha)));

      assertThat(kids(refreshed)).containsExactly("b-kid");
      assertThat(Ops.open(bulla, env(refreshed), CTX).staleness()).isEqualTo(CURRENT);
    }

    @Test
    void re_signs_with_the_writers_own_identity_never_the_default_signer() {
      var sealing = ConfigFixtures.signer("sealing", "sealing-sid", "ML-DSA-44", DSA_44);
      var bulla = builder().key(A).signer(writer()).signer(sealing).sealSigner("sealing").build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(chacha)));

      assertThat(sid(refreshed)).isEqualTo("writer-sid");
      assertThat(Ops.open(bulla, env(refreshed), CTX).provenance()).isEqualTo(WRITER);
    }

    @Test
    void an_unsigned_value_stays_unsigned() {
      var unsigned =
          Ops.seal(builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build(), PLAINTEXT, CTX);
      var bulla = signedLocal();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, unsigned));

      assertThat(header(refreshed).signature()).isEqualTo(new SignatureSection.Absent());
      assertThat(header(refreshed).data().enc()).isEqualTo(Ciphers.AES_256_GCM);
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
      var unsigned =
          Ops.seal(builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build(), PLAINTEXT, CTX);
      var backend = new ScriptedKeyWrapper().failOnSeal(outcome);
      var refresher = raw(builder().key(A).key(SCRIPTED).sealKeys("s").keyWrapper(backend).build());

      assertThatThrownBy(() -> refresher.refresh(CTX, unsigned)).isExactlyInstanceOf(expected);
    }

    @Test
    void an_unsigned_value_onto_keys_that_require_signatures_is_blocked_for_each_reason() {
      var unsigned =
          Ops.seal(builder().key(A).sealCipher(Ciphers.CHACHA20_POLY1305).build(), PLAINTEXT, CTX);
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

      assertThat(raw(bulla).refresh(CTX, unsigned))
          .isEqualTo(
              new RefreshOutcome.Blocked<>(
                  List.of(
                      remaining(Reason.CIPHER, UNSIGNED), remaining(Reason.SLOT_SET, UNSIGNED))));
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void foreign_slots_block_it_unless_dropped() {
      var withForeign =
          Ops.seal(
              builder()
                  .key(A)
                  .key(X)
                  .sealKeys("a", "x")
                  .sealCipher(Ciphers.CHACHA20_POLY1305)
                  .build(),
              PLAINTEXT,
              CTX);
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(A).key(SCRIPTED).sealKeys("a", "s").keyWrapper(backend).build();
      var refresher = raw(bulla);

      assertThat(partial(refresher.refresh(CTX, withForeign)).remaining())
          .containsExactly(remaining(Reason.CIPHER, FOREIGN));
      byte[] dropped =
          updated(refresher.refresh(CTX, withForeign, RefreshOption.DROP_FOREIGN_SLOTS));
      assertThat(kids(dropped)).containsExactly("a-kid", "s-kid");
      assertThat(header(dropped).data().enc()).isEqualTo(Ciphers.AES_256_GCM);
    }

    @Test
    void foreign_slots_with_nothing_else_stale_block_it_entirely() {
      var withForeign =
          Ops.seal(
              builder()
                  .key(A)
                  .key(X)
                  .sealKeys("a", "x")
                  .sealCipher(Ciphers.CHACHA20_POLY1305)
                  .build(),
              PLAINTEXT,
              CTX);

      assertThat(raw(builder().key(A).build()).refresh(CTX, withForeign))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.CIPHER, FOREIGN))));
    }

    @Test
    void a_retiring_key_is_rewrapped_off_even_when_the_cipher_change_is_blocked() {
      var envelope =
          Ops.seal(
              builder()
                  .key(A)
                  .key(X)
                  .sealKeys("a", "x")
                  .sealCipher(Ciphers.CHACHA20_POLY1305)
                  .build(),
              PLAINTEXT,
              CTX);
      var bulla = builder().key(withState(A, KeyState.DECRYPT_ONLY)).key(B).sealKeys("b").build();

      var refreshed = partial(raw(bulla).refresh(CTX, envelope));

      assertThat(refreshed.remaining()).containsExactly(remaining(Reason.CIPHER, FOREIGN));
      byte[] bytes = refreshed.replacement().bytes();
      assertThat(kids(bytes)).containsExactly("b-kid", "x-kid");
      assertThat(Ops.open(bulla, env(bytes), CTX).staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER)));
    }

    @Test
    void a_new_data_key_every_time() {
      var bulla = signedLocal();
      var refresher = raw(bulla);

      byte[] once = updated(refresher.refresh(CTX, env(chacha)));
      byte[] twice = updated(refresher.refresh(CTX, env(chacha)));

      assertThat(header(once).data().commit()).isNotEqualTo(header(twice).data().commit());
    }
  }

  @Nested
  class Resign {

    private final byte[] envelope = Ops.seal(signedLocal(), PLAINTEXT, CTX).bytes();

    private Bulla rotated(IdentityKey signingKey) {
      return builder().key(A).signer(rotatedWriter(signingKey)).sealSigner("writer").build();
    }

    @Test
    void rotates_onto_the_identitys_signing_key_keeping_slots_and_frames()
        throws GeneralSecurityException {
      var bulla = rotated(ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER));
      Staleness before = Ops.open(bulla, env(envelope), CTX).staleness();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(before).isEqualTo(new Staleness.Stale(Set.of(Reason.SIGNER)));
      assertOnlySignatureChanged(envelope, refreshed);
      assertThat(sid(refreshed)).isEqualTo("writer-new");
      assertThat(Envelopes.signatureVerifies(refreshed, A, CTX, DSA_65_OTHER.getPublic())).isTrue();
      Opened<byte[]> opened = Ops.open(bulla, env(refreshed), CTX);
      assertThat(opened.value()).isEqualTo(PLAINTEXT);
      assertThat(opened.provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-new", "ML-DSA-65"));
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void rotates_the_signature_algorithm() {
      var bulla = rotated(ConfigFixtures.signingKey("writer-44", "ML-DSA-44", DSA_44));

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(Ops.open(bulla, env(refreshed), CTX).provenance())
          .isEqualTo(new Provenance.Signed("writer", "writer-44", "ML-DSA-44"));
    }

    @Test
    void calls_no_key_service_for_a_new_key() {
      var backend = new ScriptedKeyWrapper();
      var scripted =
          Ops.seal(
              builder()
                  .key(SCRIPTED)
                  .keyWrapper(backend)
                  .signer(writer())
                  .sealSigner("writer")
                  .build(),
              PLAINTEXT,
              CTX);
      var refresher =
          raw(
              builder()
                  .key(SCRIPTED)
                  .keyWrapper(backend)
                  .signer(
                      rotatedWriter(
                          ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER)))
                  .sealSigner("writer")
                  .build());
      int sealCalls = backend.newKwkCalls();

      byte[] refreshed = updated(refresher.refresh(CTX, scripted));

      assertThat(sid(refreshed)).isEqualTo("writer-new");
      assertThat(backend.newKwkCalls()).isEqualTo(sealCalls);
    }

    @Test
    void needs_no_default_signer_when_the_writer_is_a_signer_identity_here() {
      var bulla =
          builder()
              .key(A)
              .signer(
                  rotatedWriter(ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER)))
              .build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(sid(refreshed)).isEqualTo("writer-new");
      assertThat(Ops.open(bulla, env(refreshed), CTX).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void every_re_sign_uses_a_fresh_salt() {
      var refresher =
          raw(rotated(ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER)));

      byte[] once = updated(refresher.refresh(CTX, env(envelope)));
      byte[] twice = updated(refresher.refresh(CTX, env(envelope)));

      assertThat(header(once).signature()).isNotEqualTo(header(twice).signature());
    }

    @Test
    void never_moves_a_value_to_another_identity() {
      var sealing = ConfigFixtures.signer("sealing", "sealing-sid", "ML-DSA-44", DSA_44);
      var bulla =
          builder()
              .key(A)
              .signer(
                  rotatedWriter(ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER)))
              .signer(sealing)
              .sealSigner("sealing")
              .build();

      byte[] refreshed = updated(raw(bulla).refresh(CTX, env(envelope)));

      assertThat(sid(refreshed)).isEqualTo("writer-new");
    }

    @Test
    void reads_the_body_and_refuses_one_the_signature_does_not_cover() {
      var tampered =
          env(Envelopes.withTrailer(envelope, Envelopes.flip(Envelopes.trailer(envelope), 0)));
      var refresher =
          raw(rotated(ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER)));

      assertGeneric(() -> refresher.refresh(CTX, tampered));
    }
  }

  @Nested
  class Context_moves {

    @Test
    void an_unsigned_value_is_moved_keeping_its_slots_and_body() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, OTHER_CTX).bytes();
      var backend = new ScriptedKeyWrapper();
      var bulla = builder().key(A).keyWrapper(backend).build();

      byte[] refreshed = updated(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertThat(header(refreshed).slots()).isEqualTo(header(envelope).slots());
      assertDataUntouched(envelope, refreshed);
      assertThat(Ops.open(bulla, env(refreshed), CTX).value()).isEqualTo(PLAINTEXT);
      assertOpenFails(bulla, refreshed, OTHER_CTX);
      assertThat(backend.newKwkCalls()).isZero();
    }

    @Test
    void foreign_slots_are_kept_and_open_under_the_new_context() {
      byte[] envelope =
          Ops.seal(builder().key(A).key(X).sealKeys("a", "x").build(), PLAINTEXT, OTHER_CTX)
              .bytes();
      var bulla = builder().key(A).build();

      byte[] refreshed = updated(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertThat(header(refreshed).slots()).isEqualTo(header(envelope).slots());
      assertThat(Ops.open(builder().key(X).build(), env(refreshed), CTX).value())
          .isEqualTo(PLAINTEXT);
    }

    @Test
    void an_unsigned_value_stays_unsigned_where_a_default_signer_is_configured() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, OTHER_CTX).bytes();
      var bulla = signedLocal();

      byte[] refreshed = updated(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertThat(Ops.open(bulla, env(refreshed), CTX).provenance())
          .isEqualTo(new Provenance.Unsigned());
    }

    @Test
    void a_signed_value_is_moved_and_re_signed_by_its_own_identity() {
      byte[] envelope = Ops.seal(signedLocal(), PLAINTEXT, OTHER_CTX).bytes();
      var sealing = ConfigFixtures.signer("sealing", "sealing-sid", "ML-DSA-44", DSA_44);
      var bulla = builder().key(A).signer(writer()).signer(sealing).sealSigner("sealing").build();

      byte[] refreshed = updated(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertOnlySignatureChanged(envelope, refreshed);
      assertThat(sid(refreshed)).isEqualTo("writer-sid");
      Opened<byte[]> opened = Ops.open(bulla, env(refreshed), CTX);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void an_unsigned_value_is_moved_even_onto_keys_that_require_signatures() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, OTHER_CTX).bytes();
      var bulla =
          builder()
              .key(A)
              .key(withSignatures(SCRIPTED, SignaturePolicy.REQUIRED))
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper())
              .signer(writer())
              .sealSigner("writer")
              .build();

      var refreshed = partial(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertThat(refreshed.remaining()).containsExactly(remaining(Reason.SLOT_SET, UNSIGNED));
      assertThat(Ops.open(bulla, refreshed.replacement(), CTX).staleness())
          .isEqualTo(new Staleness.Stale(Set.of(Reason.SLOT_SET)));
    }

    @Test
    void one_value_moves_to_another_reference_with_a_raw_kind() {
      Context from = Context.of("purpose", "api-token", "tenant", "acme", "id", "7");
      Context to = Context.of("purpose", "api-token", "tenant", "globex", "id", "7");
      var bulla = signedLocal();
      var envelope = Ops.seal(bulla, PLAINTEXT, from);

      byte[] moved =
          updated(bulla.refresher(Kind.raw().previously(_ -> from)).refresh(to, envelope));

      assertThat(Ops.open(bulla, env(moved), to).value()).isEqualTo(PLAINTEXT);
    }

    @Test
    void a_value_already_under_the_current_context_is_not_moved() {
      var bulla = signedLocal();
      var envelope = Ops.seal(bulla, PLAINTEXT, CTX);

      assertThat(movingFromOther(bulla).refresh(CTX, envelope))
          .isEqualTo(new RefreshOutcome.Current<>());
    }
  }

  /** Review focus 1: a value whose writer this service can't re-sign, under each stale reason. */
  @Nested
  class A_writer_this_service_cannot_re_sign {

    /** A reader with seal settings and a signer identity of its own; the writer is a verifier. */
    private final Bulla reader =
        builder()
            .key(A)
            .key(B)
            .sealKeys("b")
            .verifier(writerVerifier())
            .signer(reader())
            .sealSigner("reader")
            .build();

    private Bulla writerWith(String cipher, String... sealKeys) {
      return builder()
          .key(A)
          .key(B)
          .sealKeys(sealKeys)
          .sealCipher(cipher)
          .signer(writer())
          .sealSigner("writer")
          .build();
    }

    @Test
    void cipher_is_outside_identity() {
      var envelope = Ops.seal(writerWith(Ciphers.CHACHA20_POLY1305, "b"), PLAINTEXT, CTX);

      assertThat(raw(reader).refresh(CTX, envelope))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.CIPHER, OUTSIDE))));
    }

    @Test
    void cipher_with_foreign_slots_is_still_outside_identity_first() {
      var envelope =
          Ops.seal(
              builder()
                  .key(B)
                  .key(X)
                  .sealKeys("b", "x")
                  .sealCipher(Ciphers.CHACHA20_POLY1305)
                  .signer(writer())
                  .sealSigner("writer")
                  .build(),
              PLAINTEXT,
              CTX);

      assertThat(raw(reader).refresh(CTX, envelope))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.CIPHER, OUTSIDE))));
    }

    @Test
    void context_is_outside_identity() {
      var envelope = Ops.seal(writerWith(Ciphers.AES_256_GCM, "b"), PLAINTEXT, OTHER_CTX);

      assertThat(movingFromOther(reader).refresh(CTX, envelope))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.CONTEXT, OUTSIDE))));
    }

    @Test
    void slots_are_rewrapped_and_the_writers_signature_kept() {
      byte[] envelope = Ops.seal(writerWith(Ciphers.AES_256_GCM, "a"), PLAINTEXT, CTX).bytes();

      byte[] refreshed = updated(raw(reader).refresh(CTX, env(envelope)));

      assertDataUntouched(envelope, refreshed);
      assertThat(Ops.open(reader, env(refreshed), CTX).provenance()).isEqualTo(WRITER);
    }

    @Test
    void every_reason_at_once_rewraps_under_the_old_context_and_leaves_the_rest() {
      byte[] envelope =
          Ops.seal(writerWith(Ciphers.CHACHA20_POLY1305, "a"), PLAINTEXT, OTHER_CTX).bytes();

      var refreshed = partial(movingFromOther(reader).refresh(CTX, env(envelope)));

      assertThat(refreshed.remaining())
          .containsExactly(remaining(Reason.CIPHER, OUTSIDE), remaining(Reason.CONTEXT, OUTSIDE));
      byte[] bytes = refreshed.replacement().bytes();
      assertDataUntouched(envelope, bytes);
      assertThat(kids(bytes)).containsExactly("b-kid");
      Opened<byte[]> opened = Ops.open(reader, env(bytes), OTHER_CTX);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(new Staleness.Stale(Set.of(Reason.CIPHER)));
    }

    @Test
    void always_rewrap_never_re_signs_under_another_identity() {
      byte[] envelope = Ops.seal(writerWith(Ciphers.AES_256_GCM, "b"), PLAINTEXT, CTX).bytes();

      byte[] refreshed =
          updated(raw(reader).refresh(CTX, env(envelope), RefreshOption.ALWAYS_REWRAP));

      assertThat(sid(refreshed)).isEqualTo("writer-sid");
      assertDataUntouched(envelope, refreshed);
    }
  }

  @Nested
  class Always_rewrap {

    @Test
    void rewraps_a_current_value_with_each_keys_current_version() {
      var backend = new ScriptedKeyWrapper().versions("v2", "v1");
      var sealer =
          builder()
              .key(SCRIPTED)
              .sealKeys("s")
              .keyWrapper(new ScriptedKeyWrapper().versions("v1", "v1"));
      byte[] envelope = Ops.seal(sealer.build(), PLAINTEXT, CTX).bytes();
      var bulla = builder().key(SCRIPTED).sealKeys("s").keyWrapper(backend).build();
      assertThat(raw(bulla).refresh(CTX, env(envelope))).isEqualTo(new RefreshOutcome.Current<>());

      byte[] refreshed =
          updated(raw(bulla).refresh(CTX, env(envelope), RefreshOption.ALWAYS_REWRAP));

      assertThat(header(refreshed).slots().getFirst().keyVersion()).hasValue("v2");
      assertThat(backend.newKwkCalls()).isEqualTo(1);
      assertDataUntouched(envelope, refreshed);
    }

    @Test
    void a_rewrap_it_cannot_apply_is_reported_like_any_slot_set() {
      // Sealed while s accepted unsigned values; here s requires them, but a opens the value.
      var unsigned =
          Ops.seal(
              builder()
                  .key(A)
                  .key(withSignatures(SCRIPTED, SignaturePolicy.OPTIONAL))
                  .sealKeys("a", "s")
                  .keyWrapper(new ScriptedKeyWrapper())
                  .build(),
              PLAINTEXT,
              CTX);
      var backend = new ScriptedKeyWrapper();
      var bulla =
          builder()
              .key(A)
              .key(withSignatures(SCRIPTED, SignaturePolicy.REQUIRED))
              .sealKeys("a", "s")
              .keyWrapper(backend)
              .signer(writer())
              .sealSigner("writer")
              .build();
      assertThat(raw(bulla).refresh(CTX, unsigned)).isEqualTo(new RefreshOutcome.Current<>());

      assertThat(raw(bulla).refresh(CTX, unsigned, RefreshOption.ALWAYS_REWRAP))
          .isEqualTo(new RefreshOutcome.Blocked<>(List.of(remaining(Reason.SLOT_SET, UNSIGNED))));
      assertThat(backend.newKwkCalls()).isZero();
    }
  }

  @Nested
  class One_unwrap {

    private ScriptedKeyWrapper backend;

    private Bulla counting(BullaBuilder builder) {
      backend = new ScriptedKeyWrapper();
      return builder.keyWrapper(backend).build();
    }

    private byte[] sealedOnScripted(String cipher, Context ctx) {
      return Ops.seal(
              builder()
                  .key(SCRIPTED)
                  .sealKeys("s")
                  .sealCipher(cipher)
                  .keyWrapper(new ScriptedKeyWrapper())
                  .signer(writer())
                  .sealSigner("writer")
                  .build(),
              PLAINTEXT,
              ctx)
          .bytes();
    }

    @Test
    void for_a_rewrap_with_a_move_and_a_re_sign() {
      byte[] envelope = sealedOnScripted(Ciphers.AES_256_GCM, OTHER_CTX);
      var bulla =
          counting(
              builder()
                  .key(SCRIPTED)
                  .key(B)
                  .sealKeys("b")
                  .signer(
                      rotatedWriter(
                          ConfigFixtures.signingKey("writer-new", "ML-DSA-65", DSA_65_OTHER)))
                  .sealSigner("writer"));

      byte[] refreshed = updated(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertThat(backend.recoveries()).containsExactly("s");
      assertThat(sid(refreshed)).isEqualTo("writer-new");
      assertThat(Ops.open(bulla, env(refreshed), CTX).staleness()).isEqualTo(CURRENT);
    }

    @Test
    void for_a_re_encrypt() {
      byte[] envelope = sealedOnScripted(Ciphers.CHACHA20_POLY1305, OTHER_CTX);
      var bulla =
          counting(builder().key(SCRIPTED).sealKeys("s").signer(writer()).sealSigner("writer"));

      byte[] refreshed = updated(movingFromOther(bulla).refresh(CTX, env(envelope)));

      assertThat(backend.recoveries()).containsExactly("s");
      assertThat(Ops.open(bulla, env(refreshed), CTX).staleness()).isEqualTo(CURRENT);
    }

    @Test
    void for_a_value_whose_writer_is_not_accepted() {
      byte[] envelope = sealedOnScripted(Ciphers.AES_256_GCM, CTX);
      var bulla =
          counting(
              builder()
                  .key(SCRIPTED)
                  .sealKeys("s")
                  .signer(writer())
                  .signer(reader())
                  .sealSigner("reader"));

      var refresher = bulla.refresher(Kind.raw().writtenBy("reader"));
      var stored = env(envelope);

      assertThatThrownBy(() -> refresher.refresh(CTX, stored))
          .isInstanceOfSatisfying(
              RejectedWriterException.class, e -> assertThat(e.provenance()).isEqualTo(WRITER));
      assertThat(backend.recoveries()).containsExactly("s");
    }
  }

  @Nested
  class Ml_kem_reader {

    private final KeyConfig oldIntake = kem("intake-old", "ML-KEM-768-SHA256", KEM_768);
    private final KeyConfig newIntake = kem("intake-new", "ML-KEM-1024-SHA256", KEM_1024);

    /** The writer holds only public keys, so it can seal but never open or refresh. */
    private Bulla writerOn(String cipher) {
      return builder()
          .key(kemWriterOnly("intake-old", "ML-KEM-768-SHA256", KEM_768))
          .sealCipher(cipher)
          .signer(writer())
          .sealSigner("writer")
          .build();
    }

    /**
     * The reader holds both private keys and seals with the writer's new key and cipher; it signs
     * as its own identity, which a refresh must never use for the writer's values.
     */
    private final Bulla reader =
        builder()
            .key(withState(oldIntake, KeyState.DECRYPT_ONLY))
            .key(newIntake)
            .sealKeys("intake-new")
            .verifier(writerVerifier())
            .signer(reader())
            .sealSigner("reader")
            .build();

    @Test
    void the_reader_refresher_rewraps_and_keeps_the_writers_signature() {
      byte[] envelope = Ops.seal(writerOn(Ciphers.AES_256_GCM), PLAINTEXT, CTX).bytes();
      var refresher = reader.readerRefresher(Kind.raw().writtenBy("writer"));

      byte[] refreshed = updated(refresher.refresh(CTX, env(envelope)));

      assertThat(kids(refreshed)).containsExactly("intake-new-kid");
      assertDataUntouched(envelope, refreshed);
      Opened<byte[]> opened = Ops.open(reader, env(refreshed), CTX);
      assertThat(opened.provenance()).isEqualTo(WRITER);
      assertThat(opened.staleness()).isEqualTo(CURRENT);
    }

    @Test
    void a_cipher_change_needs_the_writer() {
      byte[] envelope = Ops.seal(writerOn(Ciphers.CHACHA20_POLY1305), PLAINTEXT, CTX).bytes();
      var refresher = reader.readerRefresher(Kind.raw().writtenBy("writer"));

      var refreshed = partial(refresher.refresh(CTX, env(envelope)));

      assertThat(refreshed.remaining()).containsExactly(remaining(Reason.CIPHER, OUTSIDE));
      assertThat(kids(refreshed.replacement().bytes())).containsExactly("intake-new-kid");
    }

    @Test
    void the_plain_refresher_is_refused_for_the_writers_kind() {
      RawKind kind = Kind.raw().writtenBy("writer");

      assertThatThrownBy(() -> reader.refresher(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("readerRefresher");
    }
  }

  @Nested
  class Creating_a_refresher {

    record Ref(String id) {}

    private final Kind<Ref, String> written =
        Kind.ofString("written", Ref.class).context("id", Ref::id).writtenBy("writer");

    @Test
    void is_refused_on_an_open_only_bulla() {
      var openOnly = builder().key(A).openOnly().build();
      RawKind kind = Kind.raw();

      assertThatThrownBy(() -> openOnly.refresher(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("kind 'raw': a refresher cannot be created on an open-only Bulla");
      assertThatThrownBy(() -> openOnly.readerRefresher(kind))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage("kind 'raw': a reader refresher cannot be created on an open-only Bulla");
      assertThatThrownBy(() -> openOnly.refresher(written))
          .isExactlyInstanceOf(ConfigurationException.class);
    }

    @Test
    void is_refused_for_a_kind_written_by_no_signer_here_naming_reader_refresher() {
      var bulla = builder().key(A).verifier(writerVerifier()).build();

      assertThatThrownBy(() -> bulla.refresher(written))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessage(
              "kind 'written' is written by 'writer', none of which is a signer identity of this"
                  + " service, so refreshing would move another writer's values onto this"
                  + " service's sealing keys and cipher; if those are the writer's, create the"
                  + " refresher with readerRefresher");
    }

    @Test
    void a_refused_creation_is_not_registered() {
      var bulla = builder().key(A).verifier(writerVerifier()).build();
      var other = Kind.ofString("written", Ref.class).context("id", Ref::id);

      assertThatThrownBy(() -> bulla.refresher(written))
          .isExactlyInstanceOf(ConfigurationException.class);
      assertThat(bulla.refresher(other)).hasToString("Refresher[written]");
    }

    @Test
    void is_allowed_for_a_kind_written_by_a_signer_here_and_logs_the_seal_policy_at_info() {
      var bulla = builder().key(A).key(B).sealKeys("a", "b").signer(writer()).build();

      try (var log = LogCapture.of(LOGS)) {
        bulla.refresher(written);

        assertThat(log.messages(Level.INFO))
            .containsExactly(
                "kind 'written': refresher moves values onto sealing keys 'a', 'b' and cipher "
                    + Ciphers.AES_256_GCM);
        assertThat(log.messages(Level.WARNING)).isEmpty();
      }
    }

    @Test
    void is_allowed_for_any_trusted_unsigned_and_raw_kinds() {
      var bulla = builder().key(A).verifier(writerVerifier()).build();

      try (var log = LogCapture.of(LOGS)) {
        bulla.refresher(Kind.ofString("any", Ref.class).context("id", Ref::id));
        bulla.refresher(Kind.ofString("none", Ref.class).context("id", Ref::id).unsigned());
        bulla.refresher(Kind.raw());

        assertThat(log.messages(Level.INFO)).hasSize(3);
      }
    }

    @Test
    void an_unconfigured_written_by_name_is_logged() {
      var bulla = builder().key(A).signer(writer()).build();
      var kind =
          Kind.ofString("listed", Ref.class).context("id", Ref::id).writtenBy("writer", "ghost");

      try (var log = LogCapture.of(LOGS)) {
        bulla.refresher(kind);

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'listed'")
            .contains("'ghost'");
      }
    }

    @Test
    void a_reader_refresher_logs_the_seal_policy_and_its_precondition_at_warning() {
      var bulla = builder().key(A).verifier(writerVerifier()).build();

      try (var log = LogCapture.of(LOGS)) {
        bulla.readerRefresher(written);

        assertThat(log.messages(Level.WARNING))
            .containsExactly(
                "kind 'written': reader refresher moves values onto this service's sealing keys"
                    + " 'a' and cipher "
                    + Ciphers.AES_256_GCM
                    + "; these must be the writer's, or refreshing will cut the writer off");
      }
    }

    @Test
    void a_reader_refresher_is_refused_when_no_written_by_identity_is_configured() {
      var bulla = builder().key(A).build();

      assertThatThrownBy(() -> bulla.readerRefresher(written))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("none of which is configured here");
    }

    @Test
    void the_purpose_registry_applies() {
      var bulla = builder().key(A).signer(writer()).build();
      bulla.sealer(written);
      var impostor = Kind.ofString("written", Ref.class).context("id", Ref::id);

      assertThat(bulla.refresher(written)).hasToString("Refresher[written]");
      assertThatThrownBy(() -> bulla.refresher(impostor))
          .isExactlyInstanceOf(ConfigurationException.class)
          .hasMessageContaining("another kind with this purpose");
      assertThatThrownBy(() -> bulla.readerRefresher(impostor))
          .isExactlyInstanceOf(ConfigurationException.class);
    }

    @Test
    void a_kind_with_previous_contexts_warns_once() {
      var bulla = builder().key(A).signer(writer()).build();
      var migrated =
          Kind.ofString("migrated", Ref.class)
              .context("id", Ref::id)
              .previously(ref -> Context.of("id", ref.id()));

      try (var log = LogCapture.of(LOGS)) {
        bulla.refresher(migrated);
        bulla.refresher(migrated);

        assertThat(log.messages(Level.WARNING))
            .singleElement()
            .asString()
            .contains("'migrated'")
            .contains("previous context");
      }
    }
  }
}
