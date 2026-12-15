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

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.SignatureSection;

/**
 * The tamper suite of spec section 14: every header byte of a signed two-slot envelope, and one
 * named case per tamper class, all failing with the identical bare {@link RefusedException}. The
 * cases are the {@code fail} vectors, built here from live code rather than read from the committed
 * files.
 */
@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TamperTest {

  private static final String OPEN_FAILURE = "envelope could not be opened";

  private static List<VectorFile> openVectors;

  @BeforeAll
  static void build() {
    openVectors = VectorCatalog.openVectors();
  }

  private static VectorFile openVector(String name) {
    return openVectors.stream().filter(v -> v.name().equals(name)).findFirst().orElseThrow();
  }

  private static boolean assertGenericFailure(Bulla bulla, byte[] envelope, Context ctx) {
    return EngineFixtures.assertOpenFails(bulla, envelope, ctx);
  }

  @Nested
  class Every_header_byte {

    private static final String TWO_SLOT = "/vectors/two-slot-local-mlkem768.vec";

    /** The committed two-slot vector, exactly as published. */
    private static VectorFile committedTwoSlot() {
      try (InputStream in = TamperTest.class.getResourceAsStream(TWO_SLOT)) {
        if (in == null) {
          throw new IllegalStateException(TWO_SLOT + " is not on the test classpath");
        }
        return VectorFile.parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
      } catch (IOException e) {
        throw new UncheckedIOException(e);
      }
    }

    @ParameterizedTest(name = "xor 0x{0}")
    @ValueSource(strings = {"ff", "01"})
    void changing_any_byte_before_the_body_of_the_committed_two_slot_vector_fails_generically(
        String mask) {
      VectorFile twoSlot = committedTwoSlot();
      Bulla bulla = Vectors.opener(twoSlot);
      Context ctx = Vectors.context(twoSlot);
      byte[] envelope = twoSlot.hex("envelope");
      int bodyOffset = Containers.parse(envelope).bodyOffset();
      byte xor = (byte) Integer.parseInt(mask, 16);

      int reachedOpen = 0;
      for (int i = 0; i < bodyOffset; i++) {
        byte[] tampered = envelope.clone();
        tampered[i] ^= xor;
        if (assertGenericFailure(bulla, tampered, ctx)) {
          reachedOpen++;
        }
      }
      // the loop must not shrink to parse-only refusals: most header bytes still parse
      assertThat(reachedOpen).isGreaterThan(bodyOffset / 2);
      assertThat(Ops.open(bulla, Envelope.fromBytes(envelope), ctx).value())
          .isEqualTo(twoSlot.hex("plaintext"));
    }

    @Test
    void the_envelope_it_tampers_with_is_signed_and_has_two_slots() {
      Header header = Envelopes.header(committedTwoSlot().hex("envelope"));

      assertThat(header.slots()).hasSize(2);
      assertThat(header.signature()).isInstanceOf(SignatureSection.Present.class);
    }
  }

  @Nested
  class Each_tamper_class {

    static Stream<VectorFile> tamperClasses() {
      return new Tampers(VectorCatalog.openVectors()).all().stream();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("tamperClasses")
    void fails_with_the_bare_generic_exception(VectorFile vector) {
      assertThatThrownBy(() -> Vectors.open(vector))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void every_class_of_spec_section_14_has_a_case() {
      var names = tamperClasses().map(VectorFile::name).toList();

      assertThat(names)
          .containsExactly(
              "tamper-header-frame-size",
              "tamper-header-nonce-prefix",
              "tamper-header-kid",
              "tamper-header-field",
              "tamper-header-present",
              "tamper-frame-reorder",
              "tamper-frame-drop",
              "tamper-frame-duplicate",
              "tamper-frame-truncate",
              "tamper-frame-bit-flip",
              "tamper-frame-trailing-bytes",
              "tamper-frame-zero-frames",
              "tamper-frame-short-tail",
              "tamper-frame-empty-final-after-frame-0",
              "tamper-wrong-context",
              "tamper-detached-splice",
              "tamper-detached-body-data-version",
              "tamper-text-form-padding",
              "tamper-text-form-trailing-bits",
              "tamper-unconfigured-kid",
              "tamper-forbidden-key",
              "tamper-forbidden-alg",
              "tamper-forbidden-cipher",
              "tamper-forbidden-signer",
              "tamper-unsigned-under-required",
              "tamper-signature-stripped",
              "tamper-signature-added",
              "tamper-signature-swapped",
              "tamper-signature-other-deployment",
              "tamper-edited-sig-alg",
              "tamper-edited-sid",
              "tamper-edited-sid-configured",
              "tamper-enc-sig-length",
              "tamper-trailer-swapped",
              "tamper-trailer-bit-flip",
              "tamper-trailer-dropped",
              "tamper-trailer-truncate",
              "tamper-trailer-extended",
              "tamper-trailer-sig-length-too-long",
              "tamper-trailer-nonzero-padding",
              "tamper-reader-new-body",
              "tamper-reader-tag-preserving",
              "tamper-edited-key-version",
              "tamper-slot-added",
              "tamper-slot-removed",
              "tamper-slot-reordered",
              "tamper-slot-count-zero",
              "tamper-garbage-slot-configured-key",
              "tamper-slot-from-other-envelope",
              "tamper-slot-duplicated",
              "tamper-slot-count-nine",
              "tamper-commitment-two-headers-one-body",
              "tamper-local-salt-33-bytes",
              "tamper-fields-unsorted",
              "tamper-fields-duplicate",
              "tamper-fields-unknown");
    }
  }

  /**
   * Controls for the reader forgeries: each one, with nothing changed, opens. So the forged cases
   * fail only because of what they change.
   */
  @Nested
  class The_forgeries_are_otherwise_valid {

    @Test
    void the_forger_reproduces_an_envelope_that_opens_when_it_changes_nothing() {
      VectorFile unsigned = openVector("aes256gcm-local-unsigned-attached");
      byte[] envelope = unsigned.hex("envelope");
      Header h = Envelopes.header(envelope);

      byte[] forged =
          new Tampers.Forger(unsigned)
              .forge(envelope, h.data(), h.slots().getFirst().fields(), Envelopes.body(envelope));

      assertThat(
              Ops.open(
                      Vectors.opener(unsigned),
                      Envelope.fromBytes(forged),
                      Vectors.context(unsigned))
                  .value())
          .isEqualTo(unsigned.hex("plaintext"));
    }

    @Test
    void eight_forged_slots_with_distinct_kids_open() {
      VectorFile unsigned = openVector("aes256gcm-local-unsigned-attached");
      byte[] envelope = unsigned.hex("envelope");
      Header h = Envelopes.header(envelope);
      var forger = new Tampers.Forger(unsigned);
      var drafts = Tampers.slotDrafts(forger, h.slots().getFirst().fields(), 8);

      byte[] forged = forger.forgeSlots(envelope, h.data(), drafts, Envelopes.body(envelope));

      assertThat(Envelopes.header(forged).slots()).hasSize(8);
      assertThat(
              Ops.open(
                      Vectors.opener(unsigned),
                      Envelope.fromBytes(forged),
                      Vectors.context(unsigned))
                  .value())
          .isEqualTo(unsigned.hex("plaintext"));
    }

    @Test
    void the_reframer_reproduces_the_original_frames() {
      VectorFile exact = openVector("exact-multiple-of-frame-size");

      assertThat(Tampers.reframe(exact, false)).isEqualTo(Envelopes.body(exact.hex("envelope")));
    }
  }

  /** Controls for the configuration cases: undoing the one change makes each vector open. */
  @Nested
  class The_configuration_cases_fail_only_because_of_their_change {

    static Stream<Arguments> undone() {
      return Stream.of(
          undo("tamper-wrong-context", v -> v.replaceHex("context", VectorCatalog.CTX.encoded())),
          undo("tamper-unconfigured-kid", v -> v.replace("key.1.kid", "local-kid")),
          undo("tamper-forbidden-key", v -> v.remove("forbid.kids")),
          undo("tamper-forbidden-alg", v -> v.remove("forbid.algs")),
          undo("tamper-forbidden-cipher", v -> v.remove("forbid.ciphers")),
          undo("tamper-forbidden-signer", v -> v.remove("forbid.sids")),
          undo("tamper-unsigned-under-required", v -> v.replace("key.1.signatures", "optional")),
          undo("tamper-signature-other-deployment", v -> v.replace("deployment", "other")));
    }

    private static Arguments undo(String name, UnaryOperator<VectorFile> change) {
      return Arguments.of(name, change);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("undone")
    void undoing_the_change_opens(String name, UnaryOperator<VectorFile> undo) {
      VectorFile tampered =
          new Tampers(openVectors)
              .all().stream().filter(v -> v.name().equals(name)).findFirst().orElseThrow();
      VectorFile vector = undo.apply(tampered.copy());

      assertThat(Vectors.open(vector).value()).isEqualTo(vector.hex("plaintext"));
    }
  }
}
