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
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.jwcarman.bulla.EngineFixtures.CTX;
import static org.jwcarman.bulla.EngineFixtures.FRAME_SIZE;
import static org.jwcarman.bulla.EngineFixtures.OPEN_FAILURE;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.HeaderView.SignerView;
import org.jwcarman.bulla.HeaderView.SlotView;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.DataSection;
import org.jwcarman.bulla.internal.header.Field;
import org.jwcarman.bulla.internal.header.Header;
import org.jwcarman.bulla.internal.header.HeaderCodec;
import org.jwcarman.bulla.internal.header.SignatureSection;
import org.jwcarman.bulla.internal.header.Slot;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HeaderViewTest {

  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig C = ConfigFixtures.local("c");
  private static final byte[] PLAINTEXT = plaintext(10_000);

  private static byte[] filled(int length, int value) {
    byte[] bytes = new byte[length];
    Arrays.fill(bytes, (byte) value);
    return bytes;
  }

  /**
   * A header no configured Bulla could produce: an unknown cipher, an unknown slot alg with a key
   * version and a large field, and an unknown signature algorithm.
   */
  private static Header foreignHeader() {
    var data = new DataSection(1, "FUTURE-CIPHER-9", 1_048_576, filled(7, 1), filled(32, 2));
    var slots =
        List.of(
            new Slot(
                "FUTURE-KEM",
                "dr-key",
                Optional.of("v7"),
                List.of(new Field("ct", filled(1568, 0x5A))),
                filled(48, 3)),
            new Slot("LOCAL-HKDF-SHA256", "a-kid", Optional.empty(), List.of(), filled(48, 4)));
    var signature =
        new SignatureSection.Present("FUTURE-SIG", "dr-sid", filled(32, 5), filled(100, 6));
    return new Header(1, data, slots, signature, filled(32, 7));
  }

  private static final HeaderView FOREIGN_VIEW =
      new HeaderView(
          1,
          1,
          "FUTURE-CIPHER-9",
          1_048_576,
          List.of(
              new SlotView("FUTURE-KEM", "dr-key", Optional.of("v7")),
              new SlotView("LOCAL-HKDF-SHA256", "a-kid", Optional.empty())),
          Optional.of(new SignerView("dr-sid", "FUTURE-SIG")));

  @Nested
  class Reading {

    @Test
    void reads_without_keys() {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);

      HeaderView view = Envelope.header(envelope);

      assertThat(view)
          .isEqualTo(
              new HeaderView(
                  1,
                  1,
                  Ciphers.AES_256_GCM,
                  FRAME_SIZE,
                  List.of(new SlotView(ConfigFixtures.LOCAL_ALG, "a-kid", Optional.empty())),
                  Optional.empty()));
    }

    @Test
    void reads_a_detached_header() {
      Detached detached = builder().key(A).build().sealDetached(PLAINTEXT, CTX);

      HeaderView view = Envelope.header(detached.header());

      assertThat(view.slots()).extracting(SlotView::kid).containsExactly("a-kid");
      assertThat(view.cipher()).isEqualTo(Ciphers.AES_256_GCM);
    }

    @Test
    void reads_the_bytes_of_a_text_form() {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);
      byte[] decoded = Envelope.fromText(Envelope.toText(envelope));

      assertThat(Envelope.header(decoded)).isEqualTo(Envelope.header(envelope));
    }

    @Test
    void lists_slots_in_order() {
      var bulla = builder().key(A).key(B).key(C).sealKeys("c", "a", "b").build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX);

      HeaderView view = Envelope.header(envelope);

      assertThat(view.slots()).extracting(SlotView::kid).containsExactly("c-kid", "a-kid", "b-kid");
    }

    @Test
    void reports_signer_without_decrypting() {
      var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();
      byte[] envelope = bulla.seal(PLAINTEXT, CTX);

      HeaderView view = Envelope.header(envelope);

      assertThat(view.signer()).contains(new SignerView("writer-sid", "ML-DSA-65"));
    }

    @Test
    void shows_unknown_ciphers_algs_and_signers_with_key_versions() {
      byte[] envelope = Containers.attached(HeaderCodec.encode(foreignHeader()), filled(20, 9));

      assertThat(Envelope.header(envelope)).isEqualTo(FOREIGN_VIEW);
    }

    @Test
    void shows_a_foreign_detached_header_alike() {
      byte[] header = Containers.detachedHeader(HeaderCodec.encode(foreignHeader()));

      assertThat(Envelope.header(header)).isEqualTo(FOREIGN_VIEW);
    }

    @Test
    void does_not_touch_the_input() {
      byte[] envelope = builder().key(A).build().seal(PLAINTEXT, CTX);
      byte[] copy = envelope.clone();

      Envelope.header(envelope);

      assertThat(envelope).isEqualTo(copy);
    }
  }

  @Nested
  class Malformed_input {

    private static final byte[] ENVELOPE =
        Containers.attached(HeaderCodec.encode(foreignHeader()), filled(20, 9));
    private static final byte[] DETACHED_HEADER =
        Containers.detachedHeader(HeaderCodec.encode(foreignHeader()));

    static Stream<Arguments> malformed() {
      return Stream.of(
          Arguments.of("empty input", new byte[0]),
          Arguments.of("bare magic", new byte[] {(byte) 0x89, 0x42, 0x55, 0x4C}),
          Arguments.of("text bytes", "bulla1.AAAA".getBytes(StandardCharsets.UTF_8)),
          Arguments.of("a detached body", Containers.detachedBody(1, filled(40, 1))),
          Arguments.of("a header length past the end", truncated(ENVELOPE, 30)),
          Arguments.of("a detached header with trailing bytes", appended(DETACHED_HEADER)),
          Arguments.of("an unknown header version", flipped(ENVELOPE, 4)),
          Arguments.of("an unknown form", flipped(DETACHED_HEADER, 5)));
    }

    private static byte[] truncated(byte[] bytes, int length) {
      return Arrays.copyOf(bytes, length);
    }

    private static byte[] appended(byte[] bytes) {
      return Arrays.copyOf(bytes, bytes.length + 1);
    }

    private static byte[] flipped(byte[] bytes, int index) {
      byte[] copy = bytes.clone();
      copy[index] ^= 0x40;
      return copy;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("malformed")
    void malformed_input_throws_envelope_open(String label, byte[] input) {
      assertThatThrownBy(() -> Envelope.header(input))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void every_truncation_of_a_detached_header_is_refused_generically() {
      IntStream.range(0, DETACHED_HEADER.length)
          .mapToObj(length -> Arrays.copyOf(DETACHED_HEADER, length))
          .forEach(HeaderViewTest::assertRefusedOrRead);
    }

    @Test
    void every_single_bit_flip_is_read_or_refused_generically() {
      for (int index = 0; index < DETACHED_HEADER.length; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          byte[] copy = DETACHED_HEADER.clone();
          copy[index] ^= (byte) (1 << bit);
          assertRefusedOrRead(copy);
        }
      }
    }

    @Test
    void null_is_refused() {
      assertThatThrownBy(() -> Envelope.header(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("envelopeOrDetachedHeader");
    }
  }

  /** Arbitrary bytes either read or fail with the bare generic exception, never anything else. */
  private static void assertRefusedOrRead(byte[] input) {
    Throwable thrown = catchThrowable(() -> Envelope.header(input));

    if (thrown != null) {
      assertThat(thrown)
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }
  }

  @Nested
  class Values {

    @Test
    void slots_are_copied_and_unmodifiable() {
      var slots = new ArrayList<SlotView>();
      slots.add(new SlotView("A", "k", Optional.empty()));
      var view = new HeaderView(1, 1, "C", 4096, slots, Optional.empty());
      slots.clear();

      assertThat(view.slots()).hasSize(1);
      var returned = view.slots();
      assertThatThrownBy(returned::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void to_string_shows_identifiers_but_no_slot_contents() {
      byte[] envelope = Containers.attached(HeaderCodec.encode(foreignHeader()), filled(20, 9));

      assertThat(Envelope.header(envelope))
          .hasToString(
              "HeaderView[headerVersion=1, dataVersion=1, cipher=FUTURE-CIPHER-9,"
                  + " frameSize=1048576, slots=[SlotView[alg=FUTURE-KEM, kid=dr-key,"
                  + " keyVersion=Optional[v7]], SlotView[alg=LOCAL-HKDF-SHA256, kid=a-kid,"
                  + " keyVersion=Optional.empty]], signer=Optional[SignerView[sid=dr-sid,"
                  + " sigAlg=FUTURE-SIG]]]");
    }

    @Test
    void equal_views_are_equal() {
      HeaderView copy = foreignCopy();

      assertThat(copy).isEqualTo(FOREIGN_VIEW).hasSameHashCodeAs(FOREIGN_VIEW);
    }

    private static HeaderView foreignCopy() {
      byte[] header = Containers.detachedHeader(HeaderCodec.encode(foreignHeader()));
      return Envelope.header(header);
    }

    static Stream<Arguments> nullComponents() {
      var slots = List.<SlotView>of();
      Optional<SignerView> noSigner = Optional.empty();
      Optional<String> noVersion = Optional.empty();
      return Stream.of(
          nullCase("cipher", () -> new HeaderView(1, 1, null, 4096, slots, noSigner)),
          nullCase("slots", () -> new HeaderView(1, 1, "C", 4096, null, noSigner)),
          nullCase("signer", () -> new HeaderView(1, 1, "C", 4096, slots, null)),
          nullCase("alg", () -> new SlotView(null, "k", noVersion)),
          nullCase("kid", () -> new SlotView("A", null, noVersion)),
          nullCase("keyVersion", () -> new SlotView("A", "k", null)),
          nullCase("sid", () -> new SignerView(null, "S")),
          nullCase("sigAlg", () -> new SignerView("s", null)));
    }

    private static Arguments nullCase(String component, ThrowingCallable construction) {
      return Arguments.of(component, construction);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("nullComponents")
    void a_null_component_is_refused(String component, ThrowingCallable construction) {
      assertThatThrownBy(construction)
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage(component);
    }
  }
}
