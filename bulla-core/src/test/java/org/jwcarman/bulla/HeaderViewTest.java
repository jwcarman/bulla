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
import java.util.stream.Stream;
import org.assertj.core.api.ThrowableAssert.ThrowingCallable;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.jwcarman.bulla.HeaderView.FieldView;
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
    var signature = new SignatureSection.Present("FUTURE-SIG", "dr-sid", filled(32, 5), 100);
    return new Header(1, data, slots, signature, filled(32, 7));
  }

  private static final HeaderView FOREIGN_VIEW =
      new HeaderView(
          1,
          1,
          "FUTURE-CIPHER-9",
          1_048_576,
          List.of(
              new SlotView(
                  "FUTURE-KEM",
                  "dr-key",
                  Optional.of("v7"),
                  List.of(new FieldView("ct", 1568)),
                  48),
              new SlotView("LOCAL-HKDF-SHA256", "a-kid", Optional.empty(), List.of(), 48)),
          Optional.of(new SignerView("dr-sid", "FUTURE-SIG", 100)));

  @Nested
  class Reading {

    @Test
    void reads_without_keys() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();

      HeaderView view = Envelopes.view(envelope);

      assertThat(view)
          .isEqualTo(
              new HeaderView(
                  1,
                  1,
                  Ciphers.AES_256_GCM,
                  FRAME_SIZE,
                  List.of(
                      new SlotView(
                          ConfigFixtures.LOCAL_ALG,
                          "a-kid",
                          Optional.empty(),
                          List.of(new FieldView("salt", 32)),
                          48)),
                  Optional.empty()));
    }

    @Test
    void reads_a_detached_header() {
      DetachedEnvelope detached = Ops.sealDetached(builder().key(A).build(), PLAINTEXT, CTX);

      HeaderView view = detached.header().header();

      assertThat(view.slots()).extracting(SlotView::kid).containsExactly("a-kid");
      assertThat(view.cipher()).isEqualTo(Ciphers.AES_256_GCM);
    }

    @Test
    void reads_the_bytes_of_a_text_form() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      Envelope decoded = Envelope.fromText(Envelope.fromBytes(envelope).text());

      assertThat(decoded.header()).isEqualTo(Envelopes.view(envelope));
    }

    @Test
    void lists_slots_in_order() {
      var bulla = builder().key(A).key(B).key(C).sealKeys("c", "a", "b").build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

      HeaderView view = Envelopes.view(envelope);

      assertThat(view.slots()).extracting(SlotView::kid).containsExactly("c-kid", "a-kid", "b-kid");
    }

    @Test
    void reports_signer_without_decrypting() {
      var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();
      byte[] envelope = Ops.seal(bulla, PLAINTEXT, CTX).bytes();

      HeaderView view = Envelopes.view(envelope);

      assertThat(view.signer()).contains(new SignerView("writer-sid", "ML-DSA-65", 3327));
    }

    @Test
    void shows_unknown_ciphers_algs_and_signers_with_key_versions() {
      byte[] envelope = Containers.attached(HeaderCodec.encode(foreignHeader()), filled(20, 9));

      assertThat(Envelopes.view(envelope)).isEqualTo(FOREIGN_VIEW);
    }

    @Test
    void shows_a_foreign_detached_header_alike() {
      byte[] header = Containers.detachedHeader(HeaderCodec.encode(foreignHeader()));

      assertThat(Envelopes.view(header)).isEqualTo(FOREIGN_VIEW);
    }

    @Test
    void does_not_touch_the_input() {
      byte[] envelope = Ops.seal(builder().key(A).build(), PLAINTEXT, CTX).bytes();
      byte[] copy = envelope.clone();

      Envelopes.view(envelope);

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
      assertThatThrownBy(() -> Envelopes.view(input))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    /** The attached envelope's container prefix and header end where the detached header does. */
    private static final int HEADER_END = DETACHED_HEADER.length;

    @Test
    void every_truncation_of_a_detached_header_is_refused_generically() {
      for (int length = 0; length < DETACHED_HEADER.length; length++) {
        byte[] prefix = Arrays.copyOf(DETACHED_HEADER, length);
        assertRefused(prefix);
      }
    }

    @Test
    void every_truncation_of_an_attached_envelope_inside_its_header_is_refused_generically() {
      for (int length = 0; length < HEADER_END; length++) {
        byte[] prefix = Arrays.copyOf(ENVELOPE, length);
        assertRefused(prefix);
      }
    }

    @Test
    void truncating_an_attached_body_does_not_change_the_view() {
      for (int length = HEADER_END; length < ENVELOPE.length; length++) {
        byte[] prefix = Arrays.copyOf(ENVELOPE, length);
        assertThat(Envelopes.view(prefix)).isEqualTo(FOREIGN_VIEW);
      }
    }

    @Test
    void every_single_bit_flip_of_a_detached_header_is_read_or_refused_generically() {
      for (int index = 0; index < DETACHED_HEADER.length; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          assertRefusedOrRead(flipped(DETACHED_HEADER, index, bit));
        }
      }
    }

    @Test
    void every_single_bit_flip_of_an_attached_header_is_read_or_refused_generically() {
      for (int index = 0; index < HEADER_END; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          assertRefusedOrRead(flipped(ENVELOPE, index, bit));
        }
      }
    }

    @Test
    void bit_flips_in_an_attached_body_do_not_change_the_view() {
      for (int index = HEADER_END; index < ENVELOPE.length; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          assertThat(Envelopes.view(flipped(ENVELOPE, index, bit))).isEqualTo(FOREIGN_VIEW);
        }
      }
    }

    private static byte[] flipped(byte[] bytes, int index, int bit) {
      byte[] copy = bytes.clone();
      copy[index] ^= (byte) (1 << bit);
      return copy;
    }

    private static void assertRefused(byte[] input) {
      assertThatThrownBy(() -> Envelopes.view(input))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void null_is_refused() {
      assertThatThrownBy(() -> Envelope.fromBytes(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("bytes");
    }
  }

  /** Arbitrary bytes either read or fail with the bare generic exception, never anything else. */
  private static void assertRefusedOrRead(byte[] input) {
    Throwable thrown = catchThrowable(() -> Envelopes.view(input));

    if (thrown != null) {
      assertThat(thrown)
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }
  }

  @Nested
  class Escaping {

    private static final String KID = "a\r\nb\u001B[31m\u0000\u202Ec";
    private static final String SID = "s\r\n\u001B\u0000\u202E";

    private static byte[] hostileEnvelope() {
      var data = new DataSection(1, "ENC\u001B[2J", 4096, filled(7, 1), filled(32, 2));
      var slot =
          new Slot("ALG\r\n", KID, Optional.of("v\\1\uDB40\uDC01"), List.of(), filled(48, 3));
      var signature = new SignatureSection.Present("SIG\u0000", SID, filled(32, 5), 100);
      var header = new Header(1, data, List.of(slot), signature, filled(32, 7));
      return Containers.attached(HeaderCodec.encode(header), new byte[0]);
    }

    @Test
    void to_string_escapes_control_format_and_separator_characters() {
      HeaderView view = Envelopes.view(hostileEnvelope());

      assertThat(view)
          .hasToString(
              "HeaderView[headerVersion=1, dataVersion=1, cipher=ENC\\u001B[2J, frameSize=4096,"
                  + " slots=[SlotView[alg=ALG\\u000D\\u000A,"
                  + " kid=a\\u000D\\u000Ab\\u001B[31m\\u0000\\u202Ec,"
                  + " keyVersion=Optional[v\\\\1\\u{E0001}], fields=[], wrappedKeyLength=48]],"
                  + " signer=Optional[SignerView[sid=s\\u000D\\u000A\\u001B\\u0000\\u202E,"
                  + " sigAlg=SIG\\u0000, encSigLength=100]]]");
    }

    @Test
    void accessors_stay_raw() {
      HeaderView view = Envelopes.view(hostileEnvelope());

      assertThat(view.cipher()).isEqualTo("ENC\u001B[2J");
      assertThat(view.slots().getFirst())
          .extracting(SlotView::alg, SlotView::kid, SlotView::keyVersion)
          .containsExactly("ALG\r\n", KID, Optional.of("v\\1\uDB40\uDC01"));
      assertThat(view.signer())
          .get()
          .extracting(SignerView::sid, SignerView::sigAlg)
          .containsExactly(SID, "SIG\u0000");
    }

    static Stream<Arguments> unprintable() {
      return Stream.of(
          Arguments.of("x\uD800", "x\\uD800"),
          Arguments.of("x\uDC00", "x\\uDC00"),
          Arguments.of("x\u0378", "x\\u0378"),
          Arguments.of("x\uE000", "x\\uE000"),
          Arguments.of("x y", "x\\u0020y"),
          Arguments.of("x\u2028y", "x\\u2028y"),
          Arguments.of("x\uDB80\uDC00", "x\\u{F0000}"));
    }

    @ParameterizedTest(name = "{1}")
    @MethodSource("unprintable")
    void every_unprintable_kind_is_escaped(String raw, String escaped) {
      var slot = new SlotView("A", raw, Optional.empty(), List.of(new FieldView(raw, 2)), 48);

      assertThat(slot)
          .hasToString(
              "SlotView[alg=A, kid="
                  + escaped
                  + ", keyVersion=Optional.empty, fields=[FieldView[name="
                  + escaped
                  + ", length=2]], wrappedKeyLength=48]");
    }

    @Test
    void printable_text_is_shown_as_is() {
      var signer = new SignerView("cl\u00E9=\u00FC-\uD83D\uDE00/1", "ML-DSA-65", 3325);

      assertThat(signer)
          .hasToString(
              "SignerView[sid=cl\u00E9=\u00FC-\uD83D\uDE00/1, sigAlg=ML-DSA-65,"
                  + " encSigLength=3325]");
    }
  }

  @Nested
  class Values {

    @Test
    void slots_are_copied_and_unmodifiable() {
      var slots = new ArrayList<SlotView>();
      slots.add(new SlotView("A", "k", Optional.empty(), List.of(), 48));
      var view = new HeaderView(1, 1, "C", 4096, slots, Optional.empty());
      slots.clear();

      assertThat(view.slots()).hasSize(1);
      var returned = view.slots();
      assertThatThrownBy(returned::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void to_string_shows_identifiers_but_no_slot_contents() {
      byte[] envelope = Containers.attached(HeaderCodec.encode(foreignHeader()), filled(20, 9));

      assertThat(Envelopes.view(envelope))
          .hasToString(
              "HeaderView[headerVersion=1, dataVersion=1, cipher=FUTURE-CIPHER-9,"
                  + " frameSize=1048576, slots=[SlotView[alg=FUTURE-KEM, kid=dr-key,"
                  + " keyVersion=Optional[v7], fields=[FieldView[name=ct, length=1568]],"
                  + " wrappedKeyLength=48], SlotView[alg=LOCAL-HKDF-SHA256, kid=a-kid,"
                  + " keyVersion=Optional.empty, fields=[], wrappedKeyLength=48]],"
                  + " signer=Optional[SignerView[sid=dr-sid, sigAlg=FUTURE-SIG,"
                  + " encSigLength=100]]]");
    }

    @Test
    void equal_views_are_equal() {
      HeaderView copy = foreignCopy();

      assertThat(copy).isEqualTo(FOREIGN_VIEW).hasSameHashCodeAs(FOREIGN_VIEW);
    }

    private static HeaderView foreignCopy() {
      byte[] header = Containers.detachedHeader(HeaderCodec.encode(foreignHeader()));
      return Envelopes.view(header);
    }

    static Stream<Arguments> nullComponents() {
      var slots = List.<SlotView>of();
      Optional<SignerView> noSigner = Optional.empty();
      Optional<String> noVersion = Optional.empty();
      List<FieldView> noFields = List.of();
      return Stream.of(
          nullCase("cipher", () -> new HeaderView(1, 1, null, 4096, slots, noSigner)),
          nullCase("slots", () -> new HeaderView(1, 1, "C", 4096, null, noSigner)),
          nullCase("signer", () -> new HeaderView(1, 1, "C", 4096, slots, null)),
          nullCase("alg", () -> new SlotView(null, "k", noVersion, noFields, 48)),
          nullCase("kid", () -> new SlotView("A", null, noVersion, noFields, 48)),
          nullCase("keyVersion", () -> new SlotView("A", "k", null, noFields, 48)),
          nullCase("fields", () -> new SlotView("A", "k", noVersion, null, 48)),
          nullCase("name", () -> new FieldView(null, 1)),
          nullCase("sid", () -> new SignerView(null, "S", 1)),
          nullCase("sigAlg", () -> new SignerView("s", null, 1)));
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
