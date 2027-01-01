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
import static org.jwcarman.bulla.EngineFixtures.assertParseRefusal;
import static org.jwcarman.bulla.EngineFixtures.builder;
import static org.jwcarman.bulla.EngineFixtures.plaintext;
import static org.jwcarman.bulla.EngineFixtures.writer;
import static org.jwcarman.bulla.HeaderFixtures.filled;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HexFormat;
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
import org.jwcarman.bulla.Header.Field;
import org.jwcarman.bulla.Header.Signer;
import org.jwcarman.bulla.Header.Slot;
import org.jwcarman.bulla.config.Ciphers;
import org.jwcarman.bulla.config.KeyConfig;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.header.Containers;
import org.jwcarman.bulla.internal.header.Form;
import org.jwcarman.bulla.internal.header.HeaderCodec;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HeaderTest {

  private static final KeyConfig A = ConfigFixtures.local("a");
  private static final KeyConfig B = ConfigFixtures.local("b");
  private static final KeyConfig C = ConfigFixtures.local("c");
  private static final byte[] PLAINTEXT = plaintext(10_000);

  private static Envelope sealed() {
    return Ops.seal(builder().key(A).build(), PLAINTEXT, CTX);
  }

  private static Envelope sealedAndSigned() {
    var bulla = builder().key(A).signer(writer()).sealSigner("writer").build();
    return Ops.seal(bulla, PLAINTEXT, CTX);
  }

  /** The header of an attached envelope or a stored header, from its bytes. */
  private static Header view(byte[] bytes) {
    return Containers.parse(bytes).form() == Form.DETACHED_HEADER
        ? Header.fromBytes(bytes)
        : Envelope.fromBytes(bytes).header();
  }

  private static byte[] foreignHeader() {
    return Containers.detachedHeader(HeaderFixtures.foreign());
  }

  private static byte[] foreignEnvelope() {
    return Containers.attached(HeaderFixtures.foreign(), filled(20, 9));
  }

  private static final Header FOREIGN = Header.fromBytes(foreignHeader());

  @Nested
  class Round_trips {

    @Test
    void round_trips_through_bytes_and_text() {
      Header h = sealed().header();

      assertThat(Header.fromBytes(h.bytes())).isEqualTo(h).hasSameHashCodeAs(h);
      assertThat(Header.fromText(h.text())).isEqualTo(h);
      assertThat(h.text()).startsWith("bulla1.");
    }

    @Test
    void bytes_are_the_stored_header_container() {
      Envelope env = sealed();

      assertThat(env.header().bytes())
          .isEqualTo(Containers.detachedHeader(Containers.parse(env.bytes()).headerBytes()));
    }

    @Test
    void bytes_are_copied_in_and_out() {
      byte[] original = sealed().header().bytes();
      byte[] input = original.clone();

      Header header = Header.fromBytes(input);
      input[10] ^= 1;
      byte[] out = header.bytes();
      out[10] ^= 1;

      assertThat(header.bytes()).isEqualTo(original);
    }

    @Test
    void different_headers_are_not_equal() {
      assertThat(sealed().header()).isNotEqualTo(sealed().header());
    }

    @Test
    void a_header_never_equals_its_bytes_or_its_text() {
      Header header = sealed().header();

      assertThat(header).isNotEqualTo(header.bytes()).isNotEqualTo(header.text());
    }
  }

  @Nested
  class Reading {

    @Test
    void reads_without_keys() {
      Header header = sealed().header();

      assertThat(header.headerVersion()).isEqualTo(1);
      assertThat(header.dataVersion()).isEqualTo(1);
      assertThat(header.cipher()).isEqualTo(Ciphers.AES_256_GCM);
      assertThat(header.frameSize()).isEqualTo(FRAME_SIZE);
      assertThat(header.slots())
          .containsExactly(
              new Slot(
                  ConfigFixtures.LOCAL_ALG,
                  "a-kid",
                  Optional.empty(),
                  List.of(new Field("salt", 32)),
                  48));
      assertThat(header.signer()).isEmpty();
    }

    @Test
    void reads_a_stored_header() {
      Header header = Ops.sealBody(builder().key(A).build(), PLAINTEXT, CTX).header();

      assertThat(header.slots()).extracting(Slot::kid).containsExactly("a-kid");
      assertThat(header.cipher()).isEqualTo(Ciphers.AES_256_GCM);
    }

    @Test
    void lists_slots_in_order() {
      var bulla = builder().key(A).key(B).key(C).sealKeys("c", "a", "b").build();

      Header header = Ops.seal(bulla, PLAINTEXT, CTX).header();

      assertThat(header.slots()).extracting(Slot::kid).containsExactly("c-kid", "a-kid", "b-kid");
    }

    @Test
    void reports_signer_without_decrypting() {
      Header header = sealedAndSigned().header();

      assertThat(header.signer()).contains(new Signer("writer-sid", "ML-DSA-65", 3327));
    }

    @Test
    void shows_unknown_ciphers_algs_and_signers_with_key_versions() {
      Header header = view(foreignEnvelope());

      assertThat(header.cipher()).isEqualTo("FUTURE-CIPHER-9");
      assertThat(header.frameSize()).isEqualTo(1_048_576);
      assertThat(header.slots())
          .containsExactly(
              new Slot(
                  "FUTURE-KEM", "dr-key", Optional.of("v7"), List.of(new Field("ct", 1568)), 48),
              new Slot("LOCAL-HKDF-SHA256", "a-kid", Optional.empty(), List.of(), 48));
      assertThat(header.signer()).contains(new Signer("dr-sid", "FUTURE-SIG", 100));
    }

    @Test
    void shows_a_foreign_stored_header_and_envelope_alike() {
      assertThat(view(foreignEnvelope()).slots()).isEqualTo(FOREIGN.slots());
      assertThat(view(foreignEnvelope()).bytes()).isEqualTo(FOREIGN.bytes());
    }

    @Test
    void reads_the_bytes_of_a_text_form() {
      Envelope envelope = sealed();
      Envelope decoded = Envelope.fromText(envelope.text());

      assertThat(decoded.header()).isEqualTo(envelope.header());
    }

    @Test
    void does_not_touch_the_input() {
      byte[] envelope = sealed().bytes();
      byte[] copy = envelope.clone();

      view(envelope);

      assertThat(envelope).isEqualTo(copy);
    }
  }

  @Nested
  class The_data_section {

    private static final String SHA_384_CIPHER = Ciphers.AES_256_GCM_SHA384;

    @Test
    void is_the_start_of_the_header_as_the_format_lays_it_out() {
      byte[] expected =
          ByteBuffer.allocate(1 + 1 + 15 + 4 + 7 + 1 + 32)
              .put((byte) 1)
              .put((byte) 15)
              .put("FUTURE-CIPHER-9".getBytes(StandardCharsets.US_ASCII))
              .putInt(1_048_576)
              .put(filled(7, 1))
              .put((byte) 32)
              .put(filled(32, 2))
              .array();

      assertThat(FOREIGN.dataSection()).isEqualTo(expected);
      assertThat(HeaderFixtures.foreign()).startsWith(expected);
    }

    @Test
    void is_a_copy() {
      byte[] first = FOREIGN.dataSection();
      byte[] original = first.clone();
      first[0] ^= 1;

      assertThat(FOREIGN.dataSection()).isEqualTo(original);
    }

    @Test
    void stays_the_same_when_the_header_is_rewrapped() {
      Header before = sealed().header();
      var rotated = builder().key(B).key(A).sealKeys("b").build();

      Header after = Ops.replaced(rotated.refresher(Kind.raw()).refreshHeader(CTX, before));

      assertThat(after).isNotEqualTo(before);
      assertThat(after.dataSection()).isEqualTo(before.dataSection());
    }

    @Test
    void changes_when_the_value_is_encrypted_again() {
      Envelope before = sealed();
      var stronger = builder().key(A).sealCipher(SHA_384_CIPHER).build();

      Envelope after = Ops.replaced(stronger.refresher(Kind.raw()).refresh(CTX, before));

      assertThat(after.header().dataSection()).isNotEqualTo(before.header().dataSection());
      assertThat(after.body()).isNotEqualTo(before.body());
    }

    @Test
    void differs_between_values() {
      assertThat(sealed().header().dataSection()).isNotEqualTo(sealed().header().dataSection());
    }
  }

  @Nested
  class Signed {

    @Test
    void an_unsigned_header_is_not_signed_and_has_no_sid() {
      Header header = sealed().header();

      assertThat(header.signed()).isFalse();
      assertThat(header.sid()).isEmpty();
    }

    @Test
    void a_signed_header_is_signed_and_has_the_signers_sid() {
      Header header = sealedAndSigned().header();

      assertThat(header.signed()).isTrue();
      assertThat(header.sid()).contains("writer-sid");
    }
  }

  @Nested
  class From_bytes {

    @Test
    void refuses_a_body_with_a_message_naming_the_part() {
      byte[] body = sealed().body().bytes();

      assertThatThrownBy(() -> Header.fromBytes(body))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("body");
    }

    @Test
    void refuses_a_whole_envelope_with_a_message_naming_the_part() {
      byte[] envelope = sealed().bytes();

      assertThatThrownBy(() -> Header.fromBytes(envelope))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("envelope");
    }

    @Test
    void refuses_text_of_a_body() {
      String text = sealed().body().text();

      assertThatThrownBy(() -> Header.fromText(text))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("body");
    }

    @Test
    void null_is_a_null_pointer_exception() {
      assertThatThrownBy(() -> Header.fromBytes(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("bytes");
      assertThatThrownBy(() -> Header.fromText(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("text");
      assertThatThrownBy(() -> Header.fromStream(null))
          .isExactlyInstanceOf(NullPointerException.class)
          .hasMessage("in");
    }
  }

  @Nested
  class From_stream {

    @Test
    void reads_the_header_off_a_whole_envelope_stream_and_stops_at_the_body() throws IOException {
      Envelope env = sealed();
      var in = new ByteArrayInputStream(env.bytes());

      Header h = Header.fromStream(in);

      assertThat(h).isEqualTo(env.header());
      assertThat(h.followedByBody()).isTrue();
      assertThat(in.readAllBytes()).isEqualTo(Envelopes.body(env.bytes()));
    }

    @Test
    void reads_a_stored_header_off_a_stream() throws IOException {
      Header h = sealed().header();

      Header read = Header.fromStream(new ByteArrayInputStream(h.bytes()));

      assertThat(read).isEqualTo(h);
      assertThat(read.followedByBody()).isFalse();
    }

    @Test
    void a_stored_header_is_read_without_reading_past_it() throws IOException {
      Header h = sealed().header();
      byte[] stored = h.bytes();
      var in = new ByteArrayInputStream(Arrays.copyOf(stored, stored.length + 5));

      Header.fromStream(in);

      assertThat(in.available()).isEqualTo(5);
    }

    @Test
    void a_header_taken_from_an_envelope_does_not_say_a_body_follows() {
      assertThat(sealed().header().followedByBody()).isFalse();
    }

    @Test
    void refuses_a_body_on_the_stream_with_a_message_naming_the_part() {
      var in = new ByteArrayInputStream(sealed().body().bytes());

      assertThatThrownBy(() -> Header.fromStream(in))
          .isInstanceOf(RefusedException.class)
          .hasMessageContaining("body");
    }

    @Test
    void reads_a_stream_that_returns_one_byte_per_read() throws IOException {
      Envelope env = sealed();
      var in = new OneByteInputStream(env.bytes());

      Header h = Header.fromStream(in);

      assertThat(h).isEqualTo(env.header());
      assertThat(h.followedByBody()).isTrue();
      assertThat(in.readAllBytes()).isEqualTo(Envelopes.body(env.bytes()));
    }

    @Test
    void refuses_a_header_over_512_kib_without_reading_it() {
      int tooLong = HeaderCodec.MAX_HEADER_BYTES + 1;
      byte[] oversized = Containers.attached(new byte[tooLong], new byte[0]);
      var in = new ByteArrayInputStream(oversized);

      assertThatThrownBy(() -> Header.fromStream(in)).isExactlyInstanceOf(RefusedException.class);
      assertThat(in.available()).isEqualTo(tooLong);
    }

    @Test
    void refuses_a_truncated_header() {
      byte[] envelope = sealed().bytes();
      var in = new ByteArrayInputStream(Arrays.copyOf(envelope, 30));

      assertThatThrownBy(() -> Header.fromStream(in)).isInstanceOf(RefusedException.class);
    }

    @Test
    void passes_an_io_failure_through_untouched() {
      var failure = new IOException("disk gone");
      var in =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw failure;
            }
          };

      assertThatThrownBy(() -> Header.fromStream(in)).isSameAs(failure);
    }

    @Test
    void does_not_close_the_stream() throws IOException {
      var closed = new boolean[1];
      var in =
          new ByteArrayInputStream(sealed().bytes()) {
            @Override
            public void close() {
              closed[0] = true;
            }
          };

      Header.fromStream(in);

      assertThat(closed[0]).isFalse();
    }
  }

  @Nested
  class Malformed_input {

    static Stream<Arguments> malformed() {
      byte[] envelope = foreignEnvelope();
      byte[] header = foreignHeader();
      return Stream.of(
          Arguments.of("empty input", new byte[0]),
          Arguments.of("bare magic", new byte[] {(byte) 0x89, 0x42, 0x55, 0x4C}),
          Arguments.of("text bytes", "bulla1.AAAA".getBytes(StandardCharsets.UTF_8)),
          Arguments.of("a header length past the end", Arrays.copyOf(envelope, 30)),
          Arguments.of(
              "a stored header with trailing bytes", Arrays.copyOf(header, header.length + 1)),
          Arguments.of("an unknown header version", flipped(envelope, 4)),
          Arguments.of("an unknown form", flipped(header, 5)));
    }

    private static byte[] flipped(byte[] bytes, int index) {
      byte[] copy = bytes.clone();
      copy[index] ^= 0x40;
      return copy;
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("malformed")
    void malformed_input_is_refused(String label, byte[] input) {
      assertThatThrownBy(() -> view(input))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    @Test
    void every_truncation_of_a_stored_header_is_refused_generically() {
      byte[] header = foreignHeader();
      for (int length = 0; length < header.length; length++) {
        assertRefused(Arrays.copyOf(header, length));
      }
    }

    @Test
    void every_truncation_of_an_envelope_inside_its_header_is_refused_generically() {
      for (int length = 0; length < foreignHeader().length; length++) {
        assertRefused(Arrays.copyOf(foreignEnvelope(), length));
      }
    }

    @Test
    void truncating_an_envelope_body_does_not_change_the_header() {
      byte[] envelope = foreignEnvelope();
      for (int length = foreignHeader().length; length < envelope.length; length++) {
        assertThat(view(Arrays.copyOf(envelope, length))).isEqualTo(FOREIGN);
      }
    }

    @Test
    void every_single_bit_flip_of_a_stored_header_is_read_or_refused_generically() {
      byte[] header = foreignHeader();
      for (int index = 0; index < header.length; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          assertRefusedOrRead(flipped(header, index, bit));
        }
      }
    }

    @Test
    void every_single_bit_flip_of_an_envelope_header_is_read_or_refused() {
      byte[] envelope = foreignEnvelope();
      for (int index = 0; index < foreignHeader().length; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          assertRefusedOrRead(flipped(envelope, index, bit));
        }
      }
    }

    @Test
    void bit_flips_in_an_envelope_body_do_not_change_the_header() {
      byte[] envelope = foreignEnvelope();
      for (int index = foreignHeader().length; index < envelope.length; index++) {
        for (int bit = 0; bit < Byte.SIZE; bit++) {
          assertThat(view(flipped(envelope, index, bit))).isEqualTo(FOREIGN);
        }
      }
    }

    private static byte[] flipped(byte[] bytes, int index, int bit) {
      byte[] copy = bytes.clone();
      copy[index] ^= (byte) (1 << bit);
      return copy;
    }

    private static void assertRefused(byte[] input) {
      assertThatThrownBy(() -> view(input))
          .isExactlyInstanceOf(RefusedException.class)
          .hasMessage(OPEN_FAILURE)
          .hasNoCause();
    }

    /** Arbitrary bytes either read or fail with the bare generic exception, never anything else. */
    private static void assertRefusedOrRead(byte[] input) {
      Throwable thrown = catchThrowable(() -> view(input));

      if (thrown != null) {
        assertParseRefusal(thrown);
      }
    }
  }

  @Nested
  class Escaping {

    private static Header hostile() {
      return view(Containers.attached(HeaderFixtures.hostile(), new byte[0]));
    }

    @Test
    void to_string_escapes_the_cipher_and_shows_no_more() {
      assertThat(hostile()).hasToString("Header[cipher=ENC\\u001B[2J, slots=1, signed=true]");
    }

    @Test
    void the_slot_and_signer_escape_control_format_and_separator_characters() {
      Header header = hostile();

      assertThat(header.slots().getFirst())
          .hasToString(
              "Slot[alg=ALG\\u000D\\u000A,"
                  + " kid=a\\u000D\\u000Ab\\u001B[31m\\u0000\\u202Ec,"
                  + " keyVersion=Optional[v\\\\1\\u{E0001}], fields=[], wrappedKeyLength=48]");
      assertThat(header.signer())
          .get()
          .hasToString(
              "Signer[sid=s\\u000D\\u000A\\u001B\\u0000\\u202E,"
                  + " sigAlg=SIG\\u0000, encSigLength=100]");
    }

    @Test
    void accessors_stay_raw() {
      Header header = hostile();

      assertThat(header.cipher()).isEqualTo("ENC\u001B[2J");
      assertThat(header.slots().getFirst())
          .extracting(Slot::alg, Slot::kid, Slot::keyVersion)
          .containsExactly("ALG\r\n", HeaderFixtures.KID, Optional.of("v\\1\uDB40\uDC01"));
      assertThat(header.signer())
          .get()
          .extracting(Signer::sid, Signer::sigAlg)
          .containsExactly(HeaderFixtures.SID, "SIG\u0000");
      assertThat(header.sid()).contains(HeaderFixtures.SID);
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
      var slot = new Slot("A", raw, Optional.empty(), List.of(new Field(raw, 2)), 48);

      assertThat(slot)
          .hasToString(
              "Slot[alg=A, kid="
                  + escaped
                  + ", keyVersion=Optional.empty, fields=[Field[name="
                  + escaped
                  + ", length=2]], wrappedKeyLength=48]");
    }

    @Test
    void printable_text_is_shown_as_is() {
      var signer = new Signer("cl\u00E9=\u00FC-\uD83D\uDE00/1", "ML-DSA-65", 3325);

      assertThat(signer)
          .hasToString(
              "Signer[sid=cl\u00E9=\u00FC-\uD83D\uDE00/1, sigAlg=ML-DSA-65, encSigLength=3325]");
    }
  }

  @Nested
  class Values {

    @Test
    void slots_are_unmodifiable() {
      var returned = sealed().header().slots();

      assertThatThrownBy(returned::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void slot_fields_are_copied_and_unmodifiable() {
      var fields = new ArrayList<Field>();
      fields.add(new Field("f", 1));
      var slot = new Slot("A", "k", Optional.empty(), fields, 48);
      fields.clear();

      assertThat(slot.fields()).hasSize(1);
      var returned = slot.fields();
      assertThatThrownBy(returned::clear).isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void to_string_never_prints_bytes() {
      Header header = sealedAndSigned().header();
      byte[] bytes = header.bytes();

      String text = header.toString();

      assertThat(text)
          .isEqualTo("Header[cipher=" + Ciphers.AES_256_GCM + ", slots=1, signed=true]")
          .doesNotContain(Base64.getUrlEncoder().withoutPadding().encodeToString(bytes))
          .doesNotContain(Base64.getEncoder().encodeToString(bytes))
          .doesNotContain(HexFormat.of().formatHex(bytes))
          .doesNotContain(header.text());
    }

    @Test
    void slot_to_string_shows_identifiers_but_no_slot_contents() {
      assertThat(FOREIGN.slots().getFirst())
          .hasToString(
              "Slot[alg=FUTURE-KEM, kid=dr-key, keyVersion=Optional[v7],"
                  + " fields=[Field[name=ct, length=1568]], wrappedKeyLength=48]");
    }

    static Stream<Arguments> nullComponents() {
      Optional<String> noVersion = Optional.empty();
      List<Field> noFields = List.of();
      return Stream.of(
          nullCase("alg", () -> new Slot(null, "k", noVersion, noFields, 48)),
          nullCase("kid", () -> new Slot("A", null, noVersion, noFields, 48)),
          nullCase("keyVersion", () -> new Slot("A", "k", null, noFields, 48)),
          nullCase("fields", () -> new Slot("A", "k", noVersion, null, 48)),
          nullCase("name", () -> new Field(null, 1)),
          nullCase("sid", () -> new Signer(null, "S", 1)),
          nullCase("sigAlg", () -> new Signer("s", null, 1)));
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
