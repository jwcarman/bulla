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
package org.jwcarman.bulla.internal.header;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.ABSENT_SIGNATURE;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.CAP;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.fieldBytes;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.header;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.headerBytesOfSize;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.headerOfSize;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.rawData;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.rawHeader;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.rawSignature;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.rawSlot;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.slot;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.Random;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HeaderCodecTest {

  private static final String MESSAGE = "envelope could not be opened";

  private static void assertRefused(byte[] bytes) {
    assertThatThrownBy(() -> HeaderCodec.decode(bytes))
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage(MESSAGE)
        .hasNoCause();
  }

  @Nested
  class RoundTrip {

    @Test
    void encode_decode_round_trip_one_slot_unsigned() {
      Header original = header(1, false);
      assertThat(HeaderCodec.decode(HeaderCodec.encode(original))).isEqualTo(original);
    }

    @Test
    void encode_decode_round_trip_eight_slots_signed() {
      Header original = header(8, true);
      assertThat(HeaderCodec.decode(HeaderCodec.encode(original))).isEqualTo(original);
    }

    @Test
    void bytes_before_mac_is_the_encoding_without_the_bytes8_mac_field() {
      Header original = header(2, true);
      byte[] encoded = HeaderCodec.encode(original);
      assertThat(original.bytesBeforeMac()).isEqualTo(Arrays.copyOf(encoded, encoded.length - 33));
      assertThat(encoded[encoded.length - 33]).isEqualTo((byte) 32);
      assertThat(Arrays.copyOfRange(encoded, encoded.length - 32, encoded.length))
          .isEqualTo(filled(32, 0x77));
    }

    @Test
    void commit_and_mac_parse_structurally_whatever_their_length() {
      Header original =
          new Header(
              1,
              new DataSection(1, "AES-256-GCM-SHA256", 4096, filled(7, 1), filled(48, 2)),
              List.of(slot("LOCAL", "k")),
              new SignatureSection.Absent(),
              filled(48, 3));
      assertThat(HeaderCodec.decode(HeaderCodec.encode(original))).isEqualTo(original);
    }

    @Test
    void data_section_encoding_matches_the_spec_layout() {
      assertThat(HeaderFixtures.data().encode()).isEqualTo(rawData());
    }

    @Test
    void chacha_cipher_round_trips() {
      Header original =
          new Header(
              1,
              new DataSection(1, "ChaCha20-Poly1305-SHA256", 4096, filled(7, 1), filled(32, 2)),
              List.of(slot("LOCAL", "k")),
              new SignatureSection.Absent(),
              filled(32, 3));
      assertThat(HeaderCodec.decode(HeaderCodec.encode(original))).isEqualTo(original);
    }

    @Test
    void frame_size_bounds_are_accepted() {
      for (long size : new long[] {4096, 4194304}) {
        byte[] bytes =
            rawHeader(
                rawData(1, "AES-256-GCM-SHA256", size),
                1,
                List.of(rawSlot("LOCAL", "k")),
                ABSENT_SIGNATURE);
        assertThat(HeaderCodec.decode(bytes).data().frameSize()).isEqualTo((int) size);
      }
    }

    @Test
    void slot_without_key_version_decodes_to_empty() {
      Header decoded = HeaderCodec.decode(rawHeader(List.of(rawSlot("LOCAL", "k"))));
      assertThat(decoded.slots().getFirst().keyVersion()).isEmpty();
    }

    @Test
    void slot_field_bytes_follow_the_spec_layout() {
      Slot slot =
          new Slot(
              "X",
              "k",
              Optional.empty(),
              List.of(new Field("a", new byte[] {9}), new Field("b", new byte[] {8, 7})),
              filled(48, 0));
      assertThat(slot.fieldBytes()).containsExactly(2, 1, 'a', 0, 1, 9, 1, 'b', 0, 2, 8, 7);
    }
  }

  @Nested
  class DataSectionRules {

    @Test
    void unknown_data_version_refused() {
      assertRefused(
          rawHeader(
              rawData(2, "AES-256-GCM-SHA256", 65536),
              1,
              List.of(rawSlot("A", "k")),
              ABSENT_SIGNATURE));
    }

    @ParameterizedTest
    @ValueSource(strings = {"AES-128-GCM", "aes-256-gcm", "XChaCha20-Poly1305"})
    void any_cipher_id_parses_structurally_and_is_kept_as_written(String enc) {
      Header decoded =
          HeaderCodec.decode(
              rawHeader(rawData(1, enc, 65536), 1, List.of(rawSlot("A", "k")), ABSENT_SIGNATURE));

      assertThat(decoded.data().enc()).isEqualTo(enc);
    }

    @Test
    void non_ascii_cipher_refused() {
      assertRefused(
          rawHeader(
              rawData(1, "AES-256-GCM-SHA256\u00E9", 65536),
              1,
              List.of(rawSlot("A", "k")),
              ABSENT_SIGNATURE));
    }

    @Test
    void frame_size_4095_refused() {
      assertRefused(
          rawHeader(
              rawData(1, "AES-256-GCM-SHA256", 4095),
              1,
              List.of(rawSlot("A", "k")),
              ABSENT_SIGNATURE));
    }

    @Test
    void frame_size_above_maximum_refused() {
      assertRefused(
          rawHeader(
              rawData(1, "AES-256-GCM-SHA256", 4194305),
              1,
              List.of(rawSlot("A", "k")),
              ABSENT_SIGNATURE));
    }

    @Test
    void frame_size_with_high_bit_set_refused() {
      assertRefused(
          rawHeader(
              rawData(1, "AES-256-GCM-SHA256", 0xFFFFFFFFL),
              1,
              List.of(rawSlot("A", "k")),
              ABSENT_SIGNATURE));
    }
  }

  @Nested
  class SlotRules {

    @Test
    void nine_slots_refused() {
      List<byte[]> slots = new ArrayList<>();
      for (int i = 0; i < 9; i++) {
        slots.add(rawSlot("LOCAL", "k" + i));
      }
      assertRefused(rawHeader(slots));
    }

    @Test
    void eight_slots_accepted() {
      List<byte[]> slots = new ArrayList<>();
      for (int i = 0; i < 8; i++) {
        slots.add(rawSlot("LOCAL", "k" + i));
      }
      assertThat(HeaderCodec.decode(rawHeader(slots)).slots()).hasSize(8);
    }

    @Test
    void zero_slots_refused() {
      assertRefused(rawHeader(rawData(), 0, List.of(), ABSENT_SIGNATURE));
    }

    @Test
    void declared_slot_count_larger_than_present_refused() {
      assertRefused(rawHeader(rawData(), 3, List.of(rawSlot("A", "k")), ABSENT_SIGNATURE));
    }

    @Test
    void duplicate_alg_kid_refused() {
      assertRefused(rawHeader(List.of(rawSlot("LOCAL", "k"), rawSlot("LOCAL", "k"))));
    }

    @Test
    void same_kid_with_different_alg_accepted() {
      assertThat(
              HeaderCodec.decode(rawHeader(List.of(rawSlot("A", "k"), rawSlot("B", "k")))).slots())
          .hasSize(2);
    }

    @Test
    void same_alg_with_different_kid_accepted() {
      assertThat(
              HeaderCodec.decode(rawHeader(List.of(rawSlot("A", "k1"), rawSlot("A", "k2"))))
                  .slots())
          .hasSize(2);
    }

    @Test
    void kid_2048_bytes_accepted_and_2049_refused() {
      String ok = "k".repeat(2048);
      String tooLong = "k".repeat(2049);
      assertThat(HeaderCodec.decode(rawHeader(List.of(rawSlot("A", ok)))).slots().getFirst().kid())
          .isEqualTo(ok);
      assertRefused(rawHeader(List.of(rawSlot("A", tooLong))));
    }

    @Test
    void kid_limit_counts_utf8_bytes_not_characters() {
      String twoByteChars = "\u00E9".repeat(1025);
      assertRefused(rawHeader(List.of(rawSlot("A", twoByteChars))));
    }

    @Test
    void invalid_utf8_kid_refused() {
      byte[] valid = rawHeader(List.of(rawSlot("A", "kk")));
      int kidOffset = rawData().length + 1 + 1 + 1 + 2;
      byte[] broken = valid.clone();
      broken[kidOffset] = (byte) 0xC0;
      broken[kidOffset + 1] = (byte) 0x80;
      assertRefused(broken);
    }

    @Test
    void non_ascii_alg_refused() {
      assertRefused(rawHeader(List.of(rawSlot("L\u00D6CAL", "k"))));
    }

    @Test
    void unknown_alg_slot_parses_structurally() {
      byte[] fields =
          fieldBytes(
              new Field("alpha", filled(100, 1)),
              new Field("beta", new byte[0]),
              new Field("gamma", filled(7, 2)));
      Header decoded =
          HeaderCodec.decode(rawHeader(List.of(rawSlot("FOREIGN-9", "dr-key", fields))));
      Slot slot = decoded.slots().getFirst();
      assertThat(slot.alg()).isEqualTo("FOREIGN-9");
      assertThat(slot.fields()).extracting(Field::name).containsExactly("alpha", "beta", "gamma");
      assertThat(slot.fieldBytes()).isEqualTo(fields);
    }

    @Test
    void truncated_ek_refused() {
      byte[] valid = rawHeader(List.of(rawSlot("A", "k")));
      assertRefused(Arrays.copyOf(valid, valid.length - 1 - 32 - 1));
    }
  }

  @Nested
  class FieldRules {

    private byte[] withFields(byte[] fieldBytes) {
      return rawHeader(List.of(rawSlot("X", "k", fieldBytes)));
    }

    @Test
    void unsorted_fields_refused() {
      assertRefused(
          withFields(fieldBytes(new Field("b", new byte[1]), new Field("a", new byte[1]))));
    }

    @Test
    void duplicate_field_refused() {
      assertRefused(
          withFields(fieldBytes(new Field("a", new byte[1]), new Field("a", new byte[2]))));
    }

    @Test
    void shorter_prefix_name_sorts_first() {
      assertThat(
              HeaderCodec.decode(
                      withFields(
                          fieldBytes(new Field("a", new byte[1]), new Field("ab", new byte[1]))))
                  .slots()
                  .getFirst()
                  .fields())
          .hasSize(2);
      assertRefused(
          withFields(fieldBytes(new Field("ab", new byte[1]), new Field("a", new byte[1]))));
    }

    @Test
    void uppercase_sorts_before_lowercase() {
      assertThat(
              HeaderCodec.decode(
                      withFields(
                          fieldBytes(new Field("B", new byte[1]), new Field("a", new byte[1]))))
                  .slots()
                  .getFirst()
                  .fields())
          .hasSize(2);
      assertRefused(
          withFields(fieldBytes(new Field("a", new byte[1]), new Field("B", new byte[1]))));
    }

    @Test
    void sixteen_fields_accepted_and_seventeen_refused() {
      Field[] sixteen = new Field[16];
      Field[] seventeen = new Field[17];
      for (int i = 0; i < 17; i++) {
        Field field = new Field(String.format("f%02d", i), new byte[1]);
        seventeen[i] = field;
        if (i < 16) {
          sixteen[i] = field;
        }
      }
      assertThat(HeaderCodec.decode(withFields(fieldBytes(sixteen))).slots().getFirst().fields())
          .hasSize(16);
      assertRefused(withFields(fieldBytes(seventeen)));
    }

    @Test
    void value_65535_the_bytes16_maximum_accepted() {
      assertThat(
              HeaderCodec.decode(withFields(fieldBytes(new Field("a", new byte[65535]))))
                  .slots()
                  .getFirst()
                  .fields()
                  .getFirst()
                  .value())
          .hasSize(65535);
    }

    @Test
    void eight_maximal_values_exceed_the_header_cap_and_are_refused() {
      Field[] fields = new Field[8];
      for (int i = 0; i < fields.length; i++) {
        fields[i] = new Field("f" + i, new byte[65535]);
      }
      assertRefused(withFields(fieldBytes(fields)));
    }

    @Test
    void non_ascii_field_name_refused() {
      assertRefused(withFields(fieldBytes(new Field("\u00E9", new byte[1]))));
    }

    @Test
    void declared_field_count_larger_than_present_refused() {
      assertRefused(withFields(fieldBytes(3, new Field("a", new byte[1]))));
    }
  }

  @Nested
  class SignatureRules {

    private byte[] withSignature(byte[] signature) {
      return rawHeader(rawData(), 1, List.of(rawSlot("A", "k")), signature);
    }

    @Test
    void present_byte_2_refused() {
      assertRefused(withSignature(new byte[] {2}));
    }

    @Test
    void present_byte_255_refused() {
      assertRefused(withSignature(new byte[] {(byte) 0xFF}));
    }

    @Test
    void present_signature_decodes() {
      Header decoded = HeaderCodec.decode(withSignature(rawSignature("ML-DSA-65", "sid", 100)));
      assertThat(decoded.signature())
          .isEqualTo(new SignatureSection.Present("ML-DSA-65", "sid", filled(32, 0x55), 100));
    }

    @Test
    void enc_sig_length_up_to_the_u16_ceiling_accepted() {
      Header decoded = HeaderCodec.decode(withSignature(rawSignature("ML-DSA-87", "sid", 65535)));
      assertThat(decoded.signature())
          .isInstanceOfSatisfying(
              SignatureSection.Present.class, p -> assertThat(p.encSigLength()).isEqualTo(65535));
    }

    @Test
    void non_ascii_sig_alg_refused() {
      assertRefused(withSignature(rawSignature("ML-D\u00D6A", "sid", 20)));
    }

    @Test
    void truncated_signature_refused() {
      byte[] bytes = rawSignature("ML-DSA-65", "sid", 100);
      assertRefused(withSignature(Arrays.copyOf(bytes, bytes.length - 1)));
    }
  }

  @Nested
  class FramingRules {

    @Test
    void header_with_trailing_byte_inside_length_refused() {
      byte[] valid = HeaderCodec.encode(header(1, false));
      byte[] padded = Arrays.copyOf(valid, valid.length + 1);
      assertRefused(padded);
    }

    @Test
    void header_missing_mac_bytes_refused() {
      byte[] valid = HeaderCodec.encode(header(1, false));
      assertRefused(Arrays.copyOf(valid, valid.length - 1));
    }

    @Test
    void empty_input_refused() {
      assertRefused(new byte[0]);
    }

    @Test
    void a_header_of_exactly_512_kib_is_accepted() {
      byte[] bytes = headerBytesOfSize(CAP);

      assertThat(bytes).hasSize(CAP);
      assertThat(HeaderCodec.decode(bytes)).isEqualTo(headerOfSize(CAP));
    }

    @Test
    void a_header_one_byte_over_512_kib_is_refused() {
      byte[] bytes = headerBytesOfSize(CAP + 1);

      assertThat(bytes).hasSize(CAP + 1);
      assertRefused(bytes);
    }

    @Test
    void every_truncation_of_a_valid_header_is_refused_with_the_generic_exception() {
      byte[] valid = HeaderCodec.encode(header(3, true));
      for (int length = 0; length < valid.length; length++) {
        assertRefused(Arrays.copyOf(valid, length));
      }
    }

    @Test
    void random_corruption_only_ever_fails_with_the_generic_exception() {
      byte[] valid = HeaderCodec.encode(header(3, true));
      Random random = new Random(42);
      for (int round = 0; round < 3000; round++) {
        byte[] mutated = valid.clone();
        int flips = 1 + random.nextInt(4);
        for (int i = 0; i < flips; i++) {
          mutated[random.nextInt(mutated.length)] = (byte) random.nextInt(256);
        }
        try {
          HeaderCodec.decode(mutated);
        } catch (EnvelopeOpenException expected) {
          assertThat(expected).hasMessage(MESSAGE).hasNoCause();
        }
      }
    }
  }

  @Nested
  class EncodeSideErrors {

    private Header withSlots(List<Slot> slots) {
      return new Header(
          1, HeaderFixtures.data(), slots, new SignatureSection.Absent(), filled(32, 1));
    }

    @Test
    void nine_slots_is_an_illegal_argument() {
      List<Slot> slots = new ArrayList<>();
      for (int i = 0; i < 9; i++) {
        slots.add(slot("A", "k" + i));
      }
      Header header = withSlots(slots);
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void a_header_of_exactly_512_kib_encodes() {
      assertThat(HeaderCodec.encode(headerOfSize(CAP))).hasSize(CAP);
    }

    @Test
    void a_header_one_byte_over_512_kib_is_an_illegal_argument() {
      Header header = headerOfSize(CAP + 1);
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class)
          .hasMessage("header violates the envelope format limits");
    }

    @Test
    void zero_slots_is_an_illegal_argument() {
      Header header = withSlots(List.of());
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void duplicate_slot_is_an_illegal_argument() {
      Header header = withSlots(List.of(slot("A", "k"), slot("A", "k")));
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void oversized_kid_is_an_illegal_argument() {
      Header header = withSlots(List.of(slot("A", "k".repeat(2049))));
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void kid_of_2048_bytes_encodes() {
      Header header = withSlots(List.of(slot("A", "k".repeat(2048))));
      assertThat(HeaderCodec.decode(HeaderCodec.encode(header))).isEqualTo(header);
    }

    @Test
    void unsorted_fields_is_an_illegal_argument() {
      Slot unsorted =
          new Slot(
              "A",
              "k",
              Optional.empty(),
              List.of(new Field("b", new byte[1]), new Field("a", new byte[1])),
              filled(48, 0));
      Header header = withSlots(List.of(unsorted));
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void out_of_range_frame_size_is_an_illegal_argument() {
      DataSection data = new DataSection(1, "AES-256-GCM-SHA256", 100, filled(7, 0), filled(32, 0));
      Header header =
          new Header(
              1, data, List.of(slot("A", "k")), new SignatureSection.Absent(), filled(32, 1));
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void a_mac_over_255_bytes_is_an_illegal_argument() {
      Header header =
          new Header(
              1,
              HeaderFixtures.data(),
              List.of(slot("A", "k")),
              new SignatureSection.Absent(),
              new byte[256]);
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void a_commit_over_255_bytes_is_an_illegal_argument() {
      DataSection data =
          new DataSection(1, "AES-256-GCM-SHA256", 4096, filled(7, 1), new byte[256]);
      assertThatThrownBy(data::encode).isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void non_ascii_alg_is_an_illegal_argument() {
      Header header = withSlots(List.of(slot("\u00E9", "k")));
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void unsupported_header_version_is_an_illegal_argument() {
      Header header =
          new Header(
              2,
              HeaderFixtures.data(),
              List.of(slot("A", "k")),
              new SignatureSection.Absent(),
              filled(32, 1));
      assertThatThrownBy(() -> HeaderCodec.encode(header))
          .isExactlyInstanceOf(IllegalArgumentException.class);
    }
  }

  @Nested
  class ValueSemantics {

    @Test
    void headers_compare_by_array_contents() {
      assertThat(header(2, true)).isEqualTo(header(2, true)).hasSameHashCodeAs(header(2, true));
      assertThat(header(2, true)).isNotEqualTo(header(2, false));
    }

    @Test
    void accessors_return_defensive_copies() {
      Header header = header(1, true);
      header.hdrMac()[0] = 0;
      header.data().commit()[0] = 0;
      header.slots().getFirst().ek()[0] = 0;
      header.slots().getFirst().fields().getFirst().value()[0] = 9;
      assertThat(header).isEqualTo(header(1, true));
    }

    @Test
    void to_string_carries_no_byte_values() {
      String text = header(1, true).toString();
      assertThat(text).doesNotContain("[B@").doesNotContain("0x");
    }
  }
}
