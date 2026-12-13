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
package org.jwcarman.bulla.internal.format;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ByteWriterTest {

  @Nested
  class Integers {

    @Test
    void u8_writes_one_byte() {
      assertThat(new ByteWriter().u8(0xFF).toByteArray()).containsExactly(0xFF);
    }

    @Test
    void u16_is_big_endian() {
      assertThat(new ByteWriter().u16(0x0102).toByteArray()).containsExactly(1, 2);
    }

    @Test
    void u32_is_big_endian() {
      assertThat(new ByteWriter().u32(0x01020304L).toByteArray()).containsExactly(1, 2, 3, 4);
    }

    @Test
    void u32_accepts_the_maximum_value() {
      assertThat(new ByteWriter().u32(0xFFFFFFFFL).toByteArray())
          .containsExactly(0xFF, 0xFF, 0xFF, 0xFF);
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 256})
    void u8_rejects_out_of_range_values(int value) {
      assertThatIllegalArgumentException().isThrownBy(() -> new ByteWriter().u8(value));
    }

    @ParameterizedTest
    @ValueSource(ints = {-1, 65536})
    void u16_rejects_out_of_range_values(int value) {
      assertThatIllegalArgumentException().isThrownBy(() -> new ByteWriter().u16(value));
    }

    @Test
    void u32_rejects_out_of_range_values() {
      assertThatIllegalArgumentException().isThrownBy(() -> new ByteWriter().u32(0x100000000L));
      assertThatIllegalArgumentException().isThrownBy(() -> new ByteWriter().u32(-1L));
    }
  }

  @Nested
  class Strings {

    @Test
    void str8_writes_length_then_bytes() {
      assertThat(new ByteWriter().str8("ab").toByteArray()).containsExactly(2, 'a', 'b');
    }

    @Test
    void str8_accepts_255_bytes() {
      assertThat(new ByteWriter().str8("a".repeat(255)).size()).isEqualTo(256);
    }

    @Test
    void str8_rejects_256_bytes() {
      assertThatIllegalArgumentException().isThrownBy(() -> new ByteWriter().str8("a".repeat(256)));
    }

    @Test
    void str8_counts_utf8_bytes_not_characters() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> new ByteWriter().str8("\u00E9".repeat(128)));
    }

    @Test
    void str16_writes_two_byte_length_then_bytes() {
      assertThat(new ByteWriter().str16("ab").toByteArray()).containsExactly(0, 2, 'a', 'b');
    }

    @Test
    void str16_rejects_65536_bytes() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> new ByteWriter().str16("a".repeat(65536)));
    }
  }

  @Nested
  class ByteArrays {

    @Test
    void raw_writes_bytes_without_a_length() {
      assertThat(new ByteWriter().raw(new byte[] {7, 8}).toByteArray()).containsExactly(7, 8);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 12})
    void zeros_writes_that_many_zero_bytes(int count) {
      byte[] expected = new byte[count + 1];
      expected[0] = 7;

      assertThat(new ByteWriter().u8(7).zeros(count).toByteArray()).isEqualTo(expected);
    }

    @Test
    void zeros_rejects_a_negative_count() {
      var writer = new ByteWriter();

      assertThatIllegalArgumentException().isThrownBy(() -> writer.zeros(-1));
    }

    @Test
    void bytes8_writes_one_byte_length_then_bytes() {
      assertThat(new ByteWriter().bytes8(new byte[] {9, 8}).toByteArray()).containsExactly(2, 9, 8);
    }

    @Test
    void bytes8_rejects_256_bytes() {
      ByteWriter writer = new ByteWriter();
      byte[] value = new byte[256];
      assertThatIllegalArgumentException()
          .isThrownBy(() -> writer.bytes8(value))
          .withMessageContaining("bytes8 length");
    }

    @Test
    void bytes16_writes_length_then_bytes() {
      assertThat(new ByteWriter().bytes16(new byte[] {9}).toByteArray()).containsExactly(0, 1, 9);
    }

    @Test
    void bytes16_rejects_65536_bytes() {
      assertThatIllegalArgumentException()
          .isThrownBy(() -> new ByteWriter().bytes16(new byte[65536]));
    }

    @Test
    void bytes32_writes_four_byte_length_then_bytes() {
      assertThat(new ByteWriter().bytes32(new byte[] {9, 9}).toByteArray())
          .containsExactly(0, 0, 0, 2, 9, 9);
    }
  }

  @Nested
  class Chaining {

    @Test
    void size_tracks_bytes_written() {
      ByteWriter writer = new ByteWriter().u8(1).u16(2).u32(3);

      assertThat(writer.size()).isEqualTo(7);
    }

    @Test
    void toByteArray_returns_a_copy() {
      ByteWriter writer = new ByteWriter().u8(1);
      writer.toByteArray()[0] = 99;

      assertThat(writer.toByteArray()).containsExactly(1);
    }
  }
}
