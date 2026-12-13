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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ByteReaderTest {

  private static final String MESSAGE = "envelope could not be opened";

  @Nested
  class Integers {

    @Test
    void reads_what_the_writer_wrote() {
      byte[] bytes = new ByteWriter().u8(200).u16(60000).u32(4_000_000_000L).toByteArray();
      ByteReader reader = new ByteReader(bytes);

      assertThat(reader.u8()).isEqualTo(200);
      assertThat(reader.u16()).isEqualTo(60000);
      assertThat(reader.u32()).isEqualTo(4_000_000_000L);
      assertThat(reader.atEnd()).isTrue();
    }

    @Test
    void short_read_throws_envelope_open_exception() {
      ByteReader reader = new ByteReader(new byte[] {0});
      assertThatThrownBy(() -> reader.u16())
          .isInstanceOf(EnvelopeOpenException.class)
          .hasMessage(MESSAGE);
    }

    @Test
    void u8_on_empty_input_throws() {
      ByteReader reader = new ByteReader(new byte[0]);
      assertThatThrownBy(() -> reader.u8()).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void u32_on_three_bytes_throws() {
      ByteReader reader = new ByteReader(new byte[3]);
      assertThatThrownBy(() -> reader.u32()).isInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class Raw {

    @Test
    void raw_returns_the_requested_bytes_and_advances() {
      ByteReader reader = new ByteReader(new byte[] {1, 2, 3});

      assertThat(reader.raw(2)).containsExactly(1, 2);
      assertThat(reader.position()).isEqualTo(2);
    }

    @Test
    void raw_past_the_end_throws() {
      ByteReader reader = new ByteReader(new byte[2]);
      assertThatThrownBy(() -> reader.raw(3)).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void raw_negative_length_throws() {
      ByteReader reader = new ByteReader(new byte[2]);
      assertThatThrownBy(() -> reader.raw(-1)).isInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class Strings {

    @Test
    void str8_round_trips() {
      byte[] bytes = new ByteWriter().str8("héllo").toByteArray();

      assertThat(new ByteReader(bytes).str8()).isEqualTo("héllo");
    }

    @Test
    void str16_round_trips() {
      byte[] bytes = new ByteWriter().str16("héllo").toByteArray();

      assertThat(new ByteReader(bytes).str16()).isEqualTo("héllo");
    }

    @Test
    void ascii8_reads_ascii() {
      byte[] bytes = new ByteWriter().str8("abc").toByteArray();

      assertThat(new ByteReader(bytes).ascii8()).isEqualTo("abc");
    }

    @Test
    void ascii8_rejects_non_ascii() {
      byte[] bytes = new ByteWriter().str8("é").toByteArray();

      ByteReader reader = new ByteReader(bytes);

      assertThatThrownBy(() -> reader.ascii8()).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void str8_rejects_invalid_utf8() {
      byte[] bytes = {2, (byte) 0xC0, (byte) 0x80};

      ByteReader reader = new ByteReader(bytes);

      assertThatThrownBy(() -> reader.str8()).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void str8_with_length_beyond_input_throws() {
      ByteReader reader = new ByteReader(new byte[] {5, 'a'});
      assertThatThrownBy(() -> reader.str8()).isInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class LengthPrefixedBytes {

    @Test
    void bytes16_reads_value_at_the_max() {
      byte[] bytes = new ByteWriter().bytes16(new byte[] {1, 2}).toByteArray();

      assertThat(new ByteReader(bytes).bytes16(2)).containsExactly(1, 2);
    }

    @Test
    void bytes16_over_max_throws() {
      byte[] bytes = new ByteWriter().bytes16(new byte[] {1, 2}).toByteArray();

      ByteReader reader = new ByteReader(bytes);

      assertThatThrownBy(() -> reader.bytes16(1)).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void bytes16_with_length_beyond_input_throws() {
      ByteReader reader = new ByteReader(new byte[] {0, 5, 1});
      assertThatThrownBy(() -> reader.bytes16(10)).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void bytes32_reads_value_at_the_max() {
      byte[] bytes = new ByteWriter().bytes32(new byte[] {1, 2}).toByteArray();

      assertThat(new ByteReader(bytes).bytes32(2)).containsExactly(1, 2);
    }

    @Test
    void bytes32_over_max_throws() {
      byte[] bytes = new ByteWriter().bytes32(new byte[] {1, 2}).toByteArray();

      ByteReader reader = new ByteReader(bytes);

      assertThatThrownBy(() -> reader.bytes32(1)).isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void bytes32_with_huge_declared_length_throws_without_allocating() {
      byte[] bytes = {(byte) 0xFF, (byte) 0xFF, (byte) 0xFF, (byte) 0xFF, 1};

      ByteReader reader = new ByteReader(bytes);

      assertThatThrownBy(() -> reader.bytes32(Long.MAX_VALUE))
          .isInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class End {

    @Test
    void requireEnd_passes_when_all_bytes_are_consumed() {
      ByteReader reader = new ByteReader(new byte[] {1});
      reader.u8();

      reader.requireEnd();

      assertThat(reader.atEnd()).isTrue();
    }

    @Test
    void requireEnd_throws_on_trailing_bytes() {
      ByteReader reader = new ByteReader(new byte[] {1, 2});
      reader.u8();

      assertThatThrownBy(reader::requireEnd).isInstanceOf(EnvelopeOpenException.class);
    }
  }
}
