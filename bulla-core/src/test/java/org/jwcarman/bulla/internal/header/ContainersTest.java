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
import static org.jwcarman.bulla.internal.header.HeaderFixtures.CAP;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.concat;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.filled;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.header;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.headerBytesOfSize;
import static org.jwcarman.bulla.internal.header.HeaderFixtures.headerOfSize;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.util.Arrays;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.format.ByteWriter;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class ContainersTest {

  private static final byte[] MAGIC = {(byte) 0x89, 0x42, 0x55, 0x4C};
  private static final byte[] BODY = filled(100, 0x5A);

  private final Header header = header(2, true);
  private final byte[] headerBytes = HeaderCodec.encode(header);

  private static void assertRefused(byte[] input) {
    assertThatThrownBy(() -> Containers.parse(input))
        .isExactlyInstanceOf(RefusedException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  private static void assertStreamRefused(byte[] input) {
    InputStream in = new ByteArrayInputStream(input);
    assertThatThrownBy(() -> Containers.parseHeaderPrefix(in, true))
        .isExactlyInstanceOf(RefusedException.class)
        .hasNoCause();
  }

  /** Delivers one byte per read call. */
  private static final class Trickle extends InputStream {
    private final ByteArrayInputStream delegate;

    Trickle(byte[] bytes) {
      delegate = new ByteArrayInputStream(bytes);
    }

    @Override
    public int read() {
      return delegate.read();
    }

    @Override
    public int read(byte[] b, int off, int len) {
      return len == 0 ? 0 : delegate.read(b, off, 1);
    }

    int remaining() {
      return delegate.available();
    }
  }

  @Nested
  class Building {

    @Test
    void magic_is_89_42_55_4c() {
      assertThat(Containers.detachedHeader(headerBytes)).startsWith(0x89, 0x42, 0x55, 0x4C, 1, 1);
    }

    @Test
    void attached_layout_is_magic_version_form_zero_length_header_body() {
      byte[] expected =
          concat(
              MAGIC, new byte[] {1, 0}, new ByteWriter().bytes32(headerBytes).toByteArray(), BODY);
      assertThat(Containers.attached(headerBytes, BODY)).isEqualTo(expected);
    }

    @Test
    void detached_header_layout_is_magic_version_form_one_length_header() {
      byte[] expected =
          concat(MAGIC, new byte[] {1, 1}, new ByteWriter().bytes32(headerBytes).toByteArray());
      assertThat(Containers.detachedHeader(headerBytes)).isEqualTo(expected);
    }

    @Test
    void detached_body_prefix_is_magic_dataVersion_form2() {
      assertThat(Containers.detachedBodyPrefix(1)).containsExactly(0x89, 0x42, 0x55, 0x4C, 1, 2);
    }
  }

  @Nested
  class ParsingByteArrays {

    @Test
    void attached_envelope_parses_with_body_offset() {
      byte[] input = Containers.attached(headerBytes, BODY);
      Parsed parsed = Containers.parse(input);
      assertThat(parsed.form()).isEqualTo(Form.ATTACHED);
      assertThat(parsed.header()).isEqualTo(header);
      assertThat(parsed.dataVersion()).isEqualTo(1);
      assertThat(parsed.headerBytes()).isEqualTo(headerBytes);
      assertThat(Arrays.copyOfRange(input, parsed.bodyOffset(), input.length)).isEqualTo(BODY);
    }

    @Test
    void attached_envelope_with_empty_body_parses() {
      byte[] input = Containers.attached(headerBytes, new byte[0]);
      Parsed parsed = Containers.parse(input);
      assertThat(parsed.bodyOffset()).isEqualTo(input.length);
    }

    @Test
    void detached_header_parses() {
      byte[] input = Containers.detachedHeader(headerBytes);
      Parsed parsed = Containers.parse(input);
      assertThat(parsed.form()).isEqualTo(Form.DETACHED_HEADER);
      assertThat(parsed.header()).isEqualTo(header);
      assertThat(parsed.dataVersion()).isEqualTo(1);
      assertThat(parsed.headerBytes()).isEqualTo(headerBytes);
      assertThat(parsed.bodyOffset()).isEqualTo(input.length);
    }

    @Test
    void detached_body_parses_without_a_header() {
      byte[] input = concat(Containers.detachedBodyPrefix(1), BODY);
      Parsed parsed = Containers.parse(input);
      assertThat(parsed.form()).isEqualTo(Form.DETACHED_BODY);
      assertThat(parsed.header()).isNull();
      assertThat(parsed.dataVersion()).isEqualTo(1);
      assertThat(parsed.headerBytes()).isEmpty();
      assertThat(Arrays.copyOfRange(input, parsed.bodyOffset(), input.length)).isEqualTo(BODY);
    }

    @ParameterizedTest(name = "byte {0} set to {1}")
    @CsvSource({
      "0, 65", // wrong magic
      "0, 9", // seven-bit-stripped magic
      "4, 2", // unknown version
      "4, 0", // version zero
      "5, 3" // unknown form
    })
    void corrupted_prefix_byte_refused(int index, int value) {
      byte[] input = Containers.attached(headerBytes, BODY);
      input[index] = (byte) value;
      assertRefused(input);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 2, 255})
    void a_detached_body_reports_its_own_data_version_for_the_engine_to_check(int dataVersion) {
      Parsed parsed = Containers.parse(concat(Containers.detachedBodyPrefix(dataVersion), BODY));

      assertThat(parsed.form()).isEqualTo(Form.DETACHED_BODY);
      assertThat(parsed.dataVersion()).isEqualTo(dataVersion);
    }

    @Test
    void a_detached_body_is_its_prefix_then_the_frames() {
      assertThat(Containers.detachedBody(1, BODY))
          .isEqualTo(concat(Containers.detachedBodyPrefix(1), BODY));
    }

    @Test
    void bytes_after_detached_header_refused() {
      assertRefused(concat(Containers.detachedHeader(headerBytes), new byte[] {0}));
    }

    @Test
    void header_length_larger_than_input_refused() {
      byte[] input = Containers.detachedHeader(headerBytes);
      assertRefused(Arrays.copyOf(input, input.length - 1));
    }

    @Test
    void a_header_of_exactly_512_kib_parses() {
      byte[] input = Containers.attached(headerBytesOfSize(CAP), BODY);

      assertThat(Containers.parse(input).header()).isEqualTo(headerOfSize(CAP));
    }

    @Test
    void a_header_one_byte_over_512_kib_is_refused() {
      assertRefused(Containers.attached(headerBytesOfSize(CAP + 1), BODY));
    }

    @Test
    void a_declared_length_over_512_kib_is_refused_before_reading_it() {
      assertRefused(concat(MAGIC, new byte[] {1, 0}, new ByteWriter().u32(CAP + 1).toByteArray()));
    }

    @Test
    void header_length_of_four_gigabytes_refused() {
      assertRefused(
          concat(MAGIC, new byte[] {1, 1}, new ByteWriter().u32(0xFFFFFFFFL).toByteArray()));
    }

    @Test
    void header_with_trailing_byte_inside_length_refused() {
      byte[] padded = Arrays.copyOf(headerBytes, headerBytes.length + 1);
      assertRefused(
          concat(MAGIC, new byte[] {1, 1}, new ByteWriter().bytes32(padded).toByteArray()));
    }

    @Test
    void every_truncation_is_refused_with_the_generic_exception() {
      byte[] input = Containers.detachedHeader(headerBytes);
      for (int length = 0; length < input.length; length++) {
        assertRefused(Arrays.copyOf(input, length));
      }
    }

    @Test
    void empty_input_refused() {
      assertRefused(new byte[0]);
    }

    @Test
    void parsed_header_bytes_are_defensive_copies() {
      Parsed parsed = Containers.parse(Containers.detachedHeader(headerBytes));
      parsed.headerBytes()[0] = 0;
      assertThat(parsed.headerBytes()).isEqualTo(headerBytes);
    }
  }

  @Nested
  class ParsingStreams {

    @Test
    void stream_parse_matches_array_parse_and_leaves_the_body_unread() {
      byte[] input = Containers.attached(headerBytes, BODY);
      ByteArrayInputStream in = new ByteArrayInputStream(input);
      Parsed parsed = Containers.parseHeaderPrefix(in, true);
      assertThat(parsed).isEqualTo(Containers.parse(input));
      assertThat(in.readAllBytes()).isEqualTo(BODY);
    }

    @Test
    void a_header_of_exactly_512_kib_parses_from_a_stream() {
      byte[] input = Containers.attached(headerBytesOfSize(CAP), BODY);

      assertThat(Containers.parseHeaderPrefix(new ByteArrayInputStream(input), true).header())
          .isEqualTo(headerOfSize(CAP));
    }

    @Test
    void a_header_one_byte_over_512_kib_is_refused_from_a_stream() {
      assertStreamRefused(Containers.attached(headerBytesOfSize(CAP + 1), BODY));
    }

    @Test
    void one_byte_per_read_stream_parses_and_reads_exactly_the_header() {
      byte[] input = Containers.attached(headerBytes, BODY);
      Trickle in = new Trickle(input);
      Parsed parsed = Containers.parseHeaderPrefix(in, true);
      assertThat(parsed.header()).isEqualTo(header);
      assertThat(parsed.bodyOffset()).isEqualTo(input.length - BODY.length);
      assertThat(in.remaining()).isEqualTo(BODY.length);
    }

    @Test
    void detached_header_stream_parses() {
      byte[] input = Containers.detachedHeader(headerBytes);
      Parsed parsed = Containers.parseHeaderPrefix(new Trickle(input), true);
      assertThat(parsed.form()).isEqualTo(Form.DETACHED_HEADER);
      assertThat(parsed.header()).isEqualTo(header);
    }

    @Test
    void a_detached_body_stream_reports_its_own_data_version() {
      byte[] input = concat(Containers.detachedBodyPrefix(7), BODY);

      assertThat(Containers.parseHeaderPrefix(new Trickle(input), true).dataVersion()).isEqualTo(7);
    }

    @Test
    void detached_body_stream_reads_only_the_six_byte_prefix() {
      byte[] input = concat(Containers.detachedBodyPrefix(1), BODY);
      Trickle in = new Trickle(input);
      Parsed parsed = Containers.parseHeaderPrefix(in, true);
      assertThat(parsed.form()).isEqualTo(Form.DETACHED_BODY);
      assertThat(parsed.header()).isNull();
      assertThat(parsed.bodyOffset()).isEqualTo(6);
      assertThat(in.remaining()).isEqualTo(BODY.length);
    }

    @Test
    void oversized_header_length_refused_before_reading_or_allocating_it() {
      byte[] input =
          concat(
              MAGIC,
              new byte[] {1, 0},
              new ByteWriter().u32(CAP + 1).toByteArray(),
              new byte[1000]);
      ByteArrayInputStream in = new ByteArrayInputStream(input);
      assertThatThrownBy(() -> Containers.parseHeaderPrefix(in, true))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(in.available()).isEqualTo(1000);
    }

    @Test
    void four_gigabyte_header_length_refused() {
      assertStreamRefused(
          concat(MAGIC, new byte[] {1, 0}, new ByteWriter().u32(0xFFFFFFFFL).toByteArray()));
    }

    @Test
    void truncated_stream_refused() {
      byte[] input = Containers.attached(headerBytes, BODY);
      for (int length = 0; length < input.length - BODY.length; length++) {
        assertStreamRefused(Arrays.copyOf(input, length));
      }
    }

    @Test
    void wrong_magic_refused() {
      assertStreamRefused(concat(new byte[] {0x41, 0x42, 0x55, 0x4C, 1, 0}, new byte[20]));
    }

    @Test
    void unknown_form_refused() {
      assertStreamRefused(concat(MAGIC, new byte[] {1, 9}, new byte[20]));
    }

    @Test
    void bytes_after_detached_header_refused() {
      assertStreamRefused(concat(Containers.detachedHeader(headerBytes), new byte[] {0}));
    }

    @Test
    void io_failure_is_not_reported_as_a_malformed_envelope() {
      InputStream broken =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw new IOException("disk on fire");
            }
          };
      assertThatThrownBy(() -> Containers.parseHeaderPrefix(broken, true))
          .isExactlyInstanceOf(UncheckedIOException.class);
    }

    @Test
    void io_failure_while_checking_for_trailing_bytes_is_not_reported_as_malformed() {
      ByteArrayInputStream bytes = new ByteArrayInputStream(Containers.detachedHeader(headerBytes));
      InputStream broken =
          new InputStream() {
            @Override
            public int read() throws IOException {
              throw new IOException("disk on fire");
            }

            @Override
            public int read(byte[] b, int off, int len) {
              return bytes.read(b, off, len);
            }
          };
      assertThatThrownBy(() -> Containers.parseHeaderPrefix(broken, true))
          .isExactlyInstanceOf(UncheckedIOException.class)
          .hasMessageContaining("disk on fire");
    }
  }

  @Nested
  class ValueSemantics {

    @Test
    void parsed_compares_by_content() {
      byte[] input = Containers.detachedHeader(headerBytes);
      assertThat(Containers.parse(input))
          .isEqualTo(Containers.parse(input.clone()))
          .hasSameHashCodeAs(Containers.parse(input.clone()));
    }

    @Test
    void parsed_to_string_carries_no_raw_arrays() {
      assertThat(Containers.parse(Containers.detachedHeader(headerBytes)).toString())
          .doesNotContain("[B@");
    }
  }
}
