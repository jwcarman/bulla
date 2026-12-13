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
package org.jwcarman.bulla.internal.frame;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.TestCiphers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FramingInputStreamTest {

  private static final FrameParams P = FramesTest.params(TestCiphers.AES);

  private static FramingInputStream over(byte[] sealed) {
    return new FramingInputStream(new ByteArrayInputStream(sealed), P);
  }

  @Nested
  class After_close {

    @Test
    void reading_fails() throws IOException {
      FramingInputStream in = over(FrameSealer.sealAll(P, new byte[] {1}));
      in.close();

      byte[] buffer = new byte[1];
      assertThatThrownBy(() -> in.read(buffer, 0, 1))
          .isInstanceOf(IOException.class)
          .hasMessage("stream closed");
    }
  }

  @Nested
  class Reading {

    @Test
    void a_zero_length_read_returns_zero_without_consuming_input() throws IOException {
      FramingInputStream in = over(FrameSealer.sealAll(P, new byte[] {7}));

      assertThat(in.read(new byte[1], 0, 0)).isZero();
      assertThat(in.read()).isEqualTo(7);
    }

    @Test
    void available_counts_the_authenticated_bytes_not_yet_read() throws IOException {
      FramingInputStream in = over(FrameSealer.sealAll(P, new byte[] {1, 2, 3}));

      assertThat(in.available()).isZero();
      assertThat(in.read()).isEqualTo(1);
      assertThat(in.available()).isEqualTo(2);
    }
  }

  @Nested
  class Malformed_input {

    @Test
    void an_empty_source_is_refused() {
      FramingInputStream in = over(new byte[0]);

      assertThatThrownBy(in::read).isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_tag_only_frame_after_a_full_frame_is_refused() {
      byte[] full =
          FrameSealer.sealFrame(
              P, 0, false, FramesTest.bytes(FramesTest.FRAME), 0, FramesTest.FRAME);
      byte[] input = new byte[full.length + 16];
      System.arraycopy(full, 0, input, 0, full.length);
      FramingInputStream in = over(input);

      byte[] sink = new byte[FramesTest.FRAME + 1];
      assertThatThrownBy(() -> in.readNBytes(sink, 0, sink.length))
          .isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void a_frame_index_beyond_2_pow_32_is_refused() {
      byte[] sealed = FrameSealer.sealAll(P, new byte[] {1, 2, 3, 4, 5});
      InputStream in = new FramingInputStream(new ByteArrayInputStream(sealed), P, 1L << 32);

      assertThatThrownBy(in::read).isExactlyInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void the_last_32_bit_frame_index_is_still_usable() throws IOException {
      byte[] sealed = FrameSealer.sealFrame(P, 0xFFFFFFFFL, true, new byte[] {9}, 0, 1);
      InputStream in = new FramingInputStream(new ByteArrayInputStream(sealed), P, 0xFFFFFFFFL);

      assertThat(in.read()).isEqualTo(9);
      assertThat(in.read()).isEqualTo(-1);
    }
  }
}
