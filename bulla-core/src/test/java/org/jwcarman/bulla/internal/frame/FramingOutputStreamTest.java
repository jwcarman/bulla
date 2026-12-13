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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Cipher;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FramingOutputStreamTest {

  private static final FrameParams P = FramesTest.params(Cipher.AES_256_GCM);

  @Nested
  class Flushing {

    @Test
    void flush_reaches_the_target_while_open() throws IOException {
      int[] flushes = {0};
      OutputStream target =
          new ByteArrayOutputStream() {
            @Override
            public void flush() {
              flushes[0]++;
            }
          };
      FramingOutputStream out = new FramingOutputStream(target, P);

      out.flush();

      assertThat(flushes[0]).isEqualTo(1);
    }

    @Test
    void flush_after_close_fails() throws IOException {
      FramingOutputStream out = new FramingOutputStream(new ByteArrayOutputStream(), P);
      out.close();

      assertThatThrownBy(out::flush).isInstanceOf(IOException.class).hasMessage("stream closed");
    }
  }

  @Nested
  class Frame_index_limit {

    @Test
    void the_final_frame_may_use_the_last_32_bit_index() throws IOException {
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      FramingOutputStream out = new FramingOutputStream(sink, P, 0xFFFFFFFFL);
      out.write(new byte[FramesTest.FRAME]);

      out.close();

      assertThat(sink.size()).isEqualTo(FramesTest.FULL);
    }

    @Test
    void a_non_final_frame_cannot_use_the_last_32_bit_index() throws IOException {
      FramingOutputStream out =
          new FramingOutputStream(new ByteArrayOutputStream(), P, 0xFFFFFFFFL);
      byte[] tooMuch = new byte[FramesTest.FRAME + 1];

      assertThatThrownBy(() -> out.write(tooMuch))
          .isInstanceOf(IOException.class)
          .hasMessage("too many frames");
    }

    @Test
    void no_frame_can_be_emitted_beyond_2_pow_32() {
      FramingOutputStream out = new FramingOutputStream(new ByteArrayOutputStream(), P, 1L << 32);

      assertThatThrownBy(out::close).isInstanceOf(IOException.class).hasMessage("too many frames");
    }
  }
}
