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
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.internal.crypto.TestCiphers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FramingOutputStreamTest {

  /** A fresh copy each time: a framing stream owns its parameters and wipes them on close. */
  private static FrameParams params() {
    return FramesTest.params(TestCiphers.AES);
  }

  @Nested
  class Concurrent_misuse {

    private static final int THREADS = 8;
    private static final int WRITES = 20_000;

    @Test
    void writers_sharing_one_stream_never_reuse_a_frame_index() throws Exception {
      var sink = new ByteArrayOutputStream();
      var out = new FramingOutputStream(sink, params());
      var start = new CountDownLatch(1);
      try (ExecutorService pool = Executors.newFixedThreadPool(THREADS)) {
        var tasks = new ArrayList<Future<?>>();
        for (int t = 0; t < THREADS; t++) {
          byte value = (byte) t;
          tasks.add(
              pool.submit(() -> {
                start.await();
                for (int i = 0; i < WRITES; i++) {
                  out.write(value);
                }
                return null;
              }));
        }
        start.countDown();
        for (Future<?> task : tasks) {
          task.get();
        }
      }
      out.close();

      byte[] plaintext;
      try (var in =
          new FramingInputStream(new ByteArrayInputStream(sink.toByteArray()), params())) {
        plaintext = in.readAllBytes();
      }
      int[] counts = new int[THREADS];
      for (byte b : plaintext) {
        counts[b]++;
      }
      assertThat(counts).containsOnly(WRITES);
    }
  }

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
      FramingOutputStream out = new FramingOutputStream(target, params());

      out.flush();

      assertThat(flushes[0]).isEqualTo(1);
    }

    @Test
    void flush_after_close_fails() throws IOException {
      FramingOutputStream out = new FramingOutputStream(new ByteArrayOutputStream(), params());
      out.close();

      assertThatThrownBy(out::flush).isInstanceOf(IOException.class).hasMessage("stream closed");
    }
  }

  @Nested
  class Owning_the_key {

    @Test
    void closing_wipes_the_key() throws IOException {
      FrameParams params = params();
      FramingOutputStream out = new FramingOutputStream(new ByteArrayOutputStream(), params);
      out.write(new byte[10]);

      out.close();

      FramesTest.assertWiped(params);
    }

    @Test
    void a_failed_close_still_wipes_the_key() {
      FrameParams params = params();
      FramingOutputStream out =
          new FramingOutputStream(new ByteArrayOutputStream(), params, 1L << 32);

      assertThatThrownBy(out::close).isInstanceOf(IOException.class);
      FramesTest.assertWiped(params);
    }
  }

  /** A target whose first write fails; later writes are recorded. */
  private static final class FailingOnce extends OutputStream {
    private final ByteArrayOutputStream received = new ByteArrayOutputStream();
    private boolean failedOnce;
    private boolean closed;

    @Override
    public void write(int b) throws IOException {
      write(new byte[] {(byte) b}, 0, 1);
    }

    @Override
    public void write(byte[] b, int off, int len) throws IOException {
      if (!failedOnce) {
        failedOnce = true;
        throw new IOException("disk full");
      }
      received.write(b, off, len);
    }

    @Override
    public void close() {
      closed = true;
    }
  }

  @Nested
  class A_failed_frame_poisons_the_stream {

    private final FailingOnce target = new FailingOnce();
    private final FrameParams params = params();
    private final FramingOutputStream out = new FramingOutputStream(target, params);
    private final byte[] moreThanAFrame = new byte[FramesTest.FRAME + 1];

    private void failFirstFrame() {
      assertThatThrownBy(() -> out.write(moreThanAFrame))
          .isInstanceOf(IOException.class)
          .hasMessage("disk full");
    }

    @Test
    void a_later_write_throws_and_seals_nothing() {
      failFirstFrame();

      assertThatThrownBy(() -> out.write(1))
          .isInstanceOf(IOException.class)
          .hasMessage("stream failed");
      assertThat(target.received.size()).isZero();
    }

    @Test
    void a_later_flush_throws() {
      failFirstFrame();

      assertThatThrownBy(out::flush).isInstanceOf(IOException.class).hasMessage("stream failed");
    }

    @Test
    void close_emits_no_frame_but_closes_the_target() throws IOException {
      failFirstFrame();

      out.close();

      assertThat(target.received.size()).isZero();
      assertThat(target.closed).isTrue();
    }

    @Test
    void the_key_is_wiped_at_once() {
      failFirstFrame();

      FramesTest.assertWiped(params);
    }

    @Test
    void a_failed_final_frame_is_not_retried_by_a_second_close() {
      FramingOutputStream fresh = new FramingOutputStream(new FailingOnce(), params());
      assertThatThrownBy(fresh::close).isInstanceOf(IOException.class).hasMessage("disk full");

      assertThatCode(fresh::close).doesNotThrowAnyException();
    }
  }

  @Nested
  class Preamble {

    private static final byte[] PREAMBLE = {9, 8, 7};

    @Test
    void nothing_is_written_before_the_first_frame() throws IOException {
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      FramingOutputStream out = new FramingOutputStream(sink, params(), PREAMBLE);

      out.write(new byte[FramesTest.FRAME]);

      assertThat(sink.size()).isZero();
    }

    @Test
    void the_preamble_is_written_once_before_the_first_frame() throws IOException {
      byte[] plain = FramesTest.bytes(FramesTest.FRAME + 1);
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      try (FramingOutputStream out = new FramingOutputStream(sink, params(), PREAMBLE)) {
        out.write(plain);
      }

      byte[] frames = FrameSealer.sealAll(params(), plain);
      byte[] expected = Arrays.copyOf(PREAMBLE, PREAMBLE.length + frames.length);
      System.arraycopy(frames, 0, expected, PREAMBLE.length, frames.length);
      assertThat(sink.toByteArray()).isEqualTo(expected);
    }

    @Test
    void the_preamble_is_copied() throws IOException {
      byte[] preamble = PREAMBLE.clone();
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      FramingOutputStream out = new FramingOutputStream(sink, params(), preamble);
      preamble[0] = 0;

      out.close();

      assertThat(sink.toByteArray()).startsWith(PREAMBLE);
    }
  }

  @Nested
  class Frame_index_limit {

    @Test
    void the_final_frame_may_use_the_last_32_bit_index() throws IOException {
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      FramingOutputStream out = new FramingOutputStream(sink, params(), 0xFFFFFFFFL);
      out.write(new byte[FramesTest.FRAME]);

      out.close();

      assertThat(sink.size()).isEqualTo(FramesTest.FULL);
    }

    @Test
    void a_non_final_frame_cannot_use_the_last_32_bit_index() {
      FramingOutputStream out =
          new FramingOutputStream(new ByteArrayOutputStream(), params(), 0xFFFFFFFFL);
      byte[] tooMuch = new byte[FramesTest.FRAME + 1];

      assertThatThrownBy(() -> out.write(tooMuch))
          .isInstanceOf(IOException.class)
          .hasMessage("too many frames");
    }

    @Test
    void no_frame_can_be_emitted_beyond_2_pow_32() {
      FramingOutputStream out =
          new FramingOutputStream(new ByteArrayOutputStream(), params(), 1L << 32);

      assertThatThrownBy(out::close).isInstanceOf(IOException.class).hasMessage("too many frames");
    }
  }
}
