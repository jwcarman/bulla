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
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.SequenceInputStream;
import java.util.Arrays;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.crypto.TestCiphers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FramingInputStreamTest {

  /** A fresh copy each time: a framing stream owns its parameters and wipes them on close. */
  private static FrameParams params() {
    return FramesTest.params(TestCiphers.AES);
  }

  private static FramingInputStream over(byte[] sealed) {
    return new FramingInputStream(new ByteArrayInputStream(sealed), params(), TrailerOpener.none());
  }

  /** A body of two full frames whose final frame does not authenticate. */
  private static byte[] badFinalFrame() {
    byte[] sealed =
        FrameSealer.sealAll(params(), FramesTest.bytes(2 * FramesTest.FRAME), TrailerSealer.none());
    sealed[sealed.length - 1] ^= 1;
    return sealed;
  }

  @Nested
  class After_close {

    @Test
    void available_is_zero_and_the_unread_plaintext_is_dropped() throws IOException {
      FramingInputStream in =
          over(FrameSealer.sealAll(params(), new byte[] {1, 2, 3}, TrailerSealer.none()));
      assertThat(in.read()).isEqualTo(1);

      in.close();

      assertThat(in.available()).isZero();
      assertThat(in.held()).isEmpty();
    }

    @Test
    void closing_after_a_failed_authentication_closes_the_source() throws IOException {
      var source =
          new ByteArrayInputStream(badFinalFrame()) {
            private boolean closed;

            @Override
            public void close() {
              closed = true;
            }
          };
      FramingInputStream in = new FramingInputStream(source, params(), TrailerOpener.none());
      in.readNBytes(FramesTest.FRAME);
      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);

      in.close();

      assertThat(source.closed).isTrue();
      assertThat(in.available()).isZero();
      assertThatThrownBy(in::read).isInstanceOf(IOException.class).hasMessage("stream closed");
    }

    @Test
    void reading_fails() throws IOException {
      FramingInputStream in =
          over(FrameSealer.sealAll(params(), new byte[] {1}, TrailerSealer.none()));
      in.close();

      byte[] buffer = new byte[1];
      assertThatThrownBy(() -> in.read(buffer, 0, 1))
          .isInstanceOf(IOException.class)
          .hasMessage("stream closed");
    }
  }

  @Nested
  class Owning_the_key {

    @Test
    void closing_early_wipes_the_key() throws IOException {
      FrameParams params = params();
      byte[] sealed =
          FrameSealer.sealAll(
              params(), FramesTest.bytes(3 * FramesTest.FRAME), TrailerSealer.none());
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(sealed), params, TrailerOpener.none());
      in.read();

      in.close();

      FramesTest.assertWiped(params);
    }

    @Test
    void reading_the_final_frame_wipes_the_key() throws IOException {
      FrameParams params = params();
      byte[] sealed = FrameSealer.sealAll(params(), new byte[] {1, 2}, TrailerSealer.none());
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(sealed), params, TrailerOpener.none());

      assertThat(in.readAllBytes()).containsExactly(1, 2);
      FramesTest.assertWiped(params);
      assertThat(in.read()).isEqualTo(-1);
    }

    @Test
    void a_failed_frame_wipes_the_key() {
      FrameParams params = params();
      byte[] sealed = FrameSealer.sealAll(params(), new byte[] {1, 2}, TrailerSealer.none());
      sealed[0] ^= 1;
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(sealed), params, TrailerOpener.none());

      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);
      FramesTest.assertWiped(params);
    }

    @Test
    void a_malformed_frame_wipes_the_key() {
      FrameParams params = params();
      FramingInputStream in =
          new FramingInputStream(
              new ByteArrayInputStream(new byte[3]), params, TrailerOpener.none());

      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);
      FramesTest.assertWiped(params);
    }
  }

  @Nested
  class A_terminal_failure_drops_the_held_plaintext {

    @Test
    void when_a_frame_fails_to_authenticate() throws IOException {
      FramingInputStream in = over(badFinalFrame());
      in.readNBytes(FramesTest.FRAME);
      assertThat(in.held())
          .isEqualTo(Arrays.copyOf(FramesTest.bytes(2 * FramesTest.FRAME), FramesTest.FRAME));

      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);

      assertThat(in.held()).isEmpty();
      assertThat(in.available()).isZero();
    }

    @Test
    void when_the_source_fails() throws IOException {
      byte[] sealed =
          FrameSealer.sealAll(
              params(), FramesTest.bytes(3 * FramesTest.FRAME), TrailerSealer.none());
      InputStream source =
          new SequenceInputStream(
              new ByteArrayInputStream(Arrays.copyOf(sealed, 2 * FramesTest.FULL)),
              new InputStream() {
                @Override
                public int read() throws IOException {
                  throw new IOException("disk on fire");
                }
              });
      FramingInputStream in = new FramingInputStream(source, params(), TrailerOpener.none());
      in.readNBytes(FramesTest.FRAME);

      assertThatThrownBy(in::read).isInstanceOf(IOException.class).hasMessage("disk on fire");

      assertThat(in.held()).isEmpty();
      assertThat(in.available()).isZero();
    }
  }

  @Nested
  class A_failing_source {

    /** Hands out {@code good} bytes, then fails every read. */
    private static InputStream failingAfter(byte[] bytes, int good) {
      return new InputStream() {
        private int pos;

        @Override
        public int read() throws IOException {
          if (pos >= good) {
            throw new IOException("disk on fire");
          }
          return bytes[pos++] & 0xFF;
        }
      };
    }

    @Test
    void poisons_the_stream_and_wipes_the_key() {
      FrameParams params = params();
      byte[] sealed =
          FrameSealer.sealAll(
              params(), FramesTest.bytes(2 * FramesTest.FRAME), TrailerSealer.none());
      FramingInputStream in =
          new FramingInputStream(failingAfter(sealed, 100), params, TrailerOpener.none());

      assertThatThrownBy(in::read).isInstanceOf(IOException.class).hasMessage("disk on fire");
      FramesTest.assertWiped(params);
      assertThatThrownBy(in::read).isInstanceOf(IOException.class).hasMessage("stream failed");
    }

    @Test
    void a_failing_look_ahead_also_poisons_the_stream() {
      FrameParams params = params();
      byte[] sealed =
          FrameSealer.sealAll(
              params(), FramesTest.bytes(2 * FramesTest.FRAME), TrailerSealer.none());
      FramingInputStream in =
          new FramingInputStream(
              failingAfter(sealed, FramesTest.FULL), params, TrailerOpener.none());

      assertThatThrownBy(in::read).isInstanceOf(IOException.class).hasMessage("disk on fire");
      FramesTest.assertWiped(params);
    }
  }

  @Nested
  class A_trailer_that_fails_unexpectedly {

    private static final int TRAILER = 4;

    /** A trailer opener whose check dies with something no scheme is meant to throw. */
    private static final class Exploding implements TrailerOpener {

      @Override
      public int length() {
        return TRAILER;
      }

      @Override
      public void update(byte[] bytes, int offset, int length) {
        // Nothing is hashed.
      }

      @Override
      public void verify(byte[] trailer) {
        throw new IllegalStateException("surprise");
      }

      @Override
      public void close() {
        // Nothing to wipe.
      }
    }

    @Test
    void poisons_the_stream_with_the_generic_failure_and_wipes_the_key() {
      FrameParams params = params();
      byte[] frames = FrameSealer.sealAll(params(), new byte[] {1, 2}, TrailerSealer.none());
      byte[] sealed = Arrays.copyOf(frames, frames.length + TRAILER);
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(sealed), params, new Exploding());

      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class).hasNoCause();
      FramesTest.assertWiped(params);
      assertThat(in.available()).isZero();
      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);
    }
  }

  @Nested
  class The_trailer_opener {

    /** Records every byte it is fed. */
    private static final class Recording implements TrailerOpener {

      private final ByteArrayOutputStream fed = new ByteArrayOutputStream();

      @Override
      public int length() {
        return 0;
      }

      @Override
      public void update(byte[] bytes, int offset, int length) {
        fed.write(bytes, offset, length);
      }

      @Override
      public void verify(byte[] trailer) {
        // Nothing to check.
      }

      @Override
      public void close() {
        // Nothing to wipe.
      }
    }

    @Test
    void is_fed_a_frame_only_once_it_authenticates() {
      byte[] sealed =
          FrameSealer.sealAll(
              params(), FramesTest.bytes(3 * FramesTest.FRAME), TrailerSealer.none());
      int full = FramesTest.FRAME + 16;
      sealed[full + 3] ^= 1;
      var recording = new Recording();
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(sealed), params(), recording);
      byte[] sink = new byte[3 * FramesTest.FRAME];

      assertThatThrownBy(() -> in.readNBytes(sink, 0, sink.length))
          .isExactlyInstanceOf(RefusedException.class);
      assertThat(recording.fed.toByteArray()).isEqualTo(Arrays.copyOf(sealed, full));
    }
  }

  @Nested
  class Reading {

    @Test
    void a_zero_length_read_returns_zero_without_consuming_input() throws IOException {
      FramingInputStream in =
          over(FrameSealer.sealAll(params(), new byte[] {7}, TrailerSealer.none()));

      assertThat(in.read(new byte[1], 0, 0)).isZero();
      assertThat(in.read()).isEqualTo(7);
    }

    @Test
    void available_counts_the_authenticated_bytes_not_yet_read() throws IOException {
      FramingInputStream in =
          over(FrameSealer.sealAll(params(), new byte[] {1, 2, 3}, TrailerSealer.none()));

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

      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_tag_only_frame_after_a_full_frame_is_refused() {
      byte[] full =
          FrameSealer.sealFrame(
              params(), 0, false, FramesTest.bytes(FramesTest.FRAME), 0, FramesTest.FRAME);
      byte[] input = new byte[full.length + 16];
      System.arraycopy(full, 0, input, 0, full.length);
      FramingInputStream in = over(input);

      byte[] sink = new byte[FramesTest.FRAME + 1];
      assertThatThrownBy(() -> in.readNBytes(sink, 0, sink.length))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void a_frame_index_beyond_2_pow_32_is_refused() {
      byte[] sealed =
          FrameSealer.sealAll(params(), new byte[] {1, 2, 3, 4, 5}, TrailerSealer.none());
      InputStream in = new FramingInputStream(new ByteArrayInputStream(sealed), params(), 1L << 32);

      assertThatThrownBy(in::read).isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void the_last_32_bit_frame_index_is_still_usable() throws IOException {
      byte[] sealed = FrameSealer.sealFrame(params(), 0xFFFFFFFFL, true, new byte[] {9}, 0, 1);
      InputStream in =
          new FramingInputStream(new ByteArrayInputStream(sealed), params(), 0xFFFFFFFFL);

      assertThat(in.read()).isEqualTo(9);
      assertThat(in.read()).isEqualTo(-1);
    }
  }
}
