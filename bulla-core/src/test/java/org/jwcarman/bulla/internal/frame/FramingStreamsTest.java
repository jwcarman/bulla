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
import java.io.OutputStream;
import java.util.Arrays;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.OneByteInputStream;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.TestCiphers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FramingStreamsTest {

  static final int[] SIZES = {0, 1, 4095, 4096, 4097, 8192, 12288, 12289};

  /** A fresh copy each time: a framing stream owns its parameters and wipes them on close. */
  static FrameParams params() {
    return FramesTest.params(TestCiphers.AES);
  }

  static byte[] stream(FrameParams p, byte[] plain, int chunk) throws IOException {
    ByteArrayOutputStream sink = new ByteArrayOutputStream();
    try (FramingOutputStream out =
        new FramingOutputStream(sink, p, new byte[0], TrailerSealer.none())) {
      for (int i = 0; i < plain.length; i += chunk) {
        out.write(plain, i, Math.min(chunk, plain.length - i));
      }
      out.finish();
    }
    return sink.toByteArray();
  }

  @Nested
  class Writing {
    @ParameterizedTest
    @ValueSource(strings = {"AES-256-GCM-SHA256", "ChaCha20-Poly1305-SHA256"})
    void streams_match_in_memory_bytes_for_all_sizes(String id) throws IOException {
      CheckedCipher cipher = TestCiphers.of(id);
      for (int n : SIZES) {
        byte[] plain = FramesTest.bytes(n);
        byte[] expected =
            FrameSealer.sealAll(FramesTest.params(cipher), plain, TrailerSealer.none());
        assertThat(stream(FramesTest.params(cipher), plain, 4096)).isEqualTo(expected);
        assertThat(stream(FramesTest.params(cipher), plain, 1000)).isEqualTo(expected);
        assertThat(stream(FramesTest.params(cipher), plain, 1)).isEqualTo(expected);
      }
    }

    @Test
    void nothing_written_emits_the_empty_final_frame() throws IOException {
      assertThat(stream(params(), new byte[0], 1)).hasSize(16);
    }

    @Test
    void single_byte_writes_match() throws IOException {
      byte[] plain = FramesTest.bytes(5000);
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      try (FramingOutputStream out =
          new FramingOutputStream(sink, params(), new byte[0], TrailerSealer.none())) {
        for (byte b : plain) {
          out.write(b);
        }
        out.finish();
      }
      assertThat(sink.toByteArray())
          .isEqualTo(FrameSealer.sealAll(params(), plain, TrailerSealer.none()));
    }

    @Test
    void output_stream_close_twice_is_harmless() throws IOException {
      ByteArrayOutputStream sink = new ByteArrayOutputStream();
      FramingOutputStream out =
          new FramingOutputStream(sink, params(), new byte[0], TrailerSealer.none());
      out.write(new byte[10]);
      out.finish();
      int size = sink.size();
      out.close();
      assertThat(sink.size()).isEqualTo(size);
    }

    @Test
    void close_closes_the_target() throws IOException {
      boolean[] closed = {false};
      OutputStream target =
          new ByteArrayOutputStream() {
            @Override
            public void close() {
              closed[0] = true;
            }
          };
      new FramingOutputStream(target, params(), new byte[0], TrailerSealer.none()).close();
      assertThat(closed[0]).isTrue();
    }

    @Test
    void writing_after_close_fails() throws IOException {
      FramingOutputStream out =
          new FramingOutputStream(
              new ByteArrayOutputStream(), params(), new byte[0], TrailerSealer.none());
      out.close();
      assertThatThrownBy(() -> out.write(1)).isInstanceOf(IOException.class);
    }
  }

  @Nested
  class Reading {
    @ParameterizedTest
    @ValueSource(strings = {"AES-256-GCM-SHA256", "ChaCha20-Poly1305-SHA256"})
    void reads_back_every_size(String id) throws IOException {
      CheckedCipher cipher = TestCiphers.of(id);
      for (int n : SIZES) {
        byte[] plain = FramesTest.bytes(n);
        byte[] body = FrameSealer.sealAll(FramesTest.params(cipher), plain, TrailerSealer.none());
        var source = new ByteArrayInputStream(body);
        try (FramingInputStream in =
            new FramingInputStream(source, FramesTest.params(cipher), TrailerOpener.none())) {
          assertThat(in.readAllBytes()).isEqualTo(plain);
        }
      }
    }

    @Test
    void input_stream_with_one_byte_reads_opens_correctly() throws IOException {
      for (int n : SIZES) {
        byte[] plain = FramesTest.bytes(n);
        byte[] body = FrameSealer.sealAll(params(), plain, TrailerSealer.none());
        try (FramingInputStream in =
            new FramingInputStream(new OneByteInputStream(body), params(), TrailerOpener.none())) {
          assertThat(in.readAllBytes()).isEqualTo(plain);
        }
      }
    }

    @Test
    void single_byte_read_method_works() throws IOException {
      byte[] plain = FramesTest.bytes(4100);
      byte[] body = FrameSealer.sealAll(params(), plain, TrailerSealer.none());
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(body), params(), TrailerOpener.none());
      for (byte b : plain) {
        assertThat(in.read()).isEqualTo(b & 0xFF);
      }
      assertThat(in.read()).isEqualTo(-1);
    }

    @Test
    void close_closes_the_source() throws IOException {
      boolean[] closed = {false};
      InputStream source =
          new ByteArrayInputStream(
              FrameSealer.sealAll(params(), new byte[0], TrailerSealer.none())) {
            @Override
            public void close() {
              closed[0] = true;
            }
          };
      new FramingInputStream(source, params(), TrailerOpener.none()).close();
      assertThat(closed[0]).isTrue();
    }

    private void assertRefusedOnRead(byte[] body) throws IOException {
      try (FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(body), params(), TrailerOpener.none())) {
        assertThatThrownBy(in::readAllBytes).isExactlyInstanceOf(EnvelopeOpenException.class);
        assertThatThrownBy(in::read).isExactlyInstanceOf(EnvelopeOpenException.class);
      }
    }

    @Test
    void zero_frame_body_is_refused() throws IOException {
      assertRefusedOnRead(new byte[0]);
    }

    @Test
    void dropped_final_frame_is_refused() throws IOException {
      byte[] body = FrameSealer.sealAll(params(), bytes(2 * 4096 + 5), TrailerSealer.none());
      assertRefusedOnRead(Arrays.copyOf(body, 2 * FramesTest.FULL));
    }

    @Test
    void tail_shorter_than_16_is_refused() throws IOException {
      byte[] body = FrameSealer.sealAll(params(), bytes(4096 + 100), TrailerSealer.none());
      assertRefusedOnRead(Arrays.copyOf(body, FramesTest.FULL + 10));
    }

    @Test
    void trailing_bytes_are_refused() throws IOException {
      byte[] body = FrameSealer.sealAll(params(), bytes(100), TrailerSealer.none());
      assertRefusedOnRead(Arrays.copyOf(body, body.length + 1));
    }

    @Test
    void bit_flip_is_refused() throws IOException {
      byte[] body = FrameSealer.sealAll(params(), bytes(5000), TrailerSealer.none());
      body[100] ^= 1;
      assertRefusedOnRead(body);
    }

    @Test
    void a_tampered_frame_releases_no_plaintext() {
      byte[] body = FrameSealer.sealAll(params(), bytes(4096 + 100), TrailerSealer.none());
      body[10] ^= 1;
      FramingInputStream in =
          new FramingInputStream(new ByteArrayInputStream(body), params(), TrailerOpener.none());
      byte[] buf = new byte[10];
      assertThatThrownBy(() -> in.read(buf)).isExactlyInstanceOf(EnvelopeOpenException.class);
      assertThat(buf).containsOnly(0);
    }

    private static byte[] bytes(int n) {
      return FramesTest.bytes(n);
    }
  }
}
