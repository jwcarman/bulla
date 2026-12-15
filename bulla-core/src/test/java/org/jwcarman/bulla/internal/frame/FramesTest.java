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

import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Random;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.error.RefusedException;
import org.jwcarman.bulla.internal.crypto.CheckedCipher;
import org.jwcarman.bulla.internal.crypto.TestCiphers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FramesTest {

  static final int FRAME = 4096;
  static final int FULL = FRAME + 16;

  /** A nonce prefix drawn once per run, shared so that parameters built twice compare equal. */
  private static final byte[] PREFIX = randomPrefix();

  private static byte[] randomPrefix() {
    byte[] prefix = new byte[7];
    new SecureRandom().nextBytes(prefix);
    return prefix;
  }

  static FrameParams params(CheckedCipher cipher) {
    return params(cipher, (byte) 7);
  }

  /**
   * Asserts that framing wiped and closed an AES {@link #params(CheckedCipher)}: it now equals the
   * same parameters under an all-zero key, and refuses to hand out its key.
   */
  static void assertWiped(FrameParams params) {
    assertThat(params)
        .usingRecursiveComparison()
        .ignoringFields("closed")
        .isEqualTo(params(TestCiphers.AES, (byte) 0));
    assertThatThrownBy(params::encKey).isExactlyInstanceOf(IllegalStateException.class);
  }

  private static FrameParams params(CheckedCipher cipher, byte fill) {
    byte[] key = new byte[32];
    Arrays.fill(key, fill);
    byte[] prefix = PREFIX.clone();
    byte[] commit = new byte[32];
    return new FrameParams(
        cipher, key, prefix, FRAME, FrameSealer.dataAAD(1, cipher.id(), FRAME, prefix, commit));
  }

  static byte[] bytes(int n) {
    byte[] b = new byte[n];
    new Random(n).nextBytes(b);
    return b;
  }

  static final FrameParams P = params(TestCiphers.AES);

  @Nested
  class Layout {
    @Test
    void empty_plaintext_is_one_16_byte_frame() {
      assertThat(FrameSealer.sealAll(P, new byte[0], TrailerSealer.none())).hasSize(16);
    }

    @Test
    void exact_multiple_ends_with_full_final_frame() {
      assertThat(FrameSealer.sealAll(P, new byte[8192], TrailerSealer.none())).hasSize(2 * FULL);
    }

    @Test
    void one_byte_over_a_frame_adds_a_17_byte_final_frame() {
      assertThat(FrameSealer.sealAll(P, new byte[FRAME + 1], TrailerSealer.none()))
          .hasSize(FULL + 17);
    }

    @Test
    void data_aad_is_label_version_enc_frame_size_prefix_bytes8_commit() {
      byte[] commit = new byte[32];
      byte[] aad = FrameSealer.dataAAD(1, "AES-256-GCM-SHA256", FRAME, new byte[7], commit);
      // label(data1/frame) = 0x11 "bulla/data1/frame" ; then 01 ; 0x12 "AES-256-GCM-SHA256" ; u32
      // ; 7 ; 0x20 then 32
      assertThat(aad).hasSize(1 + 17 + 1 + 1 + 18 + 4 + 7 + 1 + 32);
      assertThat(aad[0]).isEqualTo((byte) 17);
      assertThat(aad[18]).isEqualTo((byte) 1);
      assertThat(aad[19]).isEqualTo((byte) 18);
      assertThat(Arrays.copyOfRange(aad, 38, 42)).containsExactly(0, 0, 0x10, 0);
      assertThat(aad[49]).isEqualTo((byte) 32);
    }
  }

  @Nested
  class SizeComputation {
    @Test
    void frame_count_is_computed_in_long_arithmetic() {
      assertThat(FrameSealer.frameCount(0, FRAME)).isEqualTo(1);
      assertThat(FrameSealer.frameCount(FRAME, FRAME)).isEqualTo(1);
      assertThat(FrameSealer.frameCount(FRAME + 1L, FRAME)).isEqualTo(2);
      assertThat(FrameSealer.frameCount(Integer.MAX_VALUE, FRAME))
          .isEqualTo((Integer.MAX_VALUE + (long) FRAME - 1) / FRAME);
    }

    @Test
    void output_size_accepts_the_largest_array_that_fits() {
      long max = Integer.MAX_VALUE - 8L;
      // plaintext of n frames' worth: find the largest plaintext whose output is exactly <= max
      long plaintext = max - 16L * 524_160L;
      assertThat(FrameSealer.outputSize(plaintext, FRAME, 16)).isLessThanOrEqualTo(max);
    }

    @Test
    void output_size_refuses_what_int_arithmetic_would_have_wrapped() {
      long wraps = Integer.MAX_VALUE - FRAME + 2L;
      assertThatThrownBy(() -> FrameSealer.outputSize(wraps, FRAME, 16))
          .isInstanceOf(IllegalArgumentException.class);
      assertThatThrownBy(() -> FrameSealer.outputSize(Integer.MAX_VALUE, FRAME, 16))
          .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void output_size_refuses_when_the_tags_push_it_over() {
      long max = Integer.MAX_VALUE - 8L;
      assertThatThrownBy(() -> FrameSealer.outputSize(max, FRAME, 16))
          .isInstanceOf(IllegalArgumentException.class);
    }
  }

  @Nested
  class Body_length_bound {

    @ParameterizedTest(name = "{0} plaintext bytes and a {1}-byte trailer allow a {2}-byte body")
    @CsvSource({
      "0, 0, 16", // an empty value is one empty frame
      "8192, 0, 8224", // whole frames: one tag each
      "8193, 0, 8241", // a partial frame: one more tag
      "8193, 3327, 11568", // and the trailer after the frames
      "9223372036854775807, 0, 2147483639", // never beyond the largest array
      "9223372036854775807, 3327, 2147483639"
    })
    void the_bound_is_the_plaintext_plus_one_tag_per_frame_plus_the_trailer(
        long maxPlaintext, int trailer, long expected) {
      assertThat(FrameOpener.maxBodyLength(P, maxPlaintext, trailer)).isEqualTo(expected);
    }
  }

  @Nested
  class RoundTrips {
    @ParameterizedTest
    @ValueSource(strings = {"AES-256-GCM-SHA256", "ChaCha20-Poly1305-SHA256"})
    void round_trips_sizes_0_1_4095_4096_4097_12288(String id) {
      FrameParams p = params(TestCiphers.of(id));
      for (int n : new int[] {0, 1, 4095, 4096, 4097, 12288}) {
        byte[] plain = bytes(n);
        byte[] body = FrameSealer.sealAll(p, plain, TrailerSealer.none());
        assertThat(FrameOpener.openAll(p, body, Long.MAX_VALUE, TrailerOpener.none()))
            .isEqualTo(plain);
      }
    }

    @Test
    void openAll_accepts_exactly_maxPlaintext() {
      byte[] body = FrameSealer.sealAll(P, bytes(5000), TrailerSealer.none());
      assertThat(FrameOpener.openAll(P, body, 5000, TrailerOpener.none())).hasSize(5000);
    }

    @Test
    void openAll_refuses_more_than_maxPlaintext() {
      byte[] body = FrameSealer.sealAll(P, bytes(5001), TrailerSealer.none());
      TrailerOpener trailer = TrailerOpener.none();
      assertThatThrownBy(() -> FrameOpener.openAll(P, body, 5000, trailer))
          .isExactlyInstanceOf(IllegalStateException.class)
          .hasMessage("envelope exceeds maxBytes");
    }
  }

  @Nested
  class Refuses {
    private void assertRefused(byte[] body) {
      TrailerOpener trailer = TrailerOpener.none();
      assertThatThrownBy(() -> FrameOpener.openAll(P, body, Long.MAX_VALUE, trailer))
          .isExactlyInstanceOf(RefusedException.class);
    }

    @Test
    void zero_frame_body() {
      assertRefused(new byte[0]);
    }

    @Test
    void dropped_final_frame() {
      byte[] body = FrameSealer.sealAll(P, bytes(3 * FRAME - 5), TrailerSealer.none());
      assertRefused(Arrays.copyOf(body, 2 * FULL));
    }

    @Test
    void dropped_final_frame_leaving_only_full_frames() {
      byte[] body = FrameSealer.sealAll(P, bytes(2 * FRAME + 1), TrailerSealer.none());
      assertRefused(Arrays.copyOf(body, 2 * FULL));
    }

    @Test
    void reordered_frames() {
      byte[] body = FrameSealer.sealAll(P, bytes(3 * FRAME), TrailerSealer.none());
      byte[] swapped = body.clone();
      System.arraycopy(body, FULL, swapped, 0, FULL);
      System.arraycopy(body, 0, swapped, FULL, FULL);
      assertRefused(swapped);
    }

    @Test
    void duplicated_frame() {
      byte[] body = FrameSealer.sealAll(P, bytes(2 * FRAME), TrailerSealer.none());
      byte[] dup = new byte[body.length + FULL];
      System.arraycopy(body, 0, dup, 0, FULL);
      System.arraycopy(body, 0, dup, FULL, body.length);
      assertRefused(dup);
    }

    @Test
    void truncated_tail_shorter_than_16() {
      byte[] body = FrameSealer.sealAll(P, bytes(FRAME + 100), TrailerSealer.none());
      assertRefused(Arrays.copyOf(body, FULL + 10));
    }

    @Test
    void trailing_bytes_after_final() {
      byte[] body = FrameSealer.sealAll(P, bytes(100), TrailerSealer.none());
      assertRefused(Arrays.copyOf(body, body.length + 1));
    }

    @Test
    void empty_final_frame_after_frame_0() {
      // genuine non-final frame 0 and a genuine empty final frame 1
      byte[] nonFinal0 = P.cipher().seal(P.encKey(), P.nonce(0, false), bytes(FRAME), P.dataAAD());
      byte[] emptyFinal1 = P.cipher().seal(P.encKey(), P.nonce(1, true), new byte[0], P.dataAAD());
      byte[] body = new byte[FULL + 16];
      System.arraycopy(nonFinal0, 0, body, 0, FULL);
      System.arraycopy(emptyFinal1, 0, body, FULL, 16);
      assertRefused(body);
    }

    @Test
    void bit_flip_anywhere() {
      byte[] body = FrameSealer.sealAll(P, bytes(FRAME + 50), TrailerSealer.none());
      for (int i = 0; i < body.length; i += 37) {
        byte[] flipped = body.clone();
        flipped[i] ^= 1;
        assertRefused(flipped);
      }
    }

    @Test
    void different_dataAAD() {
      byte[] body = FrameSealer.sealAll(P, bytes(10), TrailerSealer.none());
      FrameParams other =
          new FrameParams(
              P.cipher(),
              P.encKey(),
              P.noncePrefix(),
              FRAME,
              FrameSealer.dataAAD(1, P.cipher().id(), FRAME, P.noncePrefix(), new byte[] {1}));
      TrailerOpener trailer = TrailerOpener.none();
      assertThatThrownBy(() -> FrameOpener.openAll(other, body, Long.MAX_VALUE, trailer))
          .isExactlyInstanceOf(RefusedException.class);
    }
  }
}
