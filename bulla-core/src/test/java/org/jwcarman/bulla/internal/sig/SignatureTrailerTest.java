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
package org.jwcarman.bulla.internal.sig;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Arrays;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.jwcarman.bulla.EnvelopeOpenException;
import org.jwcarman.bulla.internal.crypto.SuiteHash;
import org.jwcarman.bulla.internal.format.Hex;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class SignatureTrailerTest {

  private static final int MAX = 8;

  @Nested
  class Body_hash {

    @Test
    void is_sha256_of_the_label_and_the_frames_as_stored() {
      byte[] frames = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};

      assertThat(Hex.encode(bodyHash(frames)))
          .isEqualTo("2232581dc1408e713978195270503d53885a1709dd406284429efe6c3bc4ee00");
    }

    @Test
    void of_no_frames_is_the_hash_of_the_label() {
      assertThat(Hex.encode(bodyHash(new byte[0])))
          .isEqualTo("6345959197d65b8a669f9375b82fc28eccd6183a1e1a0bc3e968b89ae69808db");
    }

    @Test
    void fed_in_pieces_is_the_same_as_fed_at_once() {
      byte[] frames = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9};
      BodyHash hash = new BodyHash(SuiteHash.SHA_256);

      hash.update(frames, 0, 3);
      hash.update(frames, 3, 7);

      assertThat(hash.digest()).isEqualTo(bodyHash(frames)).hasSize(32);
    }
  }

  @Nested
  class Padding {

    @Test
    void enc_sig_length_is_the_length_prefix_the_maximum_and_a_tag() {
      assertThat(SignatureTrailer.encSigLength(3309)).isEqualTo(3327);
      assertThat(SignatureTrailer.encSigLength(65517)).isEqualTo(65535);
    }

    @Test
    void a_short_signature_is_prefixed_and_zero_padded_to_the_maximum() {
      assertThat(Hex.encode(SignatureTrailer.pad(new byte[] {9, 9, 9}, MAX)))
          .isEqualTo("0003090909" + "0000000000");
    }

    @Test
    void a_full_length_signature_has_no_padding() {
      byte[] sig = {1, 2, 3, 4, 5, 6, 7, 8};

      assertThat(SignatureTrailer.unpad(SignatureTrailer.pad(sig, MAX), MAX)).isEqualTo(sig);
    }

    @ParameterizedTest
    @ValueSource(ints = {0, 1, 3, 8})
    void unpad_reverses_pad(int length) {
      byte[] sig = new byte[length];
      Arrays.fill(sig, (byte) 7);

      assertThat(SignatureTrailer.unpad(SignatureTrailer.pad(sig, MAX), MAX)).isEqualTo(sig);
    }

    @Test
    void a_sig_length_beyond_the_maximum_is_refused() {
      byte[] plain = Hex.decode("0009" + "0000000000000000");

      assertThatThrownBy(() -> SignatureTrailer.unpad(plain, MAX))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }

    @ParameterizedTest
    @ValueSource(ints = {5, 9})
    void a_non_zero_padding_byte_is_refused(int index) {
      byte[] plain = SignatureTrailer.pad(new byte[] {9, 9, 9}, MAX);
      plain[index] = 1;

      assertThatThrownBy(() -> SignatureTrailer.unpad(plain, MAX))
          .isExactlyInstanceOf(EnvelopeOpenException.class)
          .hasNoCause();
    }
  }

  private static byte[] bodyHash(byte[] frames) {
    BodyHash hash = new BodyHash(SuiteHash.SHA_256);
    hash.update(frames, 0, frames.length);
    return hash.digest();
  }
}
