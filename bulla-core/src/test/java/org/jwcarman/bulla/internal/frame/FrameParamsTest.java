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
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.internal.crypto.TestCiphers;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FrameParamsTest {

  private static FrameParams with(byte keyByte) {
    byte[] key = new byte[32];
    Arrays.fill(key, keyByte);
    return new FrameParams(TestCiphers.AES, key, new byte[7], 4096, new byte[] {1, 2});
  }

  @Test
  void equality_and_hash_code_are_by_content() {
    assertThat(with((byte) 0x5A)).isEqualTo(with((byte) 0x5A)).hasSameHashCodeAs(with((byte) 0x5A));
  }

  @Test
  void different_key_content_is_not_equal() {
    assertThat(with((byte) 0x5A)).isNotEqualTo(with((byte) 0x5B)).isNotEqualTo(null);
  }

  @Nested
  class Validation {

    @Test
    void short_key_is_refused() {
      byte[] key = new byte[31];
      byte[] prefix = new byte[7];
      byte[] aad = new byte[0];
      assertThatIllegalArgumentException()
          .isThrownBy(() -> new FrameParams(TestCiphers.AES, key, prefix, 1, aad))
          .withMessage("encKey must be the cipher's key length");
    }

    @Test
    void short_nonce_prefix_is_refused() {
      byte[] key = new byte[32];
      byte[] prefix = new byte[6];
      byte[] aad = new byte[0];
      assertThatIllegalArgumentException()
          .isThrownBy(() -> new FrameParams(TestCiphers.AES, key, prefix, 1, aad))
          .withMessage("noncePrefix must be 7 bytes");
    }

    @Test
    void zero_frame_size_is_refused() {
      byte[] key = new byte[32];
      byte[] prefix = new byte[7];
      byte[] aad = new byte[0];
      assertThatIllegalArgumentException()
          .isThrownBy(() -> new FrameParams(TestCiphers.AES, key, prefix, 0, aad))
          .withMessage("frameSize must be positive");
    }

    @Test
    void frame_size_of_one_is_accepted() {
      byte[] key = new byte[32];
      byte[] prefix = new byte[7];
      byte[] aad = new byte[0];
      assertThat(new FrameParams(TestCiphers.AES, key, prefix, 1, aad).fullFrameLength())
          .isEqualTo(17);
    }
  }

  @Nested
  class Defensive_copies {

    @Test
    void accessors_return_copies() {
      FrameParams params = with((byte) 1);

      params.encKey()[0] = 99;
      params.noncePrefix()[0] = 99;
      params.dataAAD()[0] = 99;

      assertThat(params).isEqualTo(with((byte) 1));
    }
  }

  @Nested
  class Closing {

    @Test
    void close_wipes_the_key() {
      FrameParams params = with((byte) 0x5A);

      params.close();

      assertThat(params.encKey()).containsOnly(0);
    }

    @Test
    void closing_twice_is_harmless() {
      FrameParams params = with((byte) 0x5A);
      params.close();

      params.close();

      assertThat(params.encKey()).containsOnly(0);
    }
  }

  @Nested
  class Equality {

    private final byte[] key = new byte[32];
    private final byte[] prefix = new byte[7];
    private final byte[] aad = {1, 2};
    private final FrameParams base = new FrameParams(TestCiphers.AES, key, prefix, 4096, aad);

    @Test
    void the_same_instance_is_equal() {
      assertThat(base).isEqualTo(base);
    }

    @Test
    void a_different_cipher_is_not_equal() {
      assertThat(base).isNotEqualTo(new FrameParams(TestCiphers.CHACHA, key, prefix, 4096, aad));
    }

    @Test
    void a_different_frame_size_is_not_equal() {
      assertThat(base).isNotEqualTo(new FrameParams(TestCiphers.AES, key, prefix, 4097, aad));
    }

    @Test
    void a_different_nonce_prefix_is_not_equal() {
      byte[] other = {1, 0, 0, 0, 0, 0, 0};
      assertThat(base).isNotEqualTo(new FrameParams(TestCiphers.AES, key, other, 4096, aad));
    }

    @Test
    void a_different_aad_is_not_equal() {
      byte[] other = {1, 3};
      assertThat(base).isNotEqualTo(new FrameParams(TestCiphers.AES, key, prefix, 4096, other));
    }

    @Test
    void another_type_is_not_equal() {
      assertThat(base).isNotEqualTo("FrameParams");
    }
  }

  @Nested
  class Frame_index_range {

    @Test
    void zero_and_the_last_32_bit_index_are_in_range() {
      assertThat(FrameParams.indexInRange(0)).isTrue();
      assertThat(FrameParams.indexInRange(0xFFFFFFFFL)).isTrue();
    }

    @Test
    void negative_and_2_pow_32_are_out_of_range() {
      assertThat(FrameParams.indexInRange(-1)).isFalse();
      assertThat(FrameParams.indexInRange(1L << 32)).isFalse();
    }
  }

  @Test
  void to_string_does_not_print_key_material() {
    String text = with((byte) 0x5A).toString();

    assertThat(text)
        .contains("AES-256-GCM", "4096")
        .doesNotContain(HexFormat.of().formatHex(new byte[] {0x5A, 0x5A}))
        .doesNotContain("90");
  }
}
