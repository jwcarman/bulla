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

import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.Cipher;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class FrameParamsTest {

  private static FrameParams with(byte keyByte) {
    byte[] key = new byte[32];
    Arrays.fill(key, keyByte);
    return new FrameParams(Cipher.AES_256_GCM, key, new byte[7], 4096, new byte[] {1, 2});
  }

  @Test
  void equality_and_hash_code_are_by_content() {
    assertThat(with((byte) 0x5A)).isEqualTo(with((byte) 0x5A)).hasSameHashCodeAs(with((byte) 0x5A));
  }

  @Test
  void different_key_content_is_not_equal() {
    assertThat(with((byte) 0x5A)).isNotEqualTo(with((byte) 0x5B)).isNotEqualTo(null);
  }

  @Test
  void to_string_does_not_print_key_material() {
    String text = with((byte) 0x5A).toString();

    assertThat(text)
        .contains("AES_256_GCM", "4096")
        .doesNotContain(HexFormat.of().formatHex(new byte[] {0x5A, 0x5A}))
        .doesNotContain("90");
  }
}
