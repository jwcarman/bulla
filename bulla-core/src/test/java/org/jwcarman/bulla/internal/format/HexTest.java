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
package org.jwcarman.bulla.internal.format;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatIllegalArgumentException;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class HexTest {

  @Nested
  class Encode {

    @Test
    void encodes_lowercase() {
      assertThat(Hex.encode(new byte[] {0x00, (byte) 0xAB, 0x7F})).isEqualTo("00ab7f");
    }
  }

  @Nested
  class Decode {

    @Test
    void round_trips() {
      byte[] bytes = {0, 1, (byte) 0xFE, (byte) 0xFF};

      assertThat(Hex.decode(Hex.encode(bytes))).isEqualTo(bytes);
    }

    @Test
    void accepts_uppercase() {
      assertThat(Hex.decode("AB")).containsExactly(0xAB);
    }

    @Test
    void rejects_odd_length() {
      assertThatIllegalArgumentException().isThrownBy(() -> Hex.decode("abc"));
    }

    @Test
    void rejects_non_hex_characters() {
      assertThatIllegalArgumentException().isThrownBy(() -> Hex.decode("zz"));
    }
  }
}
