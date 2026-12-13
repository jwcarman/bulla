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
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class Utf8Test {

  @Nested
  class Encode {

    @Test
    void encodes_multi_byte_characters() {
      assertThat(Utf8.encode("\u00E9")).containsExactly(0xC3, 0xA9);
    }

    @Test
    void rejects_lone_surrogate() {
      assertThatIllegalArgumentException().isThrownBy(() -> Utf8.encode("a\uD800b"));
    }

    @Test
    void accepts_a_valid_surrogate_pair() {
      assertThat(Utf8.encode("\uD83D\uDE00")).containsExactly(0xF0, 0x9F, 0x98, 0x80);
    }
  }

  @Nested
  class Decode {

    @Test
    void decodes_multi_byte_characters() {
      assertThat(Utf8.decode(new byte[] {(byte) 0xC3, (byte) 0xA9})).isEqualTo("\u00E9");
    }

    @Test
    void rejects_overlong_encoding() {
      assertThatThrownBy(() -> Utf8.decode(new byte[] {(byte) 0xC0, (byte) 0x80}))
          .isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void rejects_truncated_sequence() {
      assertThatThrownBy(() -> Utf8.decode(new byte[] {(byte) 0xC3}))
          .isInstanceOf(EnvelopeOpenException.class);
    }

    @Test
    void rejects_encoded_surrogate() {
      assertThatThrownBy(() -> Utf8.decode(new byte[] {(byte) 0xED, (byte) 0xA0, (byte) 0x80}))
          .isInstanceOf(EnvelopeOpenException.class);
    }
  }

  @Nested
  class Ascii {

    @Test
    void ascii_bytes_are_ascii() {
      assertThat(Utf8.isAscii(new byte[] {0, 'a', 0x7F})).isTrue();
    }

    @Test
    void high_bit_bytes_are_not_ascii() {
      assertThat(Utf8.isAscii(new byte[] {'a', (byte) 0x80})).isFalse();
    }

    @Test
    void empty_is_ascii() {
      assertThat(Utf8.isAscii(new byte[0])).isTrue();
    }
  }
}
