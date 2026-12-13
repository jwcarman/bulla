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
package org.jwcarman.bulla.internal.header;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.util.Base64;
import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Test;
import org.jwcarman.bulla.EnvelopeOpenException;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class TextFormTest {

  private static void assertRefused(String text) {
    assertThatThrownBy(() -> TextForm.decode(text))
        .isExactlyInstanceOf(EnvelopeOpenException.class)
        .hasMessage("envelope could not be opened")
        .hasNoCause();
  }

  @Test
  void text_form_round_trips() {
    for (int length = 0; length < 40; length++) {
      byte[] bytes = new byte[length];
      for (int i = 0; i < length; i++) {
        bytes[i] = (byte) (i * 37 + length);
      }
      assertThat(TextForm.decode(TextForm.encode(bytes))).isEqualTo(bytes);
    }
  }

  @Test
  void encoding_has_the_prefix_and_url_safe_alphabet_without_padding() {
    byte[] bytes = {(byte) 0xFB, (byte) 0xFF, (byte) 0xBE, 1};
    assertThat(TextForm.encode(bytes)).isEqualTo("bulla1.-_--AQ");
  }

  @Test
  void text_form_rejects_padding_whitespace_and_nonzero_trailing_bits() {
    assertRefused("bulla1.AQ==");
    assertRefused("bulla1.AQ ");
    assertRefused("bulla1. AQ");
    assertRefused("bulla1.A\nQ");
    assertRefused("bulla1.AR");
  }

  @Test
  void trailing_bits_that_are_zero_are_accepted() {
    assertThat(TextForm.decode("bulla1.AQ")).containsExactly(1);
  }

  @Test
  void missing_or_wrong_prefix_refused() {
    assertRefused("AQ");
    assertRefused("bulla2.AQ");
    assertRefused("Bulla1.AQ");
    assertRefused("bulla1AQ");
    assertRefused("");
  }

  @Test
  void standard_base64_alphabet_refused() {
    String standard =
        Base64.getEncoder().withoutPadding().encodeToString(new byte[] {(byte) 0xFB, (byte) 0xFF});
    assertThat(standard).contains("+");
    assertRefused("bulla1." + standard);
  }

  @Test
  void impossible_length_refused() {
    assertRefused("bulla1.A");
  }

  @Test
  void null_refused() {
    assertRefused(null);
  }

  @Test
  void non_ascii_refused() {
    assertRefused("bulla1.éé");
  }
}
