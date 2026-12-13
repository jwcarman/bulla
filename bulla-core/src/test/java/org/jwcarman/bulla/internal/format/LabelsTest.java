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

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.DisplayNameGeneration;
import org.junit.jupiter.api.DisplayNameGenerator;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

@DisplayNameGeneration(DisplayNameGenerator.ReplaceUnderscores.class)
class LabelsTest {

  @Nested
  class Encoding {

    @Test
    void label_data1_enc_is_length_prefixed_15_bytes() {
      byte[] expected = new byte[16];
      expected[0] = 15;
      System.arraycopy("bulla/data1/enc".getBytes(US_ASCII), 0, expected, 1, 15);

      assertThat(Labels.label("data1/enc")).isEqualTo(expected);
    }

    @Test
    void label_matches_str8_of_prefixed_text() {
      assertThat(Labels.label("x")).isEqualTo(new ByteWriter().str8("bulla/x").toByteArray());
    }
  }
}
